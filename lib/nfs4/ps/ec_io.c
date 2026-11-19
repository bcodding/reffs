/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <errno.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "reffs/ec.h"
#include "ec_pipeline.h"

/* ------------------------------------------------------------------ */
/* Logging                                                             */
/* ------------------------------------------------------------------ */

static void ec_log_stderr(enum ec_log_level level __attribute__((unused)),
			  const char *msg)
{
	fputs(msg, stderr);
}

static _Atomic(ec_log_sink_t) ec_log_sink = ec_log_stderr;
static _Atomic int ec_log_max = EC_LOG_DEBUG;

void ec_log_set_sink(ec_log_sink_t sink, enum ec_log_level max_level)
{
	atomic_store_explicit(&ec_log_sink, sink ? sink : ec_log_stderr,
			      memory_order_release);
	atomic_store_explicit(&ec_log_max, sink ? max_level : EC_LOG_DEBUG,
			      memory_order_release);
}

bool ec_log_enabled(enum ec_log_level level)
{
	return (int)level <=
	       atomic_load_explicit(&ec_log_max, memory_order_acquire);
}

void ec_vlogf(enum ec_log_level level, const char *prefix, const char *fmt,
	      va_list ap)
{
	ec_log_sink_t sink;
	char msg[1024];
	int plen, n;

	if (!ec_log_enabled(level))
		return;

	plen = snprintf(msg, sizeof(msg), "%s", prefix ? prefix : "");
	if (plen < 0 || (size_t)plen >= sizeof(msg))
		plen = 0;
	n = vsnprintf(msg + plen, sizeof(msg) - (size_t)plen, fmt, ap);
	/* A cut line would run into the next one. */
	if (n < 0 || (size_t)n >= sizeof(msg) - (size_t)plen)
		msg[sizeof(msg) - 2] = '\n';

	sink = atomic_load_explicit(&ec_log_sink, memory_order_acquire);
	sink(level, msg);
}

void ec_logf(enum ec_log_level level, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	ec_vlogf(level, NULL, fmt, ap);
	va_end(ap);
}

/* ------------------------------------------------------------------ */
/* Geometry                                                            */
/* ------------------------------------------------------------------ */

static int ec_io_check(const struct ec_io_layout *l, uint64_t off, uint32_t len)
{
	if (len > UINT64_MAX - off)
		return -EINVAL;
	if (l->eil_shape == EC_IO_CODED) {
		if (!l->eil_k || !l->eil_m || !l->eil_encoding ||
		    !l->eil_files || !l->eil_shard_size ||
		    l->eil_shard_size % sizeof(uint64_t) ||
		    (uint64_t)l->eil_k + l->eil_m > l->eil_nfiles)
			return -EINVAL;
		for (uint32_t i = 0; i < l->eil_k + l->eil_m; i++) {
			const struct ec_io_xprt_ops *ops =
				l->eil_files[i].eif_ops;

			if (!ops || !ops->read || !ops->write)
				return -EINVAL;
		}
		return 0;
	}
	if (l->eil_nmirrors == 0 || l->eil_width == 0 || !l->eil_files)
		return -EINVAL;
	if (l->eil_shape == EC_IO_MIRROR && l->eil_width != 1)
		return -EINVAL;
	if (l->eil_shape == EC_IO_SPARSE && l->eil_width > 1 &&
	    l->eil_stripe_unit == 0)
		return -EINVAL;
	if ((uint64_t)l->eil_nmirrors * l->eil_width > l->eil_nfiles)
		return -EINVAL;
	for (uint32_t i = 0; i < l->eil_nmirrors * l->eil_width; i++) {
		const struct ec_io_xprt_ops *ops = l->eil_files[i].eif_ops;

		if (!ops || !ops->read || !ops->write)
			return -EINVAL;
	}
	return 0;
}

/*
 * The piece of [pos, pos + left) that lies in one data file of a
 * mirror: which stripe column, and how long.  The offset in that file
 * is pos itself (RFC 8435 S6, sparse mapping).
 */
static uint32_t ec_io_piece(const struct ec_io_layout *l, uint64_t pos,
			    uint32_t left, uint32_t *col)
{
	if (l->eil_width == 1) {
		*col = 0;
		return left;
	}

	uint64_t unit = l->eil_stripe_unit;
	uint64_t n = pos / unit;
	uint64_t room = (n + 1) * unit - pos;

	*col = (uint32_t)(n % l->eil_width);
	return left < room ? left : (uint32_t)room;
}

static void ec_io_report(struct ec_io_layout *l, uint32_t idx, int err,
			 bool is_write)
{
	ec_logf(EC_LOG_DEBUG, "ec_io: %s file %u failed: %d\n",
		is_write ? "write" : "read", idx, err);
	if (l->eil_report)
		l->eil_report(l->eil_arg, idx, err, is_write);
}

/* ------------------------------------------------------------------ */
/* Read                                                                */
/* ------------------------------------------------------------------ */

/*
 * Read one piece from one file.  *got is the count of leading bytes
 * the file supplied; *ended says the file ended before the piece did.
 */
static int ec_io_read_piece(const struct ec_io_file *f, uint64_t pos, void *buf,
			    uint32_t len, uint32_t *got, bool *ended)
{
	uint32_t done = 0;

	*ended = false;
	while (done < len) {
		uint32_t n = 0;
		bool eof = false;
		int ret;

		ret = f->eif_ops->read(f->eif_xprt, f, pos + done,
				       (uint8_t *)buf + done, len - done, &n,
				       &eof);
		if (ret)
			return ret;
		if (n > len - done)
			return -EIO;
		done += n;
		if (eof && done < len) {
			*ended = true;
			break;
		}
		/* Short without eof is fine; no progress is not. */
		if (n == 0)
			return -EIO;
	}

	*got = done;
	return 0;
}

/*
 * Read [off, off + len) from mirror m.  *nread is the count of bytes
 * placed in buf; gaps are zero-filled.  *hit_end says a data file
 * ended before its piece did.
 */
static int ec_io_read_mirror(struct ec_io_layout *l, uint32_t m, uint64_t off,
			     uint8_t *buf, uint32_t len, bool size_is_exact,
			     uint32_t *nread, bool *hit_end)
{
	uint32_t done = 0;
	uint32_t valid = 0; /* bytes up to the last one a file supplied */

	*hit_end = false;
	while (done < len) {
		uint32_t col;
		uint32_t piece = ec_io_piece(l, off + done, len - done, &col);
		uint32_t idx = m * l->eil_width + col;
		uint32_t got = 0;
		bool ended;
		int ret;

		ret = ec_io_read_piece(&l->eil_files[idx], off + done,
				       buf + done, piece, &got, &ended);
		if (ret) {
			ec_io_report(l, idx, ret, false);
			return ret;
		}

		if (got)
			valid = done + got;
		if (ended) {
			*hit_end = true;
			memset(buf + done + got, 0, piece - got);
			/* The data file's end is the end of the data. */
			if (!size_is_exact)
				break;
		}
		done += piece;
	}

	*nread = size_is_exact ? len : valid;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Coded stripes                                                       */
/* ------------------------------------------------------------------ */

static int ec_io_write_piece(const struct ec_io_file *f, uint64_t pos,
			     const void *buf, uint32_t len);

/* One stripe's shards, each in a buffer as long as the encoding makes it. */
struct ec_io_stripe {
	uint32_t es_n; /* k + m */
	uint32_t es_stride; /* file bytes from one stripe to the next */
	uint8_t **es_shard;
	uint32_t *es_len;
	bool *es_present;
	bool *es_short; /* the file ended inside the shard */
	bool *es_failed; /* a read of this file failed earlier in the call */
	bool *es_tried; /* read for this stripe */
};

static void ec_io_stripe_free(struct ec_io_stripe *es)
{
	for (uint32_t i = 0; es->es_shard && i < es->es_n; i++)
		free(es->es_shard[i]);
	free(es->es_shard);
	free(es->es_len);
	free(es->es_present);
	free(es->es_short);
	free(es->es_failed);
	free(es->es_tried);
}

static int ec_io_stripe_alloc(const struct ec_io_layout *l,
			      struct ec_io_stripe *es)
{
	struct ec_encoding *enc = l->eil_encoding;

	memset(es, 0, sizeof(*es));
	es->es_n = l->eil_k + l->eil_m;
	es->es_shard = calloc(es->es_n, sizeof(*es->es_shard));
	es->es_len = calloc(es->es_n, sizeof(*es->es_len));
	es->es_present = calloc(es->es_n, sizeof(*es->es_present));
	es->es_short = calloc(es->es_n, sizeof(*es->es_short));
	es->es_failed = calloc(es->es_n, sizeof(*es->es_failed));
	es->es_tried = calloc(es->es_n, sizeof(*es->es_tried));
	if (!es->es_shard || !es->es_len || !es->es_present || !es->es_short ||
	    !es->es_failed || !es->es_tried)
		goto err;

	for (uint32_t i = 0; i < es->es_n; i++) {
		size_t len = enc->ec_shard_size ?
				     enc->ec_shard_size(enc, (int)i,
							l->eil_shard_size) :
				     l->eil_shard_size;

		if (len < l->eil_shard_size || len > UINT32_MAX)
			goto err;
		es->es_len[i] = (uint32_t)len;
		if (len > es->es_stride)
			es->es_stride = (uint32_t)len;
		es->es_shard[i] = calloc(1, len);
		if (!es->es_shard[i])
			goto err;
	}
	return 0;

err:
	ec_io_stripe_free(es);
	return -ENOMEM;
}

/*
 * Read stripe s and put its k * shard data bytes in out.
 */
static int ec_io_coded_read_stripe(struct ec_io_layout *l,
				   struct ec_io_stripe *es, uint64_t s,
				   uint8_t *out)
{
	uint32_t empty = 0, npresent = 0;
	bool refused = false, all = false;
	int ret;

	/*
	 * k whole shards decode the stripe.  Read the files most likely
	 * to answer first: neither marked to avoid nor failed earlier in
	 * this call, data shards before parity.  Anything short of k
	 * whole shards -- a failure, a file that ends early, a stripe
	 * that may never have been written -- needs every file to tell
	 * apart, so then the rest of the healthy files are read too.
	 * The others are read only while fewer than k shards are in
	 * hand: a decode takes the first k present, and a file marked
	 * to avoid may hold old bytes.  k shards in hand also mean the
	 * stripe was written.  A file not read takes no part in the
	 * decode.
	 */
	memset(es->es_present, 0, es->es_n * sizeof(*es->es_present));
	memset(es->es_short, 0, es->es_n * sizeof(*es->es_short));
	memset(es->es_tried, 0, es->es_n * sizeof(*es->es_tried));
	for (int pass = 0; pass < 2; pass++) {
		for (uint32_t i = 0; i < es->es_n; i++) {
			const struct ec_io_file *f = &l->eil_files[i];
			bool later = f->eif_avoid || es->es_failed[i];
			uint32_t got = 0;
			bool ended = false;

			if (es->es_tried[i] || later != (pass == 1))
				continue;
			if (npresent == l->eil_k && (!all || pass == 1))
				break;
			es->es_tried[i] = true;
			ret = ec_io_read_piece(f, s * es->es_stride,
					       es->es_shard[i], es->es_len[i],
					       &got, &ended);
			es->es_present[i] = !ret && !ended;
			es->es_short[i] = !ret && ended;
			if (es->es_present[i]) {
				npresent++;
				continue;
			}
			all = true;
			if (ret) {
				es->es_failed[i] = true;
				ec_io_report(l, i, ret, false);
				refused |= (ret == -EACCES);
			} else if (got == 0) {
				empty++;
			}
		}
	}
	/* Never written: no data server holds any of it. */
	if (empty == es->es_n) {
		memset(out, 0, (size_t)l->eil_k * l->eil_shard_size);
		return 0;
	}

	/* A file that ends where the others go on has lost its shard. */
	for (uint32_t i = 0; i < es->es_n; i++) {
		if (es->es_short[i])
			ec_io_report(l, i, -EIO, false);
	}

	ret = l->eil_encoding->ec_decode(l->eil_encoding, es->es_shard,
					 es->es_present, l->eil_shard_size);
	if (ret) {
		ec_logf(EC_LOG_DEBUG,
			"ec_io: stripe %llu does not decode: %d\n",
			(unsigned long long)s, ret);
		/* The caller may hold credentials that have since changed. */
		return refused ? -EACCES : -EIO;
	}

	for (uint32_t i = 0; i < l->eil_k; i++)
		memcpy(out + (size_t)i * l->eil_shard_size, es->es_shard[i],
		       l->eil_shard_size);
	return 0;
}

static int ec_io_coded_write_stripe(struct ec_io_layout *l,
				    struct ec_io_stripe *es, uint64_t s,
				    const uint8_t *in)
{
	int first_err = 0;
	int ret;

	/*
	 * Encode from copies: an encoding whose data shards are not the
	 * data itself writes them over its input.
	 */
	for (uint32_t i = 0; i < l->eil_k; i++) {
		memset(es->es_shard[i], 0, es->es_len[i]);
		memcpy(es->es_shard[i], in + (size_t)i * l->eil_shard_size,
		       l->eil_shard_size);
	}
	ret = l->eil_encoding->ec_encode(l->eil_encoding, es->es_shard,
					 es->es_shard + l->eil_k,
					 l->eil_shard_size);
	if (ret)
		return ret;

	for (uint32_t i = 0; i < es->es_n; i++) {
		ret = ec_io_write_piece(&l->eil_files[i], s * es->es_stride,
					es->es_shard[i], es->es_len[i]);
		if (!ret)
			continue;
		ec_io_report(l, i, ret, true);
		if (!first_err)
			first_err = ret;
	}
	return first_err;
}

static int ec_io_coded_read(struct ec_io_layout *l, uint64_t off, void *buf,
			    uint32_t len, uint64_t file_size, uint32_t *nread,
			    bool *eof)
{
	uint64_t width = (uint64_t)l->eil_k * l->eil_shard_size;
	struct ec_io_stripe es;
	uint8_t *data;
	uint32_t done = 0;
	int ret;

	if (off >= file_size) {
		*eof = true;
		return 0;
	}
	if (len > file_size - off)
		len = (uint32_t)(file_size - off);
	if (len == 0)
		return 0;

	ret = ec_io_stripe_alloc(l, &es);
	if (ret)
		return ret;
	data = malloc(width);
	if (!data) {
		ret = -ENOMEM;
		goto out;
	}

	while (done < len) {
		uint64_t pos = off + done;
		uint64_t in = pos % width;
		uint32_t n = len - done;

		if (n > width - in)
			n = (uint32_t)(width - in);
		ret = ec_io_coded_read_stripe(l, &es, pos / width, data);
		if (ret)
			goto out;
		memcpy((uint8_t *)buf + done, data + in, n);
		done += n;
	}

	*nread = len;
	*eof = (off + len >= file_size);
out:
	free(data);
	ec_io_stripe_free(&es);
	return ret;
}

static int ec_io_coded_write(struct ec_io_layout *l, uint64_t off,
			     const void *buf, uint32_t len)
{
	uint64_t width = (uint64_t)l->eil_k * l->eil_shard_size;
	struct ec_io_stripe es;
	uint8_t *data;
	uint32_t done = 0;
	int ret;

	if (len == 0)
		return 0;

	ret = ec_io_stripe_alloc(l, &es);
	if (ret)
		return ret;
	data = malloc(width);
	if (!data) {
		ret = -ENOMEM;
		goto out;
	}

	while (done < len) {
		uint64_t pos = off + done;
		uint64_t in = pos % width;
		uint32_t n = len - done;

		if (n > width - in)
			n = (uint32_t)(width - in);
		if (l->eil_size_known && pos - in >= l->eil_size) {
			memset(data, 0, width);
		} else if (n < width) {
			ret = ec_io_coded_read_stripe(l, &es, pos / width,
						      data);
			if (ret)
				goto out;
		}
		memcpy(data + in, (const uint8_t *)buf + done, n);
		ret = ec_io_coded_write_stripe(l, &es, pos / width, data);
		if (ret)
			goto out;
		done += n;
	}
out:
	free(data);
	ec_io_stripe_free(&es);
	return ret;
}

/* Lower sorts first. */
static uint64_t ec_io_mirror_rank(const struct ec_io_layout *l, uint32_t m)
{
	const struct ec_io_file *f = &l->eil_files[m * l->eil_width];
	bool avoid = false;

	for (uint32_t w = 0; w < l->eil_width; w++)
		avoid |= l->eil_files[m * l->eil_width + w].eif_avoid;

	return ((uint64_t)avoid << 63) |
	       ((uint64_t)(UINT32_MAX - f->eif_efficiency) << 31) | m;
}

int ec_io_read(struct ec_io_layout *l, uint64_t off, void *buf, uint32_t len,
	       uint64_t file_size, bool size_is_exact, uint32_t *nread,
	       bool *eof)
{
	uint64_t prev_rank = 0;
	bool first = true;
	int ret;

	*nread = 0;
	*eof = false;

	ret = ec_io_check(l, off, len);
	if (ret)
		return ret;
	if (l->eil_shape == EC_IO_CODED)
		return ec_io_coded_read(l, off, buf, len, file_size, nread,
					eof);
	/*
	 * NOT_NOW_BROWN_COW: without the file's length, the end of a
	 * striped file is the longest of its data files, and finding it
	 * means asking every column.
	 */
	if (l->eil_width > 1 && !size_is_exact)
		return -ENOTSUP;

	if (size_is_exact) {
		if (off >= file_size) {
			*eof = true;
			return 0;
		}
		if (len > file_size - off)
			len = (uint32_t)(file_size - off);
	}
	if (len == 0)
		return 0;

	ret = -EIO;
	for (uint32_t tried = 0; tried < l->eil_nmirrors; tried++) {
		uint32_t best = UINT32_MAX;
		uint64_t best_rank = UINT64_MAX;
		bool hit_end;

		/* Next mirror in rank order. */
		for (uint32_t m = 0; m < l->eil_nmirrors; m++) {
			uint64_t rank = ec_io_mirror_rank(l, m);

			if (!first && rank <= prev_rank)
				continue;
			if (rank < best_rank) {
				best_rank = rank;
				best = m;
			}
		}
		if (best == UINT32_MAX)
			break;
		first = false;
		prev_rank = best_rank;

		ret = ec_io_read_mirror(l, best, off, buf, len, size_is_exact,
					nread, &hit_end);
		if (ret)
			continue;

		if (size_is_exact)
			*eof = (off + *nread >= file_size);
		else
			*eof = hit_end;
		return 0;
	}

	*nread = 0;
	return ret;
}

/* ------------------------------------------------------------------ */
/* Write                                                               */
/* ------------------------------------------------------------------ */

static int ec_io_write_piece(const struct ec_io_file *f, uint64_t pos,
			     const void *buf, uint32_t len)
{
	uint32_t done = 0;

	while (done < len) {
		uint32_t n = 0;
		int ret;

		ret = f->eif_ops->write(f->eif_xprt, f, pos + done,
					(const uint8_t *)buf + done, len - done,
					&n);
		if (ret)
			return ret;
		if (n == 0 || n > len - done)
			return -EIO;
		done += n;
	}
	return 0;
}

int ec_io_write(struct ec_io_layout *l, uint64_t off, const void *buf,
		uint32_t len)
{
	int first_err = 0;
	int ret;

	ret = ec_io_check(l, off, len);
	if (ret)
		return ret;
	if (l->eil_shape == EC_IO_CODED)
		return ec_io_coded_write(l, off, buf, len);

	for (uint32_t m = 0; m < l->eil_nmirrors; m++) {
		uint32_t done = 0;

		while (done < len) {
			uint32_t col;
			uint32_t piece =
				ec_io_piece(l, off + done, len - done, &col);
			uint32_t idx = m * l->eil_width + col;

			ret = ec_io_write_piece(&l->eil_files[idx], off + done,
						(const uint8_t *)buf + done,
						piece);
			if (ret) {
				ec_io_report(l, idx, ret, true);
				if (!first_err)
					first_err = ret;
				break;
			}
			done += piece;
		}
	}

	return first_err;
}
