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
#include <string.h>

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
	if (l->eil_shape == EC_IO_CODED)
		return -ENOTSUP;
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
