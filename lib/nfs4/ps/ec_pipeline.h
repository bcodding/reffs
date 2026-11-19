/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * Byte-range I/O over a layout the caller already holds.
 *
 * The entry points in ec_client.h obtain their layout with LAYOUTGET
 * on an upstream MDS session.  A metadata server doing I/O on its own
 * files has the layout in hand and no such session, so these take the
 * layout, and a transport per data file, as arguments.
 */

#ifndef _REFFS_EC_PIPELINE_H
#define _REFFS_EC_PIPELINE_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>

struct ec_encoding;
struct ec_io_file;

/*
 * Transport for one data file.  Offsets are offsets in that file.
 * Both return 0 or -errno; a short count with 0 is not an error.
 */
struct ec_io_xprt_ops {
	int (*read)(void *xprt, const struct ec_io_file *f, uint64_t off,
		    void *buf, uint32_t len, uint32_t *nread, bool *eof);
	int (*write)(void *xprt, const struct ec_io_file *f, uint64_t off,
		     const void *buf, uint32_t len, uint32_t *nwritten);
};

struct ec_io_file {
	uint8_t eif_fh[128];
	uint32_t eif_fh_len;
	uint32_t eif_uid; /* fenced credentials for this file */
	uint32_t eif_gid;
	uint32_t eif_efficiency; /* higher is preferred for reads */
	bool eif_avoid; /* read from this file only as a last resort */
	const struct ec_io_xprt_ops *eif_ops;
	void *eif_xprt; /* owned by the caller */
};

enum ec_io_shape {
	EC_IO_MIRROR, /* eil_nmirrors full copies */
	EC_IO_SPARSE, /* mirrors x eil_width sparse stripes, RFC 8435 S6 */
	/*
	 * eil_k data and eil_m parity shards, one per file, in that order.
	 * Stripe s holds file bytes [s * k * shard, (s + 1) * k * shard);
	 * its shard i is in file i at s * stride, where stride is the
	 * longest shard the encoding makes from eil_shard_size data bytes.
	 */
	EC_IO_CODED,
};

struct ec_io_layout {
	enum ec_io_shape eil_shape;
	uint32_t eil_nmirrors;
	uint32_t eil_width; /* data files per mirror; 1 for EC_IO_MIRROR */
	uint32_t eil_stripe_unit; /* bytes; EC_IO_SPARSE only */
	uint32_t eil_nfiles; /* >= eil_nmirrors * eil_width */
	struct ec_io_file *eil_files; /* mirror m, stripe w: m * width + w */
	/* EC_IO_CODED only; eil_nfiles >= eil_k + eil_m. */
	uint32_t eil_k;
	uint32_t eil_m;
	uint32_t eil_shard_size; /* data bytes per shard, a multiple of 8 */
	struct ec_encoding *eil_encoding; /* owned by the caller */
	/*
	 * For a write, when the caller knows the file's length exactly: a
	 * stripe that starts at or past it holds nothing to keep, whatever
	 * a failed write may have left in some of its shards.
	 */
	bool eil_size_known;
	uint64_t eil_size;
	/*
	 * Called once for each file an operation failed on.  Optional.
	 */
	void (*eil_report)(void *arg, uint32_t file_idx, int err,
			   bool is_write);
	void *eil_arg;
};

/*
 * Read up to len bytes at off from one mirror, moving to the next
 * mirror if one fails.
 *
 * EC_IO_CODED: file_size always bounds the read.  Every shard of a
 * stripe is read and up to eil_m that fail or end early are rebuilt;
 * more is -EIO, or -EACCES if a data server refused one of them.  A stripe none of whose shards holds a byte was never
 * written and reads as zeros.
 *
 * size_is_exact true: file_size is the file's length.  The read is
 * clamped to it, and a data file that ends early inside it reads as
 * zeros.  size_is_exact false: the data file decides where the file
 * ends; -ENOTSUP for EC_IO_SPARSE with more than one stripe.
 *
 * On success with len > 0, either *nread > 0 or *eof is true.
 */
int ec_io_read(struct ec_io_layout *l, uint64_t off, void *buf, uint32_t len,
	       uint64_t file_size, bool size_is_exact, uint32_t *nread,
	       bool *eof);

/*
 * Write len bytes at off to every mirror.  Every mirror is attempted;
 * if any fails the first failure is returned and the mirrors may
 * differ over the range.
 *
 * EC_IO_CODED: a stripe the range covers in part is read first, unless
 * it starts at or past a known eil_size; the rest of a new stripe is
 * zeros, and all eil_k + eil_m shards are written.
 * A shard that cannot be written fails the write, though the stripe
 * may still decode.  The caller keeps two writers off one stripe.
 */
int ec_io_write(struct ec_io_layout *l, uint64_t off, const void *buf,
		uint32_t len);

/*
 * Where the library's diagnostics go.  The default writes all of
 * them to stderr.  A sink gets messages up to max_level; the rest are
 * dropped before they are formatted.  NULL restores the default.
 * Messages are cut at 1023 bytes.
 */
enum ec_log_level {
	EC_LOG_ERR = 0,
	EC_LOG_DEBUG = 1,
};

typedef void (*ec_log_sink_t)(enum ec_log_level level, const char *msg);

void ec_log_set_sink(ec_log_sink_t sink, enum ec_log_level max_level);
bool ec_log_enabled(enum ec_log_level level);

__attribute__((format(printf, 2, 3))) void ec_logf(enum ec_log_level level,
						   const char *fmt, ...);
__attribute__((format(printf, 3, 0))) void ec_vlogf(enum ec_log_level level,
						    const char *prefix,
						    const char *fmt,
						    va_list ap);

#endif /* _REFFS_EC_PIPELINE_H */
