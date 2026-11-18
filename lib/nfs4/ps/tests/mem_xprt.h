/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * In-memory transport for ec_io tests: each data file is a buffer,
 * with knobs to make it fail or answer short.
 */

#ifndef _REFFS_MEM_XPRT_H
#define _REFFS_MEM_XPRT_H

#include <stdbool.h>
#include <stdint.h>

#include "ec_pipeline.h"

#define MEM_XPRT_SIZE (64 * 1024)

struct mem_file {
	uint8_t mf_data[MEM_XPRT_SIZE];
	uint64_t mf_size;

	int mf_read_err; /* -errno for every read; 0 = work */
	int mf_write_err;
	uint32_t mf_io_max; /* answer at most this many bytes; 0 = all */
	bool mf_stall; /* answer 0 bytes without eof */

	uint32_t mf_reads;
	uint32_t mf_writes;
	uint64_t mf_last_off;
};

extern const struct ec_io_xprt_ops mem_xprt_ops;

/* Point f at mf through mem_xprt_ops. */
void mem_xprt_attach(struct ec_io_file *f, struct mem_file *mf);

#endif /* _REFFS_MEM_XPRT_H */
