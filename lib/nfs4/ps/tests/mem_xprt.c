/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <errno.h>
#include <string.h>

#include "mem_xprt.h"

static int mem_read(void *xprt,
		    const struct ec_io_file *f __attribute__((unused)),
		    uint64_t off, void *buf, uint32_t len, uint32_t *nread,
		    bool *eof)
{
	struct mem_file *mf = xprt;
	uint32_t n = len;

	mf->mf_reads++;
	mf->mf_last_off = off;
	if (mf->mf_read_err)
		return mf->mf_read_err;
	if (mf->mf_stall) {
		*nread = 0;
		*eof = false;
		return 0;
	}

	if (off >= mf->mf_size)
		n = 0;
	else if (n > mf->mf_size - off)
		n = (uint32_t)(mf->mf_size - off);
	if (mf->mf_io_max && n > mf->mf_io_max)
		n = mf->mf_io_max;

	memcpy(buf, mf->mf_data + (n ? off : 0), n);
	*nread = n;
	*eof = (off + n >= mf->mf_size);
	return 0;
}

static int mem_write(void *xprt,
		     const struct ec_io_file *f __attribute__((unused)),
		     uint64_t off, const void *buf, uint32_t len,
		     uint32_t *nwritten)
{
	struct mem_file *mf = xprt;
	uint32_t n = len;

	mf->mf_writes++;
	mf->mf_last_off = off;
	if (mf->mf_write_err)
		return mf->mf_write_err;
	if (mf->mf_stall) {
		*nwritten = 0;
		return 0;
	}
	if (off + n > MEM_XPRT_SIZE)
		return -EFBIG;
	if (mf->mf_io_max && n > mf->mf_io_max)
		n = mf->mf_io_max;

	memcpy(mf->mf_data + off, buf, n);
	if (off + n > mf->mf_size)
		mf->mf_size = off + n;
	*nwritten = n;
	return 0;
}

const struct ec_io_xprt_ops mem_xprt_ops = {
	.read = mem_read,
	.write = mem_write,
};

void mem_xprt_attach(struct ec_io_file *f, struct mem_file *mf)
{
	memset(f, 0, sizeof(*f));
	f->eif_ops = &mem_xprt_ops;
	f->eif_xprt = mf;
	f->eif_efficiency = 1;
}
