/* SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com> */
/* SPDX-License-Identifier: AGPL-3.0-or-later */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

/*
 * InBand I/O for the metadata server: build the I/O layout from the
 * inode's own layout segment and the dstore table, then run the range
 * I/O in lib/nfs4/ps/ec_io.c over it.
 */

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "nfsv42_xdr.h"
#include "ec_client.h"
#include "ec_pipeline.h"
#include "reffs/coding_spec.h"
#include "reffs/dstore.h"
#include "reffs/dstore_io_pool.h"
#include "reffs/dstore_ops.h"
#include "reffs/ec.h"
#include "reffs/errno.h"
#include "reffs/inode.h"
#include "reffs/layout_segment.h"
#include "reffs/log.h"
#include "reffs/mds_inband.h"
#include "reffs/server.h"
#include "reffs/settings.h"
#include "reffs/super_block.h"

#include "ds_renewal.h"

/* File layouts stripe at 1 MiB when the segment sets no unit. */
#define INBAND_FILE_LAYOUT_STRIPE_UNIT 1048576

/*
 * In a server the I/O library's diagnostics belong in the trace, not
 * on stderr.  They are per-request detail; what an operator must act
 * on is logged from here.
 */
static void inband_log_sink(enum ec_log_level level __attribute__((unused)),
			    const char *msg)
{
	size_t len = strlen(msg);

	if (len && msg[len - 1] == '\n')
		len--;
	TRACE("%.*s", (int)len, msg);
}

static _Atomic(mds_inband_migrating_fn) inband_migrating;

void mds_inband_set_migrating_fn(mds_inband_migrating_fn fn)
{
	atomic_store_explicit(&inband_migrating, fn, memory_order_release);
}

static _Atomic(mds_inband_write_layout_fn) inband_write_layout;

void mds_inband_set_write_layout_fn(mds_inband_write_layout_fn fn)
{
	atomic_store_explicit(&inband_write_layout, fn, memory_order_release);
}

bool mds_inband_has_write_layout(struct inode *inode)
{
	mds_inband_write_layout_fn fn = atomic_load_explicit(
		&inband_write_layout, memory_order_acquire);

	return fn && fn(inode);
}

void mds_inband_init(void)
{
	ec_log_set_sink(inband_log_sink, EC_LOG_DEBUG);
}

void mds_inband_fini(void)
{
	ec_log_set_sink(NULL, EC_LOG_DEBUG);
}

void layout_v1_grid(uint32_t nfiles, uint32_t stripe_width,
		    uint32_t seg_stripe_unit, uint32_t *nmirrors,
		    uint32_t *width, uint32_t *stripe_unit)
{
	uint32_t w = stripe_width;

	if (w < 1)
		w = 1;
	if (w > nfiles)
		w = nfiles ? nfiles : 1;

	*width = w;
	*nmirrors = nfiles / w;
	/*
	 * RFC 8435 S5.1: with a single stripe the unit MUST be zero.
	 * With more, a zero unit would make the sparse mapping
	 * meaningless, so fall back to a default.
	 */
	if (w == 1)
		*stripe_unit = 0;
	else
		*stripe_unit = seg_stripe_unit ? seg_stripe_unit :
						 REFFS_FFV1_STRIPE_UNIT_DEFAULT;
}

/* ------------------------------------------------------------------ */
/* Transports                                                          */
/* ------------------------------------------------------------------ */

struct inband_xprt {
	struct dstore *ix_ds; /* ref held; NULL if the dstore is gone */
	bool ix_failed; /* an I/O on this file failed in this call */
	bool ix_worked; /* and one succeeded */
	bool ix_write_failed; /* a WRITE did not reach this file */
	bool ix_write_refused; /* -EACCES, left to the retry */
	struct dstore_wcc ix_wcc; /* the file after its last WRITE */
};

static int inband_v3_write_dc(struct inband_xprt *ix, struct ds_conn *dc,
			      const struct ec_io_file *f, uint64_t off,
			      const void *buf, uint32_t len, uint32_t *nwritten)
{
	struct ds_write_result wr;
	int ret;

	ret = ds_write_stable_reply(dc, f->eif_fh, f->eif_fh_len, off, buf, len,
				    &wr);
	if (ret)
		return ret;
	*nwritten = wr.dwr_count;
	if (wr.dwr_attrs) {
		ix->ix_wcc.wcc_size = (int64_t)wr.dwr_size;
		ix->ix_wcc.wcc_mtime = wr.dwr_mtime;
		ix->ix_wcc.wcc_ctime = wr.dwr_ctime;
		ix->ix_wcc.wcc_valid = 1;
	}
	return 0;
}

/* rbuf for a READ, wbuf for a WRITE. */
static int inband_v3_io(struct inband_xprt *ix, const struct ec_io_file *f,
			uint64_t off, void *rbuf, const void *wbuf,
			uint32_t len, uint32_t *done, bool *eof)
{
	struct dstore *ds = ix->ix_ds;
	int ret;

	if (!ds)
		return -ENOTCONN;
	ret = dstore_ordinary_get(ds, wbuf ? DSTORE_ORDINARY_WRITE :
					     DSTORE_ORDINARY_READ);
	if (ret)
		return ret;

	for (int attempt = 0; attempt < 2; attempt++) {
		struct ds_conn *dc;
		bool reused;
		bool ok;

		ret = dstore_io_checkout(ds, f->eif_uid, f->eif_gid,
					 attempt > 0, &dc);
		if (ret)
			break;
		reused = dstore_io_reused(dc);
		if (wbuf)
			ret = inband_v3_write_dc(ix, dc, f, off, wbuf, len,
						 done);
		else
			ret = ds_read_eof(dc, f->eif_fh, f->eif_fh_len, off,
					  rbuf, len, done, eof);
		ok = !dc->dc_xprt_failed;
		dstore_io_checkin(ds, dc, ok);
		if (ok || !reused)
			break;

		/*
		 * An idle connection that died since it was last used is
		 * not the data server failing this I/O, and the others
		 * idle beside it are as old.  Drop them and send it once
		 * more; a FILE_SYNC write of the same bytes is safe to
		 * repeat.
		 */
		dstore_io_pool_drain(ds);
	}

	dstore_ordinary_put(ds);
	if (!ret)
		ix->ix_worked = true;
	return ret;
}

static int inband_v3_read(void *xprt, const struct ec_io_file *f, uint64_t off,
			  void *buf, uint32_t len, uint32_t *nread, bool *eof)
{
	return inband_v3_io(xprt, f, off, buf, NULL, len, nread, eof);
}

static int inband_v3_write(void *xprt, const struct ec_io_file *f, uint64_t off,
			   const void *buf, uint32_t len, uint32_t *nwritten)
{
	return inband_v3_io(xprt, f, off, NULL, buf, len, nwritten, NULL);
}

static const struct ec_io_xprt_ops inband_v3_ops = {
	.read = inband_v3_read,
	.write = inband_v3_write,
};

/*
 * Dstores the range I/O has no transport of its own for (NFSv4,
 * local) go through the dstore vtable.
 */
static int inband_vtable_read(void *xprt, const struct ec_io_file *f,
			      uint64_t off, void *buf, uint32_t len,
			      uint32_t *nread, bool *eof)
{
	struct inband_xprt *ix = xprt;
	ssize_t n;

	if (!ix->ix_ds)
		return -ENOTCONN;
	n = dstore_data_file_read(ix->ix_ds, f->eif_fh, f->eif_fh_len, buf, len,
				  off, f->eif_uid, f->eif_gid);
	if (n < 0)
		return (int)n;
	if ((size_t)n > len)
		return -EIO;

	*nread = (uint32_t)n;
	/*
	 * The vtable does not pass eof up, and a short count may also be
	 * an I/O error part way through.  Only "nothing left" is taken
	 * as the end; after a short count the caller reads on and gets
	 * either that or the error.
	 */
	*eof = (n == 0);
	ix->ix_worked = true;
	return 0;
}

static int inband_vtable_write(void *xprt, const struct ec_io_file *f,
			       uint64_t off, const void *buf, uint32_t len,
			       uint32_t *nwritten)
{
	struct inband_xprt *ix = xprt;
	ssize_t n;

	if (!ix->ix_ds)
		return -ENOTCONN;
	n = dstore_data_file_write(ix->ix_ds, f->eif_fh, f->eif_fh_len, buf,
				   len, off, f->eif_uid, f->eif_gid);
	if (n < 0)
		return (int)n;
	if ((size_t)n > len)
		return -EIO;

	*nwritten = (uint32_t)n;
	ix->ix_worked = true;
	return 0;
}

static const struct ec_io_xprt_ops inband_vtable_ops = {
	.read = inband_vtable_read,
	.write = inband_vtable_write,
};

/* ------------------------------------------------------------------ */
/* Layout                                                              */
/* ------------------------------------------------------------------ */

struct inband_io {
	struct ec_io_layout ii_layout;
	struct ec_io_file ii_files[LAYOUT_SEG_MAX_FILES];
	struct inband_xprt ii_xprts[LAYOUT_SEG_MAX_FILES];
	uint32_t ii_dstore_ids[LAYOUT_SEG_MAX_FILES];
	struct inode *ii_inode;
	struct ec_encoding *ii_encoding; /* EC_IO_CODED */
	uint64_t ii_size; /* i_size when the segment was copied */
	uint32_t ii_repair_gen; /* i_inband_repair_gen before the copy */
	bool ii_retry_eacces; /* a first -EACCES is retried, not reported */
};

static uint32_t inband_repair_gen(struct inode *inode);
static void inband_repair_gen_bump(struct inode *inode);

static void inband_report(void *arg, uint32_t idx, int err, bool is_write)
{
	struct inband_io *ii = arg;
	struct inband_xprt *ix = &ii->ii_xprts[idx];
	struct dstore *ds = ix->ix_ds;
	struct super_block *sb = ii->ii_inode->i_sb;
	bool access = (err == -EACCES);

	ix->ix_failed = true;

	TRACE("ino=%" PRIu64 ": InBand %s on dstore[%u] file %u failed: %d",
	      ii->ii_inode->i_ino, is_write ? "WRITE" : "READ",
	      ii->ii_dstore_ids[idx], idx, err);

	/* Most likely a fence that ran since the segment was copied. */
	if (access && ii->ii_retry_eacces) {
		if (is_write)
			ix->ix_write_refused = true;
		return;
	}
	if (is_write)
		ix->ix_write_failed = true;

	struct server_state *ss = server_state_find();

	if (ss) {
		atomic_fetch_add_explicit(&ss->ss_layout_errors.les_total, 1,
					  memory_order_relaxed);
		atomic_fetch_add_explicit(
			access ? &ss->ss_layout_errors.les_access :
				 &ss->ss_layout_errors.les_io,
			1, memory_order_relaxed);
		server_state_put(ss);
	}
	if (sb) {
		atomic_fetch_add_explicit(&sb->sb_layout_errors.les_total, 1,
					  memory_order_relaxed);
		atomic_fetch_add_explicit(
			access ? &sb->sb_layout_errors.les_access :
				 &sb->sb_layout_errors.les_io,
			1, memory_order_relaxed);
	}
	if (!ds)
		return;

	atomic_fetch_add_explicit(&ds->ds_layout_errors.les_total, 1,
				  memory_order_relaxed);
	atomic_fetch_add_explicit(access ? &ds->ds_layout_errors.les_access :
					   &ds->ds_layout_errors.les_io,
				  1, memory_order_relaxed);

	/* A full or over-quota data server is up; that is not an outage. */
	if (err == -ENOSPC || err == -EDQUOT || err == -EFBIG)
		return;

	if (!atomic_exchange_explicit(&ds->ds_inband_failing, true,
				      memory_order_acq_rel))
		LOG("dstore[%u]: InBand I/O failing (%d); client I/O through "
		    "the MDS to files on it returns an I/O error",
		    ds->ds_id, err);

	if (ds->ds_ops == &dstore_ops_nfsv3 &&
	    (err == -ETIMEDOUT || err == -ECONNREFUSED || err == -ENOTCONN))
		ds_renewal_kick(ds);
}

static void inband_teardown(struct inband_io *ii)
{
	for (uint32_t i = 0; i < ii->ii_layout.eil_nfiles; i++) {
		struct inband_xprt *ix = &ii->ii_xprts[i];

		dstore_put(ix->ix_ds);
	}
	if (ii->ii_encoding)
		ec_encoding_destroy(ii->ii_encoding);
	free(ii);
}

/*
 * Data bytes per shard.  The layout does not carry it; this is what
 * the proxy server and ec_demo write with unless told otherwise.
 */
#define INBAND_SHARD_SIZE 4096

/* The segment records k and m; which encoding is the export's to say. */
static struct ec_encoding *inband_encoding(const struct super_block *sb,
					   uint32_t k, uint32_t m)
{
	if (!sb)
		return NULL;

	switch (sb->sb_default_coding.cs_encoding_type) {
	case REFFS_ENCODING_RS_VANDERMONDE:
		return ec_rs_create((int)k, (int)m);
	case REFFS_ENCODING_MOJETTE_SYSTEMATIC:
		return ec_mojette_sys_create((int)k, (int)m);
	case REFFS_ENCODING_MOJETTE_NON_SYSTEMATIC:
		return ec_mojette_nonsys_create((int)k, (int)m);
	case REFFS_ENCODING_XOR_PARITY:
		return m == 1 ? ec_xor_create((int)k) : NULL;
	case REFFS_ENCODING_LINUX_MD_RAID:
		return m == 2 ? ec_linux_md_create((int)k) : NULL;
	default:
		return NULL;
	}
}

/*
 * Copy what the I/O needs out of the segment so nothing points into
 * i_layout_segments once i_attr_mutex is dropped, then work out the
 * shape LAYOUTGET would describe.
 */
static int inband_build(struct inode *inode, uint32_t stripe_width,
			struct inband_io **out)
{
	struct ec_io_layout *l;
	struct inband_io *ii;
	uint32_t layout_type = 0, nfiles = 0, seg_unit = 0, seg_k = 0,
		 seg_m = 0;
	uint32_t flags[LAYOUT_SEG_MAX_FILES] = { 0 };
	bool stale[LAYOUT_SEG_MAX_FILES] = { false };
	int ret = 0;

	mds_inband_migrating_fn migrating;

	/* NOT_NOW_BROWN_COW: one calloc per request. */
	ii = calloc(1, sizeof(*ii));
	if (!ii)
		return -EJUKEBOX;
	ii->ii_inode = inode;
	l = &ii->ii_layout;
	/* Before the flags are copied; see inband_repair_moved(). */
	ii->ii_repair_gen = inband_repair_gen(inode);

	pthread_mutex_lock(&inode->i_attr_mutex);
	struct layout_segments *lss = inode->i_layout_segments;

	if (!lss || lss->lss_count == 0) {
		ret = -ENOENT;
	} else if (lss->lss_count != 1 || lss->lss_segs[0].ls_offset != 0 ||
		   lss->lss_segs[0].ls_nfiles == 0 ||
		   lss->lss_segs[0].ls_nfiles > LAYOUT_SEG_MAX_FILES) {
		/* NOT_NOW_BROWN_COW: more than one segment per inode. */
		ret = -ENOTSUP;
	} else {
		struct layout_segment *seg = &lss->lss_segs[0];

		layout_type = seg->ls_layout_type;
		nfiles = seg->ls_nfiles;
		seg_unit = seg->ls_stripe_unit;
		seg_k = seg->ls_k;
		seg_m = seg->ls_m;
		ii->ii_size = inode->i_size > 0 ? (uint64_t)inode->i_size : 0;

		for (uint32_t i = 0; i < nfiles && !ret; i++) {
			struct layout_data_file *ldf = &seg->ls_files[i];
			struct ec_io_file *f = &ii->ii_files[i];

			if (ldf->ldf_fh_len > sizeof(f->eif_fh)) {
				ret = -EIO;
				break;
			}
			memcpy(f->eif_fh, ldf->ldf_fh, ldf->ldf_fh_len);
			f->eif_fh_len = ldf->ldf_fh_len;
			f->eif_uid = ldf->ldf_uid;
			f->eif_gid = ldf->ldf_gid;
			ii->ii_dstore_ids[i] = ldf->ldf_dstore_id;
			stale[i] = ldf->ldf_stale;
			flags[i] = ldf->ldf_flags;
		}
	}
	pthread_mutex_unlock(&inode->i_attr_mutex);
	if (ret)
		goto err;

	/*
	 * NOT_NOW_BROWN_COW: while a file is being migrated LAYOUTGET
	 * hands out a view of the segment with the draining files left
	 * out and the incoming ones added.  Doing I/O on the raw segment
	 * would miss the incoming files.
	 */
	migrating =
		atomic_load_explicit(&inband_migrating, memory_order_acquire);
	if (migrating &&
	    migrating(inode->i_sb ? inode->i_sb->sb_id : 0, inode->i_ino)) {
		ret = -ENOTSUP;
		goto err;
	}

	switch (layout_type) {
	case LAYOUT4_FLEX_FILES_V2:
		/*
		 * NOT_NOW_BROWN_COW: CHUNK I/O needs a stateid the data
		 * server trusts, and the MDS has none of its own.
		 */
		ret = -ENOTSUP;
		goto err;
	case LAYOUT4_NFSV4_1_FILES:
		/*
		 * One mirror, sparse stripes over every file, all on the
		 * first file's dstore: the layout names one device.
		 */
		for (uint32_t i = 1; i < nfiles; i++)
			ii->ii_dstore_ids[i] = ii->ii_dstore_ids[0];
		l->eil_nmirrors = 1;
		l->eil_width = nfiles;
		l->eil_stripe_unit = seg_unit ? seg_unit :
						INBAND_FILE_LAYOUT_STRIPE_UNIT;
		break;
	default:
		if (seg_m > 0) {
			/*
			 * The export declares an erasure coding: the
			 * files are k data and m parity shards, not the
			 * mirrors the flex files v1 body calls them.
			 *
			 * NOT_NOW_BROWN_COW: the encoding and the shard
			 * size are not on the segment, so a file written
			 * under another default_coding or shard size is
			 * misread; and an encoding per request.
			 */
			if (!seg_k || seg_k + seg_m > nfiles) {
				ret = -EIO;
				goto err;
			}
			ii->ii_encoding =
				inband_encoding(inode->i_sb, seg_k, seg_m);
			if (!ii->ii_encoding) {
				ret = -ENOTSUP;
				goto err;
			}
			l->eil_shape = EC_IO_CODED;
			l->eil_k = seg_k;
			l->eil_m = seg_m;
			l->eil_shard_size = INBAND_SHARD_SIZE;
			l->eil_encoding = ii->ii_encoding;
			l->eil_nfiles = seg_k + seg_m;
			break;
		}
		layout_v1_grid(nfiles, stripe_width, seg_unit, &l->eil_nmirrors,
			       &l->eil_width, &l->eil_stripe_unit);
		break;
	}
	if (l->eil_shape != EC_IO_CODED) {
		l->eil_shape = l->eil_width == 1 ? EC_IO_MIRROR : EC_IO_SPARSE;
		l->eil_nfiles = l->eil_nmirrors * l->eil_width;
	}
	l->eil_files = ii->ii_files;
	l->eil_report = inband_report;
	l->eil_arg = ii;

	for (uint32_t i = 0; i < l->eil_nfiles; i++) {
		struct ec_io_file *f = &ii->ii_files[i];
		struct inband_xprt *ix = &ii->ii_xprts[i];
		struct dstore *ds = dstore_find(ii->ii_dstore_ids[i]);

		ix->ix_ds = ds;
		f->eif_xprt = ix;
		f->eif_ops = (ds && ds->ds_ops == &dstore_ops_nfsv3) ?
				     &inband_v3_ops :
				     &inband_vtable_ops;
		/* What LAYOUTGET advertises as ffds_efficiency. */
		f->eif_efficiency =
			(ds && ds->ds_ops == &dstore_ops_local) ? 255 : 1;
		f->eif_avoid = !ds || !dstore_is_connected(ds) || stale[i] ||
			       (flags[i] & FFV2_DS_FLAGS_REPAIR);
		if (!ds)
			TRACE("ino=%" PRIu64 ": dstore[%u] not found",
			      inode->i_ino, ii->ii_dstore_ids[i]);
	}

	*out = ii;
	return 0;

err:
	if (ii->ii_encoding)
		ec_encoding_destroy(ii->ii_encoding);
	free(ii);
	return ret;
}

/*
 * A data file's size and times as its data server last gave them go
 * into the segment's cached copy, so the metadata server's own change
 * is not later read as one made behind its back.  Not through
 * dstore_wcc_check(), which would log exactly that.
 */
static void inband_cache_attrs(struct layout_segment *seg, uint32_t idx,
			       uint32_t dstore_id, const uint8_t *fh,
			       uint32_t fh_len, const struct dstore_wcc *wcc)
{
	struct layout_data_file *ldf;

	if (!wcc->wcc_valid || idx >= seg->ls_nfiles)
		return;
	ldf = &seg->ls_files[idx];
	if (ldf->ldf_dstore_id != dstore_id || ldf->ldf_fh_len != fh_len ||
	    memcmp(ldf->ldf_fh, fh, fh_len))
		return;
	/* Two requests may get here in either order. */
	if (wcc->wcc_ctime.tv_sec < ldf->ldf_ctime.tv_sec ||
	    (wcc->wcc_ctime.tv_sec == ldf->ldf_ctime.tv_sec &&
	     wcc->wcc_ctime.tv_nsec < ldf->ldf_ctime.tv_nsec))
		return;
	ldf->ldf_size = wcc->wcc_size;
	ldf->ldf_mtime = wcc->wcc_mtime;
	ldf->ldf_ctime = wcc->wcc_ctime;
}

/*
 * A file refused on the first try is left to the retry; with none to
 * come, because another file's error decided the write, it missed the
 * write like any other.
 */
static void inband_no_retry(struct inband_io *ii)
{
	for (uint32_t i = 0; i < ii->ii_layout.eil_nfiles; i++)
		if (ii->ii_xprts[i].ix_write_refused)
			ii->ii_xprts[i].ix_write_failed = true;
}

static bool inband_any_write_failed(const struct inband_io *ii)
{
	for (uint32_t i = 0; i < ii->ii_layout.eil_nfiles; i++)
		if (ii->ii_xprts[i].ix_write_failed)
			return true;
	return false;
}

/*
 * A data file a WRITE did not reach holds old bytes next to new ones
 * in the others: a mirror that no longer matches, or a shard that no
 * longer fits its stripe's parity.  Mark it for repair, which reads
 * then use only as a last resort, until it is rebuilt.
 * NOT_NOW_BROWN_COW: nothing rebuilds a flex files v1 data file yet,
 * and a later write that does reach it rewrites only the stripes it
 * covers, so the mark stays until the file is migrated or repaired by
 * hand.
 */
static bool inband_mark_repair(struct layout_segment *seg, uint32_t idx,
			       uint32_t dstore_id, const uint8_t *fh,
			       uint32_t fh_len)
{
	struct layout_data_file *ldf;

	if (idx >= seg->ls_nfiles)
		return false;
	ldf = &seg->ls_files[idx];
	if (ldf->ldf_dstore_id != dstore_id || ldf->ldf_fh_len != fh_len ||
	    memcmp(ldf->ldf_fh, fh, fh_len) ||
	    (ldf->ldf_flags & FFV2_DS_FLAGS_REPAIR))
		return false;
	ldf->ldf_flags |= FFV2_DS_FLAGS_REPAIR;
	return true;
}

/* After a WRITE, whether or not every data file took it. */
static void inband_write_done(struct inband_io *ii)
{
	struct inode *inode = ii->ii_inode;
	struct layout_segments *lss;
	bool marked = false;

	pthread_mutex_lock(&inode->i_attr_mutex);
	lss = inode->i_layout_segments;
	for (uint32_t i = 0;
	     lss && lss->lss_count && i < ii->ii_layout.eil_nfiles; i++) {
		inband_cache_attrs(&lss->lss_segs[0], i, ii->ii_dstore_ids[i],
				   ii->ii_files[i].eif_fh,
				   ii->ii_files[i].eif_fh_len,
				   &ii->ii_xprts[i].ix_wcc);
		if (ii->ii_xprts[i].ix_write_failed &&
		    inband_mark_repair(&lss->lss_segs[0], i,
				       ii->ii_dstore_ids[i],
				       ii->ii_files[i].eif_fh,
				       ii->ii_files[i].eif_fh_len)) {
			TRACE("ino=%" PRIu64 ": dstore[%u] file %u marked for "
			      "repair after a failed InBand WRITE",
			      inode->i_ino, ii->ii_dstore_ids[i], i);
			marked = true;
		}
	}
	if (marked) {
		inode_sync_to_disk(inode);
		inband_repair_gen_bump(inode);
	}
	pthread_mutex_unlock(&inode->i_attr_mutex);
}

/* The outage, if there was one, is over for dstores that just worked. */
static void inband_io_ok(struct inband_io *ii)
{
	for (uint32_t i = 0; i < ii->ii_layout.eil_nfiles; i++) {
		struct inband_xprt *ix = &ii->ii_xprts[i];

		if (ix->ix_ds && ix->ix_worked && !ix->ix_failed)
			atomic_store_explicit(&ix->ix_ds->ds_inband_failing,
					      false, memory_order_release);
	}
}

/*
 * What the handlers get.  A data server's own "no room" answers are
 * passed up for writes; anything else from the I/O is an I/O error.
 * In particular nothing a data server does may turn into a "retry
 * later" for the client.
 */
static int inband_errno(int err, bool is_write)
{
	switch (err) {
	case 0:
		return 0;
	case -ENOMEM:
		/* Out of memory here, for a stripe's buffers. */
		return -EJUKEBOX;
	case -ENOSPC:
	case -EDQUOT:
	case -EFBIG:
		return is_write ? err : -EIO;
	default:
		return -EIO;
	}
}

/* ------------------------------------------------------------------ */
/* Size changes against writes                                         */
/* ------------------------------------------------------------------ */

/*
 * i_inband_writers and i_inband_resizing are guarded by one of these,
 * picked by inode, so an inode carries no mutex and condition of its
 * own for it.  Not a lock a thread owns: NFSv4 SETATTR ends its size
 * change on the thread its truncate fan-out resumes on.
 *
 * Nothing waits for a size change to end.  The NFSv4 SETATTR that is
 * in one needs a worker thread to resume on, so workers parked here
 * behind it could leave it none.  A size change does wait for the
 * writes in flight; each of those ends on the thread it runs on.
 */
#define INBAND_GATE1 { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER }
#define INBAND_GATE4 INBAND_GATE1, INBAND_GATE1, INBAND_GATE1, INBAND_GATE1
#define INBAND_GATE16 INBAND_GATE4, INBAND_GATE4, INBAND_GATE4, INBAND_GATE4
#define INBAND_GATES 64

static struct inband_gate {
	pthread_mutex_t ig_mutex;
	pthread_cond_t ig_cond;
} inband_gates[INBAND_GATES] = { INBAND_GATE16, INBAND_GATE16, INBAND_GATE16,
				 INBAND_GATE16 };

static struct inband_gate *inband_gate(const struct inode *inode)
{
	return &inband_gates[((uintptr_t)inode >> 6) % INBAND_GATES];
}

static int inband_write_enter(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);
	int ret = 0;

	pthread_mutex_lock(&ig->ig_mutex);
	if (inode->i_inband_resizing)
		ret = -EJUKEBOX;
	else
		inode->i_inband_writers++;
	pthread_mutex_unlock(&ig->ig_mutex);
	return ret;
}

static void inband_write_leave(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);

	pthread_mutex_lock(&ig->ig_mutex);
	if (--inode->i_inband_writers == 0)
		pthread_cond_broadcast(&ig->ig_cond);
	pthread_mutex_unlock(&ig->ig_mutex);
}

int mds_inband_resize_begin(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);

	pthread_mutex_lock(&ig->ig_mutex);
	if (inode->i_inband_resizing) {
		pthread_mutex_unlock(&ig->ig_mutex);
		return -EJUKEBOX;
	}
	/* Set before waiting, so a stream of writers cannot starve it. */
	inode->i_inband_resizing = true;
	while (inode->i_inband_writers)
		pthread_cond_wait(&ig->ig_cond, &ig->ig_mutex);
	pthread_mutex_unlock(&ig->ig_mutex);
	return 0;
}

/*
 * A coded write takes the file's length to tell a stripe that holds
 * data from one that never did, so it must see the length the write
 * before it left.  That write sets i_size only after it has dropped
 * i_db_rwlock; this keeps the next one out until it has.  Waiting is
 * safe here: a write ends on the thread it runs on.
 */
/*
 * The coded write gate and i_db_rwlock are held across data server
 * round trips.  A worker waits for them only this long; past that the
 * client is told to come back, so a slow data server does not take
 * every worker with it.
 * NOT_NOW_BROWN_COW: park the request (task_pause) behind the holder
 * instead of holding a worker or sending the client away.
 */
#define INBAND_LOCK_WAIT_MS 100

static uint64_t inband_now_ns(void);

static int inband_coded_write_begin(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);
	struct timespec deadline;
	int ret = 0;

	clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_nsec += INBAND_LOCK_WAIT_MS * 1000000L;
	deadline.tv_sec += deadline.tv_nsec / 1000000000L;
	deadline.tv_nsec %= 1000000000L;

	pthread_mutex_lock(&ig->ig_mutex);
	while (inode->i_inband_coded_write && !ret)
		ret = pthread_cond_timedwait(&ig->ig_cond, &ig->ig_mutex,
					     &deadline);
	if (!inode->i_inband_coded_write) {
		inode->i_inband_coded_write = true;
		ret = 0;
	} else {
		ret = -EJUKEBOX;
	}
	pthread_mutex_unlock(&ig->ig_mutex);
	return ret;
}

static bool inband_db_writers_waiting(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);
	bool waiting;

	pthread_mutex_lock(&ig->ig_mutex);
	waiting = inode->i_inband_db_writers > 0;
	pthread_mutex_unlock(&ig->ig_mutex);
	return waiting;
}

static void inband_db_writers_add(struct inode *inode, int n)
{
	struct inband_gate *ig = inband_gate(inode);

	pthread_mutex_lock(&ig->ig_mutex);
	inode->i_inband_db_writers += n;
	pthread_mutex_unlock(&ig->ig_mutex);
}

static bool inband_db_trylock(struct inode *inode, bool write)
{
	if (write)
		return !pthread_rwlock_trywrlock(&inode->i_db_rwlock);
	return !inband_db_writers_waiting(inode) &&
	       !pthread_rwlock_tryrdlock(&inode->i_db_rwlock);
}

/*
 * i_db_rwlock, for at most INBAND_LOCK_WAIT_MS.  Polled: there is no
 * timed rwlock on every platform reffs builds on.  A try-lock never
 * queues, so a steady run of readers would keep a writer out for
 * good; readers stand aside while a writer is waiting.
 */
static int inband_db_lock(struct inode *inode, bool write)
{
	uint64_t end =
		inband_now_ns() + (uint64_t)INBAND_LOCK_WAIT_MS * 1000000ULL;
	struct timespec nap = { 0, 1000000L };
	int ret = -EJUKEBOX;

	if (write)
		inband_db_writers_add(inode, 1);
	for (;;) {
		if (inband_db_trylock(inode, write)) {
			ret = 0;
			break;
		}
		if (inband_now_ns() >= end)
			break;
		clock_nanosleep(CLOCK_MONOTONIC, 0, &nap, NULL);
		if (nap.tv_nsec < 16000000L)
			nap.tv_nsec *= 2;
	}
	if (write)
		inband_db_writers_add(inode, -1);
	return ret;
}

static void inband_coded_write_end(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);

	pthread_mutex_lock(&ig->ig_mutex);
	inode->i_inband_coded_write = false;
	pthread_cond_broadcast(&ig->ig_cond);
	pthread_mutex_unlock(&ig->ig_mutex);
}

/*
 * Between a coded write that missed some data files dropping
 * i_db_rwlock and those files being marked for repair, which needs
 * i_attr_mutex and so cannot be done under it, a coded read must not
 * decode from them.
 */
static void inband_repair_pending_set(struct inode *inode, bool pending)
{
	struct inband_gate *ig = inband_gate(inode);

	pthread_mutex_lock(&ig->ig_mutex);
	inode->i_inband_repair_pending = pending;
	pthread_mutex_unlock(&ig->ig_mutex);
}

static uint32_t inband_repair_gen(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);
	uint32_t gen;

	pthread_mutex_lock(&ig->ig_mutex);
	gen = inode->i_inband_repair_gen;
	pthread_mutex_unlock(&ig->ig_mutex);
	return gen;
}

static void inband_repair_gen_bump(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);

	pthread_mutex_lock(&ig->ig_mutex);
	inode->i_inband_repair_gen++;
	pthread_mutex_unlock(&ig->ig_mutex);
}

/*
 * Whether the files a coded read or write copied as healthy may since
 * have been found to hold old bytes: marked after the copy, or about
 * to be.  Asked with i_db_rwlock held, which a write that missed files
 * holds until it has said so.
 */
static bool inband_repair_moved(struct inband_io *ii)
{
	struct inode *inode = ii->ii_inode;
	struct inband_gate *ig = inband_gate(inode);
	bool moved;

	pthread_mutex_lock(&ig->ig_mutex);
	moved = inode->i_inband_repair_pending ||
		inode->i_inband_repair_gen != ii->ii_repair_gen;
	pthread_mutex_unlock(&ig->ig_mutex);
	return moved;
}

/* ------------------------------------------------------------------ */
/* Recalling write layouts                                             */
/* ------------------------------------------------------------------ */

/* A client that was told to come back does so within about this. */
#define INBAND_RECALL_RESEND_NS (5ULL * 1000000000ULL)
#define INBAND_RECALL_HOLD_NS (20ULL * 1000000000ULL)

static _Atomic(mds_inband_recall_fn) inband_recall;

void mds_inband_set_recall_fn(mds_inband_recall_fn fn)
{
	atomic_store_explicit(&inband_recall, fn, memory_order_release);
}

static uint64_t inband_now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* A wait for write layouts is on, and its writer was here not long ago. */
bool mds_inband_recall_pending(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);
	uint64_t at;

	pthread_mutex_lock(&ig->ig_mutex);
	at = inode->i_inband_recall_first_ns ? inode->i_inband_recall_ns : 0;
	pthread_mutex_unlock(&ig->ig_mutex);
	return at && inband_now_ns() - at < INBAND_RECALL_HOLD_NS;
}

/* The wait is over: the write went through, or no write layout is out. */
static void inband_recall_done(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);

	pthread_mutex_lock(&ig->ig_mutex);
	inode->i_inband_recall_ns = 0;
	inode->i_inband_recall_first_ns = 0;
	inode->i_inband_recall_failed = false;
	pthread_mutex_unlock(&ig->ig_mutex);
}

/*
 * A client holds a write layout on a file whose stripes the caller
 * has to read and write back.  Returns what the caller answers: come
 * back, unless the holders could neither be made to give the layouts
 * up nor be shut out.
 */
static int inband_recall_write_layouts(struct inode *inode)
{
	mds_inband_recall_fn fn =
		atomic_load_explicit(&inband_recall, memory_order_acquire);
	struct inband_gate *ig = inband_gate(inode);
	uint64_t now = inband_now_ns();
	uint64_t waited;
	bool failed, send;
	int answer;

	if (!fn)
		return -EIO;

	pthread_mutex_lock(&ig->ig_mutex);
	/*
	 * A writer that was turned away and never came back, or came
	 * back to something else, leaves its wait behind.  It does not
	 * count against whoever holds a layout next time.
	 */
	if (inode->i_inband_recall_ns &&
	    now - inode->i_inband_recall_ns > INBAND_RECALL_HOLD_NS) {
		inode->i_inband_recall_first_ns = 0;
		inode->i_inband_recall_failed = false;
	}
	if (!inode->i_inband_recall_first_ns)
		inode->i_inband_recall_first_ns = now;
	waited = now - inode->i_inband_recall_first_ns;
	send = !inode->i_inband_recall_ns ||
	       now - inode->i_inband_recall_ns >= INBAND_RECALL_RESEND_NS;
	if (send)
		inode->i_inband_recall_ns = now;
	failed = inode->i_inband_recall_failed;
	pthread_mutex_unlock(&ig->ig_mutex);

	if (!send)
		return failed ? -EIO : -EJUKEBOX;

	answer = fn(inode, waited);
	if (!answer) {
		inband_recall_done(inode);
		return -EJUKEBOX;
	}
	pthread_mutex_lock(&ig->ig_mutex);
	inode->i_inband_recall_failed = answer < 0;
	pthread_mutex_unlock(&ig->ig_mutex);
	return answer < 0 ? -EIO : -EJUKEBOX;
}

/*
 * Whether i_size says which stripes of a coded file hold data.  True
 * only from a size change made here until a client next gets a write
 * layout: after that the size is adopted from the data servers some
 * time after the layout comes back, or never.
 */
static bool inband_size_known(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);
	bool known;

	pthread_mutex_lock(&ig->ig_mutex);
	known = inode->i_inband_size_known;
	pthread_mutex_unlock(&ig->ig_mutex);
	return known;
}

static void inband_size_set_known(struct inode *inode, bool known)
{
	struct inband_gate *ig = inband_gate(inode);

	pthread_mutex_lock(&ig->ig_mutex);
	inode->i_inband_size_known = known;
	pthread_mutex_unlock(&ig->ig_mutex);
}

void mds_inband_size_unknown(struct inode *inode)
{
	inband_size_set_known(inode, false);
}

void mds_inband_resize_end(struct inode *inode)
{
	struct inband_gate *ig = inband_gate(inode);

	pthread_mutex_lock(&ig->ig_mutex);
	inode->i_inband_resizing = false;
	pthread_mutex_unlock(&ig->ig_mutex);
}

/* ------------------------------------------------------------------ */
/* Entry points                                                        */
/* ------------------------------------------------------------------ */

struct inband_trunc_file {
	uint32_t itf_dstore_id;
	uint32_t itf_fh_len;
	uint8_t itf_fh[LAYOUT_SEG_MAX_FH];
	struct dstore_wcc itf_wcc;
};

/*
 * Shards: a data file holds one shard of every stripe, so its length
 * follows from the count of stripes, not from the file's length.  And
 * when the new end is inside a stripe, what that stripe held past it
 * is zeroed, or it would come back when the file grows again.
 */
static int inband_coded_resize(struct inode *inode, uint32_t k, uint32_t m,
			       uint64_t size, uint64_t old_size,
			       uint64_t *shard_len, uint64_t *old_shard_len,
			       struct inband_io **tail)
{
	uint64_t width = (uint64_t)k * INBAND_SHARD_SIZE;
	uint64_t stride = INBAND_SHARD_SIZE;
	struct ec_encoding *enc;
	uint64_t stripes;

	int ret;

	*tail = NULL;
	*shard_len = 0;
	*old_shard_len = 0;
	/* Emptying a file takes no knowledge of how it is encoded. */
	if (size == 0)
		return 0;
	enc = inband_encoding(inode->i_sb, k, m);
	if (!enc)
		return -EIO;
	for (uint32_t i = 0; enc->ec_shard_size && i < k + m; i++) {
		size_t len = enc->ec_shard_size(enc, (int)i, INBAND_SHARD_SIZE);

		if (len > stride)
			stride = len;
	}
	ec_encoding_destroy(enc);

	stripes = size / width + (size % width ? 1 : 0);
	if (stripes > UINT64_MAX / stride)
		return -EFBIG;
	*shard_len = stripes * stride;
	*old_shard_len = size > old_size ? (old_size / width +
					    (old_size % width ? 1 : 0)) *
						   stride :
					   *shard_len;

	if (size % width == 0)
		return 0;

	/*
	 * The new end is inside a stripe.  Whether the rest of it has to
	 * be zeroed is the caller's to say once it holds i_db_rwlock;
	 * what that takes is put together here, where i_attr_mutex may
	 * still be taken.
	 */
	ret = inband_build(inode, 1, tail);
	return ret;
}

int mds_inband_truncate(struct inode *inode, uint64_t size)
{
	struct inband_trunc_file *files;
	struct layout_segments *lss;
	struct inband_io *tail = NULL;
	mds_inband_migrating_fn migrating;
	uint64_t shard_len = 0, old_shard_len = 0, old_size = 0;
	bool cut_back = false, known = false, layout_out = false;
	uint32_t nfiles = 0, coded_k = 0, coded_m = 0;
	bool barrier;
	bool bad = false;
	int ret = 0;

	/* SETATTR(size) refuses on the same condition. */
	pthread_mutex_lock(&inode->i_layout_sync_mutex);
	barrier = inode->i_layout_barrier.active;
	pthread_mutex_unlock(&inode->i_layout_sync_mutex);

	files = calloc(LAYOUT_SEG_MAX_FILES, sizeof(*files));
	if (!files)
		return -EJUKEBOX;

	pthread_mutex_lock(&inode->i_attr_mutex);
	lss = inode->i_layout_segments;
	if (layout_segments_present(lss)) {
		struct layout_segment *seg = &lss->lss_segs[0];

		nfiles = seg->ls_nfiles;
		/* As for READ and WRITE: one segment, from offset 0. */
		if (nfiles > LAYOUT_SEG_MAX_FILES || lss->lss_count != 1 ||
		    seg->ls_offset != 0)
			bad = true;
		/* What READ and WRITE take for shards; see inband_build(). */
		if (seg->ls_layout_type == LAYOUT4_FLEX_FILES &&
		    seg->ls_m > 0) {
			coded_k = seg->ls_k;
			coded_m = seg->ls_m;
			if (!coded_k || coded_k + coded_m > nfiles)
				bad = true;
		}
		old_size = inode->i_size > 0 ? (uint64_t)inode->i_size : 0;
		for (uint32_t i = 0; !bad && i < nfiles; i++) {
			struct layout_data_file *ldf = &seg->ls_files[i];

			if (ldf->ldf_fh_len > sizeof(files[i].itf_fh)) {
				bad = true;
				break;
			}
			files[i].itf_dstore_id = ldf->ldf_dstore_id;
			files[i].itf_fh_len = ldf->ldf_fh_len;
			memcpy(files[i].itf_fh, ldf->ldf_fh, ldf->ldf_fh_len);
		}
	}
	pthread_mutex_unlock(&inode->i_attr_mutex);

	if (!nfiles) {
		ret = -ENOENT;
		goto out;
	}
	if (barrier) {
		ret = -ENOTSUP;
		goto out;
	}
	/* The raw segment leaves out a migration's incoming files. */
	migrating =
		atomic_load_explicit(&inband_migrating, memory_order_acquire);
	if (migrating &&
	    migrating(inode->i_sb ? inode->i_sb->sb_id : 0, inode->i_ino))
		bad = true;
	if (bad) {
		ret = -EIO;
		goto out;
	}
	if (coded_m) {
		ret = inband_coded_resize(inode, coded_k, coded_m, size,
					  old_size, &shard_len, &old_shard_len,
					  &tail);
		if (ret) {
			ret = ret == -EJUKEBOX || ret == -EFBIG ? ret : -EIO;
			goto out;
		}
	}

	/* Not between the data files of one InBand write. */
	pthread_rwlock_wrlock(&inode->i_db_rwlock);
	if (coded_m) {
		/*
		 * LAYOUTGET makes a write layout of a coded file, and
		 * marks its length unknown, with this lock held: what is
		 * seen here holds until the lock is dropped.
		 */
		layout_out = mds_inband_has_write_layout(inode);
		known = !layout_out && inband_size_known(inode);
		/*
		 * Growing: a write that failed on too many shards may have
		 * left part of a stripe past the old end in some files.
		 * Extending those files around it would make it data.
		 */
		cut_back = known && old_shard_len < shard_len;
		/* Not knowing the old end, the new one may be below it. */
		if (tail && known && size >= old_size) {
			inband_teardown(tail);
			tail = NULL;
		}
		if (tail && layout_out) {
			pthread_rwlock_unlock(&inode->i_db_rwlock);
			ret = inband_recall_write_layouts(inode);
			goto out;
		}
	}
	if (tail) {
		tail->ii_layout.eil_size = old_size;
		tail->ii_layout.eil_size_known = known;
	}
	if (tail) {
		uint64_t width = (uint64_t)coded_k * INBAND_SHARD_SIZE;
		uint32_t len = (uint32_t)(width - size % width);
		uint8_t *zeros = calloc(1, len);

		/* EAGAIN from a data server is not EJUKEBOX from here. */
		ret = zeros ? ec_io_write(&tail->ii_layout, size, zeros, len) :
			      -ENOMEM;
		free(zeros);
		if (ret) {
			pthread_rwlock_unlock(&inode->i_db_rwlock);
			ret = ret == -ENOMEM ? -EJUKEBOX : -EIO;
			goto out;
		}
	}
	for (uint32_t i = 0; i < nfiles; i++) {
		struct dstore *ds = dstore_find(files[i].itf_dstore_id);
		int r = -ENOTCONN;

		if (ds) {
			r = cut_back ?
				    dstore_data_file_truncate(
					    ds, files[i].itf_fh,
					    files[i].itf_fh_len, old_shard_len,
					    &files[i].itf_wcc) :
				    0;
			if (!r)
				r = dstore_data_file_truncate(
					ds, files[i].itf_fh,
					files[i].itf_fh_len,
					coded_m ? shard_len : size,
					&files[i].itf_wcc);
			dstore_put(ds);
		}
		if (r) {
			TRACE("inband: ino=%" PRIu64
			      " truncate dstore[%u] file %u: %d",
			      inode->i_ino, files[i].itf_dstore_id, i, r);
			files[i].itf_wcc.wcc_valid = 0;
			if (!ret)
				ret = r;
		}
	}
	/*
	 * Every shard now ends where this size puts it.  Said with the
	 * lock still held, so that a write layout made from here on
	 * takes it back.  A caller that then fails to set i_size takes
	 * it back too (mds_inband_size_unknown()).
	 */
	if (coded_m && !ret && !layout_out)
		inband_size_set_known(inode, true);
	pthread_rwlock_unlock(&inode->i_db_rwlock);

	/* i_attr_mutex inside: only now that i_db_rwlock is dropped. */
	if (tail)
		inband_write_done(tail);

	pthread_mutex_lock(&inode->i_attr_mutex);
	lss = inode->i_layout_segments;
	if (layout_segments_present(lss)) {
		struct layout_segment *seg = &lss->lss_segs[0];

		for (uint32_t i = 0; i < nfiles; i++)
			inband_cache_attrs(seg, i, files[i].itf_dstore_id,
					   files[i].itf_fh, files[i].itf_fh_len,
					   &files[i].itf_wcc);
	}
	pthread_mutex_unlock(&inode->i_attr_mutex);

	/* A truncate that had asked for write layouts back has gone through. */
	if (coded_m && !ret && !layout_out)
		inband_recall_done(inode);

	/* Only a failure to grow a file is out of space. */
	if (ret)
		ret = inband_errno(ret, size != 0);
out:
	if (tail)
		inband_teardown(tail);
	free(files);
	return ret;
}

bool mds_inband_has_segment(struct inode *inode)
{
	return layout_segments_present(inode->i_layout_segments);
}

int mds_inband_read(struct inode *inode, uint32_t stripe_width, uint64_t off,
		    void *buf, uint32_t len, bool size_is_exact,
		    uint32_t *nread, bool *eof)
{
	int ret;

	/*
	 * -EACCES from a data server means the fenced uid/gid copied
	 * from the segment was rotated before the RPC landed; a second
	 * copy picks up the new ids.
	 */
	for (int attempt = 0; attempt < 2; attempt++) {
		struct inband_io *ii;
		bool coded;

		ret = inband_build(inode, stripe_width, &ii);
		/*
		 * Only "no layout segment" may leave here as -ENOENT.
		 * The same errno from a data file's backend must not send
		 * the caller to the local data block.
		 */
		if (ret == -ENOENT || ret == -EJUKEBOX)
			return ret;
		if (ret)
			break;
		ii->ii_retry_eacces = (attempt == 0);

		/*
		 * NOT_NOW_BROWN_COW: the end of a striped file is the
		 * longest of its data files; until that is worked out
		 * here, i_size is used even if it may be behind.
		 */
		/* Not a stripe an InBand write has rewritten only in part. */
		coded = ii->ii_layout.eil_shape == EC_IO_CODED;
		if (coded) {
			if (inband_db_lock(inode, false)) {
				inband_teardown(ii);
				return -EJUKEBOX;
			}
			if (inband_repair_moved(ii)) {
				pthread_rwlock_unlock(&inode->i_db_rwlock);
				inband_teardown(ii);
				return -EJUKEBOX;
			}
		}
		ret = ec_io_read(&ii->ii_layout, off, buf, len, ii->ii_size,
				 size_is_exact || ii->ii_layout.eil_width > 1,
				 nread, eof);
		if (coded)
			pthread_rwlock_unlock(&inode->i_db_rwlock);
		if (!ret)
			inband_io_ok(ii);
		inband_teardown(ii);
		if (ret != -EACCES)
			break;
	}

	return inband_errno(ret, false);
}

int mds_inband_write(struct inode *inode, uint32_t stripe_width, uint64_t off,
		     const void *buf, uint32_t len)
{
	bool coded_write = false;
	int ret;

	if (off > (uint64_t)INT64_MAX - len)
		return -EFBIG;

	ret = inband_write_enter(inode);
	if (ret)
		return ret;
	for (int attempt = 0; attempt < 2; attempt++) {
		struct inband_io *ii;
		bool serialise, coded;

		ret = inband_build(inode, stripe_width, &ii);
		/*
		 * Only "no layout segment" may leave here as -ENOENT.
		 * The same errno from a data file's backend must not send
		 * the caller to the local data block.
		 */
		if (ret == -ENOENT || ret == -EJUKEBOX)
			goto out;
		if (ret)
			break;
		ii->ii_retry_eacces = (attempt == 0);

		coded = ii->ii_layout.eil_shape == EC_IO_CODED;
		if (coded && !coded_write) {
			ret = inband_coded_write_begin(inode);
			if (ret) {
				inband_teardown(ii);
				goto out;
			}
			coded_write = true;
		}

		/*
		 * Two writers on overlapping ranges must reach every data
		 * file in the same order, or the mirrors end up different.
		 *
		 * NOT_NOW_BROWN_COW: a client holding a write layout on a
		 * mirrored file writes the data servers directly, in its
		 * own order; nothing keeps that out from between the
		 * mirrors of one InBand write.  A coded write recalls the
		 * layouts first; a mirrored one does not yet.
		 */
		serialise = ii->ii_layout.eil_nfiles > 1;
		if (coded) {
			bool busy;

			/*
			 * A coded write reads a stripe, changes it and
			 * writes its shards back, and a data server has
			 * nothing to keep a layout holder's own write to
			 * that stripe out of the middle.  LAYOUTGET makes
			 * a write layout of such a file with i_db_rwlock
			 * held, so with the lock, and none out, none
			 * appears until the write is done.
			 *
			 * i_size is read before the lock is taken, as
			 * i_attr_mutex comes first.  Where the length is
			 * known nothing moves it in between: no other
			 * coded write is under way, a size change waits
			 * for this write, and no client has a layout to
			 * write through.
			 */
			pthread_mutex_lock(&inode->i_attr_mutex);
			ii->ii_layout.eil_size =
				inode->i_size > 0 ? (uint64_t)inode->i_size : 0;
			pthread_mutex_unlock(&inode->i_attr_mutex);
			ret = inband_db_lock(inode, true);
			if (ret) {
				inband_teardown(ii);
				goto out;
			}
			busy = mds_inband_has_write_layout(inode);
			ii->ii_layout.eil_size_known = !busy &&
						       inband_size_known(inode);
			if (busy) {
				pthread_rwlock_unlock(&inode->i_db_rwlock);
				inband_teardown(ii);
				/* Not through inband_errno(): see there. */
				ret = inband_recall_write_layouts(inode);
				goto out;
			}
			/* Its stripes are read back from what was copied. */
			if (inband_repair_moved(ii)) {
				pthread_rwlock_unlock(&inode->i_db_rwlock);
				inband_teardown(ii);
				ret = -EJUKEBOX;
				goto out;
			}
		} else if (serialise) {
			ret = inband_db_lock(inode, true);
			if (ret) {
				inband_teardown(ii);
				goto out;
			}
		}
		ret = ec_io_write(&ii->ii_layout, off, buf, len);
		if (ret != -EACCES || !ii->ii_retry_eacces)
			inband_no_retry(ii);
		bool pending = ii->ii_layout.eil_shape == EC_IO_CODED &&
			       inband_any_write_failed(ii);

		if (pending)
			inband_repair_pending_set(inode, true);
		if (serialise)
			pthread_rwlock_unlock(&inode->i_db_rwlock);

		inband_write_done(ii);
		if (pending)
			inband_repair_pending_set(inode, false);
		if (!ret)
			inband_io_ok(ii);
		inband_teardown(ii);
		if (ret != -EACCES)
			break;
	}

	if (!ret) {
		int64_t end = (int64_t)(off + len);
		uint64_t bs = inode->i_sb ? inode->i_sb->sb_block_size : 0;

		pthread_mutex_lock(&inode->i_attr_mutex);
		if (end > inode->i_size) {
			inode->i_size = end;
			if (bs)
				inode->i_used = end / bs + (end % bs ? 1 : 0);
		}
		pthread_mutex_unlock(&inode->i_attr_mutex);
		if (coded_write)
			inband_recall_done(inode);
	}
	ret = inband_errno(ret, true);
out:
	if (coded_write)
		inband_coded_write_end(inode);
	inband_write_leave(inode);
	return ret;
}
