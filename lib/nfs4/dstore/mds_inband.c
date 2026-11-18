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

#include "nfsv42_xdr.h"
#include "ec_client.h"
#include "ec_pipeline.h"
#include "reffs/dstore.h"
#include "reffs/dstore_ops.h"
#include "reffs/errno.h"
#include "reffs/inode.h"
#include "reffs/layout_segment.h"
#include "reffs/log.h"
#include "reffs/mds_inband.h"
#include "reffs/server.h"
#include "reffs/settings.h"
#include "reffs/super_block.h"

#include "ds_renewal.h"

/* Matches the NFSv3 control plane's per-call timeout. */
#define INBAND_DS_TIMEOUT_SEC 10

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
	struct ds_conn ix_dc; /* NFSv3 dstores only */
	bool ix_connected;
	bool ix_failed; /* an I/O on this file failed in this call */
	bool ix_worked; /* and one succeeded */
	struct dstore_wcc ix_wcc; /* the file after its last WRITE */
};

static int inband_v3_connect(struct inband_xprt *ix, const struct ec_io_file *f)
{
	struct dstore *ds = ix->ix_ds;
	struct ec_device dev;
	int ret;

	if (ix->ix_connected)
		return 0;

	/* The renewal thread already knows; do not wait out a timeout. */
	if (!dstore_is_connected(ds))
		return -ENOTCONN;

	memset(&dev, 0, sizeof(dev));
	snprintf(dev.ed_host, sizeof(dev.ed_host), "%s",
		 ds->ds_ip[0] ? ds->ds_ip : ds->ds_address);
	dev.ed_port = ds->ds_port;

	ret = ds_connect_timeout(&ix->ix_dc, &dev, f->eif_uid, f->eif_gid,
				 INBAND_DS_TIMEOUT_SEC);
	if (ret)
		return ret;

	ix->ix_dc.dc_timeout_sec = INBAND_DS_TIMEOUT_SEC;
	ix->ix_connected = true;
	return 0;
}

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

static int inband_v3_read(void *xprt, const struct ec_io_file *f, uint64_t off,
			  void *buf, uint32_t len, uint32_t *nread, bool *eof)
{
	struct inband_xprt *ix = xprt;
	int ret;

	if (!ix->ix_ds)
		return -ENOTCONN;
	ret = dstore_ordinary_get(ix->ix_ds, DSTORE_ORDINARY_READ);
	if (ret)
		return ret;
	ret = inband_v3_connect(ix, f);
	if (!ret)
		ret = ds_read_eof(&ix->ix_dc, f->eif_fh, f->eif_fh_len, off,
				  buf, len, nread, eof);
	dstore_ordinary_put(ix->ix_ds);
	if (!ret)
		ix->ix_worked = true;
	return ret;
}

static int inband_v3_write(void *xprt, const struct ec_io_file *f, uint64_t off,
			   const void *buf, uint32_t len, uint32_t *nwritten)
{
	struct inband_xprt *ix = xprt;
	int ret;

	if (!ix->ix_ds)
		return -ENOTCONN;
	ret = dstore_ordinary_get(ix->ix_ds, DSTORE_ORDINARY_WRITE);
	if (ret)
		return ret;
	ret = inband_v3_connect(ix, f);
	if (!ret)
		ret = inband_v3_write_dc(ix, &ix->ix_dc, f, off, buf, len,
					 nwritten);
	dstore_ordinary_put(ix->ix_ds);
	if (!ret)
		ix->ix_worked = true;
	return ret;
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
	uint64_t ii_size; /* i_size when the segment was copied */
	bool ii_retry_eacces; /* a first -EACCES is retried, not reported */
};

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
	if (access && ii->ii_retry_eacces)
		return;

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

		if (ix->ix_connected)
			ds_disconnect(&ix->ix_dc);
		dstore_put(ix->ix_ds);
	}
	free(ii);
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
	uint32_t layout_type = 0, nfiles = 0, seg_unit = 0, seg_m = 0;
	uint32_t flags[LAYOUT_SEG_MAX_FILES] = { 0 };
	bool stale[LAYOUT_SEG_MAX_FILES] = { false };
	int ret = 0;

	mds_inband_migrating_fn migrating;

	/*
	 * NOT_NOW_BROWN_COW: one calloc and, for NFSv3 dstores, one TCP
	 * connect per data file per request, until connections are
	 * pooled per dstore.
	 */
	ii = calloc(1, sizeof(*ii));
	if (!ii)
		return -EJUKEBOX;
	ii->ii_inode = inode;
	l = &ii->ii_layout;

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
			 * NOT_NOW_BROWN_COW: the export declares an
			 * erasure coding; the files are shards.
			 */
			ret = -ENOTSUP;
			goto err;
		}
		layout_v1_grid(nfiles, stripe_width, seg_unit, &l->eil_nmirrors,
			       &l->eil_width, &l->eil_stripe_unit);
		break;
	}
	l->eil_shape = l->eil_width == 1 ? EC_IO_MIRROR : EC_IO_SPARSE;
	l->eil_nfiles = l->eil_nmirrors * l->eil_width;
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

/* After a WRITE, whether or not every data file took it. */
static void inband_write_done(struct inband_io *ii)
{
	struct inode *inode = ii->ii_inode;
	struct layout_segments *lss;

	pthread_mutex_lock(&inode->i_attr_mutex);
	lss = inode->i_layout_segments;
	for (uint32_t i = 0;
	     lss && lss->lss_count && i < ii->ii_layout.eil_nfiles; i++)
		inband_cache_attrs(&lss->lss_segs[0], i, ii->ii_dstore_ids[i],
				   ii->ii_files[i].eif_fh,
				   ii->ii_files[i].eif_fh_len,
				   &ii->ii_xprts[i].ix_wcc);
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
	case -ENOSPC:
	case -EDQUOT:
	case -EFBIG:
		return is_write ? err : -EIO;
	default:
		return -EIO;
	}
}

/* ------------------------------------------------------------------ */
/* Entry points                                                        */
/* ------------------------------------------------------------------ */

bool mds_inband_has_segment(struct inode *inode)
{
	struct layout_segments *lss = inode->i_layout_segments;

	return lss && lss->lss_count > 0;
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
		ret = ec_io_read(&ii->ii_layout, off, buf, len, ii->ii_size,
				 size_is_exact || ii->ii_layout.eil_width > 1,
				 nread, eof);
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
	int ret;

	for (int attempt = 0; attempt < 2; attempt++) {
		struct inband_io *ii;
		bool serialise;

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
		if (serialise)
			pthread_rwlock_wrlock(&inode->i_db_rwlock);
		ret = ec_io_write(&ii->ii_layout, off, buf, len);
		if (serialise)
			pthread_rwlock_unlock(&inode->i_db_rwlock);

		inband_write_done(ii);
		if (!ret)
			inband_io_ok(ii);
		inband_teardown(ii);
		if (ret != -EACCES)
			break;
	}

	return inband_errno(ret, true);
}
