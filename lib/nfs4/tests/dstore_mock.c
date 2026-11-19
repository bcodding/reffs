/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * Mock dstore vtable for reflected GETATTR unit tests.
 *
 * See dstore_mock.h for the public API and usage notes.
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <errno.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <check.h>

#include "reffs/dstore.h"
#include "reffs/dstore_ops.h"
#include "reffs/layout_segment.h"
#include "reffs/rpc.h"
#include "reffs/runway.h"
#include "reffs/task.h"

#include "dstore_mock.h"

/* ------------------------------------------------------------------ */
/* Internal helpers                                                    */

/*
 * Recover the enclosing dstore_mock from a dstore pointer.
 * The mock stores its vtable as the first member of dstore_mock, so
 * ds->ds_ops points into the middle of the dstore_mock allocation.
 * Cast back via a void * to silence strict-aliasing warnings.
 */
static struct dstore_mock *mock_from_ds(struct dstore *ds)
{
	return (struct dstore_mock *)(void *)ds->ds_ops;
}

/* ------------------------------------------------------------------ */
/* Vtable functions                                                    */

static int mock_getattr(struct dstore *ds,
			const uint8_t *fh __attribute__((unused)),
			uint32_t fh_len __attribute__((unused)),
			struct layout_data_file *ldf)
{
	struct dstore_mock *dm = mock_from_ds(ds);

	atomic_fetch_add_explicit(&dm->dm_getattr_calls, 1,
				  memory_order_relaxed);

	if (dm->dm_getattr_fail)
		return -EIO;

	/*
	 * Write the mock reply into the layout_data_file so the resume
	 * callback (nfs4_op_layoutreturn_resume) can compare against the
	 * inode's cached values and update i_size/i_mtime accordingly.
	 */
	ldf->ldf_size = dm->dm_reply_size;
	ldf->ldf_mtime = dm->dm_reply_mtime;
	return 0;
}

static int mock_truncate(struct dstore *ds,
			 const uint8_t *fh __attribute__((unused)),
			 uint32_t fh_len __attribute__((unused)), uint64_t size,
			 struct dstore_wcc *wcc)
{
	struct dstore_mock *dm = mock_from_ds(ds);

	atomic_fetch_add_explicit(&dm->dm_truncate_calls, 1,
				  memory_order_relaxed);
	if (dm->dm_truncate_err)
		return dm->dm_truncate_err;
	dm->dm_truncate_size = size;
	if (dm->dm_truncate_cuts && size <= DSTORE_MOCK_DATA_MAX) {
		if (size < dm->dm_data_len)
			memset(dm->dm_data + size, 0, dm->dm_data_len - size);
		dm->dm_data_len = size;
	}
	if (wcc && dm->dm_truncate_wcc) {
		wcc->wcc_size = (int64_t)size;
		wcc->wcc_mtime = (struct timespec){ 7, 0 };
		wcc->wcc_ctime = (struct timespec){ 7, 0 };
		wcc->wcc_valid = 1;
	}
	return 0;
}

static int mock_fence(struct dstore *ds,
		      const uint8_t *fh __attribute__((unused)),
		      uint32_t fh_len __attribute__((unused)),
		      struct layout_data_file *ldf __attribute__((unused)),
		      uint32_t fence_min __attribute__((unused)),
		      uint32_t fence_max __attribute__((unused)),
		      struct dstore_wcc *wcc __attribute__((unused)))
{
	struct dstore_mock *dm = mock_from_ds(ds);

	atomic_fetch_add_explicit(&dm->dm_fence_calls, 1, memory_order_relaxed);
	return dm->dm_fence_err;
}

static int mock_chmod(struct dstore *ds,
		      const uint8_t *fh __attribute__((unused)),
		      uint32_t fh_len __attribute__((unused)),
		      struct dstore_wcc *wcc __attribute__((unused)))
{
	struct dstore_mock *dm = mock_from_ds(ds);

	atomic_fetch_add_explicit(&dm->dm_chmod_calls, 1, memory_order_relaxed);
	return 0;
}

/* Stubs -- not needed for current tests */
static int mock_create(struct dstore *ds __attribute__((unused)),
		       const uint8_t *dir_fh __attribute__((unused)),
		       uint32_t dir_fh_len __attribute__((unused)),
		       const char *name __attribute__((unused)),
		       uint8_t *out_fh __attribute__((unused)),
		       uint32_t *out_fh_len __attribute__((unused)))
{
	return -ENOSYS;
}

static int mock_remove(struct dstore *ds __attribute__((unused)),
		       const uint8_t *dir_fh __attribute__((unused)),
		       uint32_t dir_fh_len __attribute__((unused)),
		       const char *name __attribute__((unused)))
{
	return -ENOSYS;
}

/*
 * Trust-stateid hooks: count only.  No mock trust table; tests that
 * need to assert "the prior client's trust entry is gone" use the
 * revoke-call counter instead.  The probe_tight_coupling stub
 * returns 0 so dstore_alloc considers the mock tight-coupled before
 * issuing TRUST_STATEID.
 */
static int mock_probe_tight_coupling(struct dstore *ds __attribute__((unused)))
{
	return 0;
}

static int mock_trust_stateid(struct dstore *ds,
			      const uint8_t *fh __attribute__((unused)),
			      uint32_t fh_len __attribute__((unused)),
			      uint32_t stid_seqid __attribute__((unused)),
			      const uint8_t *stid_other __attribute__((unused)),
			      uint32_t iomode __attribute__((unused)),
			      uint64_t clientid __attribute__((unused)),
			      int64_t expire_sec __attribute__((unused)),
			      uint32_t expire_nsec __attribute__((unused)),
			      const char *principal __attribute__((unused)))
{
	struct dstore_mock *dm = mock_from_ds(ds);

	atomic_fetch_add_explicit(&dm->dm_trust_calls, 1, memory_order_relaxed);
	return 0;
}

static int mock_revoke_stateid(struct dstore *ds,
			       const uint8_t *fh __attribute__((unused)),
			       uint32_t fh_len __attribute__((unused)),
			       uint32_t stid_seqid, const uint8_t *stid_other)
{
	struct dstore_mock *dm = mock_from_ds(ds);

	atomic_fetch_add_explicit(&dm->dm_revoke_calls, 1,
				  memory_order_relaxed);
	atomic_store_explicit(&dm->dm_last_revoke_seqid, stid_seqid,
			      memory_order_release);
	pthread_mutex_lock(&dm->dm_last_revoke_lock);
	memcpy(dm->dm_last_revoke_other, stid_other,
	       sizeof(dm->dm_last_revoke_other));
	pthread_mutex_unlock(&dm->dm_last_revoke_lock);
	return 0;
}

static int mock_bulk_revoke_stateid(struct dstore *ds __attribute__((unused)),
				    uint64_t clientid __attribute__((unused)))
{
	return 0;
}

static ssize_t mock_read(struct dstore *ds,
			 const uint8_t *fh __attribute__((unused)),
			 uint32_t fh_len __attribute__((unused)), void *buf,
			 size_t len, uint64_t offset, uint32_t uid,
			 uint32_t gid)
{
	struct dstore_mock *dm = mock_from_ds(ds);

	atomic_fetch_add_explicit(&dm->dm_read_calls, 1, memory_order_relaxed);
	dm->dm_io_uid = uid;
	dm->dm_io_gid = gid;

	if (dm->dm_read_err) {
		int err = dm->dm_read_err;

		if (dm->dm_err_once)
			dm->dm_read_err = 0;
		if (dm->dm_err_hook)
			dm->dm_err_hook(dm->dm_err_arg);
		return err;
	}
	if (offset >= dm->dm_data_len)
		return 0;
	if (len > dm->dm_data_len - offset)
		len = dm->dm_data_len - offset;
	memcpy(buf, dm->dm_data + offset, len);
	return (ssize_t)len;
}

static ssize_t mock_write(struct dstore *ds,
			  const uint8_t *fh __attribute__((unused)),
			  uint32_t fh_len __attribute__((unused)),
			  const void *buf, size_t len, uint64_t offset,
			  uint32_t uid, uint32_t gid)
{
	struct dstore_mock *dm = mock_from_ds(ds);

	atomic_fetch_add_explicit(&dm->dm_write_calls, 1, memory_order_relaxed);
	dm->dm_io_uid = uid;
	dm->dm_io_gid = gid;

	if (dm->dm_write_err) {
		int err = dm->dm_write_err;

		if (dm->dm_err_once)
			dm->dm_write_err = 0;
		if (dm->dm_err_hook)
			dm->dm_err_hook(dm->dm_err_arg);
		return err;
	}
	if (offset > DSTORE_MOCK_DATA_MAX ||
	    len > DSTORE_MOCK_DATA_MAX - offset)
		return -EFBIG;

	if (atomic_fetch_add_explicit(&dm->dm_in_write, 1,
				      memory_order_acq_rel) != 0)
		atomic_fetch_add_explicit(&dm->dm_write_overlaps, 1,
					  memory_order_relaxed);
	if (dm->dm_write_yield)
		sched_yield();
	memcpy(dm->dm_data + offset, buf, len);
	if (offset + len > dm->dm_data_len)
		dm->dm_data_len = offset + len;
	atomic_fetch_sub_explicit(&dm->dm_in_write, 1, memory_order_acq_rel);
	return (ssize_t)len;
}

int dstore_mock_enable_io(struct dstore_mock *dm)
{
	if (!dm->dm_data) {
		dm->dm_data = calloc(1, DSTORE_MOCK_DATA_MAX);
		if (!dm->dm_data)
			return -ENOMEM;
	}
	dm->dm_ops.read = mock_read;
	dm->dm_ops.write = mock_write;
	return 0;
}

static int mock_create_fh(struct dstore *ds __attribute__((unused)),
			  const uint8_t *dir_fh __attribute__((unused)),
			  uint32_t dir_fh_len __attribute__((unused)),
			  const char *name __attribute__((unused)),
			  uint8_t *out_fh, uint32_t *out_fh_len)
{
	static _Atomic uint32_t seq;
	uint32_t n =
		atomic_fetch_add_explicit(&seq, 1, memory_order_relaxed) + 1;

	memset(out_fh, 0, 16);
	memcpy(out_fh, &n, sizeof(n));
	*out_fh_len = 16;
	return 0;
}

int dstore_mock_enable_runway(struct dstore_mock *dm, uint32_t count)
{
	struct dstore *ds = dm->dm_ds;
	struct runway *rw;

	if (atomic_load_explicit(&ds->ds_runway, memory_order_acquire))
		return 0;
	dm->dm_ops.create = mock_create_fh;
	rw = runway_create(ds, count);
	if (!rw)
		return -ENOMEM;
	atomic_store_explicit(&ds->ds_runway, rw, memory_order_release);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                           */

struct dstore_mock *dstore_mock_alloc(uint32_t id)
{
	struct dstore_mock *dm = calloc(1, sizeof(*dm));

	if (!dm)
		return NULL;

	pthread_mutex_init(&dm->dm_last_revoke_lock, NULL);

	/* Initialize the embedded vtable. */
	dm->dm_ops.name = "mock";
	dm->dm_ops.create = mock_create;
	dm->dm_ops.remove = mock_remove;
	dm->dm_ops.chmod = mock_chmod;
	dm->dm_ops.truncate = mock_truncate;
	dm->dm_ops.fence = mock_fence;
	dm->dm_ops.getattr = mock_getattr;
	dm->dm_ops.probe_tight_coupling = mock_probe_tight_coupling;
	dm->dm_ops.trust_stateid = mock_trust_stateid;
	dm->dm_ops.revoke_stateid = mock_revoke_stateid;
	dm->dm_ops.bulk_revoke_stateid = mock_bulk_revoke_stateid;
	/* read/write stay NULL unless dstore_mock_enable_io() is called */

	dm->dm_id = id;

	/*
	 * Register the dstore in the global hash table (mount=false so
	 * we don't actually try to connect to any NFS server).
	 */
	dm->dm_ds = dstore_alloc(id, "mock-ds", 0, 0, "/mock",
				 REFFS_DS_PROTO_NFSV3, false, false);
	if (!dm->dm_ds) {
		free(dm);
		return NULL;
	}

	/*
	 * Override the vtable with our mock and mark the dstore as mounted
	 * so dstore_is_available() returns true and dstore_find() is
	 * willing to hand it out to the fan-out code.
	 */
	dm->dm_ds->ds_ops = (const struct dstore_ops *)&dm->dm_ops;
	__atomic_or_fetch(&dm->dm_ds->ds_state, DSTORE_IS_MOUNTED,
			  __ATOMIC_RELEASE);

	return dm;
}

void dstore_mock_free(struct dstore_mock *dm)
{
	if (!dm)
		return;

	/*
	 * Remove from hash table, then drop both refs:
	 *   - the alloc ref (ref 2 -> 1)
	 *   - the creation ref (ref 1 -> 0) -> triggers dstore_release -> call_rcu
	 * dstore_fini() -> rcu_barrier() drains the call_rcu before LSAN runs.
	 */
	if (dm->dm_ds) {
		struct dstore *ds = dm->dm_ds;
		/* The runway holds a dstore ref; drop it or neither goes. */
		struct runway *rw = atomic_exchange_explicit(
			&ds->ds_runway, NULL, memory_order_acq_rel);

		if (rw)
			runway_destroy(rw);
		dm->dm_ds = NULL;
		dstore_unhash(ds);
		dstore_put(ds); /* alloc ref */
		dstore_put(ds); /* creation ref */
	}

	pthread_mutex_destroy(&dm->dm_last_revoke_lock);
	free(dm->dm_data);
	free(dm);
}

/* ------------------------------------------------------------------ */
/* Configuration                                                       */

void dstore_mock_set_reply(struct dstore_mock *dm, int64_t size,
			   const struct timespec *mtime, bool fail)
{
	dm->dm_reply_size = size;
	dm->dm_reply_mtime = mtime ? *mtime : (struct timespec){ 0, 0 };
	dm->dm_getattr_fail = fail;
}

void dstore_mock_reset(struct dstore_mock *dm)
{
	atomic_store_explicit(&dm->dm_getattr_calls, 0, memory_order_relaxed);
	atomic_store_explicit(&dm->dm_truncate_calls, 0, memory_order_relaxed);
	atomic_store_explicit(&dm->dm_fence_calls, 0, memory_order_relaxed);
	atomic_store_explicit(&dm->dm_chmod_calls, 0, memory_order_relaxed);
	atomic_store_explicit(&dm->dm_revoke_calls, 0, memory_order_relaxed);
	atomic_store_explicit(&dm->dm_trust_calls, 0, memory_order_relaxed);
	atomic_store_explicit(&dm->dm_read_calls, 0, memory_order_relaxed);
	atomic_store_explicit(&dm->dm_write_calls, 0, memory_order_relaxed);
	dm->dm_read_err = 0;
	dm->dm_write_err = 0;
	dm->dm_truncate_err = 0;
	dm->dm_truncate_size = 0;
	dm->dm_err_once = false;
	dm->dm_err_hook = NULL;
	dm->dm_err_arg = NULL;
	dm->dm_reply_size = 0;
	dm->dm_reply_mtime = (struct timespec){ 0, 0 };
	dm->dm_getattr_fail = false;
	atomic_store_explicit(&dm->dm_last_revoke_seqid, 0,
			      memory_order_relaxed);
	pthread_mutex_lock(&dm->dm_last_revoke_lock);
	memset(dm->dm_last_revoke_other, 0, sizeof(dm->dm_last_revoke_other));
	pthread_mutex_unlock(&dm->dm_last_revoke_lock);
}

/* ------------------------------------------------------------------ */
/* Layout helper                                                       */

struct layout_segments *mock_layout_segments_alloc(uint32_t dstore_id,
						   int64_t cached_size,
						   const struct timespec *mtime)
{
	struct layout_segments *lss = layout_segments_alloc();

	if (!lss)
		return NULL;

	struct layout_data_file *ldf = calloc(1, sizeof(*ldf));

	if (!ldf) {
		layout_segments_free(lss);
		return NULL;
	}

	ldf->ldf_dstore_id = dstore_id;
	ldf->ldf_size = cached_size;
	if (mtime)
		ldf->ldf_mtime = *mtime;

	/*
	 * layout_segments_add takes ownership of ldf (the ls_files array).
	 * Use LAYOUT_IOMODE_RW so nfs4_layout_implicit_return_rw can find
	 * and clear the write iomode bit on the matching stateid.
	 */
	struct layout_segment seg = {
		.ls_nfiles = 1,
		.ls_files = ldf,
	};

	if (layout_segments_add(lss, &seg) != 0) {
		free(ldf);
		layout_segments_free(lss);
		return NULL;
	}

	return lss;
}

struct layout_segments *
mock_layout_segments_alloc_files(const uint32_t *dstore_ids, uint32_t nfiles,
				 uint32_t layout_type, uint16_t k, uint16_t m,
				 uint32_t stripe_unit)
{
	struct layout_segments *lss = layout_segments_alloc();
	struct layout_data_file *ldf;

	if (!lss)
		return NULL;

	ldf = calloc(nfiles, sizeof(*ldf));
	if (!ldf) {
		layout_segments_free(lss);
		return NULL;
	}

	for (uint32_t i = 0; i < nfiles; i++) {
		ldf[i].ldf_dstore_id = dstore_ids[i];
		ldf[i].ldf_uid = DSTORE_MOCK_UID(i);
		ldf[i].ldf_gid = DSTORE_MOCK_GID(i);
		ldf[i].ldf_fh_len = 8;
		memset(ldf[i].ldf_fh, 0xa0 + (int)i, ldf[i].ldf_fh_len);
	}

	struct layout_segment seg = {
		.ls_stripe_unit = stripe_unit,
		.ls_k = k,
		.ls_m = m,
		.ls_nfiles = nfiles,
		.ls_layout_type = layout_type,
		.ls_files = ldf,
	};

	if (layout_segments_add(lss, &seg) != 0) {
		free(ldf);
		layout_segments_free(lss);
		return NULL;
	}

	return lss;
}

/* ------------------------------------------------------------------ */
/* Async fan-out driver                                                */

/*
 * Spin timeout: 50 ms in 2 us steps.  The mock getattr returns
 * immediately so the fan-out threads complete in microseconds;
 * 50 ms is an enormous safety margin.
 */
#define MOCK_FANOUT_ITERS 25000
#define MOCK_FANOUT_SLEEP_NS 2000

void mock_drive_fanout(struct rpc_trans *rt)
{
	struct task *t = rt->rt_task;

	for (int n = 0; n < MOCK_FANOUT_ITERS; n++) {
		if (!task_is_paused(t))
			break;
		struct timespec ts = { .tv_sec = 0,
				       .tv_nsec = MOCK_FANOUT_SLEEP_NS };
		nanosleep(&ts, NULL);
	}

	ck_assert_msg(!task_is_paused(t),
		      "mock_drive_fanout: fan-out timed out after 50 ms");

	/*
	 * Invoke the resume callback inline, exactly as rpc_process_task
	 * would after picking the task out of the run queue.
	 */
	if (rt->rt_next_action) {
		uint32_t (*fn)(struct rpc_trans *) = rt->rt_next_action;
		rt->rt_next_action = NULL;
		fn(rt);
	}
}
