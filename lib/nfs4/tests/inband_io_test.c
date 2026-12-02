/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * NFSv4 READ and WRITE sent to the metadata server for a layout-backed
 * inode.
 *
 * Intent: such I/O is legal (RFC 8435 S5.1.1; FF_FLAGS_NO_IO_THRU_MDS
 * is only a hint, S5.1.2).  The handlers must put the bytes on, and
 * take them from, the data servers.  The MDS inode's own data block is
 * not the file's data; using it silently diverges from what every
 * client with a layout sees.
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include <check.h>

#include "nfsv42_xdr.h"
#include "reffs/data_block.h"
#include "reffs/dstore.h"
#include "reffs/dstore_ops.h"
#include "reffs/inode.h"
#include "reffs/layout_segment.h"
#include "reffs/mds_inband.h"
#include "reffs/rcu.h"
#include "reffs/rpc.h"
#include "reffs/runway.h"
#include "reffs/server.h"
#include "reffs/super_block.h"
#include "reffs/task.h"
#include "nfs4/compound.h"
#include "nfs4/ops.h"

#include "dstore_mock.h"
#include "nfs4_test_harness.h"

#define NMOCKS 6
/* Arbitrary ids, clear of the ones other tests' mocks use. */
#define MOCK_ID(i) (9300u + (i))
#define UNIT 4096

static struct super_block *g_sb;
static struct inode *g_inode;
static struct inode *g_other; /* second file of a two-file op */
static struct dstore_mock *g_dm[NMOCKS];
static uint32_t g_ids[NMOCKS];
static unsigned int g_saved_stripe_width;
static uint32_t g_saved_layout_types;

/* ------------------------------------------------------------------ */
/* Minimal single-op compound                                          */
/* ------------------------------------------------------------------ */

struct cm_ctx {
	struct rpc_trans rt;
	struct task task;
	struct compound *c;
};

static struct cm_ctx *cm_alloc(nfs_opnum4 op)
{
	struct cm_ctx *cm = calloc(1, sizeof(*cm));

	ck_assert_ptr_nonnull(cm);
	atomic_store_explicit(&cm->task.t_state, TASK_RUNNING,
			      memory_order_relaxed);
	cm->rt.rt_task = &cm->task;
	cm->rt.rt_fd = -1;

	struct compound *c = calloc(1, sizeof(*c));

	ck_assert_ptr_nonnull(c);
	c->c_rt = &cm->rt;
	c->c_args = calloc(1, sizeof(COMPOUND4args));
	c->c_res = calloc(1, sizeof(COMPOUND4res));
	ck_assert_ptr_nonnull(c->c_args);
	ck_assert_ptr_nonnull(c->c_res);
	c->c_args->argarray.argarray_len = 1;
	c->c_args->argarray.argarray_val = calloc(1, sizeof(nfs_argop4));
	c->c_res->resarray.resarray_len = 1;
	c->c_res->resarray.resarray_val = calloc(1, sizeof(nfs_resop4));
	ck_assert_ptr_nonnull(c->c_args->argarray.argarray_val);
	ck_assert_ptr_nonnull(c->c_res->resarray.resarray_val);
	c->c_args->argarray.argarray_val[0].argop = op;
	c->c_res->resarray.resarray_val[0].resop = op;
	c->c_curr_op = 0;

	c->c_server_state = server_state_find();
	ck_assert_ptr_nonnull(c->c_server_state);

	/* Root with the anonymous stateid passes the access check. */
	c->c_ap.aup_uid = 0;
	c->c_ap.aup_gid = 0;

	c->c_curr_sb = super_block_get(g_sb);
	c->c_inode = inode_active_get(g_inode);
	c->c_curr_nfh.nfh_sb = g_sb->sb_id;
	c->c_curr_nfh.nfh_ino = g_inode->i_ino;

	cm->rt.rt_compound = c;
	cm->c = c;
	return cm;
}

static void cm_free(struct cm_ctx *cm)
{
	struct compound *c = cm->c;

	server_state_put(c->c_server_state);
	inode_active_put(c->c_inode);
	super_block_put(c->c_curr_sb);
	stateid_put(c->c_curr_stid);
	free(c->c_args->argarray.argarray_val);
	free(c->c_args);
	free(c->c_res->resarray.resarray_val);
	free(c->c_res);
	free(c);
	free(cm);
}

static nfsstat4 do_write(uint64_t offset, const void *data, uint32_t len,
			 WRITE4resok *ok_out)
{
	struct cm_ctx *cm = cm_alloc(OP_WRITE);
	WRITE4args *args =
		&cm->c->c_args->argarray.argarray_val[0].nfs_argop4_u.opwrite;
	WRITE4res *res =
		&cm->c->c_res->resarray.resarray_val[0].nfs_resop4_u.opwrite;

	args->offset = offset;
	args->stable = UNSTABLE4;
	args->data.data_val = (char *)data;
	args->data.data_len = len;

	nfs4_op_write(cm->c);

	nfsstat4 st = res->status;

	if (st == NFS4_OK && ok_out)
		*ok_out = res->WRITE4res_u.resok4;
	cm_free(cm);
	return st;
}

/* On NFS4_OK the caller owns *buf_out (free it). */
static nfsstat4 do_read(uint64_t offset, uint32_t count, char **buf_out,
			uint32_t *len_out, bool *eof_out)
{
	struct cm_ctx *cm = cm_alloc(OP_READ);
	READ4args *args =
		&cm->c->c_args->argarray.argarray_val[0].nfs_argop4_u.opread;
	READ4res *res =
		&cm->c->c_res->resarray.resarray_val[0].nfs_resop4_u.opread;

	args->offset = offset;
	args->count = count;

	nfs4_op_read(cm->c);

	nfsstat4 st = res->status;

	if (st == NFS4_OK) {
		*buf_out = res->READ4res_u.resok4.data.data_val;
		*len_out = res->READ4res_u.resok4.data.data_len;
		if (eof_out)
			*eof_out = res->READ4res_u.resok4.eof;
	} else {
		free(res->READ4res_u.resok4.data.data_val);
	}
	cm_free(cm);
	return st;
}

/*
 * The status alone says little here: with no client on the compound
 * LAYOUTGET cannot finish.  Whether it built a segment is on the inode.
 */
static nfsstat4 do_layoutget(void)
{
	struct cm_ctx *cm = cm_alloc(OP_LAYOUTGET);
	LAYOUTGET4args *args = &cm->c->c_args->argarray.argarray_val[0]
					.nfs_argop4_u.oplayoutget;
	LAYOUTGET4res *res =
		&cm->c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutget;

	args->loga_layout_type = LAYOUT4_FLEX_FILES;
	args->loga_iomode = LAYOUTIOMODE4_RW;
	args->loga_length = NFS4_UINT64_MAX;

	nfs4_op_layoutget(cm->c);

	nfsstat4 st = res->logr_status;

	cm_free(cm);
	return st;
}

static uint32_t segment_count(void)
{
	struct layout_segments *lss = g_inode->i_layout_segments;

	return lss ? lss->lss_count : 0;
}

/* Make the export one LAYOUTGET can build a segment on. */
static void enable_layouts(void)
{
	g_sb->sb_layout_types = SB_LAYOUT_FLEX_FILES;
	for (int i = 0; i < NMOCKS; i++)
		ck_assert_int_eq(dstore_mock_enable_runway(g_dm[i], 4), 0);
}

static uint32_t runway_left(int i)
{
	return runway_available(atomic_load_explicit(&g_dm[i]->dm_ds->ds_runway,
						     memory_order_acquire));
}

/* The MDS inode's own data must stay untouched when data is on a DS. */
static void assert_no_local_data(void)
{
	ck_assert(!g_inode->i_db || data_block_get_size(g_inode->i_db) == 0);
}

/* ------------------------------------------------------------------ */
/* Fixture                                                             */
/* ------------------------------------------------------------------ */

static void setup(void)
{
	nfs4_test_setup();
	ck_assert_int_eq(dstore_init(), 0);

	g_sb = super_block_find(SUPER_BLOCK_ROOT_ID);
	ck_assert_ptr_nonnull(g_sb);

	uint64_t ino =
		__atomic_add_fetch(&g_sb->sb_next_ino, 1, __ATOMIC_RELAXED);
	g_inode = inode_alloc(g_sb, ino);
	ck_assert_ptr_nonnull(g_inode);
	g_inode->i_mode = S_IFREG | 0644;

	struct server_state *ss = server_state_find();

	g_saved_stripe_width = ss->ss_stripe_width;
	server_state_put(ss);
	g_saved_layout_types = g_sb->sb_layout_types;

	for (int i = 0; i < NMOCKS; i++) {
		g_ids[i] = MOCK_ID(i);
		g_dm[i] = dstore_mock_alloc(g_ids[i]);
		ck_assert_ptr_nonnull(g_dm[i]);
		ck_assert_int_eq(dstore_mock_enable_io(g_dm[i]), 0);
	}
}

static void teardown(void)
{
	/* Here, not in the test, so a failed assert cannot skip it. */
	struct server_state *ss = server_state_find();

	ss->ss_stripe_width = g_saved_stripe_width;
	server_state_put(ss);
	g_sb->sb_layout_types = g_saved_layout_types;
	inode_active_put(g_other);
	g_other = NULL;

	inode_active_put(g_inode);
	g_inode = NULL;
	super_block_put(g_sb);
	g_sb = NULL;
	for (int i = 0; i < NMOCKS; i++) {
		dstore_mock_free(g_dm[i]);
		g_dm[i] = NULL;
	}
	nfs4_test_teardown();
	dstore_fini();
}

static void set_layout(uint32_t nfiles, uint32_t type, uint16_t k, uint16_t m,
		       uint32_t unit)
{
	struct layout_segments *lss = mock_layout_segments_alloc_files(
		g_ids, nfiles, type, k, m, unit);

	ck_assert_ptr_nonnull(lss);
	g_inode->i_layout_segments = lss;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

/*
 * The reported bug: the dstore's vtable had no write (as the NFSv3 and
 * local ones did not), so a WRITE to the MDS after LAYOUTUNAVAILABLE
 * was acknowledged and stored only in the MDS's own copy.  A dstore
 * that cannot be written must fail the WRITE instead.
 */
START_TEST(test_no_transport_is_io_not_local)
{
	struct dstore_mock *dm = dstore_mock_alloc(MOCK_ID(NMOCKS));
	char *buf = NULL;
	uint32_t len = 0;

	/* No dstore_mock_enable_io(): this vtable has no read or write. */
	ck_assert_ptr_nonnull(dm);
	g_ids[0] = MOCK_ID(NMOCKS);
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_inode->i_size = 10;

	ck_assert_int_eq(do_write(0, "x", 1, NULL), NFS4ERR_IO);
	ck_assert_int_eq(do_read(0, 1, &buf, &len, NULL), NFS4ERR_IO);
	assert_no_local_data();
	dstore_mock_free(dm);
}
END_TEST

/* The bytes go to the data file, with the layout's fenced ids. */
START_TEST(test_write_reaches_ds_not_local)
{
	static const char pat[] = "MMMMMMMM";
	WRITE4resok ok;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);

	ck_assert_int_eq(do_write(4096, pat, 8, &ok), NFS4_OK);
	ck_assert_uint_eq(ok.count, 8);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[0]), 1);
	ck_assert_mem_eq(g_dm[0]->dm_data + 4096, pat, 8);
	ck_assert_uint_eq(g_dm[0]->dm_io_uid, DSTORE_MOCK_UID(0));
	ck_assert_uint_eq(g_dm[0]->dm_io_gid, DSTORE_MOCK_GID(0));
	assert_no_local_data();
}
END_TEST

/* A read returns the data server's bytes, not the (empty) local block. */
START_TEST(test_read_comes_from_ds)
{
	char *buf = NULL;
	uint32_t len = 0;
	bool eof = true;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	memset(g_dm[0]->dm_data, 'D', 100);
	g_dm[0]->dm_data_len = 100;
	g_inode->i_size = 100;

	ck_assert_int_eq(do_read(10, 50, &buf, &len, &eof), NFS4_OK);
	ck_assert_uint_eq(len, 50);
	ck_assert(!eof);
	for (uint32_t i = 0; i < len; i++)
		ck_assert_int_eq(buf[i], 'D');
	free(buf);
	ck_assert_uint_eq(dstore_mock_read_calls(g_dm[0]), 1);
}
END_TEST

/*
 * The default layout (layout_width 6, stripe width 1) is six mirrors.
 * A write that reached only the first would leave five stale copies.
 */
START_TEST(test_write_six_mirrors_all_written)
{
	static const char pat[] = "sixsixsix";

	set_layout(6, LAYOUT4_FLEX_FILES, 6, 0, 0);

	ck_assert_int_eq(do_write(0, pat, sizeof(pat), NULL), NFS4_OK);
	for (int i = 0; i < 6; i++)
		ck_assert_mem_eq(g_dm[i]->dm_data, pat, sizeof(pat));
	assert_no_local_data();
}
END_TEST

/* The mock stands for any dstore whose I/O goes through its vtable. */
START_TEST(test_read_six_mirrors_through_vtable)
{
	char *buf = NULL;
	uint32_t len = 0;

	set_layout(6, LAYOUT4_FLEX_FILES, 6, 0, 0);
	for (int i = 0; i < 6; i++) {
		memset(g_dm[i]->dm_data, 'q', 64);
		g_dm[i]->dm_data_len = 64;
	}
	g_inode->i_size = 64;

	ck_assert_int_eq(do_read(0, 64, &buf, &len, NULL), NFS4_OK);
	ck_assert_uint_eq(len, 64);
	ck_assert_int_eq(buf[63], 'q');
	free(buf);
}
END_TEST

/* The server's ffv1 stripe width decides the grid, as in LAYOUTGET. */
START_TEST(test_write_striped_grid)
{
	struct server_state *ss = server_state_find();
	char in[2 * UNIT];

	memset(in, 'a', UNIT);
	memset(in + UNIT, 'b', UNIT);
	set_layout(4, LAYOUT4_FLEX_FILES, 4, 0, UNIT);
	ss->ss_stripe_width = 2; /* two mirrors of two stripes */
	server_state_put(ss);

	ck_assert_int_eq(do_write(0, in, sizeof(in), NULL), NFS4_OK);
	for (int m = 0; m < 2; m++) {
		ck_assert_int_eq(g_dm[m * 2]->dm_data[0], 'a');
		ck_assert_int_eq(g_dm[m * 2 + 1]->dm_data[UNIT], 'b');
		ck_assert_uint_eq(g_dm[m * 2]->dm_data_len, UNIT);
	}
}
END_TEST

/* An end past what i_size can hold is refused before any I/O. */
START_TEST(test_write_past_int64_is_fbig)
{
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	ck_assert_int_eq(do_write((uint64_t)INT64_MAX, "x", 1, NULL),
			 NFS4ERR_FBIG);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[0]), 0);
}
END_TEST

/* Unreachable data: an I/O error, not DELAY (which clients retry forever). */
START_TEST(test_ds_failure_is_nfs4err_io)
{
	char *buf = NULL;
	uint32_t len = 0;

	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0, 0);
	g_inode->i_size = 10;
	g_dm[0]->dm_write_err = -ETIMEDOUT;
	g_dm[0]->dm_read_err = -ETIMEDOUT;
	g_dm[1]->dm_read_err = -ETIMEDOUT;

	ck_assert_int_eq(do_write(0, "x", 1, NULL), NFS4ERR_IO);
	ck_assert_int_eq(do_read(0, 1, &buf, &len, NULL), NFS4ERR_IO);
	assert_no_local_data();
}
END_TEST

/*
 * "No such file" from a data file's backend is not "this inode has no
 * layout": it must not send the handler to the local data block.
 */
START_TEST(test_ds_enoent_is_io_not_local)
{
	char *buf = NULL;
	uint32_t len = 0;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_inode->i_size = 10;
	g_dm[0]->dm_write_err = -ENOENT;
	g_dm[0]->dm_read_err = -ENOENT;

	ck_assert_int_eq(do_write(0, "x", 1, NULL), NFS4ERR_IO);
	ck_assert_int_eq(do_read(0, 1, &buf, &len, NULL), NFS4ERR_IO);
	assert_no_local_data();
}
END_TEST

/* A full data server is reported as such, so the client can act on it. */
START_TEST(test_ds_nospc_is_nfs4err_nospc)
{
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_dm[0]->dm_write_err = -ENOSPC;
	ck_assert_int_eq(do_write(0, "x", 1, NULL), NFS4ERR_NOSPC);
}
END_TEST

/* A layout this path cannot serve yet must not be served from local data. */
START_TEST(test_unsupported_shape_is_io_not_local)
{
	char *buf = NULL;
	uint32_t len = 0;

	set_layout(6, LAYOUT4_FLEX_FILES_V2, 4, 2, UNIT);
	g_inode->i_size = 10;

	ck_assert_int_eq(do_write(0, "x", 1, NULL), NFS4ERR_IO);
	ck_assert_int_eq(do_read(0, 1, &buf, &len, NULL), NFS4ERR_IO);
	for (int i = 0; i < NMOCKS; i++) {
		ck_assert_uint_eq(dstore_mock_write_calls(g_dm[i]), 0);
		ck_assert_uint_eq(dstore_mock_read_calls(g_dm[i]), 0);
	}
	assert_no_local_data();
}
END_TEST

/* A failed write leaves the MDS's size and change attribute alone. */
START_TEST(test_failed_write_leaves_attrs)
{
	uint64_t change;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_inode->i_size = 5;
	g_inode->i_mtime = (struct timespec){ 1, 0 };
	change = atomic_load_explicit(&g_inode->i_changeid,
				      memory_order_relaxed);
	g_dm[0]->dm_write_err = -EIO;

	ck_assert_int_eq(do_write(100, "x", 1, NULL), NFS4ERR_IO);
	ck_assert_int_eq(g_inode->i_size, 5);
	ck_assert_int_eq(g_inode->i_mtime.tv_sec, 1);
	ck_assert_uint_eq(atomic_load_explicit(&g_inode->i_changeid,
					       memory_order_relaxed),
			  change);
}
END_TEST

/*
 * Layout holders learn of the write from the change attribute and
 * times, so the MDS must move them.
 */
START_TEST(test_write_updates_size_times_change)
{
	struct timespec mtime;
	uint64_t change;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_inode->i_mtime = (struct timespec){ 1, 0 };
	mtime = g_inode->i_mtime;
	change = atomic_load_explicit(&g_inode->i_changeid,
				      memory_order_relaxed);

	ck_assert_int_eq(do_write(1000, "abcd", 4, NULL), NFS4_OK);
	ck_assert_int_eq(g_inode->i_size, 1004);
	ck_assert(g_inode->i_mtime.tv_sec > mtime.tv_sec);
	ck_assert_uint_gt(atomic_load_explicit(&g_inode->i_changeid,
					       memory_order_relaxed),
			  change);

	/* An overwrite inside the file does not shrink it. */
	ck_assert_int_eq(do_write(0, "z", 1, NULL), NFS4_OK);
	ck_assert_int_eq(g_inode->i_size, 1004);
}
END_TEST

/*
 * The data servers have it FILE_SYNC before the reply (RFC 8435
 * S8.2.4), so the reply says so even for an UNSTABLE4 request, with
 * the MDS's own verifier.
 */
START_TEST(test_write_reply_file_sync_and_verifier)
{
	WRITE4resok ok;
	verifier4 want;
	struct server_state *ss = server_state_find();

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	nfs4_write_verf(ss, want);
	server_state_put(ss);

	ck_assert_int_eq(do_write(0, "x", 1, &ok), NFS4_OK);
	ck_assert_int_eq(ok.committed, FILE_SYNC4);
	ck_assert_mem_eq(ok.writeverf, want, sizeof(want));
}
END_TEST

/* With no write layout out, the MDS's size is where the file ends. */
START_TEST(test_read_eof_from_inode_size)
{
	char *buf = NULL;
	uint32_t len = 7;
	bool eof = false;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	memset(g_dm[0]->dm_data, 'e', 200);
	g_dm[0]->dm_data_len = 200;
	g_inode->i_size = 100; /* the file is 100 bytes long */

	ck_assert_int_eq(do_read(90, 50, &buf, &len, &eof), NFS4_OK);
	ck_assert_uint_eq(len, 10);
	ck_assert(eof);
	free(buf);

	/* At or past the end: nothing, eof, and no data server is asked. */
	buf = NULL;
	ck_assert_int_eq(do_read(100, 50, &buf, &len, &eof), NFS4_OK);
	ck_assert_uint_eq(len, 0);
	ck_assert(eof);
	free(buf);
	ck_assert_uint_eq(dstore_mock_read_calls(g_dm[0]), 1);
}
END_TEST

/* Nothing to do: success, and no data server is bothered. */
START_TEST(test_zero_length_io)
{
	char *buf = NULL;
	uint32_t len = 7;
	WRITE4resok ok;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_inode->i_size = 100;

	ck_assert_int_eq(do_write(0, "", 0, &ok), NFS4_OK);
	ck_assert_uint_eq(ok.count, 0);
	ck_assert_int_eq(do_read(0, 0, &buf, &len, NULL), NFS4_OK);
	ck_assert_uint_eq(len, 0);
	free(buf);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[0]), 0);
	assert_no_local_data();
}
END_TEST

/* No layout: the file's data is the MDS's own, as before. */
START_TEST(test_no_layout_uses_local_path)
{
	char *buf = NULL;
	uint32_t len = 0;

	ck_assert_int_eq(do_write(0, "local", 5, NULL), NFS4_OK);
	ck_assert_ptr_nonnull(g_inode->i_db);
	ck_assert_uint_eq(data_block_get_size(g_inode->i_db), 5);

	ck_assert_int_eq(do_read(0, 5, &buf, &len, NULL), NFS4_OK);
	ck_assert_uint_eq(len, 5);
	ck_assert_mem_eq(buf, "local", 5);
	free(buf);
	for (int i = 0; i < NMOCKS; i++)
		ck_assert_uint_eq(dstore_mock_write_calls(g_dm[i]), 0);
}
END_TEST

static bool write_layout_out(struct inode *inode __attribute__((unused)))
{
	return true;
}

static int recall_reaches_one(struct inode *inode __attribute__((unused)),
			      uint64_t waited_ns __attribute__((unused)))
{
	return 1;
}

/*
 * A write through the metadata server asked for a coded file's write
 * layouts back and was told to retry.  Until it has gone through, the
 * file is not handed out for writing again.
 */
START_TEST(test_layoutget_rw_conflicts_with_a_pending_recall)
{
	char buf[8] = { 0 };

	g_sb->sb_default_coding = (struct reffs_coding_spec){
		.cs_encoding_type = REFFS_ENCODING_RS_VANDERMONDE,
		.cs_k = 4,
		.cs_m = 2,
	};
	enable_layouts();
	set_layout(6, LAYOUT4_FLEX_FILES, 4, 2, 0);
	mds_inband_set_recall_fn(recall_reaches_one);

	ck_assert_int_ne(do_layoutget(), NFS4ERR_RECALLCONFLICT);

	mds_inband_set_write_layout_fn(write_layout_out);
	ck_assert_int_eq(do_write(0, buf, sizeof(buf), NULL), NFS4ERR_DELAY);
	mds_inband_set_write_layout_fn(NULL);
	ck_assert_int_eq(do_layoutget(), NFS4ERR_RECALLCONFLICT);

	/* The retry writes; after that the file can be laid out again. */
	ck_assert_int_eq(do_write(0, buf, sizeof(buf), NULL), NFS4_OK);
	ck_assert_int_ne(do_layoutget(), NFS4ERR_RECALLCONFLICT);

	nfs4_layout_inband_recall_register(true);
	g_sb->sb_default_coding = (struct reffs_coding_spec){ 0 };
}
END_TEST

START_TEST(test_layoutget_empty_file_gets_segment)
{
	enable_layouts();

	do_layoutget();
	ck_assert_uint_eq(segment_count(), 1);
}
END_TEST

/*
 * A file first written through the MDS has its data here.  A layout
 * would point clients, and from then on the MDS itself, at empty data
 * files; the client is told to keep doing I/O through the MDS instead
 * (RFC 8435 S5.1.1).
 */
START_TEST(test_layoutget_refused_when_data_is_local)
{
	char *buf = NULL;
	uint32_t len = 0;
	uint32_t before;

	enable_layouts();
	before = runway_left(0);
	ck_assert_int_eq(do_write(0, "local", 5, NULL), NFS4_OK);

	ck_assert_int_eq(do_layoutget(), NFS4ERR_LAYOUTUNAVAILABLE);
	ck_assert_uint_eq(segment_count(), 0);
	/* Refused before a data file was taken for it. */
	ck_assert_uint_eq(runway_left(0), before);

	ck_assert_int_eq(do_read(0, 5, &buf, &len, NULL), NFS4_OK);
	ck_assert_uint_eq(len, 5);
	ck_assert_mem_eq(buf, "local", 5);
	free(buf);
}
END_TEST

/* Truncated to nothing, there is no local data left to strand. */
START_TEST(test_layoutget_after_local_data_truncated_away)
{
	enable_layouts();
	ck_assert_int_eq(do_write(0, "local", 5, NULL), NFS4_OK);
	ck_assert_int_eq(data_block_resize(g_inode->i_db, 0), 0);
	g_inode->i_size = 0;

	do_layoutget();
	ck_assert_uint_eq(segment_count(), 1);
}
END_TEST

/*
 * The other side of the same race: LAYOUTGET must wait for a WRITE
 * that is putting the first data in the local block, and then refuse.
 * The WRITE grows the data block before it grows i_size, so the test
 * leaves i_size at 0.
 */
static void *layoutget_thread(void *arg)
{
	nfsstat4 *st = arg;

	rcu_register_thread();
	*st = do_layoutget();
	rcu_unregister_thread();
	return NULL;
}

START_TEST(test_layoutget_waits_for_local_writer)
{
	struct timespec nap = { .tv_nsec = 50 * 1000 * 1000 };
	nfsstat4 st = NFS4_OK;
	pthread_t t;

	enable_layouts();
	pthread_rwlock_wrlock(&g_inode->i_db_rwlock);
	ck_assert_int_eq(pthread_create(&t, NULL, layoutget_thread, &st), 0);
	clock_nanosleep(CLOCK_MONOTONIC, 0, &nap, NULL);
	g_inode->i_db = data_block_alloc(g_inode, "local", 5, 0);
	ck_assert_ptr_nonnull(g_inode->i_db);
	pthread_rwlock_unlock(&g_inode->i_db_rwlock);
	pthread_join(t, NULL);

	ck_assert_int_eq(st, NFS4ERR_LAYOUTUNAVAILABLE);
	ck_assert_uint_eq(segment_count(), 0);
}
END_TEST

/*
 * A WRITE that found no layout and then waited for the data block
 * while the first LAYOUTGET built one must not go on to write the
 * local block.  The test stands in for LAYOUTGET: it holds the data
 * block lock for read, installs the segment, and lets go.  If the
 * writer has not reached the lock by then it sees the segment at
 * once, which passes too; the test can miss the bug, not invent one.
 */
static void *first_layout_writer(void *arg)
{
	nfsstat4 *st = arg;

	rcu_register_thread();
	*st = do_write(0, "racer", 5, NULL);
	rcu_unregister_thread();
	return NULL;
}

START_TEST(test_write_waiting_on_first_layout_goes_to_ds)
{
	struct timespec nap = { .tv_nsec = 50 * 1000 * 1000 };
	nfsstat4 st = NFS4ERR_SERVERFAULT;
	pthread_t t;

	pthread_rwlock_rdlock(&g_inode->i_db_rwlock);
	ck_assert_int_eq(pthread_create(&t, NULL, first_layout_writer, &st), 0);
	clock_nanosleep(CLOCK_MONOTONIC, 0, &nap, NULL);
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	pthread_rwlock_unlock(&g_inode->i_db_rwlock);
	pthread_join(t, NULL);

	ck_assert_int_eq(st, NFS4_OK);
	ck_assert_mem_eq(g_dm[0]->dm_data, "racer", 5);
	assert_no_local_data();
}
END_TEST

/* ------------------------------------------------------------------ */
/* The other data operations                                           */
/* ------------------------------------------------------------------ */

#define ARGOP(cm, f) (&(cm)->c->c_args->argarray.argarray_val[0].nfs_argop4_u.f)
#define RESOP(cm, f) (&(cm)->c->c_res->resarray.resarray_val[0].nfs_resop4_u.f)

/* On NFS4_OK the caller owns *buf_out (free it). */
static nfsstat4 do_read_plus(uint64_t offset, uint32_t count, char **buf_out,
			     uint32_t *len_out, bool *eof_out)
{
	struct cm_ctx *cm = cm_alloc(OP_READ_PLUS);
	READ_PLUS4args *args = ARGOP(cm, opread_plus);
	READ_PLUS4res *res = RESOP(cm, opread_plus);
	read_plus_res4 *ok = &res->READ_PLUS4res_u.rp_resok4;

	args->rpa_offset = offset;
	args->rpa_count = count;

	nfs4_op_read_plus(cm->c);

	nfsstat4 st = res->rp_status;

	*buf_out = NULL;
	*len_out = 0;
	if (st == NFS4_OK) {
		ck_assert_uint_eq(ok->rpr_contents.rpr_contents_len, 1);

		read_plus_content *c = &ok->rpr_contents.rpr_contents_val[0];

		ck_assert_int_eq(c->rpc_content, NFS4_CONTENT_DATA);
		ck_assert_uint_eq(c->read_plus_content_u.rpc_data.d_offset,
				  offset);
		*buf_out = c->read_plus_content_u.rpc_data.d_data.d_data_val;
		*len_out = c->read_plus_content_u.rpc_data.d_data.d_data_len;
		*eof_out = ok->rpr_eof;
	}
	free(ok->rpr_contents.rpr_contents_val);
	cm_free(cm);
	return st;
}

static nfsstat4 do_seek(uint64_t offset, data_content4 what, uint64_t *off_out,
			bool *eof_out)
{
	struct cm_ctx *cm = cm_alloc(OP_SEEK);
	SEEK4args *args = ARGOP(cm, opseek);
	SEEK4res *res = RESOP(cm, opseek);

	args->sa_offset = offset;
	args->sa_what = what;

	nfs4_op_seek(cm->c);

	nfsstat4 st = res->sa_status;

	*off_out = res->SEEK4res_u.resok4.sr_offset;
	*eof_out = res->SEEK4res_u.resok4.sr_eof;
	cm_free(cm);
	return st;
}

static nfsstat4 do_allocate(uint64_t offset, uint64_t length)
{
	struct cm_ctx *cm = cm_alloc(OP_ALLOCATE);
	ALLOCATE4args *args = ARGOP(cm, opallocate);

	args->aa_offset = offset;
	args->aa_length = length;
	nfs4_op_allocate(cm->c);

	nfsstat4 st = RESOP(cm, opallocate)->ar_status;

	cm_free(cm);
	return st;
}

static nfsstat4 do_deallocate(uint64_t offset, uint64_t length)
{
	struct cm_ctx *cm = cm_alloc(OP_DEALLOCATE);
	DEALLOCATE4args *args = ARGOP(cm, opdeallocate);

	args->da_offset = offset;
	args->da_length = length;
	nfs4_op_deallocate(cm->c);

	nfsstat4 st = RESOP(cm, opdeallocate)->dr_status;

	cm_free(cm);
	return st;
}

/*
 * COPY, CLONE and EXCHANGE_RANGE between g_inode and a second file.
 * layout_on_src puts the layout on the source, else on the destination.
 */
static struct cm_ctx *two_file_op(nfs_opnum4 op, bool layout_on_src)
{
	uint64_t ino =
		__atomic_add_fetch(&g_sb->sb_next_ino, 1, __ATOMIC_RELAXED);

	g_other = inode_alloc(g_sb, ino);
	ck_assert_ptr_nonnull(g_other);
	g_other->i_mode = S_IFREG | 0644;
	g_other->i_db = data_block_alloc(g_other, "other", 5, 0);
	ck_assert_ptr_nonnull(g_other->i_db);
	g_other->i_size = 5;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_inode->i_size = 5;

	struct cm_ctx *cm = cm_alloc(op);

	/* cm_alloc made g_inode the current (destination) file. */
	if (layout_on_src) {
		inode_active_put(cm->c->c_inode);
		cm->c->c_inode = inode_active_get(g_other);
		cm->c->c_curr_nfh.nfh_ino = g_other->i_ino;
		cm->c->c_saved_nfh.nfh_ino = g_inode->i_ino;
	} else {
		cm->c->c_saved_nfh.nfh_ino = g_other->i_ino;
	}
	cm->c->c_saved_nfh.nfh_sb = g_sb->sb_id;
	cm->c->c_saved_sb = g_sb;
	return cm;
}

static void two_file_done(struct cm_ctx *cm)
{
	cm_free(cm);
	for (int i = 0; i < NMOCKS; i++)
		ck_assert_uint_eq(dstore_mock_write_calls(g_dm[i]), 0);
	assert_no_local_data();
	ck_assert_uint_eq(data_block_get_size(g_other->i_db), 5);
}

START_TEST(test_read_plus_comes_from_ds)
{
	char *buf = NULL;
	uint32_t len = 0;
	bool eof = false;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	memcpy(g_dm[0]->dm_data, "on the data server", 18);
	g_dm[0]->dm_data_len = 18;
	g_inode->i_size = 18;

	ck_assert_int_eq(do_read_plus(3, 100, &buf, &len, &eof), NFS4_OK);
	ck_assert_uint_eq(len, 15);
	ck_assert_mem_eq(buf, "the data server", 15);
	ck_assert(eof);
	free(buf);
	ck_assert_uint_eq(dstore_mock_read_calls(g_dm[0]), 1);
}
END_TEST

START_TEST(test_read_plus_at_eof_and_zero_count)
{
	char *buf = NULL;
	uint32_t len = 0;
	bool eof = false;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_dm[0]->dm_data_len = 18;
	g_inode->i_size = 18;

	ck_assert_int_eq(do_read_plus(18, 100, &buf, &len, &eof), NFS4_OK);
	ck_assert_uint_eq(len, 0);
	ck_assert(eof);
	free(buf);

	ck_assert_int_eq(do_read_plus(4, 0, &buf, &len, &eof), NFS4_OK);
	ck_assert_uint_eq(len, 0);
	ck_assert(!eof);
	free(buf);
}
END_TEST

START_TEST(test_read_plus_ds_failure_is_io)
{
	char *buf = NULL;
	uint32_t len = 0;
	bool eof = false;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_inode->i_size = 18;
	g_dm[0]->dm_read_err = -ETIMEDOUT;

	ck_assert_int_eq(do_read_plus(0, 100, &buf, &len, &eof), NFS4ERR_IO);
}
END_TEST

/*
 * Holes on the data servers are not looked for: it is all data.  The
 * fixture's RAM backend has no fd to seek on, so this pins the answer
 * and not the choice to leave a local fd alone.
 */
START_TEST(test_seek_layout_backed_is_all_data)
{
	uint64_t off = 0;
	bool eof = false;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_inode->i_size = 100;
	/* A local block left by an older server must not be consulted. */
	g_inode->i_db = data_block_alloc(g_inode, NULL, 0, 0);
	ck_assert_ptr_nonnull(g_inode->i_db);

	ck_assert_int_eq(do_seek(10, NFS4_CONTENT_DATA, &off, &eof), NFS4_OK);
	ck_assert_uint_eq(off, 10);
	ck_assert(!eof);
	ck_assert_int_eq(do_seek(10, NFS4_CONTENT_HOLE, &off, &eof), NFS4_OK);
	ck_assert_uint_eq(off, 100);
	ck_assert(eof);
}
END_TEST

/*
 * ALLOCATE and DEALLOCATE would act on a local block that is not the
 * file's data.  Until they reach the data servers they are refused.
 */
START_TEST(test_allocate_layout_backed_is_refused)
{
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);

	ck_assert_int_eq(do_allocate(0, 4096), NFS4ERR_IO);
	ck_assert_ptr_null(g_inode->i_db);
	ck_assert_int_eq(g_inode->i_size, 0);
}
END_TEST

START_TEST(test_deallocate_layout_backed_is_refused)
{
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_inode->i_size = 8192;

	ck_assert_int_eq(do_deallocate(0, 4096), NFS4ERR_IO);
	ck_assert_ptr_null(g_inode->i_db);
}
END_TEST

START_TEST(test_allocate_without_layout_still_works)
{
	ck_assert_int_eq(do_allocate(0, 4096), NFS4_OK);
	ck_assert_int_eq(g_inode->i_size, 4096);
}
END_TEST

START_TEST(test_copy_layout_backed_is_refused)
{
	struct cm_ctx *cm = two_file_op(OP_COPY, _i);
	COPY4args *args = ARGOP(cm, opcopy);

	args->ca_count = 5;
	args->ca_synchronous = TRUE;
	args->ca_consecutive = TRUE;
	nfs4_op_copy(cm->c);
	/* What sends the client to READ and WRITE instead. */
	ck_assert_int_eq(RESOP(cm, opcopy)->cr_status, NFS4ERR_OFFLOAD_DENIED);
	two_file_done(cm);
}
END_TEST

START_TEST(test_clone_layout_backed_is_refused)
{
	struct cm_ctx *cm = two_file_op(OP_CLONE, _i);

	ARGOP(cm, opclone)->cl_count = 5;
	nfs4_op_clone(cm->c);
	ck_assert_int_eq(RESOP(cm, opclone)->cl_status, NFS4ERR_IO);
	two_file_done(cm);
}
END_TEST

START_TEST(test_exchange_range_layout_backed_is_refused)
{
	struct cm_ctx *cm = two_file_op(OP_EXCHANGE_RANGE, _i);

	ARGOP(cm, opexchange_range)->era_count = 5;
	nfs4_op_exchange_range(cm->c);
	ck_assert_int_eq(RESOP(cm, opexchange_range)->err_status, NFS4ERR_IO);
	two_file_done(cm);
}
END_TEST

/*
 * Two MDS writers on the same range: whatever order they land in, it
 * must be the same order on every mirror, so the fan-outs must not
 * interleave.  The mock counts writes that overlap another write.
 */
#define RACE_LEN 2048
#define RACE_ROUNDS 200

struct race_arg {
	char ra_pat;
	nfsstat4 ra_status; /* first failure; asserted after the join */
};

static void *race_writer(void *arg)
{
	struct race_arg *ra = arg;
	char pat[RACE_LEN];

	/* dstore_find walks an RCU hash table. */
	rcu_register_thread();
	memset(pat, ra->ra_pat, sizeof(pat));
	for (int i = 0; i < RACE_ROUNDS && ra->ra_status == NFS4_OK; i++)
		ra->ra_status = do_write(0, pat, sizeof(pat), NULL);
	rcu_unregister_thread();
	return NULL;
}

START_TEST(test_concurrent_mirror_writes_serialised)
{
	struct race_arg ra[2] = { { .ra_pat = 'A' }, { .ra_pat = 'B' } };
	pthread_t t[2];

	set_layout(3, LAYOUT4_FLEX_FILES, 3, 0, 0);
	for (int i = 0; i < 3; i++)
		g_dm[i]->dm_write_yield = true;

	ck_assert_int_eq(pthread_create(&t[0], NULL, race_writer, &ra[0]), 0);
	ck_assert_int_eq(pthread_create(&t[1], NULL, race_writer, &ra[1]), 0);
	pthread_join(t[0], NULL);
	pthread_join(t[1], NULL);

	ck_assert_int_eq(ra[0].ra_status, NFS4_OK);
	ck_assert_int_eq(ra[1].ra_status, NFS4_OK);
	for (int i = 0; i < 3; i++)
		ck_assert_uint_eq(
			atomic_load_explicit(&g_dm[i]->dm_write_overlaps,
					     memory_order_relaxed),
			0);
	ck_assert_mem_eq(g_dm[0]->dm_data, g_dm[1]->dm_data, RACE_LEN);
	ck_assert_mem_eq(g_dm[0]->dm_data, g_dm[2]->dm_data, RACE_LEN);
}
END_TEST

/*
 * Built once per part (INBAND_PART, from Makefile.am) to keep each
 * binary inside the unit test time budget; 0 runs every part.
 */
#ifndef INBAND_PART
#define INBAND_PART 0
#endif

/* 1: READ and WRITE */
static void add_part1(Suite *s)
{
	TCase *tc = tcase_create("io");

	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_no_transport_is_io_not_local);
	tcase_add_test(tc, test_write_reaches_ds_not_local);
	tcase_add_test(tc, test_read_comes_from_ds);
	tcase_add_test(tc, test_write_six_mirrors_all_written);
	tcase_add_test(tc, test_read_six_mirrors_through_vtable);
	tcase_add_test(tc, test_write_striped_grid);
	tcase_add_test(tc, test_write_past_int64_is_fbig);
	tcase_add_test(tc, test_ds_failure_is_nfs4err_io);
	tcase_add_test(tc, test_ds_enoent_is_io_not_local);
	tcase_add_test(tc, test_ds_nospc_is_nfs4err_nospc);
	tcase_add_test(tc, test_unsupported_shape_is_io_not_local);
	tcase_add_test(tc, test_failed_write_leaves_attrs);
	tcase_add_test(tc, test_write_updates_size_times_change);
	tcase_add_test(tc, test_write_reply_file_sync_and_verifier);
	tcase_add_test(tc, test_read_eof_from_inode_size);
	tcase_add_test(tc, test_zero_length_io);
	tcase_add_test(tc, test_no_layout_uses_local_path);
	tcase_add_test(tc, test_concurrent_mirror_writes_serialised);
	suite_add_tcase(s, tc);
}

/* 2: LAYOUTGET against local data, and the other data ops */
static void add_part2(Suite *s)
{
	TCase *tc = tcase_create("ops");

	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_layoutget_empty_file_gets_segment);
	tcase_add_test(tc, test_layoutget_rw_conflicts_with_a_pending_recall);
	tcase_add_test(tc, test_layoutget_refused_when_data_is_local);
	tcase_add_test(tc, test_layoutget_after_local_data_truncated_away);
	tcase_add_test(tc, test_layoutget_waits_for_local_writer);
	tcase_add_test(tc, test_write_waiting_on_first_layout_goes_to_ds);
	tcase_add_test(tc, test_read_plus_comes_from_ds);
	tcase_add_test(tc, test_read_plus_at_eof_and_zero_count);
	tcase_add_test(tc, test_read_plus_ds_failure_is_io);
	tcase_add_test(tc, test_seek_layout_backed_is_all_data);
	tcase_add_test(tc, test_allocate_layout_backed_is_refused);
	tcase_add_test(tc, test_deallocate_layout_backed_is_refused);
	tcase_add_test(tc, test_allocate_without_layout_still_works);
	/* _i: 0 = layout on the destination, 1 = on the source. */
	tcase_add_loop_test(tc, test_copy_layout_backed_is_refused, 0, 2);
	/* The RAM backend refuses a CLONE source first; only 1 tells. */
	tcase_add_loop_test(tc, test_clone_layout_backed_is_refused, 1, 2);
	tcase_add_loop_test(tc, test_exchange_range_layout_backed_is_refused, 0,
			    2);
	suite_add_tcase(s, tc);
}

static Suite *inband_io_suite(void)
{
	Suite *s = suite_create("inband_io");

	if (INBAND_PART == 0 || INBAND_PART == 1)
		add_part1(s);
	if (INBAND_PART == 0 || INBAND_PART == 2)
		add_part2(s);
	return s;
}

int main(void)
{
	return nfs4_test_run(inband_io_suite());
}
