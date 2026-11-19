/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * NFSv3 READ and WRITE sent to the metadata server for a layout-backed
 * inode.
 *
 * Intent: an NFSv3 client never holds a layout, so all of its I/O on
 * such a file comes this way.  It has to reach the data servers, and
 * the WRITE reply has to carry what an NFSv3 client relies on: a
 * write verifier and wcc data.
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <stdatomic.h>
#include <stdbool.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include <check.h>

#include <rpc/auth.h>

#include "nfsv3_xdr.h"
#include "nfsv42_xdr.h"
#include "reffs/data_block.h"
#include "reffs/dstore.h"
#include "reffs/dstore_ops.h"
#include "reffs/filehandle.h"
#include "reffs/inode.h"
#include "reffs/layout_segment.h"
#include "reffs/rcu.h"
#include "reffs/rpc.h"
#include "reffs/server.h"
#include "reffs/super_block.h"
#include "reffs/vfs.h"

#include "dstore_mock.h"
#include "nfs4_test_harness.h"

/* The handlers are static; the dispatch table is how the server finds them. */
extern struct rpc_operations_handler nfs3_operations_handler[];

/* NFSPROC3_NULL .. NFSPROC3_COMMIT (RFC 1813). */
#define NFS3_NPROCS 22

/* What FSINFO advertises as rtmax / wtmax. */
#define NFS3_MAX_RW 1048576

#define NMOCKS 3
/* Arbitrary ids, clear of the ones other tests' mocks use. */
#define MOCK_ID(i) (9400u + (i))

static struct super_block *g_sb;
static struct inode *g_inode;
static struct dstore_mock *g_dm[NMOCKS];
static uint32_t g_ids[NMOCKS];
static struct network_file_handle g_nfh;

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

	memset(&g_nfh, 0, sizeof(g_nfh));
	g_nfh.nfh_vers = FILEHANDLE_VERSION_CURR;
	g_nfh.nfh_sb = g_sb->sb_id;
	g_nfh.nfh_ino = ino;

	for (int i = 0; i < NMOCKS; i++) {
		g_ids[i] = MOCK_ID(i);
		g_dm[i] = dstore_mock_alloc(g_ids[i]);
		ck_assert_ptr_nonnull(g_dm[i]);
		ck_assert_int_eq(dstore_mock_enable_io(g_dm[i]), 0);
	}
}

static void teardown(void)
{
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

static void set_layout(uint32_t nfiles, uint32_t type, uint16_t k, uint16_t m)
{
	struct layout_segments *lss =
		mock_layout_segments_alloc_files(g_ids, nfiles, type, k, m, 0);

	ck_assert_ptr_nonnull(lss);
	g_inode->i_layout_segments = lss;
}

static void assert_no_local_data(void)
{
	ck_assert(!g_inode->i_db || data_block_get_size(g_inode->i_db) == 0);
}

/* Run one NFSv3 procedure the way the RPC layer would, as AUTH_SYS uid. */
static void v3_call(uint32_t proc, uint32_t uid, void *args, void *res)
{
	struct rpc_trans rt;
	struct protocol_handler ph;
	struct rpc_operations_handler *h = NULL;

	for (int i = 0; i < NFS3_NPROCS; i++) {
		if (nfs3_operations_handler[i].roh_operation == proc) {
			h = &nfs3_operations_handler[i];
			break;
		}
	}
	ck_assert_ptr_nonnull(h);

	memset(&rt, 0, sizeof(rt));
	memset(&ph, 0, sizeof(ph));
	/* No task: the local path then stays synchronous. */
	rt.rt_fd = -1;
	rt.rt_context = &ph;
	rt.rt_info.ri_cred.rc_flavor = AUTH_SYS;
	rt.rt_info.ri_cred.rc_unix.aup_uid = uid;
	rt.rt_info.ri_cred.rc_unix.aup_gid = uid;
	ph.ph_args = args;
	ph.ph_res = res;

	h->roh_action(&rt);
}

static nfsstat3 do_write(uint32_t uid, uint64_t offset, const void *data,
			 uint32_t len, WRITE3res *res)
{
	WRITE3args args;

	memset(&args, 0, sizeof(args));
	memset(res, 0, sizeof(*res));
	args.file.data.data_val = (char *)&g_nfh;
	args.file.data.data_len = sizeof(g_nfh);
	args.offset = offset;
	args.count = len;
	args.stable = UNSTABLE;
	args.data.data_val = (char *)data;
	args.data.data_len = len;

	v3_call(NFSPROC3_WRITE, uid, &args, res);
	return res->status;
}

/* On NFS3_OK the caller frees res->READ3res_u.resok.data.data_val. */
static nfsstat3 do_read(uint64_t offset, uint32_t count, READ3res *res)
{
	READ3args args;

	memset(&args, 0, sizeof(args));
	memset(res, 0, sizeof(*res));
	args.file.data.data_val = (char *)&g_nfh;
	args.file.data.data_len = sizeof(g_nfh);
	args.offset = offset;
	args.count = count;

	v3_call(NFSPROC3_READ, 0, &args, res);
	return res->status;
}

START_TEST(test_v3_write_reaches_ds)
{
	static const char pat[] = "v3v3v3v3";
	WRITE3res res;

	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0);

	ck_assert_int_eq(do_write(0, 4096, pat, 8, &res), NFS3_OK);
	ck_assert_uint_eq(res.WRITE3res_u.resok.count, 8);
	for (int i = 0; i < 2; i++) {
		ck_assert_mem_eq(g_dm[i]->dm_data + 4096, pat, 8);
		ck_assert_uint_eq(g_dm[i]->dm_io_uid, DSTORE_MOCK_UID(i));
	}
	ck_assert_int_eq(g_inode->i_size, 4096 + 8);
	assert_no_local_data();
}
END_TEST

START_TEST(test_v3_read_comes_from_ds)
{
	READ3res res;
	READ3resok *ok = &res.READ3res_u.resok;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	memset(g_dm[0]->dm_data, 'D', 100);
	g_dm[0]->dm_data_len = 100;
	g_inode->i_size = 100;

	ck_assert_int_eq(do_read(60, 100, &res), NFS3_OK);
	ck_assert_uint_eq(ok->count, 40);
	ck_assert_uint_eq(ok->data.data_len, 40);
	ck_assert(ok->eof);
	ck_assert_int_eq(ok->data.data_val[39], 'D');
	ck_assert(ok->file_attributes.attributes_follow);
	free(ok->data.data_val);
}
END_TEST

/*
 * An NFSv3 client compares this verifier across WRITE and COMMIT to
 * detect a server restart; all zeros would never change.
 */
START_TEST(test_v3_write_reply_has_verifier_and_file_sync)
{
	struct server_state *ss = server_state_find();
	WRITE3res res;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);

	ck_assert_int_eq(do_write(0, 0, "x", 1, &res), NFS3_OK);
	ck_assert_int_eq(res.WRITE3res_u.resok.committed, FILE_SYNC);
	ck_assert_mem_eq(res.WRITE3res_u.resok.verf, ss->ss_uuid + 8,
			 NFS3_WRITEVERFSIZE);
	server_state_put(ss);
}
END_TEST

START_TEST(test_v3_write_fills_wcc)
{
	WRITE3res res;
	wcc_data *wcc = &res.WRITE3res_u.resok.file_wcc;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	g_inode->i_size = 10;

	ck_assert_int_eq(do_write(0, 100, "abcd", 4, &res), NFS3_OK);
	ck_assert(wcc->before.attributes_follow);
	ck_assert_uint_eq(wcc->before.pre_op_attr_u.attributes.size, 10);
	ck_assert(wcc->after.attributes_follow);
	ck_assert_uint_eq(wcc->after.post_op_attr_u.attributes.size, 104);
}
END_TEST

START_TEST(test_v3_write_clears_suid_sgid)
{
	WRITE3res res;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	g_inode->i_mode = S_IFREG | S_ISUID | S_ISGID | 0666;

	/* Not root and not the owner. */
	ck_assert_int_eq(do_write(1000, 0, "x", 1, &res), NFS3_OK);
	ck_assert_uint_eq(g_inode->i_mode & (S_ISUID | S_ISGID), 0);
}
END_TEST

/* A zero-length WRITE past the end must not grow the file. */
START_TEST(test_v3_zero_length_write_does_not_extend)
{
	WRITE3res res;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	g_inode->i_size = 10;
	g_inode->i_mtime = (struct timespec){ 1, 0 };

	ck_assert_int_eq(do_write(0, 5000, "", 0, &res), NFS3_OK);
	ck_assert_uint_eq(res.WRITE3res_u.resok.count, 0);
	ck_assert_int_eq(g_inode->i_size, 10);
	ck_assert_int_eq(g_inode->i_mtime.tv_sec, 1);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[0]), 0);
}
END_TEST

/* An end past what i_size can hold is refused before any I/O. */
START_TEST(test_v3_write_past_int64_is_fbig)
{
	WRITE3res res;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	ck_assert_int_eq(do_write(0, (uint64_t)INT64_MAX, "x", 1, &res),
			 NFS3ERR_FBIG);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[0]), 0);
}
END_TEST

/* count comes off the wire; it must not size an allocation unchecked. */
START_TEST(test_v3_read_count_clamped)
{
	READ3res res;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	g_inode->i_size = 4 * NFS3_MAX_RW;

	ck_assert_int_eq(do_read(0, 3 * NFS3_MAX_RW, &res), NFS3_OK);
	ck_assert_uint_eq(res.READ3res_u.resok.count, NFS3_MAX_RW);
	free(res.READ3res_u.resok.data.data_val);
}
END_TEST

/* Unreachable data: an I/O error, not JUKEBOX (which clients retry). */
START_TEST(test_v3_ds_failure_is_nfs3err_io)
{
	WRITE3res wres;
	READ3res rres;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	g_inode->i_size = 10;
	g_dm[0]->dm_write_err = -ETIMEDOUT;
	g_dm[0]->dm_read_err = -ETIMEDOUT;

	ck_assert_int_eq(do_write(0, 0, "x", 1, &wres), NFS3ERR_IO);
	/* The failure reply still tells the client the file did not move. */
	ck_assert(wres.WRITE3res_u.resfail.file_wcc.after.attributes_follow);
	ck_assert_uint_eq(wres.WRITE3res_u.resfail.file_wcc.after.post_op_attr_u
				  .attributes.size,
			  10);
	ck_assert(wres.WRITE3res_u.resfail.file_wcc.before.attributes_follow);
	ck_assert_int_eq(do_read(0, 1, &rres), NFS3ERR_IO);
	ck_assert(rres.READ3res_u.resfail.file_attributes.attributes_follow);
	assert_no_local_data();
}
END_TEST

START_TEST(test_v3_unsupported_shape_is_io_not_local)
{
	WRITE3res wres;
	READ3res rres;

	set_layout(3, LAYOUT4_FLEX_FILES_V2, 2, 1);
	g_inode->i_size = 10;

	ck_assert_int_eq(do_write(0, 0, "x", 1, &wres), NFS3ERR_IO);
	ck_assert_int_eq(do_read(0, 1, &rres), NFS3ERR_IO);
	for (int i = 0; i < NMOCKS; i++)
		ck_assert_uint_eq(dstore_mock_write_calls(g_dm[i]), 0);
	assert_no_local_data();
}
END_TEST

/* No layout: the file's data is the MDS's own, as before. */
START_TEST(test_v3_no_layout_uses_local_path)
{
	WRITE3res wres;
	READ3res rres;

	ck_assert_int_eq(do_write(0, 0, "local", 5, &wres), NFS3_OK);
	ck_assert_ptr_nonnull(g_inode->i_db);
	ck_assert_int_eq(do_read(0, 5, &rres), NFS3_OK);
	ck_assert_uint_eq(rres.READ3res_u.resok.count, 5);
	ck_assert_mem_eq(rres.READ3res_u.resok.data.data_val, "local", 5);
	free(rres.READ3res_u.resok.data.data_val);
	for (int i = 0; i < NMOCKS; i++)
		ck_assert_uint_eq(dstore_mock_write_calls(g_dm[i]), 0);
}
END_TEST

/* SETATTR of the size and, when mode is not 0, the mode with it. */
static nfsstat3 do_setattr(uint32_t uid, uint64_t size, uint32_t mode)
{
	SETATTR3args args;
	SETATTR3res res;

	memset(&args, 0, sizeof(args));
	memset(&res, 0, sizeof(res));
	args.object.data.data_val = (char *)&g_nfh;
	args.object.data.data_len = sizeof(g_nfh);
	args.new_attributes.size.set_it = true;
	args.new_attributes.size.set_size3_u.size = size;
	if (mode) {
		args.new_attributes.mode.set_it = true;
		args.new_attributes.mode.set_mode3_u.mode = mode;
	}

	v3_call(NFSPROC3_SETATTR, uid, &args, &res);
	return res.status;
}

static nfsstat3 do_setattr_size(uint32_t uid, uint64_t size)
{
	return do_setattr(uid, size, 0);
}

/*
 * A size change has to reach the data files, or the bytes past the new
 * end come back when the file is extended again.
 */
START_TEST(test_v3_setattr_size_truncates_data_files)
{
	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0);
	g_inode->i_size = 100;

	ck_assert_int_eq(do_setattr_size(0, 10), NFS3_OK);
	for (int i = 0; i < 2; i++) {
		ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[i]), 1);
		ck_assert_uint_eq(g_dm[i]->dm_truncate_size, 10);
	}
	ck_assert_int_eq(g_inode->i_size, 10);
	assert_no_local_data();
}
END_TEST

/* Growing a layout-backed file must not make a local block for it. */
START_TEST(test_v3_setattr_grow_makes_no_local_block)
{
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	g_inode->i_size = 10;

	ck_assert_int_eq(do_setattr_size(0, 8192), NFS3_OK);
	ck_assert_uint_eq(g_dm[0]->dm_truncate_size, 8192);
	ck_assert_int_eq(g_inode->i_size, 8192);
	ck_assert_ptr_null(g_inode->i_db);
}
END_TEST

START_TEST(test_v3_setattr_size_ds_failure_is_io)
{
	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0);
	g_inode->i_size = 100;
	g_dm[1]->dm_truncate_err = -ETIMEDOUT;

	ck_assert_int_eq(do_setattr_size(0, 10), NFS3ERR_IO);
	ck_assert_int_eq(g_inode->i_size, 100);
}
END_TEST

/* No write permission: the data files are left alone. */
START_TEST(test_v3_setattr_size_checks_access_first)
{
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	g_inode->i_size = 100;
	g_inode->i_mode = S_IFREG | 0600;

	ck_assert_int_eq(do_setattr_size(4242, 10), NFS3ERR_ACCES);
	ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[0]), 0);
	ck_assert_int_eq(g_inode->i_size, 100);
}
END_TEST

/*
 * The caller may write the file but not change its mode, so the whole
 * SETATTR is refused.  A truncate cannot be taken back: the data files
 * must not have been touched.
 */
START_TEST(test_v3_setattr_refused_leaves_data_files)
{
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	g_inode->i_size = 100;
	g_inode->i_mode = S_IFREG | 0666;

	ck_assert_int_eq(do_setattr(4242, 10, 0600), NFS3ERR_PERM);
	ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[0]), 0);
	ck_assert_int_eq(g_inode->i_size, 100);
}
END_TEST

/* A fixed layout's barrier: refused, as NFSv4 SETATTR(size) refuses. */
START_TEST(test_v3_setattr_size_barrier_is_notsupp)
{
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	g_inode->i_size = 100;
	g_inode->i_layout_barrier.active = true;

	ck_assert_int_eq(do_setattr_size(0, 10), NFS3ERR_NOTSUPP);
	ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[0]), 0);
	ck_assert_int_eq(g_inode->i_size, 100);
}
END_TEST

/* A local block left by an older server is not this file's data. */
START_TEST(test_v3_setattr_size_ignores_stale_local_block)
{
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	g_inode->i_db = data_block_alloc(g_inode, "stale", 5, 0);
	ck_assert_ptr_nonnull(g_inode->i_db);
	g_inode->i_size = 100;

	ck_assert_int_eq(do_setattr_size(0, 10), NFS3_OK);
	ck_assert_int_eq(g_inode->i_size, 10);
	ck_assert_uint_eq(data_block_get_size(g_inode->i_db), 5);
}
END_TEST

/*
 * CREATE UNCHECKED on a name that exists truncates that file when the
 * attributes carry a size.  With a layout that reaches the data file,
 * and only for a caller who may write the file.
 */
#define EXISTS_NAME "v3-exists"

static nfsstat3 do_create_unchecked(uint32_t uid, uint64_t size)
{
	struct network_file_handle dir;
	CREATE3args args;
	CREATE3res res;
	nfsstat3 st;

	memset(&dir, 0, sizeof(dir));
	dir.nfh_vers = FILEHANDLE_VERSION_CURR;
	dir.nfh_sb = g_sb->sb_id;
	dir.nfh_ino = INODE_ROOT_ID;

	memset(&args, 0, sizeof(args));
	memset(&res, 0, sizeof(res));
	args.where.dir.data.data_val = (char *)&dir;
	args.where.dir.data.data_len = sizeof(dir);
	args.where.name = EXISTS_NAME;
	args.how.mode = UNCHECKED;
	args.how.createhow3_u.obj_attributes.size.set_it = true;
	args.how.createhow3_u.obj_attributes.size.set_size3_u.size = size;

	v3_call(NFSPROC3_CREATE, uid, &args, &res);
	st = res.status;
	xdr_free((xdrproc_t)xdr_CREATE3res, (caddr_t)&res);
	return st;
}

START_TEST(test_v3_create_unchecked_truncates_data_files)
{
	struct authunix_parms owner = { .aup_uid = 1000, .aup_gid = 1000 };
	struct inode *root = inode_find(g_sb, INODE_ROOT_ID);
	struct inode *file = NULL;

	ck_assert_ptr_nonnull(root);
	ck_assert_int_eq(vfs_create(root, EXISTS_NAME, 0644, &owner, &file,
				    NULL, NULL),
			 0);
	file->i_layout_segments = mock_layout_segments_alloc_files(
		g_ids, 1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	ck_assert_ptr_nonnull(file->i_layout_segments);
	file->i_size = 100;

	/* Someone who may write the directory but not the file. */
	ck_assert_int_eq(do_create_unchecked(2000, 0), NFS3ERR_ACCES);
	ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[0]), 0);
	ck_assert_int_eq(file->i_size, 100);

	ck_assert_int_eq(do_create_unchecked(1000, 0), NFS3_OK);
	ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[0]), 1);
	ck_assert_uint_eq(g_dm[0]->dm_truncate_size, 0);
	ck_assert_int_eq(file->i_size, 0);

	inode_active_put(file);
	ck_assert_int_eq(vfs_remove(root, EXISTS_NAME, &owner, NULL, NULL), 0);
	inode_active_put(root);
}
END_TEST

START_TEST(test_v3_setattr_size_without_layout_is_local)
{
	ck_assert_int_eq(do_setattr_size(0, 4096), NFS3_OK);
	ck_assert_int_eq(g_inode->i_size, 4096);
	ck_assert_ptr_nonnull(g_inode->i_db);
	ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[0]), 0);
}
END_TEST

/*
 * As test_write_waiting_on_first_layout_goes_to_ds in inband_io_test.c:
 * a WRITE that waited for the data block while the first layout was
 * built must go to the data server.  Can miss the bug, not invent one.
 */
static void *first_layout_writer(void *arg)
{
	nfsstat3 *st = arg;
	WRITE3res res;

	rcu_register_thread();
	*st = do_write(0, 0, "racer", 5, &res);
	rcu_unregister_thread();
	return NULL;
}

START_TEST(test_v3_write_waiting_on_first_layout_goes_to_ds)
{
	struct timespec nap = { .tv_nsec = 50 * 1000 * 1000 };
	nfsstat3 st = NFS3ERR_SERVERFAULT;
	pthread_t t;

	pthread_rwlock_rdlock(&g_inode->i_db_rwlock);
	ck_assert_int_eq(pthread_create(&t, NULL, first_layout_writer, &st), 0);
	clock_nanosleep(CLOCK_MONOTONIC, 0, &nap, NULL);
	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0);
	pthread_rwlock_unlock(&g_inode->i_db_rwlock);
	pthread_join(t, NULL);

	ck_assert_int_eq(st, NFS3_OK);
	ck_assert_mem_eq(g_dm[0]->dm_data, "racer", 5);
	assert_no_local_data();
}
END_TEST

static Suite *nfs3_inband_suite(void)
{
	Suite *s = suite_create("nfs3_inband");
	TCase *tc = tcase_create("nfs3");

	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_v3_write_reaches_ds);
	tcase_add_test(tc, test_v3_read_comes_from_ds);
	tcase_add_test(tc, test_v3_write_reply_has_verifier_and_file_sync);
	tcase_add_test(tc, test_v3_write_fills_wcc);
	tcase_add_test(tc, test_v3_write_clears_suid_sgid);
	tcase_add_test(tc, test_v3_zero_length_write_does_not_extend);
	tcase_add_test(tc, test_v3_write_past_int64_is_fbig);
	tcase_add_test(tc, test_v3_read_count_clamped);
	tcase_add_test(tc, test_v3_ds_failure_is_nfs3err_io);
	tcase_add_test(tc, test_v3_unsupported_shape_is_io_not_local);
	tcase_add_test(tc, test_v3_no_layout_uses_local_path);
	tcase_add_test(tc, test_v3_write_waiting_on_first_layout_goes_to_ds);
	tcase_add_test(tc, test_v3_setattr_size_truncates_data_files);
	tcase_add_test(tc, test_v3_setattr_grow_makes_no_local_block);
	tcase_add_test(tc, test_v3_setattr_size_ds_failure_is_io);
	tcase_add_test(tc, test_v3_setattr_size_checks_access_first);
	tcase_add_test(tc, test_v3_setattr_refused_leaves_data_files);
	tcase_add_test(tc, test_v3_setattr_size_barrier_is_notsupp);
	tcase_add_test(tc, test_v3_setattr_size_ignores_stale_local_block);
	tcase_add_test(tc, test_v3_create_unchecked_truncates_data_files);
	tcase_add_test(tc, test_v3_setattr_size_without_layout_is_local);
	suite_add_tcase(s, tc);
	return s;
}

int main(void)
{
	return nfs4_test_run(nfs3_inband_suite());
}
