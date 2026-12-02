/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * mds_inband_read / mds_inband_write: I/O the metadata server does
 * itself on a file whose data is on data servers.
 *
 * Intent: the data files it touches, and the offsets in them, must be
 * the ones LAYOUTGET tells a client to use for the same inode -- every
 * mirror for a write, one for a read, the right stripe column -- with
 * the layout's fenced uid/gid, and it must never report success
 * without the bytes being on (or from) the data servers.
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <check.h>

#include "nfsv42_xdr.h"
#include "reffs/data_block.h"
#include "reffs/dstore.h"
#include "reffs/ec.h"
#include "reffs/dstore_ops.h"
#include "reffs/errno.h"
#include "reffs/inode.h"
#include "reffs/layout_segment.h"
#include "reffs/mds_inband.h"
#include "reffs/server.h"
#include "reffs/settings.h"
#include "reffs/super_block.h"

#include "dstore_mock.h"
#include "fake_ds3.h"
#include "ec_client.h"
#include "ds_renewal_internal.h"
#include "reffs/dstore_io_pool.h"
#include "nfs4_test_harness.h"

#define NMOCKS 6
/* Arbitrary ids, clear of the ones other tests' mocks use. */
#define MOCK_ID(i) (9100u + (i))
#define V3_DS_ID 9200u
#define UNIT 4096

static struct super_block *g_sb;
static struct inode *g_inode;
static struct dstore_mock *g_dm[NMOCKS];
static uint32_t g_ids[NMOCKS];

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

static void set_layout(uint32_t nfiles, uint32_t type, uint16_t k, uint16_t m,
		       uint32_t unit)
{
	struct layout_segments *lss = mock_layout_segments_alloc_files(
		g_ids, nfiles, type, k, m, unit);

	ck_assert_ptr_nonnull(lss);
	g_inode->i_layout_segments = lss;
}

static void fill(uint8_t *buf, uint32_t len, uint8_t seed)
{
	for (uint32_t i = 0; i < len; i++)
		buf[i] = (uint8_t)(seed + i * 3);
}

/* The MDS inode's own data block is not the file's data. */
static void assert_no_local_data(void)
{
	ck_assert(!g_inode->i_db || data_block_get_size(g_inode->i_db) == 0);
}

/* ------------------------------------------------------------------ */
/* layout_v1_grid                                                      */
/* ------------------------------------------------------------------ */

START_TEST(test_v1_grid)
{
	static const struct {
		uint32_t nfiles, sw, seg_unit;
		uint32_t m, w, unit;
	} t[] = {
		/* Default: 6 files, stripe width 1 -> 6 mirrors, unit 0. */
		{ 6, 1, 0, 6, 1, 0 },
		{ 6, 1, 65536, 6, 1, 0 }, /* RFC 8435 S5.1: unit 0 if W 1 */
		{ 1, 1, 0, 1, 1, 0 },
		{ 6, 3, 8192, 2, 3, 8192 },
		{ 6, 3, 0, 2, 3, REFFS_FFV1_STRIPE_UNIT_DEFAULT },
		{ 6, 4, 4096, 1, 4, 4096 }, /* 2 remainder files */
		{ 3, 0, 0, 3, 1, 0 }, /* width below 1 clamps to 1 */
		{ 3, 9, 4096, 1, 3, 4096 }, /* width above nfiles clamps */
	};

	for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		uint32_t m, w, unit;

		layout_v1_grid(t[i].nfiles, t[i].sw, t[i].seg_unit, &m, &w,
			       &unit);
		ck_assert_uint_eq(m, t[i].m);
		ck_assert_uint_eq(w, t[i].w);
		ck_assert_uint_eq(unit, t[i].unit);
	}
}
END_TEST

/* ------------------------------------------------------------------ */
/* Shapes                                                              */
/* ------------------------------------------------------------------ */

START_TEST(test_no_layout_is_enoent)
{
	uint8_t buf[8] = { 0 };
	uint32_t nread = 0;
	bool eof = false;

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -ENOENT);
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, buf, sizeof(buf), true,
					 &nread, &eof),
			 -ENOENT);
}
END_TEST

START_TEST(test_single_file_roundtrip)
{
	uint8_t in[500], out[500];
	uint32_t nread = 0;
	bool eof = false;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	fill(in, sizeof(in), 1);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 100, in, sizeof(in)), 0);
	ck_assert_mem_eq(g_dm[0]->dm_data + 100, in, sizeof(in));
	assert_no_local_data();

	g_inode->i_size = 600;
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 100, out, sizeof(out),
					 true, &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, sizeof(out));
	ck_assert(eof);
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

/* The default: layout_width 6, stripe width 1 -- six full copies. */
START_TEST(test_six_mirrors_write_all_read_one)
{
	uint8_t in[300], out[300];
	uint32_t nread = 0, reads = 0;
	bool eof = false;

	set_layout(6, LAYOUT4_FLEX_FILES, 6, 0, 0);
	fill(in, sizeof(in), 2);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	for (int i = 0; i < 6; i++) {
		ck_assert_uint_eq(dstore_mock_write_calls(g_dm[i]), 1);
		ck_assert_mem_eq(g_dm[i]->dm_data, in, sizeof(in));
	}

	g_inode->i_size = sizeof(in);
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, out, sizeof(out), true,
					 &nread, &eof),
			 0);
	ck_assert_mem_eq(out, in, sizeof(in));
	for (int i = 0; i < 6; i++)
		reads += dstore_mock_read_calls(g_dm[i]);
	ck_assert_uint_eq(reads, 1);
	assert_no_local_data();
}
END_TEST

/* Each data file is written with its own fenced ids, not the caller's. */
START_TEST(test_fenced_creds_per_file)
{
	uint8_t in[16] = { 0 }, out[16];
	uint32_t nread = 0;
	bool eof = false;

	set_layout(3, LAYOUT4_FLEX_FILES, 3, 0, 0);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	for (uint32_t i = 0; i < 3; i++) {
		ck_assert_uint_eq(g_dm[i]->dm_io_uid, DSTORE_MOCK_UID(i));
		ck_assert_uint_eq(g_dm[i]->dm_io_gid, DSTORE_MOCK_GID(i));
	}

	/* Reads too: a read from mirror 1 presents file 1's ids. */
	g_inode->i_size = sizeof(out);
	g_dm[0]->dm_read_err = -EIO;
	g_dm[1]->dm_io_uid = 0;
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, out, sizeof(out), true,
					 &nread, &eof),
			 0);
	ck_assert_uint_eq(g_dm[1]->dm_io_uid, DSTORE_MOCK_UID(1));
}
END_TEST

/* Stripe width 3 over six files: two mirrors of three sparse stripes. */
START_TEST(test_striped_grid)
{
	uint8_t in[3 * UNIT], out[3 * UNIT];
	uint32_t nread = 0;
	bool eof = false;

	set_layout(6, LAYOUT4_FLEX_FILES, 6, 0, UNIT);
	fill(in, sizeof(in), 3);

	ck_assert_int_eq(mds_inband_write(g_inode, 3, 0, in, sizeof(in)), 0);
	for (int m = 0; m < 2; m++) {
		for (int w = 0; w < 3; w++)
			ck_assert_mem_eq(g_dm[m * 3 + w]->dm_data + w * UNIT,
					 in + w * UNIT, UNIT);
	}

	g_inode->i_size = sizeof(in);
	ck_assert_int_eq(mds_inband_read(g_inode, 3, 0, out, sizeof(out), true,
					 &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

/* A striped read uses i_size even when told it may be behind. */
START_TEST(test_striped_read_uses_inode_size)
{
	uint8_t in[2 * UNIT], out[2 * UNIT];
	uint32_t nread = 0;
	bool eof = false;

	set_layout(3, LAYOUT4_FLEX_FILES, 3, 0, UNIT);
	fill(in, sizeof(in), 5);
	ck_assert_int_eq(mds_inband_write(g_inode, 3, 0, in, sizeof(in)), 0);

	g_inode->i_size = UNIT + 10;
	ck_assert_int_eq(mds_inband_read(g_inode, 3, 0, out, sizeof(out), false,
					 &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, UNIT + 10);
	ck_assert(eof);
	ck_assert_mem_eq(out, in, UNIT + 10);
}
END_TEST

/*
 * File layout: one mirror, sparse stripes over every file, and one
 * device -- the first file's dstore -- for all of them.
 */
START_TEST(test_files_layout_is_sparse_stripe)
{
	uint8_t in[2 * UNIT], out[2 * UNIT];
	uint32_t nread = 0;
	bool eof = false;

	set_layout(2, LAYOUT4_NFSV4_1_FILES, 2, 0, UNIT);
	fill(in, sizeof(in), 4);

	/* The server's ffv1 stripe width does not apply to file layouts. */
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[0]), 2);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[1]), 0);
	ck_assert_mem_eq(g_dm[0]->dm_data, in, sizeof(in));

	g_inode->i_size = sizeof(in);
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, out, sizeof(out), true,
					 &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

/* Six files at stripe width 4: one mirror; files 4 and 5 are unused. */
START_TEST(test_remainder_files_untouched)
{
	uint8_t in[8 * UNIT];

	set_layout(6, LAYOUT4_FLEX_FILES, 6, 0, UNIT);
	fill(in, sizeof(in), 6);
	ck_assert_int_eq(mds_inband_write(g_inode, 4, 0, in, sizeof(in)), 0);
	for (int i = 0; i < 4; i++)
		ck_assert_uint_eq(dstore_mock_write_calls(g_dm[i]), 2);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[4]), 0);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[5]), 0);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Refusals: an I/O error, never the local data block                  */
/* ------------------------------------------------------------------ */

static void assert_refused(void)
{
	uint8_t buf[8] = { 0 };
	uint32_t nread = 0;
	bool eof = false;

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EIO);
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, buf, sizeof(buf), true,
					 &nread, &eof),
			 -EIO);
	for (int i = 0; i < NMOCKS; i++) {
		ck_assert_uint_eq(dstore_mock_write_calls(g_dm[i]), 0);
		ck_assert_uint_eq(dstore_mock_read_calls(g_dm[i]), 0);
	}
	assert_no_local_data();
}

START_TEST(test_ffv2_is_refused)
{
	set_layout(6, LAYOUT4_FLEX_FILES_V2, 4, 2, UNIT);
	g_inode->i_size = 100;
	assert_refused();
}
END_TEST

/* Shards of an encoding the export does not name cannot be decoded. */
START_TEST(test_v1_with_parity_and_no_coding_is_refused)
{
	set_layout(6, LAYOUT4_FLEX_FILES, 4, 2, UNIT);
	g_inode->i_size = 100;
	assert_refused();
}
END_TEST

/* ------------------------------------------------------------------ */
/* Flex files v1 with parity: k data and m parity shards               */
/* ------------------------------------------------------------------ */

static const enum reffs_encoding_type coded_types[] = {
	REFFS_ENCODING_RS_VANDERMONDE,
	REFFS_ENCODING_MOJETTE_SYSTEMATIC,
	REFFS_ENCODING_MOJETTE_NON_SYSTEMATIC,
};

static void set_coded_layout(int which)
{
	g_sb->sb_default_coding = (struct reffs_coding_spec){
		.cs_encoding_type = coded_types[which],
		.cs_k = 4,
		.cs_m = 2,
	};
	set_layout(6, LAYOUT4_FLEX_FILES, 4, 2, 0);
}

/*
 * i_size is a coded file's length only once a size change has gone
 * through the metadata server.
 */
static void coded_size_known(void)
{
	ck_assert_int_eq(mds_inband_truncate(g_inode, 0), 0);
	for (int i = 0; i < 6; i++)
		atomic_store(&g_dm[i]->dm_truncate_calls, 0);
}

static void coded_teardown(void)
{
	g_sb->sb_default_coding = (struct reffs_coding_spec){ 0 };
	mds_inband_set_write_layout_fn(NULL);
	mds_inband_set_recall_fn(NULL);
	teardown();
}

static void coded_read_all(uint8_t *out, uint32_t len)
{
	uint32_t nread = 0;
	bool eof = false;

	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, out, len, true, &nread,
					 &eof),
			 0);
	ck_assert_uint_eq(nread, len);
	ck_assert(eof);
}

START_TEST(test_coded_roundtrip)
{
	static uint8_t in[20000], out[20100], want[20100];

	set_coded_layout(_i);
	fill(in, sizeof(in), 41);
	memcpy(want + 100, in, sizeof(in));

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 100, in, sizeof(in)), 0);
	ck_assert_int_eq(g_inode->i_size, 20100);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_gt(dstore_mock_write_calls(g_dm[i]), 0);
	assert_no_local_data();

	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, want, sizeof(out));
}
END_TEST

/* Each shard file is written with its own fenced ids. */
START_TEST(test_coded_fenced_creds_per_shard)
{
	uint8_t in[100] = { 0 };

	set_coded_layout(0);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	for (int i = 0; i < 6; i++) {
		ck_assert_uint_eq(g_dm[i]->dm_io_uid, DSTORE_MOCK_UID(i));
		ck_assert_uint_eq(g_dm[i]->dm_io_gid, DSTORE_MOCK_GID(i));
	}
}
END_TEST

START_TEST(test_coded_read_rebuilds_a_lost_shard)
{
	static uint8_t in[20000], out[20000];

	set_coded_layout(_i);
	fill(in, sizeof(in), 43);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);

	g_dm[1]->dm_read_err = -ETIMEDOUT;
	g_dm[4]->dm_read_err = -ETIMEDOUT;
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
	ck_assert(atomic_load_explicit(&g_dm[1]->dm_ds->ds_inband_failing,
				       memory_order_acquire));
	ck_assert(!atomic_load_explicit(&g_dm[0]->dm_ds->ds_inband_failing,
					memory_order_acquire));
}
END_TEST

START_TEST(test_coded_read_too_many_lost_is_eio)
{
	uint8_t buf[100] = { 0 };
	uint32_t nread = 0;
	bool eof = false;

	set_coded_layout(0);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)), 0);
	for (int i = 0; i < 3; i++)
		g_dm[i]->dm_read_err = -ETIMEDOUT;
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, buf, sizeof(buf), true,
					 &nread, &eof),
			 -EIO);
}
END_TEST

START_TEST(test_coded_write_shard_failure_is_eio)
{
	uint8_t buf[100] = { 0 };

	set_coded_layout(0);
	g_dm[5]->dm_write_err = -ETIMEDOUT;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EIO);
	ck_assert_int_eq(g_inode->i_size, 0);
}
END_TEST

/*
 * A shard a coded write did not reach no longer fits its stripe: it is
 * marked for repair, and reads rebuild the stripe from the others,
 * even once another shard is lost.
 */
START_TEST(test_coded_write_shard_failure_marks_repair)
{
	enum { STRIPE = 4 * 4096 }; /* file bytes in one stripe of 4+2 */
	static uint8_t in[STRIPE], out[STRIPE];
	struct layout_segment *seg;
	uint32_t nread = 0;
	bool eof = false;

	set_coded_layout(0);
	fill(in, sizeof(in), 31);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);

	/* Shard 1 keeps the first write's bytes. */
	fill(in, sizeof(in), 37);
	g_dm[1]->dm_write_err = -ETIMEDOUT;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), -EIO);
	seg = &g_inode->i_layout_segments->lss_segs[0];
	for (uint32_t i = 0; i < seg->ls_nfiles; i++)
		ck_assert_uint_eq(seg->ls_files[i].ldf_flags &
					  FFV2_DS_FLAGS_REPAIR,
				  i == 1 ? FFV2_DS_FLAGS_REPAIR : 0);
	ck_assert(!g_inode->i_inband_repair_pending);

	/* Shard 0 lost too: rebuilt from 2..5, not from the old shard 1. */
	g_dm[1]->dm_write_err = 0;
	g_dm[0]->dm_read_err = -ETIMEDOUT;
	g_inode->i_size = sizeof(in);
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, out, sizeof(out), true,
					 &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

/*
 * A file refused on the first try is left to the retry; when another
 * file's error ends the write without one, it missed the write too.
 */
START_TEST(test_coded_write_unretried_refusal_marks_repair)
{
	uint8_t buf[100] = { 0 };
	struct layout_segment *seg;

	set_coded_layout(0);
	g_dm[0]->dm_write_err = -ETIMEDOUT;
	g_dm[3]->dm_write_err = -EACCES;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EIO);
	seg = &g_inode->i_layout_segments->lss_segs[0];
	for (uint32_t i = 0; i < seg->ls_nfiles; i++)
		ck_assert_uint_eq(seg->ls_files[i].ldf_flags &
					  FFV2_DS_FLAGS_REPAIR,
				  i == 0 || i == 3 ? FFV2_DS_FLAGS_REPAIR : 0);
}
END_TEST

struct late_read {
	uint8_t buf[100];
	int ret;
};

static void *late_read_fn(void *arg)
{
	struct late_read *lr = arg;
	uint32_t nread = 0;
	bool eof = false;

	lr->ret = mds_inband_read(g_inode, 1, 0, lr->buf, sizeof(lr->buf), true,
				  &nread, &eof);
	return NULL;
}

/*
 * A read that copied the layout and then waited behind a write must
 * not decode from a file the write marked meanwhile.  The test thread
 * stands in for the write: it holds i_db_rwlock, marks a file and
 * moves the repair generation on, as inband_write_done() does.
 */
START_TEST(test_coded_read_copied_before_a_mark_comes_back)
{
	struct late_read lr = { .ret = 1 };
	struct timespec nap = { 0, 20000000L };
	pthread_t t;

	set_coded_layout(0);
	pthread_rwlock_wrlock(&g_inode->i_db_rwlock);
	ck_assert_int_eq(pthread_create(&t, NULL, late_read_fn, &lr), 0);
	nanosleep(&nap, NULL);
	g_inode->i_layout_segments->lss_segs[0].ls_files[1].ldf_flags |=
		FFV2_DS_FLAGS_REPAIR;
	g_inode->i_inband_repair_gen++;
	pthread_rwlock_unlock(&g_inode->i_db_rwlock);
	pthread_join(t, NULL);
	ck_assert_int_eq(lr.ret, -EJUKEBOX);
}
END_TEST

/* A writer waiting for i_db_rwlock keeps new coded readers off. */
START_TEST(test_coded_read_stands_aside_for_a_waiting_writer)
{
	uint8_t buf[100];
	uint32_t nread = 0;
	bool eof = false;

	set_coded_layout(0);
	g_inode->i_inband_db_writers = 1;
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, buf, sizeof(buf), true,
					 &nread, &eof),
			 -EJUKEBOX);
	g_inode->i_inband_db_writers = 0;
}
END_TEST

/*
 * A worker waits only briefly behind another request's data server
 * round trips; then the client is told to come back.  The test thread
 * holds what that other request would.
 */
START_TEST(test_busy_data_lock_is_jukebox)
{
	uint8_t buf[100] = { 0 };
	uint32_t nread = 0;
	bool eof = false;

	/* Mirrors: writers are serialised on i_db_rwlock. */
	set_layout(3, LAYOUT4_FLEX_FILES, 3, 0, 0);
	pthread_rwlock_rdlock(&g_inode->i_db_rwlock);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EJUKEBOX);
	pthread_rwlock_unlock(&g_inode->i_db_rwlock);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[0]), 0);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)), 0);

	/* Coded: one write at a time, and reads against writes. */
	layout_segments_free(g_inode->i_layout_segments);
	g_inode->i_layout_segments = NULL;
	set_coded_layout(0);
	g_inode->i_inband_coded_write = true;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EJUKEBOX);
	g_inode->i_inband_coded_write = false;

	pthread_rwlock_wrlock(&g_inode->i_db_rwlock);
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, buf, sizeof(buf), true,
					 &nread, &eof),
			 -EJUKEBOX);
	pthread_rwlock_unlock(&g_inode->i_db_rwlock);
}
END_TEST

/* Until those files are marked, a coded read is told to come back. */
START_TEST(test_coded_read_waits_for_a_repair_mark)
{
	uint8_t out[100];
	uint32_t nread = 0;
	bool eof = false;

	set_coded_layout(0);
	g_inode->i_inband_repair_pending = true;
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, out, sizeof(out), true,
					 &nread, &eof),
			 -EJUKEBOX);
	g_inode->i_inband_repair_pending = false;
}
END_TEST

/*
 * Too many data servers fail during a write to a new stripe, so some
 * shard files hold it and some do not.  The write did not grow the
 * file; the retry finds nothing there worth reading back.
 */
START_TEST(test_coded_write_retry_after_a_failed_new_stripe)
{
	enum { STRIPE = 4 * 4096 }; /* file bytes in one stripe of 4+2 */
	static uint8_t in[STRIPE], out[STRIPE + 200];
	static uint8_t want[sizeof(out)];
	uint8_t patch[100];

	set_coded_layout(_i);
	coded_size_known();
	fill(in, sizeof(in), 71);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	memcpy(want, in, sizeof(in));

	fill(patch, sizeof(patch), 73);
	for (int i = 3; i < 6; i++)
		g_dm[i]->dm_write_err = -ETIMEDOUT;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, STRIPE + 100, patch,
					  sizeof(patch)),
			 -EIO);
	ck_assert_int_eq(g_inode->i_size, STRIPE);

	for (int i = 3; i < 6; i++)
		g_dm[i]->dm_write_err = 0;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, STRIPE + 100, patch,
					  sizeof(patch)),
			 0);
	memcpy(want + STRIPE + 100, patch, sizeof(patch));

	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, want, sizeof(out));
}
END_TEST

static bool write_layout_out(struct inode *inode __attribute__((unused)))
{
	return true;
}

/*
 * A layout holder may be rewriting the same stripe, and nothing on an
 * NFSv3 data server keeps the two apart.
 */
START_TEST(test_coded_write_refused_while_a_write_layout_is_out)
{
	uint8_t buf[100] = { 0 };

	set_coded_layout(0);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)), 0);

	/* With nothing to recall the layout with. */
	mds_inband_set_recall_fn(NULL);
	mds_inband_set_write_layout_fn(write_layout_out);
	for (int i = 0; i < 6; i++)
		g_dm[i]->dm_write_calls = 0;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EIO);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(dstore_mock_write_calls(g_dm[i]), 0);

	/* Reading is still fine. */
	coded_read_all(buf, sizeof(buf));
}
END_TEST

static uint32_t g_recalls;

static int g_recall_answer = 1;
static uint64_t g_recall_waited;

static int count_recall(struct inode *inode __attribute__((unused)),
			uint64_t waited_ns)
{
	g_recalls++;
	g_recall_waited = waited_ns;
	return g_recall_answer;
}

/*
 * With something to recall the layouts with, the writer is told to
 * come back; the recall goes out once, not on every retry.
 */
START_TEST(test_coded_write_recalls_write_layouts)
{
	uint8_t buf[100] = { 0 };

	set_coded_layout(0);
	g_recalls = 0;
	mds_inband_set_recall_fn(count_recall);
	mds_inband_set_write_layout_fn(write_layout_out);
	ck_assert(!mds_inband_recall_pending(g_inode));

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EJUKEBOX);
	ck_assert_uint_eq(g_recalls, 1);
	ck_assert(mds_inband_recall_pending(g_inode));
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EJUKEBOX);
	ck_assert_uint_eq(g_recalls, 1);
	for (int i = 0; i < 6; i++) {
		ck_assert_uint_eq(dstore_mock_write_calls(g_dm[i]), 0);
		ck_assert_uint_eq(dstore_mock_read_calls(g_dm[i]), 0);
	}
	ck_assert_int_eq(g_inode->i_size, 0);

	/* Asked again later, it is told how long the write has waited. */
	ck_assert_uint_eq(g_recall_waited, 0);
	g_inode->i_inband_recall_ns -= 6ULL * 1000000000ULL;
	g_inode->i_inband_recall_first_ns -= 6ULL * 1000000000ULL;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EJUKEBOX);
	ck_assert_uint_eq(g_recalls, 2);
	ck_assert_uint_ge(g_recall_waited, 6ULL * 1000000000ULL);

	/*
	 * No write layout is out after all (it came back between the
	 * look and the recall): come back, and no wait is left behind.
	 */
	g_recall_answer = 0;
	g_inode->i_inband_recall_ns -= 6ULL * 1000000000ULL;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EJUKEBOX);
	ck_assert_uint_eq(g_recalls, 3);
	ck_assert(!mds_inband_recall_pending(g_inode));

	/*
	 * The holders could not be shut out: an I/O error, also between
	 * attempts, and the file is still not handed out for writing.
	 */
	g_recall_answer = -1;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EIO);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EIO);
	ck_assert_uint_eq(g_recalls, 4);
	ck_assert(mds_inband_recall_pending(g_inode));
	g_recall_answer = 1;
	g_recalls = 1;

	/* The layouts came back: the retry writes, and nothing is pending. */
	mds_inband_set_write_layout_fn(NULL);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)), 0);
	ck_assert(!mds_inband_recall_pending(g_inode));
	ck_assert_uint_eq(g_recalls, 1);
	mds_inband_set_recall_fn(NULL);
}
END_TEST

/*
 * A writer that was turned away and did not come back leaves its wait
 * behind: whoever holds a layout the next time is asked first, not
 * taken to have been asked all along.
 */
START_TEST(test_coded_recall_wait_starts_over_after_a_gap)
{
	uint8_t buf[100] = { 0 };
	const uint64_t sec = 1000000000ULL;

	set_coded_layout(0);
	g_recalls = 0;
	mds_inband_set_recall_fn(count_recall);
	mds_inband_set_write_layout_fn(write_layout_out);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EJUKEBOX);
	ck_assert_uint_eq(g_recall_waited, 0);

	/* An hour later, nobody having retried in between. */
	g_inode->i_inband_recall_ns -= 3600 * sec;
	g_inode->i_inband_recall_first_ns -= 3600 * sec;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EJUKEBOX);
	ck_assert_uint_eq(g_recalls, 2);
	ck_assert_uint_eq(g_recall_waited, 0);

	/* A writer that keeps coming back keeps counting. */
	for (int i = 1; i <= 3; i++) {
		g_inode->i_inband_recall_ns -= 6 * sec;
		g_inode->i_inband_recall_first_ns -= 6 * sec;
		ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf,
						  sizeof(buf)),
				 -EJUKEBOX);
		ck_assert_uint_ge(g_recall_waited, (uint64_t)i * 6 * sec);
	}
	ck_assert_uint_eq(g_recalls, 5);
	ck_assert(mds_inband_recall_pending(g_inode));

	g_recall_answer = 1;
	mds_inband_set_recall_fn(NULL);
}
END_TEST

/*
 * A size change made while a client holds a write layout does not make
 * the length known: the holder may write past it.
 */
START_TEST(test_coded_truncate_with_write_layout_leaves_size_unknown)
{
	enum { STRIPE = 4 * 4096 };
	static uint8_t in[2 * STRIPE], out[sizeof(in)];
	uint8_t patch[100];

	set_coded_layout(0);
	fill(in, sizeof(in), 101);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);

	mds_inband_set_recall_fn(NULL);
	mds_inband_set_write_layout_fn(write_layout_out);
	ck_assert_int_eq(mds_inband_truncate(g_inode, 2 * STRIPE), 0);
	mds_inband_set_write_layout_fn(NULL);
	ck_assert(!g_inode->i_inband_size_known);

	/* So a stripe past a stale i_size is still read back. */
	g_inode->i_size = STRIPE;
	fill(patch, sizeof(patch), 103);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, STRIPE + 10, patch,
					  sizeof(patch)),
			 0);
	memcpy(in + STRIPE + 10, patch, sizeof(patch));
	g_inode->i_size = sizeof(in);
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));

	/* With no layout out it does. */
	ck_assert_int_eq(mds_inband_truncate(g_inode, 2 * STRIPE), 0);
	ck_assert(g_inode->i_inband_size_known);
}
END_TEST

START_TEST(test_coded_truncate_inside_a_stripe_recalls_write_layouts)
{
	static uint8_t in[4 * 4096]; /* one stripe of 4+2 */

	set_coded_layout(0);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);

	g_recalls = 0;
	mds_inband_set_recall_fn(count_recall);
	mds_inband_set_write_layout_fn(write_layout_out);
	ck_assert_int_eq(mds_inband_truncate(g_inode, 100), -EJUKEBOX);
	ck_assert_uint_eq(g_recalls, 1);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[i]), 0);

	/* On a stripe boundary no stripe is read back: nothing to recall. */
	ck_assert_int_eq(mds_inband_truncate(g_inode, 0), 0);
	ck_assert_uint_eq(g_recalls, 1);
	mds_inband_set_recall_fn(NULL);
}
END_TEST

/* A mirrored file has no stripe to read back first. */
START_TEST(test_mirror_write_allowed_while_a_write_layout_is_out)
{
	uint8_t buf[100] = { 0 };

	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0, 0);
	g_recalls = 0;
	mds_inband_set_recall_fn(count_recall);
	mds_inband_set_write_layout_fn(write_layout_out);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)), 0);
	ck_assert_uint_eq(g_recalls, 0);
	mds_inband_set_recall_fn(NULL);
}
END_TEST

#define CODED_WIDTH (4 * 4096) /* file bytes in one stripe of 4+2 */

/* A shard file holds one shard per stripe, however long the file is. */
START_TEST(test_coded_truncate_cuts_after_the_last_stripe)
{
	set_coded_layout(0);

	ck_assert_int_eq(mds_inband_truncate(g_inode, 2 * CODED_WIDTH), 0);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(g_dm[i]->dm_truncate_size, 2 * 4096);

	/* Into a third stripe. */
	ck_assert_int_eq(mds_inband_truncate(g_inode, 2 * CODED_WIDTH + 1), 0);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(g_dm[i]->dm_truncate_size, 3 * 4096);

	ck_assert_int_eq(mds_inband_truncate(g_inode, 0), 0);
	for (int i = 0; i < 6; i++) {
		ck_assert_uint_eq(g_dm[i]->dm_truncate_size, 0);
		/* Growing or cutting on a boundary rewrites nothing. */
		ck_assert_uint_eq(dstore_mock_write_calls(g_dm[i]), 0);
	}
}
END_TEST

/*
 * Before a file grows its shard files are cut at the old end, so that
 * nothing a failed write left past it is taken in as data.
 */
START_TEST(test_coded_grow_cuts_back_to_the_old_end_first)
{
	static uint8_t in[CODED_WIDTH], out[3 * CODED_WIDTH];
	static uint8_t want[sizeof(out)];
	uint8_t patch[100] = { 1 };

	set_coded_layout(_i);
	coded_size_known();
	fill(in, sizeof(in), 79);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	memcpy(want, in, sizeof(in));

	/* Half of a second stripe. */
	for (int i = 3; i < 6; i++)
		g_dm[i]->dm_write_err = -ETIMEDOUT;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, CODED_WIDTH, patch,
					  sizeof(patch)),
			 -EIO);
	for (int i = 0; i < 6; i++) {
		g_dm[i]->dm_write_err = 0;
		g_dm[i]->dm_truncate_cuts = true;
	}

	ck_assert_int_eq(mds_inband_truncate(g_inode, sizeof(out)), 0);
	g_inode->i_size = sizeof(out);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[i]), 2);

	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, want, sizeof(out));

	/* With a write layout out the old end is not known: no cut. */
	mds_inband_set_write_layout_fn(write_layout_out);
	ck_assert_int_eq(mds_inband_truncate(g_inode, 5 * CODED_WIDTH), 0);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[i]), 3);
}
END_TEST

/*
 * A client had a write layout.  What it wrote past the size the
 * metadata server has is data: a write there reads the stripe back,
 * and a grow does not cut the shards at that size first.
 */
START_TEST(test_coded_size_not_trusted_after_a_write_layout)
{
	static uint8_t in[2 * CODED_WIDTH], out[sizeof(in)];
	uint8_t patch[100];

	set_coded_layout(_i);
	coded_size_known();
	fill(in, sizeof(in), 83);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);

	/* As if the second stripe had come from a layout holder. */
	g_inode->i_size = CODED_WIDTH;
	mds_inband_size_unknown(g_inode);
	for (int i = 0; i < 6; i++)
		g_dm[i]->dm_truncate_cuts = true;

	fill(patch, sizeof(patch), 89);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, CODED_WIDTH + 10, patch,
					  sizeof(patch)),
			 0);
	memcpy(in + CODED_WIDTH + 10, patch, sizeof(patch));

	ck_assert_int_eq(mds_inband_truncate(g_inode, 3 * CODED_WIDTH), 0);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[i]), 1);

	g_inode->i_size = sizeof(in);
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

/* Nor is "the new end is past the old one" a reason to skip the tail. */
START_TEST(test_coded_truncate_zeroes_the_tail_when_the_size_is_unknown)
{
	static uint8_t in[CODED_WIDTH], out[sizeof(in)];

	set_coded_layout(0);
	coded_size_known();
	fill(in, sizeof(in), 97);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);

	g_inode->i_size = 50;
	mds_inband_size_unknown(g_inode);
	ck_assert_int_eq(mds_inband_truncate(g_inode, 100), 0);

	g_inode->i_size = sizeof(in);
	memset(in + 100, 0, sizeof(in) - 100);
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

/* Shards of some encodings are longer than the data they carry. */
START_TEST(test_coded_truncate_uses_the_encodings_stride)
{
	struct ec_encoding *enc = ec_mojette_nonsys_create(4, 2);
	size_t stride = 4096;

	ck_assert_ptr_nonnull(enc);
	for (int i = 0; i < 6; i++) {
		size_t len = enc->ec_shard_size(enc, i, 4096);

		if (len > stride)
			stride = len;
	}
	ec_encoding_destroy(enc);
	ck_assert_uint_gt(stride, 4096);

	set_coded_layout(2);
	ck_assert_int_eq(mds_inband_truncate(g_inode, 3 * CODED_WIDTH), 0);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(g_dm[i]->dm_truncate_size, 3 * stride);
}
END_TEST

/* What a stripe held past the new end does not come back. */
START_TEST(test_coded_shrink_inside_a_stripe_then_grow_reads_zeros)
{
	static uint8_t in[2 * CODED_WIDTH], out[sizeof(in)];

	set_coded_layout(_i);
	fill(in, sizeof(in), 47);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);

	ck_assert_int_eq(mds_inband_truncate(g_inode, 20000), 0);
	g_inode->i_size = 20000;
	ck_assert_int_eq(mds_inband_truncate(g_inode, sizeof(in)), 0);
	g_inode->i_size = sizeof(in);

	memset(in + 20000, 0, sizeof(in) - 20000);
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

START_TEST(test_coded_shrink_inside_a_stripe_refused_with_write_layout)
{
	static uint8_t in[CODED_WIDTH];

	set_coded_layout(0);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);

	mds_inband_set_recall_fn(NULL);
	mds_inband_set_write_layout_fn(write_layout_out);
	ck_assert_int_eq(mds_inband_truncate(g_inode, 100), -EIO);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[i]), 0);

	/* On a stripe boundary nothing is read back. */
	ck_assert_int_eq(mds_inband_truncate(g_inode, 0), 0);
}
END_TEST

/* Nothing a data server answers makes the client retry. */
START_TEST(test_coded_truncate_eagain_from_ds_is_eio)
{
	static uint8_t in[CODED_WIDTH];

	set_coded_layout(0);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	for (int i = 0; i < 6; i++)
		g_dm[i]->dm_write_err = -EAGAIN;
	ck_assert_int_eq(mds_inband_truncate(g_inode, 100), -EIO);
}
END_TEST

/* A file whose encoding the export no longer names can still be emptied. */
START_TEST(test_coded_truncate_to_zero_needs_no_encoding)
{
	set_coded_layout(0);
	g_sb->sb_default_coding = (struct reffs_coding_spec){ 0 };

	ck_assert_int_eq(mds_inband_truncate(g_inode, 4096), -EIO);
	ck_assert_int_eq(mds_inband_truncate(g_inode, 0), 0);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[i]), 1);
}
END_TEST

START_TEST(test_coded_segment_short_of_files_is_eio)
{
	g_sb->sb_default_coding = (struct reffs_coding_spec){
		.cs_encoding_type = REFFS_ENCODING_RS_VANDERMONDE,
		.cs_k = 4,
		.cs_m = 2,
	};
	set_layout(5, LAYOUT4_FLEX_FILES, 4, 2, 0);
	g_inode->i_size = 100;
	assert_refused();
}
END_TEST

/* LAYOUTGET would lay a migrating file out from a view, not the segment. */
static bool always_migrating(uint64_t sb_id __attribute__((unused)),
			     uint64_t ino __attribute__((unused)))
{
	return true;
}

START_TEST(test_migrating_inode_is_refused)
{
	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0, 0);
	g_inode->i_size = 100;
	mds_inband_set_migrating_fn(always_migrating);
	assert_refused();
	mds_inband_set_migrating_fn(NULL);
}
END_TEST

START_TEST(test_second_segment_is_refused)
{
	struct layout_data_file *ldf = calloc(1, sizeof(*ldf));
	struct layout_segment seg = { .ls_nfiles = 1 };

	ck_assert_ptr_nonnull(ldf);
	ldf->ldf_dstore_id = g_ids[1];
	seg.ls_files = ldf;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	ck_assert_int_eq(layout_segments_add(g_inode->i_layout_segments, &seg),
			 0);
	g_inode->i_size = 100;
	assert_refused();
}
END_TEST

/* ------------------------------------------------------------------ */
/* Failures                                                            */
/* ------------------------------------------------------------------ */

/* RFC 8435 S8.2.2: one mirror failing fails the write. */
START_TEST(test_mirror_write_failure_is_eio)
{
	uint8_t in[16] = { 0 };

	struct server_state *ss = server_state_find();
	uint64_t before = atomic_load_explicit(&ss->ss_layout_errors.les_io,
					       memory_order_relaxed);

	set_layout(3, LAYOUT4_FLEX_FILES, 3, 0, 0);
	g_dm[1]->dm_write_err = -ETIMEDOUT;

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), -EIO);
	/* Counted server-wide, per dstore and per export. */
	ck_assert_uint_eq(atomic_load_explicit(&ss->ss_layout_errors.les_io,
					       memory_order_relaxed),
			  before + 1);
	server_state_put(ss);
	ck_assert_uint_eq(
		atomic_load_explicit(&g_dm[1]->dm_ds->ds_layout_errors.les_io,
				     memory_order_relaxed),
		1);
	ck_assert_uint_eq(atomic_load_explicit(&g_sb->sb_layout_errors.les_io,
					       memory_order_relaxed),
			  1);
	/* The mirror after the failed one is still written. */
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[2]), 1);
	assert_no_local_data();

	/* The mirror that missed it no longer matches the others. */
	struct layout_segment *seg = &g_inode->i_layout_segments->lss_segs[0];

	for (uint32_t i = 0; i < 3; i++)
		ck_assert_uint_eq(seg->ls_files[i].ldf_flags &
					  FFV2_DS_FLAGS_REPAIR,
				  i == 1 ? FFV2_DS_FLAGS_REPAIR : 0);
}
END_TEST

START_TEST(test_nospc_is_passed_up_for_writes_only)
{
	uint8_t buf[16] = { 0 };
	uint32_t nread = 0;
	bool eof = false;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_inode->i_size = sizeof(buf);
	g_dm[0]->dm_write_err = -ENOSPC;
	g_dm[0]->dm_read_err = -ENOSPC;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -ENOSPC);
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, buf, sizeof(buf), true,
					 &nread, &eof),
			 -EIO);
	/* A full data server is not an outage. */
	ck_assert(!atomic_load_explicit(&g_dm[0]->dm_ds->ds_inband_failing,
					memory_order_acquire));
}
END_TEST

/* Nothing a data server answers may become "retry later". */
START_TEST(test_eagain_from_ds_is_eio)
{
	uint8_t buf[16] = { 0 };

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_dm[0]->dm_write_err = -EAGAIN;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EIO);
}
END_TEST

/*
 * The outage flag (which gates the one LOG line per outage) is set by
 * a failure and cleared only by that dstore working again -- not by
 * another mirror covering for it.
 */
START_TEST(test_failing_flag_tracks_the_dstore)
{
	uint8_t out[16];
	uint32_t nread = 0;
	bool eof = false;

	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0, 0);
	g_inode->i_size = sizeof(out);
	g_dm[0]->dm_data_len = g_dm[1]->dm_data_len = sizeof(out);
	g_dm[0]->dm_read_err = -ETIMEDOUT;

	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, out, sizeof(out), true,
					 &nread, &eof),
			 0);
	ck_assert(atomic_load_explicit(&g_dm[0]->dm_ds->ds_inband_failing,
				       memory_order_acquire));
	ck_assert(!atomic_load_explicit(&g_dm[1]->dm_ds->ds_inband_failing,
					memory_order_acquire));

	/* It works again: the flag drops. */
	g_dm[0]->dm_read_err = 0;
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, out, sizeof(out), true,
					 &nread, &eof),
			 0);
	ck_assert(!atomic_load_explicit(&g_dm[0]->dm_ds->ds_inband_failing,
					memory_order_acquire));
}
END_TEST

/* A request that never went to the failing dstore says nothing of it. */
START_TEST(test_failing_flag_survives_io_elsewhere)
{
	uint8_t buf[16] = { 0 };
	uint32_t nread = 0;
	bool eof = false;

	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0, 0);
	g_inode->i_size = sizeof(buf);
	g_dm[0]->dm_data_len = g_dm[1]->dm_data_len = sizeof(buf);
	g_dm[1]->dm_write_err = -ETIMEDOUT;

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EIO);
	ck_assert(atomic_load_explicit(&g_dm[1]->dm_ds->ds_inband_failing,
				       memory_order_acquire));

	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, buf, sizeof(buf), true,
					 &nread, &eof),
			 0);
	ck_assert_uint_eq(dstore_mock_read_calls(g_dm[1]), 0);
	ck_assert(atomic_load_explicit(&g_dm[1]->dm_ds->ds_inband_failing,
				       memory_order_acquire));
}
END_TEST

START_TEST(test_read_fails_over_to_next_mirror)
{
	uint8_t out[32];
	uint32_t nread = 0;
	bool eof = false;

	set_layout(3, LAYOUT4_FLEX_FILES, 3, 0, 0);
	for (int i = 0; i < 3; i++) {
		memset(g_dm[i]->dm_data, 'a' + i, 32);
		g_dm[i]->dm_data_len = 32;
	}
	g_inode->i_size = 32;
	g_dm[0]->dm_read_err = -EIO;

	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, out, sizeof(out), true,
					 &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, 32);
	ck_assert_int_eq(out[0], 'b');
}
END_TEST

/* A dstore that is not in the table: reads use another mirror. */
START_TEST(test_missing_dstore)
{
	uint8_t buf[16] = { 0 };
	uint32_t nread = 0;
	bool eof = false;

	g_ids[0] = 9999; /* no such dstore */
	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0, 0);
	g_dm[1]->dm_data_len = 16;
	g_inode->i_size = 16;

	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, buf, sizeof(buf), true,
					 &nread, &eof),
			 0);
	ck_assert_uint_eq(dstore_mock_read_calls(g_dm[1]), 1);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, buf, sizeof(buf)),
			 -EIO);
	assert_no_local_data();
}
END_TEST

/*
 * A fence can rotate the uid/gid between the copy of the segment and
 * the RPC; the data server then refuses once.  The second copy has
 * the new ids.
 */
static void rotate_ids(void *arg)
{
	struct inode *inode = arg;
	struct layout_data_file *ldf =
		&inode->i_layout_segments->lss_segs[0].ls_files[0];

	ldf->ldf_uid += 1;
	ldf->ldf_gid += 1;
}

START_TEST(test_fence_race_retries_once)
{
	uint8_t in[16];

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	fill(in, sizeof(in), 7);
	g_dm[0]->dm_write_err = -EACCES;
	g_dm[0]->dm_err_once = true;
	g_dm[0]->dm_err_hook = rotate_ids;
	g_dm[0]->dm_err_arg = g_inode;

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[0]), 2);
	ck_assert_mem_eq(g_dm[0]->dm_data, in, sizeof(in));
	ck_assert_uint_eq(g_dm[0]->dm_io_uid, DSTORE_MOCK_UID(0) + 1);
	ck_assert_uint_eq(g_dm[0]->dm_io_gid, DSTORE_MOCK_GID(0) + 1);
	/* A fence race is not a data server fault. */
	ck_assert_uint_eq(atomic_load_explicit(
				  &g_dm[0]->dm_ds->ds_layout_errors.les_total,
				  memory_order_relaxed),
			  0);
	ck_assert(!atomic_load_explicit(&g_dm[0]->dm_ds->ds_inband_failing,
					memory_order_acquire));
}
END_TEST

START_TEST(test_persistent_eacces_is_eio)
{
	uint8_t in[16] = { 0 };

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_dm[0]->dm_write_err = -EACCES;

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), -EIO);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[0]), 2);
	/* The second refusal is real: counted once. */
	ck_assert_uint_eq(atomic_load_explicit(
				  &g_dm[0]->dm_ds->ds_layout_errors.les_access,
				  memory_order_relaxed),
			  1);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Truncate                                                            */
/* ------------------------------------------------------------------ */

START_TEST(test_truncate_reaches_every_data_file)
{
	set_layout(3, LAYOUT4_FLEX_FILES, 3, 0, 0);

	ck_assert_int_eq(mds_inband_truncate(g_inode, 100), 0);
	for (int i = 0; i < 3; i++) {
		ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[i]), 1);
		ck_assert_uint_eq(g_dm[i]->dm_truncate_size, 100);
	}
	ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[3]), 0);
	assert_no_local_data();
}
END_TEST

/*
 * The segment keeps each data file's size and times.  After the
 * metadata server's own truncate they must be the new ones, or a later
 * look takes the old size for the file's.
 */
START_TEST(test_truncate_refreshes_cached_attrs)
{
	struct layout_data_file *ldf;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	ldf = &g_inode->i_layout_segments->lss_segs[0].ls_files[0];
	ldf->ldf_size = 100;
	g_dm[0]->dm_truncate_wcc = true;

	ck_assert_int_eq(mds_inband_truncate(g_inode, 10), 0);
	ck_assert_int_eq(ldf->ldf_size, 10);
	ck_assert_int_eq(ldf->ldf_mtime.tv_sec, 7);
}
END_TEST

START_TEST(test_truncate_no_layout_is_enoent)
{
	ck_assert_int_eq(mds_inband_truncate(g_inode, 0), -ENOENT);
}
END_TEST

/* Every data file is asked even after one fails; the caller sees -EIO. */
START_TEST(test_truncate_failure_is_eio)
{
	set_layout(3, LAYOUT4_FLEX_FILES, 3, 0, 0);
	g_dm[1]->dm_truncate_err = -ETIMEDOUT;

	ck_assert_int_eq(mds_inband_truncate(g_inode, 0), -EIO);
	for (int i = 0; i < 3; i++)
		ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[i]), 1);
}
END_TEST

/*
 * SETATTR(size) truncates the data files of every layout type; the
 * other ways to change the size do the same, also for shapes InBand
 * READ and WRITE do not serve yet.
 */
START_TEST(test_truncate_does_not_depend_on_shape)
{
	set_layout(6, LAYOUT4_FLEX_FILES_V2, 4, 2, UNIT);

	ck_assert_int_eq(mds_inband_truncate(g_inode, 0), 0);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[i]), 1);
}
END_TEST

/* What READ and WRITE cannot place, truncate must not cut in part. */
START_TEST(test_truncate_migrating_inode_is_eio)
{
	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0, 0);
	mds_inband_set_migrating_fn(always_migrating);
	ck_assert_int_eq(mds_inband_truncate(g_inode, 0), -EIO);
	mds_inband_set_migrating_fn(NULL);
	ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[0]), 0);
}
END_TEST

START_TEST(test_truncate_second_segment_is_eio)
{
	struct layout_data_file *ldf = calloc(1, sizeof(*ldf));
	struct layout_segment seg = { .ls_nfiles = 1 };

	ck_assert_ptr_nonnull(ldf);
	ldf->ldf_dstore_id = g_ids[1];
	seg.ls_files = ldf;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	ck_assert_int_eq(layout_segments_add(g_inode->i_layout_segments, &seg),
			 0);
	ck_assert_int_eq(mds_inband_truncate(g_inode, 0), -EIO);
	ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[0]), 0);
}
END_TEST

START_TEST(test_truncate_missing_dstore_is_eio)
{
	g_ids[0] = 9999; /* no such dstore */
	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0, 0);

	ck_assert_int_eq(mds_inband_truncate(g_inode, 0), -EIO);
	ck_assert_uint_eq(dstore_mock_truncate_calls(g_dm[1]), 1);
}
END_TEST

/* ------------------------------------------------------------------ */
/* NFSv3 dstore, over the wire to an in-process data server            */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Size changes against writes                                         */
/* ------------------------------------------------------------------ */

START_TEST(test_write_grows_inode_size)
{
	uint8_t in[50] = { 0 };

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 100, in, sizeof(in)), 0);
	ck_assert_int_eq(g_inode->i_size, 150);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	ck_assert_int_eq(g_inode->i_size, 150);

	/* A write that failed moved nothing. */
	g_dm[0]->dm_write_err = -ETIMEDOUT;
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 1000, in, sizeof(in)),
			 -EIO);
	ck_assert_int_eq(g_inode->i_size, 150);
}
END_TEST

static _Atomic bool g_gate_stop;
static _Atomic int g_gate_err;

static void *gate_writer(void *arg __attribute__((unused)))
{
	uint8_t in[64] = { 0 };

	do {
		int ret = mds_inband_write(g_inode, 1, 0, in, sizeof(in));

		if (ret && ret != -EJUKEBOX)
			atomic_store(&g_gate_err, ret);
	} while (!atomic_load(&g_gate_stop));
	return NULL;
}

/*
 * Nothing waits for a size change to end: the one that is in progress
 * may need the thread that would wait.
 */
START_TEST(test_write_during_a_size_change_is_told_to_retry)
{
	uint8_t in[64] = { 0 };

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);

	ck_assert_int_eq(mds_inband_resize_begin(g_inode), 0);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)),
			 -EJUKEBOX);
	ck_assert_uint_eq(dstore_mock_write_calls(g_dm[0]), 0);
	ck_assert_int_eq(g_inode->i_size, 0);
	/* Nor does a second size change. */
	ck_assert_int_eq(mds_inband_resize_begin(g_inode), -EJUKEBOX);
	mds_inband_resize_end(g_inode);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	ck_assert_int_eq(g_inode->i_size, 64);
	ck_assert_int_eq(mds_inband_resize_begin(g_inode), 0);
	mds_inband_resize_end(g_inode);
}
END_TEST

/*
 * With a writer running flat out, no write reaches the data file or
 * moves i_size between the two steps of a size change.
 */
START_TEST(test_no_write_inside_a_size_change)
{
	int begin_failed = 0, trunc_failed = 0, wrote_inside = 0;
	int grew_inside = 0;
	pthread_t t;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_dm[0]->dm_write_yield = true;
	atomic_store(&g_gate_stop, false);
	atomic_store(&g_gate_err, 0);
	ck_assert_int_eq(pthread_create(&t, NULL, gate_writer, NULL), 0);

	/* Nothing is asserted while the writer runs: a failed assertion
	 * would tear the fixture down under it. */
	for (int i = 0; i < 200; i++) {
		uint32_t before;

		if (mds_inband_resize_begin(g_inode))
			begin_failed++;
		before = dstore_mock_write_calls(g_dm[0]);
		if (mds_inband_truncate(g_inode, 0))
			trunc_failed++;
		sched_yield();
		pthread_mutex_lock(&g_inode->i_attr_mutex);
		g_inode->i_size = 0;
		pthread_mutex_unlock(&g_inode->i_attr_mutex);
		sched_yield();
		if (dstore_mock_write_calls(g_dm[0]) != before)
			wrote_inside++;
		if (g_inode->i_size != 0)
			grew_inside++;
		mds_inband_resize_end(g_inode);
	}

	atomic_store(&g_gate_stop, true);
	pthread_join(t, NULL);
	ck_assert_int_eq(atomic_load(&g_gate_err), 0);
	ck_assert_int_eq(begin_failed, 0);
	ck_assert_int_eq(trunc_failed, 0);
	ck_assert_int_eq(wrote_inside, 0);
	ck_assert_int_eq(grew_inside, 0);
	ck_assert_uint_gt(dstore_mock_write_calls(g_dm[0]), 0);
}
END_TEST

static struct fake_ds3 *g_fd;
static struct dstore *g_v3;

static void v3_setup(void)
{
	setup();
	g_fd = fake_ds3_start();
	ck_assert_ptr_nonnull(g_fd);

	/* mount=false: no MOUNT RPC; mark it up by hand, as the mock does. */
	g_v3 = dstore_alloc(V3_DS_ID, "127.0.0.1", g_fd->fd_port, 0, "/",
			    REFFS_DS_PROTO_NFSV3, false, false);
	ck_assert_ptr_nonnull(g_v3);
	ck_assert_ptr_eq(g_v3->ds_ops, &dstore_ops_nfsv3);
	__atomic_or_fetch(&g_v3->ds_state, DSTORE_IS_MOUNTED, __ATOMIC_RELEASE);

	g_ids[0] = V3_DS_ID;
}

static void v3_teardown(void)
{
	dstore_unhash(g_v3);
	dstore_put(g_v3); /* alloc ref */
	dstore_put(g_v3); /* creation ref */
	g_v3 = NULL;
	fake_ds3_stop(g_fd);
	g_fd = NULL;
	teardown();
}

START_TEST(test_v3_write_and_read_on_the_wire)
{
	uint8_t in[2000], out[2000];
	uint32_t nread = 0;
	bool eof = false;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	fill(in, sizeof(in), 9);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 4096, in, sizeof(in)), 0);
	ck_assert_mem_eq(g_fd->fd_data + 4096, in, sizeof(in));
	ck_assert_uint_eq(g_fd->fd_last_uid, DSTORE_MOCK_UID(0));
	ck_assert_uint_eq(g_fd->fd_last_gid, DSTORE_MOCK_GID(0));
	ck_assert_uint_eq(g_fd->fd_last_stable, 2); /* FILE_SYNC */
	assert_no_local_data();

	g_inode->i_size = 4096 + sizeof(in);
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 4096, out, sizeof(out),
					 true, &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, sizeof(out));
	ck_assert(eof);
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

/*
 * The segment keeps each data file's size and times.  The metadata
 * server's own WRITE moves them on the data server, so it must move
 * the copy too.
 */
START_TEST(test_v3_write_refreshes_cached_attrs)
{
	struct layout_data_file *ldf;
	uint8_t in[100] = { 0 };

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	ldf = &g_inode->i_layout_segments->lss_segs[0].ls_files[0];

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 50, in, sizeof(in)), 0);
	ck_assert_int_eq(ldf->ldf_size, 150);
	ck_assert_int_eq(ldf->ldf_mtime.tv_sec, 1);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	ck_assert_int_eq(ldf->ldf_size, 150);
	ck_assert_int_eq(ldf->ldf_ctime.tv_sec, 2);
}
END_TEST

/* A write layout is out: the data server, not i_size, ends the file. */
START_TEST(test_v3_read_past_inode_size_when_size_not_exact)
{
	uint8_t out[64];
	uint32_t nread = 0;
	bool eof = false;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	memset(g_fd->fd_data, 'z', 100);
	g_fd->fd_size = 100;
	g_inode->i_size = 10; /* behind the data server */

	ck_assert_int_eq(mds_inband_read(g_inode, 1, 50, out, sizeof(out),
					 false, &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, 50);
	ck_assert(eof);
}
END_TEST

START_TEST(test_v3_mirror_with_mock)
{
	uint8_t in[100];

	/* File 0 on the wire, file 1 on a mock: both get the write. */
	set_layout(2, LAYOUT4_FLEX_FILES, 2, 0, 0);
	fill(in, sizeof(in), 1);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	ck_assert_mem_eq(g_fd->fd_data, in, sizeof(in));
	ck_assert_mem_eq(g_dm[1]->dm_data, in, sizeof(in));
}
END_TEST

/* A data server that is marked down fails at once, with no RPC. */
START_TEST(test_v3_dstore_down_fails_fast)
{
	uint8_t in[16] = { 0 };

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	__atomic_and_fetch(&g_v3->ds_state, ~DSTORE_IS_MOUNTED,
			   __ATOMIC_RELEASE);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), -EIO);
	ck_assert_uint_eq(g_fd->fd_writes, 0);
	assert_no_local_data();
}
END_TEST

START_TEST(test_v3_ds_error_is_eio)
{
	uint8_t in[16] = { 0 };

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	g_fd->fd_status = 70; /* NFS3ERR_STALE */

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), -EIO);
	assert_no_local_data();
}
END_TEST

/* ------------------------------------------------------------------ */
/* Data connection pool                                                */
/* ------------------------------------------------------------------ */

START_TEST(test_pool_reuses_connection)
{
	struct ds_conn *a, *b;

	ck_assert_int_eq(dstore_io_checkout(g_v3, 1, 1, false, &a), 0);
	ck_assert(!dstore_io_reused(a));
	dstore_io_checkin(g_v3, a, true);
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 1);

	ck_assert_int_eq(dstore_io_checkout(g_v3, 1, 1, false, &b), 0);
	ck_assert_ptr_eq(a, b);
	ck_assert(dstore_io_reused(b));
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 0);
	dstore_io_checkin(g_v3, b, true);
}
END_TEST

START_TEST(test_pool_fresh_skips_idle)
{
	struct ds_conn *a, *b;

	ck_assert_int_eq(dstore_io_checkout(g_v3, 1, 1, false, &a), 0);
	dstore_io_checkin(g_v3, a, true);
	ck_assert_int_eq(dstore_io_checkout(g_v3, 1, 1, true, &b), 0);
	ck_assert(!dstore_io_reused(b));
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 1);
	dstore_io_checkin(g_v3, b, true);
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 2);
}
END_TEST

START_TEST(test_pool_failed_checkin_closes)
{
	struct ds_conn *a;

	ck_assert_int_eq(dstore_io_checkout(g_v3, 1, 1, false, &a), 0);
	dstore_io_checkin(g_v3, a, false);
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 0);
}
END_TEST

START_TEST(test_pool_keeps_at_most_max_idle)
{
	struct ds_conn *c[DSTORE_IO_POOL_MAX + 2];

	for (unsigned int i = 0; i < DSTORE_IO_POOL_MAX + 2; i++)
		ck_assert_int_eq(dstore_io_checkout(g_v3, 1, 1, false, &c[i]),
				 0);
	for (unsigned int i = 0; i < DSTORE_IO_POOL_MAX + 2; i++)
		dstore_io_checkin(g_v3, c[i], true);
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), DSTORE_IO_POOL_MAX);
}
END_TEST

/* After a drain, what was idle is gone and what was out does not return. */
START_TEST(test_pool_drain)
{
	struct ds_conn *a, *b;

	ck_assert_int_eq(dstore_io_checkout(g_v3, 1, 1, false, &a), 0);
	ck_assert_int_eq(dstore_io_checkout(g_v3, 1, 1, false, &b), 0);
	dstore_io_checkin(g_v3, b, true);
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 1);

	dstore_io_pool_drain(g_v3);
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 0);
	dstore_io_checkin(g_v3, a, true);
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 0);
}
END_TEST

START_TEST(test_pool_dstore_down_is_enotconn)
{
	struct ds_conn *a = NULL;

	__atomic_and_fetch(&g_v3->ds_state, ~DSTORE_IS_MOUNTED,
			   __ATOMIC_RELEASE);
	ck_assert_int_eq(dstore_io_checkout(g_v3, 1, 1, false, &a), -ENOTCONN);
	ck_assert_ptr_null(a);
}
END_TEST

/* One connection, two fenced uids: each call goes out as its own. */
START_TEST(test_pool_cred_follows_checkout)
{
	uint8_t fh[8] = { 1 };
	uint8_t buf[16];
	uint32_t nread;
	bool eof;
	struct ds_conn *a, *b;

	ck_assert_int_eq(dstore_io_checkout(g_v3, 5001, 6001, false, &a), 0);
	ck_assert_int_eq(ds_read_eof(a, fh, sizeof(fh), 0, buf, sizeof(buf),
				     &nread, &eof),
			 0);
	ck_assert_uint_eq(g_fd->fd_last_uid, 5001);
	dstore_io_checkin(g_v3, a, true);

	ck_assert_int_eq(dstore_io_checkout(g_v3, 5002, 6002, false, &b), 0);
	ck_assert_ptr_eq(a, b);
	ck_assert_int_eq(ds_read_eof(b, fh, sizeof(fh), 0, buf, sizeof(buf),
				     &nread, &eof),
			 0);
	ck_assert_uint_eq(g_fd->fd_last_uid, 5002);
	ck_assert_uint_eq(g_fd->fd_last_gid, 6002);
	ck_assert_uint_eq(g_fd->fd_conns, 1);
	dstore_io_checkin(g_v3, b, true);
}
END_TEST

START_TEST(test_v3_requests_share_one_connection)
{
	uint8_t in[512], out[512];
	uint32_t nread = 0;
	bool eof = false;

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	fill(in, sizeof(in), 3);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 512, in, sizeof(in)), 0);
	g_inode->i_size = 1024;
	ck_assert_int_eq(mds_inband_read(g_inode, 1, 0, out, sizeof(out), true,
					 &nread, &eof),
			 0);
	ck_assert_uint_eq(g_fd->fd_conns, 1);
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 1);
}
END_TEST

/* Six mirrors on one dstore are written one after the other. */
START_TEST(test_v3_mirrors_on_one_dstore_share_a_connection)
{
	uint8_t in[512];

	for (int i = 0; i < 6; i++)
		g_ids[i] = V3_DS_ID;
	set_layout(6, LAYOUT4_FLEX_FILES, 6, 0, 0);
	fill(in, sizeof(in), 4);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	ck_assert_uint_eq(g_fd->fd_writes, 6);
	ck_assert_uint_eq(g_fd->fd_conns, 1);
}
END_TEST

/*
 * The data server restarted between two requests: the idle connection
 * is dead, and the request that finds out must not fail for it.
 */
START_TEST(test_v3_dead_idle_connection_is_replaced)
{
	uint8_t in[512];

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	fill(in, sizeof(in), 5);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	fake_ds3_drop_conn(g_fd);

	fill(in, sizeof(in), 6);
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	ck_assert_mem_eq(g_fd->fd_data, in, sizeof(in));
	ck_assert_uint_eq(g_fd->fd_conns, 2);
}
END_TEST

/* An error the data server answered with: one WRITE, connection kept. */
START_TEST(test_v3_nfs_error_keeps_connection)
{
	uint8_t in[512];

	set_layout(1, LAYOUT4_FLEX_FILES, 1, 0, 0);
	fill(in, sizeof(in), 7);

	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), 0);
	g_fd->fd_status = 5; /* NFS3ERR_IO */
	ck_assert_int_eq(mds_inband_write(g_inode, 1, 0, in, sizeof(in)), -EIO);
	ck_assert_uint_eq(g_fd->fd_writes, 2);
	ck_assert_uint_eq(g_fd->fd_conns, 1);
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 1);
}
END_TEST

/* The keep-alive found the data server gone: nothing stays idle. */
START_TEST(test_pool_drained_when_keepalive_fails)
{
	struct ds_conn *a;

	ck_assert_int_eq(dstore_io_checkout(g_v3, 1, 1, false, &a), 0);
	dstore_io_checkin(g_v3, a, true);
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 1);

	/* No control connection in this fixture: the NULL cannot be sent. */
	ck_assert_int_ne(ds_nfsv3_renewal_test(g_v3), 0);
	ck_assert_uint_eq(dstore_io_pool_idle(g_v3), 0);
}
END_TEST

/*
 * Built once per part (INBAND_PART, from Makefile.am) to keep each
 * binary inside the unit test time budget; 0 runs every part.
 */
#ifndef INBAND_PART
#define INBAND_PART 0
#endif

/* 1: layout shapes, refusals and data server failures */
static void add_part1(Suite *s)
{
	TCase *tc;

	tc = tcase_create("grid");
	tcase_add_test(tc, test_v1_grid);
	suite_add_tcase(s, tc);

	tc = tcase_create("shapes");
	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_no_layout_is_enoent);
	tcase_add_test(tc, test_single_file_roundtrip);
	tcase_add_test(tc, test_six_mirrors_write_all_read_one);
	tcase_add_test(tc, test_fenced_creds_per_file);
	tcase_add_test(tc, test_striped_grid);
	tcase_add_test(tc, test_striped_read_uses_inode_size);
	tcase_add_test(tc, test_files_layout_is_sparse_stripe);
	tcase_add_test(tc, test_remainder_files_untouched);
	suite_add_tcase(s, tc);

	tc = tcase_create("refusals");
	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_ffv2_is_refused);
	tcase_add_test(tc, test_v1_with_parity_and_no_coding_is_refused);
	tcase_add_test(tc, test_second_segment_is_refused);
	tcase_add_test(tc, test_migrating_inode_is_refused);
	suite_add_tcase(s, tc);

	tc = tcase_create("failures");
	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_mirror_write_failure_is_eio);
	tcase_add_test(tc, test_nospc_is_passed_up_for_writes_only);
	tcase_add_test(tc, test_eagain_from_ds_is_eio);
	tcase_add_test(tc, test_failing_flag_tracks_the_dstore);
	tcase_add_test(tc, test_failing_flag_survives_io_elsewhere);
	tcase_add_test(tc, test_read_fails_over_to_next_mirror);
	tcase_add_test(tc, test_missing_dstore);
	tcase_add_test(tc, test_fence_race_retries_once);
	tcase_add_test(tc, test_persistent_eacces_is_eio);
	suite_add_tcase(s, tc);
}

/* 2: coded I/O */
static void add_part2(Suite *s)
{
	TCase *tc;

	tc = tcase_create("coded");
	tcase_add_checked_fixture(tc, setup, coded_teardown);
	tcase_add_loop_test(tc, test_coded_roundtrip, 0, 3);
	tcase_add_test(tc, test_coded_fenced_creds_per_shard);
	tcase_add_loop_test(tc, test_coded_read_rebuilds_a_lost_shard, 0, 3);
	tcase_add_test(tc, test_coded_read_too_many_lost_is_eio);
	tcase_add_test(tc, test_coded_write_shard_failure_is_eio);
	tcase_add_test(tc, test_coded_write_shard_failure_marks_repair);
	tcase_add_test(tc, test_coded_write_unretried_refusal_marks_repair);
	tcase_add_test(tc, test_coded_read_copied_before_a_mark_comes_back);
	tcase_add_test(tc, test_coded_read_stands_aside_for_a_waiting_writer);
	tcase_add_test(tc, test_coded_read_waits_for_a_repair_mark);
	tcase_add_test(tc, test_busy_data_lock_is_jukebox);
	tcase_add_loop_test(
		tc, test_coded_write_retry_after_a_failed_new_stripe, 0, 3);
	tcase_add_test(tc,
		       test_coded_write_refused_while_a_write_layout_is_out);
	tcase_add_test(tc, test_coded_write_recalls_write_layouts);
	tcase_add_test(tc, test_coded_recall_wait_starts_over_after_a_gap);
	tcase_add_test(tc,
		       test_mirror_write_allowed_while_a_write_layout_is_out);
	tcase_add_test(tc, test_coded_segment_short_of_files_is_eio);
	suite_add_tcase(s, tc);
}

/* 3: coded size changes */
static void add_part3(Suite *s)
{
	TCase *tc;

	tc = tcase_create("coded_size");
	tcase_add_checked_fixture(tc, setup, coded_teardown);
	tcase_add_test(
		tc, test_coded_truncate_with_write_layout_leaves_size_unknown);
	tcase_add_test(tc, test_coded_truncate_cuts_after_the_last_stripe);
	tcase_add_test(tc, test_coded_truncate_to_zero_needs_no_encoding);
	tcase_add_test(tc, test_coded_truncate_eagain_from_ds_is_eio);
	tcase_add_test(tc, test_coded_truncate_uses_the_encodings_stride);
	tcase_add_loop_test(tc, test_coded_grow_cuts_back_to_the_old_end_first,
			    0, 3);
	tcase_add_loop_test(
		tc, test_coded_size_not_trusted_after_a_write_layout, 0, 3);
	tcase_add_test(
		tc,
		test_coded_truncate_zeroes_the_tail_when_the_size_is_unknown);
	tcase_add_loop_test(
		tc, test_coded_shrink_inside_a_stripe_then_grow_reads_zeros, 0,
		3);
	tcase_add_test(
		tc,
		test_coded_shrink_inside_a_stripe_refused_with_write_layout);
	tcase_add_test(
		tc, test_coded_truncate_inside_a_stripe_recalls_write_layouts);
	suite_add_tcase(s, tc);
}

/* 4: size changes and the connection pool */
static void add_part4(Suite *s)
{
	TCase *tc;

	tc = tcase_create("truncate");
	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_truncate_reaches_every_data_file);
	tcase_add_test(tc, test_truncate_refreshes_cached_attrs);
	tcase_add_test(tc, test_truncate_no_layout_is_enoent);
	tcase_add_test(tc, test_truncate_failure_is_eio);
	tcase_add_test(tc, test_truncate_does_not_depend_on_shape);
	tcase_add_test(tc, test_truncate_migrating_inode_is_eio);
	tcase_add_test(tc, test_truncate_second_segment_is_eio);
	tcase_add_test(tc, test_truncate_missing_dstore_is_eio);
	tcase_add_test(tc, test_write_grows_inode_size);
	tcase_add_test(tc, test_write_during_a_size_change_is_told_to_retry);
	tcase_add_test(tc, test_no_write_inside_a_size_change);
	suite_add_tcase(s, tc);

	tc = tcase_create("pool");
	tcase_add_checked_fixture(tc, v3_setup, v3_teardown);
	tcase_add_test(tc, test_pool_reuses_connection);
	tcase_add_test(tc, test_pool_fresh_skips_idle);
	tcase_add_test(tc, test_pool_failed_checkin_closes);
	tcase_add_test(tc, test_pool_keeps_at_most_max_idle);
	tcase_add_test(tc, test_pool_drain);
	tcase_add_test(tc, test_pool_dstore_down_is_enotconn);
	tcase_add_test(tc, test_pool_cred_follows_checkout);
	tcase_add_test(tc, test_pool_drained_when_keepalive_fails);
	suite_add_tcase(s, tc);
}

/* 5: NFSv3 data servers on the wire */
static void add_part5(Suite *s)
{
	TCase *tc;

	tc = tcase_create("nfsv3");
	tcase_add_checked_fixture(tc, v3_setup, v3_teardown);
	tcase_add_test(tc, test_v3_write_and_read_on_the_wire);
	tcase_add_test(tc, test_v3_write_refreshes_cached_attrs);
	tcase_add_test(tc, test_v3_read_past_inode_size_when_size_not_exact);
	tcase_add_test(tc, test_v3_mirror_with_mock);
	tcase_add_test(tc, test_v3_dstore_down_fails_fast);
	tcase_add_test(tc, test_v3_ds_error_is_eio);
	tcase_add_test(tc, test_v3_requests_share_one_connection);
	tcase_add_test(tc, test_v3_mirrors_on_one_dstore_share_a_connection);
	tcase_add_test(tc, test_v3_dead_idle_connection_is_replaced);
	tcase_add_test(tc, test_v3_nfs_error_keeps_connection);
	suite_add_tcase(s, tc);
}

static Suite *inband_layout_suite(void)
{
	static void (*const add[])(Suite *) = { add_part1, add_part2, add_part3,
						add_part4, add_part5 };
	Suite *s = suite_create("inband_layout");

	for (int i = 0; i < (int)(sizeof(add) / sizeof(add[0])); i++)
		if (INBAND_PART == 0 || INBAND_PART == i + 1)
			add[i](s);
	return s;
}

int main(void)
{
	return nfs4_test_run(inband_layout_suite());
}
