/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * read / write on the local dstore vtable (combined MDS + DS).
 *
 * Intent: in combined mode a data file is an inode in this server's
 * own DS namespace.  InBand I/O for a layout-backed file has to land
 * in that inode, under the layout's fenced uid, exactly as it would
 * over NFSv3 to a separate data server.
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <check.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

#include "reffs/dstore_ops.h"
#include "reffs/filehandle.h"
#include "reffs/fs.h"
#include "reffs/super_block.h"

#include "fs_test_harness.h"

/* Inside the default fence range (1024-2048); not root, not nobody. */
#define TEST_UID 1030
#define TEST_GID 1031

static uint8_t g_fh[sizeof(struct network_file_handle)];
static uint32_t g_fh_len;

static uint32_t build_fh(uint8_t *out, uint64_t sb_id, uint64_t ino)
{
	struct network_file_handle nfh;

	memset(&nfh, 0, sizeof(nfh));
	nfh.nfh_vers = FILEHANDLE_VERSION_CURR;
	nfh.nfh_sb = sb_id;
	nfh.nfh_ino = ino;
	memcpy(out, &nfh, sizeof(nfh));
	return (uint32_t)sizeof(nfh);
}

static void setup(void)
{
	struct stat st;

	fs_test_setup();
	/*
	 * The root sb stands in for the DS sb: the vtable finds the
	 * inode from the sb id in the FH, whichever sb that is.
	 */
	ck_assert_int_eq(reffs_fs_create("/datafile", 0640), 0);
	ck_assert_int_eq(reffs_fs_chown("/datafile", TEST_UID, TEST_GID), 0);
	ck_assert_int_eq(reffs_fs_getattr("/datafile", &st), 0);
	g_fh_len = build_fh(g_fh, SUPER_BLOCK_ROOT_ID, (uint64_t)st.st_ino);
}

static void teardown(void)
{
	ck_assert_int_eq(reffs_fs_unlink("/datafile"), 0);
	fs_test_teardown();
}

START_TEST(test_local_write_then_read)
{
	const char in[] = "inband data";
	char out[sizeof(in)] = { 0 };
	struct stat st;

	ck_assert_int_eq(dstore_ops_local.write(NULL, g_fh, g_fh_len, in,
						sizeof(in), 100, TEST_UID,
						TEST_GID),
			 (ssize_t)sizeof(in));
	ck_assert_int_eq(dstore_ops_local.read(NULL, g_fh, g_fh_len, out,
					       sizeof(out), 100, TEST_UID,
					       TEST_GID),
			 (ssize_t)sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));

	/* The data file's own size follows the write. */
	ck_assert_int_eq(reffs_fs_getattr("/datafile", &st), 0);
	ck_assert_int_eq(st.st_size, 100 + sizeof(in));
}
END_TEST

START_TEST(test_local_read_past_eof)
{
	char out[16];

	ck_assert_int_eq(dstore_ops_local.read(NULL, g_fh, g_fh_len, out,
					       sizeof(out), 0, TEST_UID,
					       TEST_GID),
			 0);
	ck_assert_int_eq(dstore_ops_local.write(NULL, g_fh, g_fh_len, "abc", 3,
						0, TEST_UID, TEST_GID),
			 3);
	ck_assert_int_eq(dstore_ops_local.read(NULL, g_fh, g_fh_len, out,
					       sizeof(out), 3, TEST_UID,
					       TEST_GID),
			 0);
	ck_assert_int_eq(dstore_ops_local.read(NULL, g_fh, g_fh_len, out,
					       sizeof(out), 1, TEST_UID,
					       TEST_GID),
			 2);
}
END_TEST

START_TEST(test_local_stale_fh)
{
	uint8_t fh[sizeof(struct network_file_handle)];
	uint32_t len = build_fh(fh, SUPER_BLOCK_ROOT_ID, 0xdeadbeef);
	char buf[4] = { 0 };

	ck_assert_int_eq(dstore_ops_local.write(NULL, fh, len, buf, sizeof(buf),
						0, TEST_UID, TEST_GID),
			 -ESTALE);
	ck_assert_int_eq(dstore_ops_local.read(NULL, fh, len, buf, sizeof(buf),
					       0, TEST_UID, TEST_GID),
			 -ESTALE);
	/* A handle of the wrong length is not one of ours. */
	ck_assert_int_eq(dstore_ops_local.read(NULL, g_fh, g_fh_len - 1, buf,
					       sizeof(buf), 0, TEST_UID,
					       TEST_GID),
			 -ESTALE);
}
END_TEST

/*
 * After a fence the file has a new owner; I/O still carrying the old
 * fenced uid must be refused, as an NFSv3 data server would refuse it.
 */
START_TEST(test_local_wrong_uid_is_eacces)
{
	char buf[4] = { 0 };
	struct stat st;

	ck_assert_int_eq(dstore_ops_local.write(NULL, g_fh, g_fh_len, buf,
						sizeof(buf), 0, TEST_UID + 1,
						TEST_GID),
			 -EACCES);
	ck_assert_int_eq(dstore_ops_local.read(NULL, g_fh, g_fh_len, buf,
					       sizeof(buf), 0, TEST_UID + 1,
					       TEST_GID),
			 -EACCES);
	ck_assert_int_eq(reffs_fs_getattr("/datafile", &st), 0);
	ck_assert_int_eq(st.st_size, 0);
}
END_TEST

static Suite *dstore_local_io_suite(void)
{
	Suite *s = suite_create("dstore_local_io");
	TCase *tc = tcase_create("io");

	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_local_write_then_read);
	tcase_add_test(tc, test_local_read_past_eof);
	tcase_add_test(tc, test_local_stale_fh);
	tcase_add_test(tc, test_local_wrong_uid_is_eacces);
	suite_add_tcase(s, tc);
	return s;
}

int main(void)
{
	return fs_test_run(dstore_local_io_suite());
}
