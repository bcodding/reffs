/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * NFSv3 DS I/O against an in-process fake data server (fake_ds3).
 *
 * Intent: a caller that proxies I/O for someone else needs what the
 * DS actually answered -- how many bytes it took, how durably, with
 * which verifier, and whether a read hit end of file -- and needs the
 * layout's fenced uid/gid to be what goes on the wire.
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <check.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "nfsv3_xdr.h"
#include "ec_client.h"
#include "fake_ds3.h"

/* Arbitrary: fake_ds3 ignores the file handle. */
static const uint8_t FH[] = { 0xde, 0xad, 0xbe, 0xef };

/* Arbitrary fenced ids, distinct from each other and from root. */
#define TEST_UID 1500
#define TEST_GID 1501

static struct fake_ds3 *g_ds;
static struct ds_conn g_dc;

static void setup(void)
{
	struct ec_device dev;

	g_ds = fake_ds3_start();
	ck_assert_ptr_nonnull(g_ds);

	memset(&dev, 0, sizeof(dev));
	snprintf(dev.ed_host, sizeof(dev.ed_host), "127.0.0.1");
	dev.ed_port = g_ds->fd_port;

	ck_assert_int_eq(ds_connect(&g_dc, &dev, TEST_UID, TEST_GID, NULL), 0);
}

static void teardown(void)
{
	ds_disconnect(&g_dc);
	fake_ds3_stop(g_ds);
	g_ds = NULL;
}

START_TEST(test_ds_write_reports_count_committed_verf)
{
	const uint8_t verf[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	struct ds_write_result reply;
	uint8_t buf[512];

	memset(buf, 'a', sizeof(buf));
	memcpy(g_ds->fd_write_verf, verf, sizeof(verf));

	ck_assert_int_eq(ds_write_reply(&g_dc, FH, sizeof(FH), 100, buf,
					sizeof(buf), &reply),
			 0);
	ck_assert_uint_eq(reply.dwr_count, sizeof(buf));
	ck_assert_uint_eq(reply.dwr_committed, FILE_SYNC);
	ck_assert_mem_eq(reply.dwr_verf, verf, sizeof(verf));
	ck_assert_uint_eq(g_ds->fd_last_stable, FILE_SYNC);
	ck_assert_mem_eq(g_ds->fd_data + 100, buf, sizeof(buf));
}
END_TEST

START_TEST(test_ds_write_short_count_returned)
{
	struct ds_write_result reply;
	uint8_t buf[512];

	memset(buf, 'b', sizeof(buf));
	g_ds->fd_write_max = 200;

	ck_assert_int_eq(ds_write_reply(&g_dc, FH, sizeof(FH), 0, buf,
					sizeof(buf), &reply),
			 0);
	ck_assert_uint_eq(reply.dwr_count, 200);
}
END_TEST

/*
 * A DS that held the data less durably than asked must be committed
 * before the caller may call the write stable.
 */
START_TEST(test_ds_write_unstable_reply_commits_and_checks_verf)
{
	const uint8_t verf[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
	uint8_t buf[64] = { 0 };
	uint32_t nw = 0;

	g_ds->fd_committed = UNSTABLE;
	memcpy(g_ds->fd_write_verf, verf, sizeof(verf));
	memcpy(g_ds->fd_commit_verf, verf, sizeof(verf));

	ck_assert_int_eq(ds_write_stable(&g_dc, FH, sizeof(FH), 300, buf,
					 sizeof(buf), &nw),
			 0);
	ck_assert_uint_eq(nw, sizeof(buf));
	ck_assert_uint_eq(g_ds->fd_commits, 1);
	ck_assert_uint_eq(g_ds->fd_last_commit_offset, 300);
	ck_assert_uint_eq(g_ds->fd_last_commit_count, sizeof(buf));
}
END_TEST

START_TEST(test_ds_write_file_sync_reply_skips_commit)
{
	uint8_t buf[64] = { 0 };
	uint32_t nw = 0;

	ck_assert_int_eq(ds_write_stable(&g_dc, FH, sizeof(FH), 0, buf,
					 sizeof(buf), &nw),
			 0);
	ck_assert_uint_eq(nw, sizeof(buf));
	ck_assert_uint_eq(g_ds->fd_commits, 0);
}
END_TEST

START_TEST(test_ds_write_commit_failure_is_error)
{
	uint8_t buf[64] = { 0 };
	uint32_t nw = 0;

	g_ds->fd_committed = UNSTABLE;
	g_ds->fd_commit_status = NFS3ERR_IO;

	ck_assert_int_eq(ds_write_stable(&g_dc, FH, sizeof(FH), 0, buf,
					 sizeof(buf), &nw),
			 -EIO);
}
END_TEST

/* A DS that accepts nothing must not look like progress. */
START_TEST(test_ds_write_stable_zero_count_is_eio)
{
	uint8_t buf[64] = { 0 };
	uint32_t nw = 0;

	/* Offset at the end of the fake's store: it takes 0 bytes. */
	ck_assert_int_eq(ds_write_stable(&g_dc, FH, sizeof(FH), FAKE_DS3_SIZE,
					 buf, sizeof(buf), &nw),
			 -EIO);
}
END_TEST

/* The DS restarted between WRITE and COMMIT: the data may be gone. */
START_TEST(test_ds_write_verf_change_is_eio)
{
	uint8_t buf[64] = { 0 };
	uint32_t nw = 0;

	g_ds->fd_committed = UNSTABLE;
	g_ds->fd_commit_verf[0] = 0xff;

	ck_assert_int_eq(ds_write_stable(&g_dc, FH, sizeof(FH), 0, buf,
					 sizeof(buf), &nw),
			 -EIO);
}
END_TEST

START_TEST(test_ds_write_nospc_maps_to_enospc)
{
	struct ds_write_result reply;
	uint8_t buf[8] = { 0 };

	g_ds->fd_status = NFS3ERR_NOSPC;
	ck_assert_int_eq(ds_write_reply(&g_dc, FH, sizeof(FH), 0, buf,
					sizeof(buf), &reply),
			 -ENOSPC);
}
END_TEST

START_TEST(test_ds_write_acces_maps_to_eacces)
{
	struct ds_write_result reply;
	uint8_t buf[8] = { 0 };

	g_ds->fd_status = NFS3ERR_ACCES;
	ck_assert_int_eq(ds_write_reply(&g_dc, FH, sizeof(FH), 0, buf,
					sizeof(buf), &reply),
			 -EACCES);
}
END_TEST

START_TEST(test_ds_read_reports_eof)
{
	uint8_t out[64];
	uint32_t nread = 0;
	bool eof = false;

	memset(g_ds->fd_data, 'c', 100);
	g_ds->fd_size = 100;

	ck_assert_int_eq(ds_read_eof(&g_dc, FH, sizeof(FH), 80, out,
				     sizeof(out), &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, 20);
	ck_assert(eof);
	ck_assert_mem_eq(out, g_ds->fd_data + 80, 20);
}
END_TEST

START_TEST(test_ds_read_not_eof_inside_file)
{
	uint8_t out[32];
	uint32_t nread = 0;
	bool eof = true;

	g_ds->fd_size = 100;

	ck_assert_int_eq(ds_read_eof(&g_dc, FH, sizeof(FH), 0, out, sizeof(out),
				     &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, sizeof(out));
	ck_assert(!eof);
}
END_TEST

/* Fewer bytes than asked with eof false: the caller must read on. */
START_TEST(test_ds_read_short_without_eof)
{
	uint8_t out[64];
	uint32_t nread = 0;
	bool eof = true;

	g_ds->fd_size = 100;
	g_ds->fd_read_max = 10;

	ck_assert_int_eq(ds_read_eof(&g_dc, FH, sizeof(FH), 0, out, sizeof(out),
				     &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, 10);
	ck_assert(!eof);
}
END_TEST

START_TEST(test_ds_read_stale_maps_to_estale)
{
	uint8_t out[8];
	uint32_t nread = 0;
	bool eof = false;

	g_ds->fd_status = NFS3ERR_STALE;
	ck_assert_int_eq(ds_read_eof(&g_dc, FH, sizeof(FH), 0, out, sizeof(out),
				     &nread, &eof),
			 -ESTALE);
}
END_TEST

START_TEST(test_ds_conn_uses_given_cred)
{
	uint8_t out[8];
	uint32_t nread = 0;

	ck_assert_int_eq(ds_read_eof(&g_dc, FH, sizeof(FH), 0, out, sizeof(out),
				     &nread, NULL),
			 0);
	ck_assert_uint_eq(g_ds->fd_last_uid, TEST_UID);
	ck_assert_uint_eq(g_ds->fd_last_gid, TEST_GID);
}
END_TEST

START_TEST(test_ds_conn_set_cred_changes_cred)
{
	uint8_t out[8];
	uint32_t nread = 0;

	ck_assert_int_eq(ds_conn_set_cred(&g_dc, 2000, 2001), 0);
	ck_assert_int_eq(ds_read_eof(&g_dc, FH, sizeof(FH), 0, out, sizeof(out),
				     &nread, NULL),
			 0);
	ck_assert_uint_eq(g_ds->fd_last_uid, 2000);
	ck_assert_uint_eq(g_ds->fd_last_gid, 2001);
}
END_TEST

/* 1 s is the shortest timeout the field can express. */
START_TEST(test_ds_call_timeout_is_per_conn)
{
	uint8_t out[8];
	uint32_t nread = 0;

	g_dc.dc_timeout_sec = 1;
	g_ds->fd_delay_ms = 1100;

	ck_assert_int_eq(ds_read_eof(&g_dc, FH, sizeof(FH), 0, out, sizeof(out),
				     &nread, NULL),
			 -ETIMEDOUT);
}
END_TEST

/* Nothing listens on port 1: refused at once, not after a timeout. */
START_TEST(test_ds_connect_timeout_refused)
{
	struct ec_device dev;
	struct ds_conn dc;

	memset(&dev, 0, sizeof(dev));
	snprintf(dev.ed_host, sizeof(dev.ed_host), "127.0.0.1");
	dev.ed_port = 1;
	ck_assert_int_eq(ds_connect_timeout(&dc, &dev, TEST_UID, TEST_GID, 1),
			 -ECONNREFUSED);
}
END_TEST

START_TEST(test_ds_connect_timeout_connects_with_cred)
{
	struct ec_device dev;
	struct ds_conn dc;
	uint8_t out[8];
	uint32_t nread = 0;

	memset(&dev, 0, sizeof(dev));
	snprintf(dev.ed_host, sizeof(dev.ed_host), "127.0.0.1");
	dev.ed_port = g_ds->fd_port;
	ck_assert_int_eq(ds_connect_timeout(&dc, &dev, 3000, 3001, 2), 0);
	ck_assert_uint_eq(dc.dc_timeout_sec, 2);
	ck_assert_int_eq(ds_read_eof(&dc, FH, sizeof(FH), 0, out, sizeof(out),
				     &nread, NULL),
			 0);
	ck_assert_uint_eq(g_ds->fd_last_uid, 3000);
	ck_assert_uint_eq(g_ds->fd_last_gid, 3001);
	ds_disconnect(&dc);
}
END_TEST

/* ds_write() has no way to report a count, so short must not be success. */
START_TEST(test_legacy_ds_write_fails_on_short_count)
{
	uint8_t buf[512] = { 0 };

	g_ds->fd_write_max = 200;
	ck_assert_int_eq(ds_write(&g_dc, FH, sizeof(FH), 0, buf, sizeof(buf)),
			 -EIO);
}
END_TEST

START_TEST(test_legacy_calls_keep_eio_for_all_errors)
{
	uint8_t buf[8] = { 0 };
	uint32_t nread = 0;

	g_ds->fd_status = NFS3ERR_STALE;
	ck_assert_int_eq(ds_write(&g_dc, FH, sizeof(FH), 0, buf, sizeof(buf)),
			 -EIO);
	ck_assert_int_eq(ds_read(&g_dc, FH, sizeof(FH), 0, buf, sizeof(buf),
				 &nread),
			 -EIO);
}
END_TEST

static Suite *ds_io_suite(void)
{
	Suite *s = suite_create("ds_io");
	TCase *tc = tcase_create("reply");

	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_ds_write_reports_count_committed_verf);
	tcase_add_test(tc, test_ds_write_short_count_returned);
	tcase_add_test(tc,
		       test_ds_write_unstable_reply_commits_and_checks_verf);
	tcase_add_test(tc, test_ds_write_file_sync_reply_skips_commit);
	tcase_add_test(tc, test_ds_write_verf_change_is_eio);
	tcase_add_test(tc, test_ds_write_commit_failure_is_error);
	tcase_add_test(tc, test_ds_write_stable_zero_count_is_eio);
	tcase_add_test(tc, test_ds_write_nospc_maps_to_enospc);
	tcase_add_test(tc, test_ds_write_acces_maps_to_eacces);
	tcase_add_test(tc, test_ds_read_reports_eof);
	tcase_add_test(tc, test_ds_read_not_eof_inside_file);
	tcase_add_test(tc, test_ds_read_short_without_eof);
	tcase_add_test(tc, test_ds_read_stale_maps_to_estale);
	tcase_add_test(tc, test_ds_conn_uses_given_cred);
	tcase_add_test(tc, test_ds_conn_set_cred_changes_cred);
	tcase_add_test(tc, test_ds_call_timeout_is_per_conn);
	tcase_add_test(tc, test_ds_connect_timeout_refused);
	tcase_add_test(tc, test_ds_connect_timeout_connects_with_cred);
	tcase_add_test(tc, test_legacy_ds_write_fails_on_short_count);
	tcase_add_test(tc, test_legacy_calls_keep_eio_for_all_errors);
	suite_add_tcase(s, tc);
	return s;
}

int main(void)
{
	int failed;
	SRunner *sr = srunner_create(ds_io_suite());

	/* fake_ds3 runs a thread in this process; a fork would lose it. */
	srunner_set_fork_status(sr, CK_NOFORK);
	srunner_run_all(sr, CK_NORMAL);
	failed = srunner_ntests_failed(sr);
	srunner_free(sr);
	return failed == 0 ? 0 : 1;
}
