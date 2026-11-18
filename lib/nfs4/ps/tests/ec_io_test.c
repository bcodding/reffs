/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * Byte-range I/O over a caller-supplied layout (ec_io_read /
 * ec_io_write), driven through an in-memory transport.
 *
 * Intent: for the layout shapes a flex files v1 client is handed --
 * one file, N mirrors, mirrors of sparse stripes -- a range read or
 * write must touch exactly the data files and offsets the client
 * would, so the two always see the same bytes.
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <check.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "ec_pipeline.h"
#include "mem_xprt.h"

#define NFILES 6

/* Stripe unit for the striped cases; any value smaller than the I/O. */
#define UNIT 4096

static struct mem_file *g_mf;
static struct ec_io_file g_files[NFILES];
static struct ec_io_layout g_l;

static uint32_t g_reports;
static uint32_t g_report_idx;
static int g_report_err;
static bool g_report_write;

static void report(void *arg __attribute__((unused)), uint32_t idx, int err,
		   bool is_write)
{
	g_reports++;
	g_report_idx = idx;
	g_report_err = err;
	g_report_write = is_write;
}

static void setup(void)
{
	g_mf = calloc(NFILES, sizeof(*g_mf));
	ck_assert_ptr_nonnull(g_mf);
	for (int i = 0; i < NFILES; i++)
		mem_xprt_attach(&g_files[i], &g_mf[i]);
	g_reports = 0;
}

static void teardown(void)
{
	free(g_mf);
	g_mf = NULL;
}

static void shape(enum ec_io_shape s, uint32_t nmirrors, uint32_t width,
		  uint32_t unit)
{
	memset(&g_l, 0, sizeof(g_l));
	g_l.eil_shape = s;
	g_l.eil_nmirrors = nmirrors;
	g_l.eil_width = width;
	g_l.eil_stripe_unit = unit;
	g_l.eil_nfiles = NFILES;
	g_l.eil_files = g_files;
	g_l.eil_report = report;
}

static void fill(uint8_t *buf, uint32_t len, uint8_t seed)
{
	for (uint32_t i = 0; i < len; i++)
		buf[i] = (uint8_t)(seed + i * 7);
}

/* ------------------------------------------------------------------ */
/* Single file                                                         */
/* ------------------------------------------------------------------ */

START_TEST(test_single_write_then_read_roundtrip)
{
	uint8_t in[1000], out[1000];
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_MIRROR, 1, 1, 0);
	fill(in, sizeof(in), 3);

	ck_assert_int_eq(ec_io_write(&g_l, 500, in, sizeof(in)), 0);
	ck_assert_uint_eq(g_mf[0].mf_size, 1500);
	ck_assert_mem_eq(g_mf[0].mf_data + 500, in, sizeof(in));

	ck_assert_int_eq(ec_io_read(&g_l, 500, out, sizeof(out), 1500, true,
				    &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, sizeof(out));
	ck_assert(eof);
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

START_TEST(test_single_read_at_eof_returns_zero_eof_true)
{
	uint8_t out[16];
	uint32_t nread = 99;
	bool eof = false;

	shape(EC_IO_MIRROR, 1, 1, 0);
	ck_assert_int_eq(ec_io_read(&g_l, 100, out, sizeof(out), 100, true,
				    &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, 0);
	ck_assert(eof);
	/* Known from the size alone: no data file is asked. */
	ck_assert_uint_eq(g_mf[0].mf_reads, 0);
}
END_TEST

START_TEST(test_single_read_clamped_to_size)
{
	uint8_t out[64];
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_MIRROR, 1, 1, 0);
	fill(g_mf[0].mf_data, 200, 1);
	g_mf[0].mf_size = 200;

	/* The file's length is 150 even though the data file has more. */
	ck_assert_int_eq(ec_io_read(&g_l, 140, out, sizeof(out), 150, true,
				    &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, 10);
	ck_assert(eof);
	ck_assert_mem_eq(out, g_mf[0].mf_data + 140, 10);
}
END_TEST

/* The data file is shorter than the file: the rest is a hole. */
START_TEST(test_single_read_hole_zero_filled)
{
	uint8_t out[64], zeros[64] = { 0 };
	uint32_t nread = 0;
	bool eof = true;

	shape(EC_IO_MIRROR, 1, 1, 0);
	fill(g_mf[0].mf_data, 20, 1);
	g_mf[0].mf_size = 20;

	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), 1000, true,
				    &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, sizeof(out));
	ck_assert(!eof);
	ck_assert_mem_eq(out, g_mf[0].mf_data, 20);
	ck_assert_mem_eq(out + 20, zeros, sizeof(out) - 20);
}
END_TEST

START_TEST(test_single_read_size_unknown_uses_file_end)
{
	uint8_t out[64];
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_MIRROR, 1, 1, 0);
	fill(g_mf[0].mf_data, 20, 1);
	g_mf[0].mf_size = 20;

	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), 0, false, &nread,
				    &eof),
			 0);
	ck_assert_uint_eq(nread, 20);
	ck_assert(eof);

	ck_assert_int_eq(ec_io_read(&g_l, 20, out, sizeof(out), 0, false,
				    &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, 0);
	ck_assert(eof);
}
END_TEST

START_TEST(test_single_short_io_is_continued)
{
	uint8_t in[1000], out[1000];
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_MIRROR, 1, 1, 0);
	fill(in, sizeof(in), 9);
	/* 10 calls each way: progress, however small, is not a failure. */
	g_mf[0].mf_io_max = 100;

	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);
	ck_assert_uint_eq(g_mf[0].mf_writes, 10);
	ck_assert_mem_eq(g_mf[0].mf_data, in, sizeof(in));

	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), 1000, true,
				    &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, sizeof(out));
	ck_assert_uint_eq(g_mf[0].mf_reads, 10);
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

START_TEST(test_single_no_progress_is_eio)
{
	uint8_t buf[64] = { 0 };
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_MIRROR, 1, 1, 0);
	g_mf[0].mf_stall = true;

	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, sizeof(buf)), -EIO);
	ck_assert_int_eq(ec_io_read(&g_l, 0, buf, sizeof(buf), 64, true, &nread,
				    &eof),
			 -EIO);
}
END_TEST

/* ------------------------------------------------------------------ */
/* N mirrors                                                           */
/* ------------------------------------------------------------------ */

static void mirror_write_reaches_all(uint32_t n)
{
	uint8_t in[300];

	shape(EC_IO_MIRROR, n, 1, 0);
	fill(in, sizeof(in), (uint8_t)n);

	ck_assert_int_eq(ec_io_write(&g_l, 10, in, sizeof(in)), 0);
	for (uint32_t i = 0; i < n; i++)
		ck_assert_mem_eq(g_mf[i].mf_data + 10, in, sizeof(in));
	for (uint32_t i = n; i < NFILES; i++)
		ck_assert_uint_eq(g_mf[i].mf_writes, 0);
}

START_TEST(test_mirror_write_reaches_every_mirror)
{
	mirror_write_reaches_all(2);
	mirror_write_reaches_all(3);
	mirror_write_reaches_all(6);
}
END_TEST

/* RFC 8435 S8.2.2: one failed update fails the whole operation. */
START_TEST(test_mirror_write_one_fails_returns_error_and_reports)
{
	uint8_t in[100];

	shape(EC_IO_MIRROR, 3, 1, 0);
	fill(in, sizeof(in), 1);
	g_mf[1].mf_write_err = -ENOSPC;

	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), -ENOSPC);
	ck_assert_uint_eq(g_reports, 1);
	ck_assert_uint_eq(g_report_idx, 1);
	ck_assert_int_eq(g_report_err, -ENOSPC);
	ck_assert(g_report_write);
	/* The mirrors after the failed one are still attempted. */
	ck_assert_mem_eq(g_mf[2].mf_data, in, sizeof(in));
}
END_TEST

START_TEST(test_mirror_read_uses_one_mirror)
{
	uint8_t out[32];
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_MIRROR, 3, 1, 0);
	for (int i = 0; i < 3; i++)
		g_mf[i].mf_size = 32;

	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), 32, true, &nread,
				    &eof),
			 0);
	ck_assert_uint_eq(
		g_mf[0].mf_reads + g_mf[1].mf_reads + g_mf[2].mf_reads, 1);
}
END_TEST

START_TEST(test_mirror_read_fails_over)
{
	uint8_t out[32];
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_MIRROR, 3, 1, 0);
	for (int i = 0; i < 3; i++) {
		fill(g_mf[i].mf_data, 32, 5);
		g_mf[i].mf_size = 32;
	}
	g_mf[0].mf_read_err = -EIO;

	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), 32, true, &nread,
				    &eof),
			 0);
	ck_assert_uint_eq(nread, 32);
	ck_assert_mem_eq(out, g_mf[1].mf_data, 32);
	ck_assert_uint_eq(g_reports, 1);
	ck_assert_uint_eq(g_report_idx, 0);
	ck_assert(!g_report_write);
}
END_TEST

START_TEST(test_mirror_read_all_fail_is_error)
{
	uint8_t out[32];
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_MIRROR, 3, 1, 0);
	for (int i = 0; i < 3; i++)
		g_mf[i].mf_read_err = -ETIMEDOUT;

	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), 32, true, &nread,
				    &eof),
			 -ETIMEDOUT);
	ck_assert_uint_eq(nread, 0);
	ck_assert_uint_eq(g_reports, 3);
}
END_TEST

START_TEST(test_mirror_read_prefers_efficiency_and_shuns_avoid)
{
	uint8_t out[8];
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_MIRROR, 3, 1, 0);
	for (int i = 0; i < 3; i++)
		g_mf[i].mf_size = 8;

	g_files[2].eif_efficiency = 255;
	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), 8, true, &nread,
				    &eof),
			 0);
	ck_assert_uint_eq(g_mf[2].mf_reads, 1);

	g_files[2].eif_avoid = true;
	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), 8, true, &nread,
				    &eof),
			 0);
	ck_assert_uint_eq(g_mf[2].mf_reads, 1);
	ck_assert_uint_eq(g_mf[0].mf_reads, 1);

	/* Shunned is not excluded: it is what is left when the rest fail. */
	g_mf[0].mf_read_err = -EIO;
	g_mf[1].mf_read_err = -EIO;
	g_reports = 0;
	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), 8, true, &nread,
				    &eof),
			 0);
	ck_assert_uint_eq(g_mf[2].mf_reads, 2);
	ck_assert_uint_eq(g_reports, 2);
}
END_TEST

/* Size unknown, several mirrors: the mirror read decides the end. */
START_TEST(test_mirror_read_size_unknown)
{
	uint8_t out[64];
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_MIRROR, 3, 1, 0);
	for (int i = 0; i < 3; i++) {
		fill(g_mf[i].mf_data, 40, 2);
		g_mf[i].mf_size = 40;
	}
	g_mf[0].mf_read_err = -EIO;

	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), 0, false, &nread,
				    &eof),
			 0);
	ck_assert_uint_eq(nread, 40);
	ck_assert(eof);
	ck_assert_mem_eq(out, g_mf[1].mf_data, 40);
}
END_TEST

/*
 * A reply of 0 bytes with eof false makes a client retry forever.
 * Whatever the data files answer, a successful read has data or eof.
 */
START_TEST(test_read_never_zero_bytes_without_eof)
{
	uint8_t out[64];
	static const uint64_t sizes[] = { 0, 1, 63, 64, 65, 5000 };
	static const uint64_t offs[] = { 0, 1, 63, 64, 4096, 6000 };

	for (size_t s = 0; s < 6; s++) {
		for (size_t o = 0; o < 6; o++) {
			uint32_t nread = 0;
			bool eof = false;

			/* Stripes whose columns end in different places. */
			shape(EC_IO_SPARSE, 1, 3, UNIT);
			g_mf[0].mf_size = sizes[s];
			g_mf[1].mf_size = 0;
			g_mf[2].mf_size = sizes[5 - s];
			ck_assert_int_eq(ec_io_read(&g_l, offs[o], out,
						    sizeof(out), sizes[s], true,
						    &nread, &eof),
					 0);
			ck_assert(nread > 0 || eof);

			for (int exact = 0; exact < 2; exact++) {
				nread = 0;
				eof = false;
				shape(EC_IO_MIRROR, 2, 1, 0);
				g_mf[0].mf_size = sizes[s];
				g_mf[1].mf_size = sizes[s];
				ck_assert_int_eq(ec_io_read(&g_l, offs[o], out,
							    sizeof(out),
							    sizes[s], exact,
							    &nread, &eof),
						 0);
				ck_assert(nread > 0 || eof);
			}
		}
	}
}
END_TEST

/*
 * Without the file's length the end of a striped file cannot be told
 * from the columns one request touches; refusing beats a false eof.
 */
START_TEST(test_stripe_read_size_unknown_is_refused)
{
	uint8_t out[UNIT];
	uint32_t nread = 7;
	bool eof = true;

	shape(EC_IO_SPARSE, 1, 3, UNIT);
	g_mf[0].mf_size = UNIT;
	g_mf[2].mf_size = 3 * UNIT;

	ck_assert_int_eq(ec_io_read(&g_l, UNIT, out, sizeof(out), 0, false,
				    &nread, &eof),
			 -ENOTSUP);
	ck_assert_uint_eq(nread, 0);
	ck_assert(!eof);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Sparse stripes                                                      */
/* ------------------------------------------------------------------ */

/*
 * RFC 8435 S6: stripe number N = L / unit picks data server N % W,
 * and the offset in that server's file is L itself.
 */
START_TEST(test_stripe_write_lands_at_logical_offsets)
{
	uint8_t in[3 * UNIT];

	shape(EC_IO_SPARSE, 1, 3, UNIT);
	fill(in, sizeof(in), 2);

	/* Starts in the middle of unit 1; covers units 1, 2, 3. */
	ck_assert_int_eq(ec_io_write(&g_l, UNIT + 100, in, sizeof(in)), 0);

	/* unit 1 -> file 1 */
	ck_assert_mem_eq(g_mf[1].mf_data + UNIT + 100, in, UNIT - 100);
	/* unit 2 -> file 2 */
	ck_assert_mem_eq(g_mf[2].mf_data + 2 * UNIT, in + UNIT - 100, UNIT);
	/* unit 3 -> file 0 */
	ck_assert_mem_eq(g_mf[0].mf_data + 3 * UNIT, in + 2 * UNIT - 100, UNIT);
	/* unit 4 -> file 1 */
	ck_assert_mem_eq(g_mf[1].mf_data + 4 * UNIT, in + 3 * UNIT - 100, 100);

	ck_assert_uint_eq(g_mf[0].mf_writes, 1);
	ck_assert_uint_eq(g_mf[1].mf_writes, 2);
	ck_assert_uint_eq(g_mf[2].mf_writes, 1);
}
END_TEST

/* Two mirrors of three stripes: file index is mirror * width + column. */
START_TEST(test_stripe_mirrored_grid)
{
	uint8_t in[3 * UNIT];

	shape(EC_IO_SPARSE, 2, 3, UNIT);
	fill(in, sizeof(in), 4);

	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);
	for (int m = 0; m < 2; m++) {
		for (int w = 0; w < 3; w++)
			ck_assert_mem_eq(g_mf[m * 3 + w].mf_data + w * UNIT,
					 in + w * UNIT, UNIT);
	}
}
END_TEST

START_TEST(test_stripe_read_reassembles)
{
	uint8_t in[5 * UNIT], out[5 * UNIT];
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_SPARSE, 2, 3, UNIT);
	fill(in, sizeof(in), 6);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);

	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), sizeof(in), true,
				    &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, sizeof(out));
	ck_assert(eof);
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

START_TEST(test_stripe_read_fails_over_to_other_mirror)
{
	uint8_t in[3 * UNIT], out[3 * UNIT];
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_SPARSE, 2, 3, UNIT);
	fill(in, sizeof(in), 8);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);
	g_mf[1].mf_read_err = -EIO; /* mirror 0, column 1 */

	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), sizeof(in), true,
				    &nread, &eof),
			 0);
	ck_assert_mem_eq(out, in, sizeof(in));
	ck_assert_uint_eq(g_mf[4].mf_reads, 1);
}
END_TEST

/* A unit never written in one column reads as zeros. */
START_TEST(test_stripe_read_hole_in_one_file)
{
	uint8_t in[UNIT], out[3 * UNIT], zeros[UNIT] = { 0 };
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_SPARSE, 1, 3, UNIT);
	fill(in, sizeof(in), 1);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, UNIT), 0);
	ck_assert_int_eq(ec_io_write(&g_l, 2 * UNIT, in, UNIT), 0);

	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), 3 * UNIT, true,
				    &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, sizeof(out));
	ck_assert_mem_eq(out, in, UNIT);
	ck_assert_mem_eq(out + UNIT, zeros, UNIT);
	ck_assert_mem_eq(out + 2 * UNIT, in, UNIT);
}
END_TEST

/* Files past mirrors * width are not part of the layout. */
START_TEST(test_stripe_remainder_files_untouched)
{
	uint8_t in[8 * UNIT];

	shape(EC_IO_SPARSE, 1, 4, UNIT);
	fill(in, sizeof(in), 1);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);
	ck_assert_uint_eq(g_mf[4].mf_writes, 0);
	ck_assert_uint_eq(g_mf[5].mf_writes, 0);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Arguments and logging                                               */
/* ------------------------------------------------------------------ */

START_TEST(test_zero_length_io_is_noop)
{
	uint8_t buf[1];
	uint32_t nread = 7;
	bool eof = true;

	shape(EC_IO_MIRROR, 2, 1, 0);
	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, 0), 0);
	ck_assert_int_eq(ec_io_read(&g_l, 0, buf, 0, 100, true, &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, 0);
	ck_assert(!eof);
	ck_assert_uint_eq(g_mf[0].mf_writes + g_mf[0].mf_reads, 0);
}
END_TEST

START_TEST(test_bad_arguments)
{
	uint8_t buf[8] = { 0 };
	uint32_t nread = 0;
	bool eof = false;

	shape(EC_IO_MIRROR, 1, 1, 0);
	ck_assert_int_eq(ec_io_write(&g_l, UINT64_MAX - 3, buf, 8), -EINVAL);
	ck_assert_int_eq(ec_io_read(&g_l, UINT64_MAX - 3, buf, 8, 0, false,
				    &nread, &eof),
			 -EINVAL);

	shape(EC_IO_SPARSE, 1, 3, 0); /* stripes need a unit */
	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, 8), -EINVAL);

	shape(EC_IO_SPARSE, 3, 3, UNIT); /* 9 files, 6 supplied */
	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, 8), -EINVAL);

	shape(EC_IO_CODED, 1, 1, 0);
	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, 8), -ENOTSUP);
	ck_assert_int_eq(ec_io_read(&g_l, 0, buf, 8, 8, true, &nread, &eof),
			 -ENOTSUP);

	shape(EC_IO_MIRROR, 0, 1, 0);
	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, 8), -EINVAL);

	shape(EC_IO_MIRROR, 1, 2, 0); /* a mirror is one file wide */
	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, 8), -EINVAL);

	shape(EC_IO_MIRROR, 1, 1, 0);
	g_l.eil_files = NULL;
	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, 8), -EINVAL);

	shape(EC_IO_MIRROR, 1, 1, 0);
	g_files[0].eif_ops = NULL; /* a file with no transport */
	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, 8), -EINVAL);
}
END_TEST

static uint32_t g_sink_calls;
static enum ec_log_level g_sink_level;
static char g_sink_msg[128];

static void sink(enum ec_log_level level, const char *msg)
{
	g_sink_calls++;
	g_sink_level = level;
	strncpy(g_sink_msg, msg, sizeof(g_sink_msg) - 1);
}

START_TEST(test_log_sink_receives_messages)
{
	g_sink_calls = 0;
	ec_log_set_sink(sink, EC_LOG_ERR);
	ec_logf(EC_LOG_ERR, "hello %d\n", 7);
	ck_assert_uint_eq(g_sink_calls, 1);
	ck_assert_int_eq(g_sink_level, EC_LOG_ERR);
	ck_assert_str_eq(g_sink_msg, "hello 7\n");

	/* Above the sink's level: dropped. */
	ck_assert(!ec_log_enabled(EC_LOG_DEBUG));
	ec_logf(EC_LOG_DEBUG, "not delivered\n");
	ck_assert_uint_eq(g_sink_calls, 1);

	/* NULL goes back to stderr; the test sink is no longer called. */
	ec_log_set_sink(NULL, EC_LOG_ERR);
	ck_assert(ec_log_enabled(EC_LOG_DEBUG));
	ec_logf(EC_LOG_DEBUG, "ec_io_test: default sink\n");
	ck_assert_uint_eq(g_sink_calls, 1);
}
END_TEST

static Suite *ec_io_suite(void)
{
	Suite *s = suite_create("ec_io");
	TCase *tc;

	tc = tcase_create("single");
	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_single_write_then_read_roundtrip);
	tcase_add_test(tc, test_single_read_at_eof_returns_zero_eof_true);
	tcase_add_test(tc, test_single_read_clamped_to_size);
	tcase_add_test(tc, test_single_read_hole_zero_filled);
	tcase_add_test(tc, test_single_read_size_unknown_uses_file_end);
	tcase_add_test(tc, test_single_short_io_is_continued);
	tcase_add_test(tc, test_single_no_progress_is_eio);
	suite_add_tcase(s, tc);

	tc = tcase_create("mirror");
	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_mirror_write_reaches_every_mirror);
	tcase_add_test(tc,
		       test_mirror_write_one_fails_returns_error_and_reports);
	tcase_add_test(tc, test_mirror_read_uses_one_mirror);
	tcase_add_test(tc, test_mirror_read_fails_over);
	tcase_add_test(tc, test_mirror_read_all_fail_is_error);
	tcase_add_test(tc, test_mirror_read_prefers_efficiency_and_shuns_avoid);
	tcase_add_test(tc, test_mirror_read_size_unknown);
	suite_add_tcase(s, tc);

	tc = tcase_create("stripe");
	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_stripe_write_lands_at_logical_offsets);
	tcase_add_test(tc, test_stripe_mirrored_grid);
	tcase_add_test(tc, test_stripe_read_reassembles);
	tcase_add_test(tc, test_stripe_read_fails_over_to_other_mirror);
	tcase_add_test(tc, test_stripe_read_hole_in_one_file);
	tcase_add_test(tc, test_stripe_remainder_files_untouched);
	tcase_add_test(tc, test_stripe_read_size_unknown_is_refused);
	tcase_add_test(tc, test_read_never_zero_bytes_without_eof);
	suite_add_tcase(s, tc);

	tc = tcase_create("args");
	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_zero_length_io_is_noop);
	tcase_add_test(tc, test_bad_arguments);
	tcase_add_test(tc, test_log_sink_receives_messages);
	suite_add_tcase(s, tc);

	return s;
}

int main(void)
{
	int failed;
	SRunner *sr = srunner_create(ec_io_suite());

	srunner_run_all(sr, CK_NORMAL);
	failed = srunner_ntests_failed(sr);
	srunner_free(sr);
	return failed == 0 ? 0 : 1;
}
