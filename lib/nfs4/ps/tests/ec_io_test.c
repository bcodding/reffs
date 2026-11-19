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

#include "reffs/ec.h"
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

	shape(EC_IO_CODED, 1, 1, 0); /* no encoding, no k and m */
	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, 8), -EINVAL);
	ck_assert_int_eq(ec_io_read(&g_l, 0, buf, 8, 8, true, &nread, &eof),
			 -EINVAL);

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

/* ------------------------------------------------------------------ */
/* Coded: 4 data + 2 parity shards                                     */
/* ------------------------------------------------------------------ */

#define CK 4
#define CM 2
#define SHARD 4096
#define WIDTH (CK * SHARD) /* file bytes in one stripe */

static struct ec_encoding *g_enc;

/* _i of the looped tests: 0 RS, 1 Mojette systematic, 2 non-systematic. */
static void coded(int which)
{
	g_enc = which == 0 ? ec_rs_create(CK, CM) :
		which == 1 ? ec_mojette_sys_create(CK, CM) :
			     ec_mojette_nonsys_create(CK, CM);
	ck_assert_ptr_nonnull(g_enc);

	memset(&g_l, 0, sizeof(g_l));
	g_l.eil_shape = EC_IO_CODED;
	g_l.eil_k = CK;
	g_l.eil_m = CM;
	g_l.eil_shard_size = SHARD;
	g_l.eil_encoding = g_enc;
	g_l.eil_nfiles = NFILES;
	g_l.eil_files = g_files;
	g_l.eil_report = report;
}

static void coded_teardown(void)
{
	ec_encoding_destroy(g_enc);
	g_enc = NULL;
	teardown();
}

static void coded_read_all(uint8_t *out, uint32_t len)
{
	uint32_t nread = 0;
	bool eof = false;

	ck_assert_int_eq(ec_io_read(&g_l, 0, out, len, len, true, &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, len);
	ck_assert(eof);
}

START_TEST(test_coded_roundtrip)
{
	static uint8_t in[3 * WIDTH + 1000], out[sizeof(in)];

	coded(_i);
	fill(in, sizeof(in), 3);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
	ck_assert_uint_eq(g_reports, 0);
}
END_TEST

/* Where the upstream engine puts them: shard i of stripe s in file i. */
START_TEST(test_coded_rs_shard_placement)
{
	static uint8_t in[2 * WIDTH];

	coded(0);
	fill(in, sizeof(in), 5);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);

	for (int s = 0; s < 2; s++)
		for (int i = 0; i < CK; i++)
			ck_assert_mem_eq(g_mf[i].mf_data + s * SHARD,
					 in + s * WIDTH + i * SHARD, SHARD);
	for (int i = 0; i < CK + CM; i++)
		ck_assert_uint_eq(g_mf[i].mf_size, 2 * SHARD);
}
END_TEST

/* A write inside stripes keeps what was around it. */
START_TEST(test_coded_partial_stripe_rmw)
{
	static uint8_t in[2 * WIDTH], out[sizeof(in)];
	uint8_t patch[9000];

	coded(_i);
	fill(in, sizeof(in), 1);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);

	fill(patch, sizeof(patch), 99);
	ck_assert_int_eq(ec_io_write(&g_l, WIDTH - 4000, patch, sizeof(patch)),
			 0);
	memcpy(in + WIDTH - 4000, patch, sizeof(patch));

	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
}
END_TEST

/* The rest of a stripe never written, and the stripes before, are zeros. */
START_TEST(test_coded_write_into_empty_stripe)
{
	static uint8_t out[2 * WIDTH + 150], want[sizeof(out)];
	uint8_t in[50];

	coded(_i);
	fill(in, sizeof(in), 7);
	ck_assert_int_eq(ec_io_write(&g_l, 2 * WIDTH + 100, in, sizeof(in)), 0);
	memcpy(want + 2 * WIDTH + 100, in, sizeof(in));

	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, want, sizeof(out));
	ck_assert_uint_eq(g_reports, 0);
}
END_TEST

/* The file was extended past what its shards hold. */
START_TEST(test_coded_read_past_shard_end_is_zeros)
{
	static uint8_t in[WIDTH], out[3 * WIDTH], want[sizeof(out)];

	coded(_i);
	fill(in, sizeof(in), 11);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);
	memcpy(want, in, sizeof(in));

	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, want, sizeof(out));
	ck_assert_uint_eq(g_reports, 0);
}
END_TEST

START_TEST(test_coded_read_is_bounded_by_file_size)
{
	static uint8_t in[WIDTH], out[WIDTH];
	uint32_t nread = 0;
	bool eof = false;

	coded(0);
	fill(in, sizeof(in), 13);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);

	ck_assert_int_eq(ec_io_read(&g_l, 100, out, sizeof(out), 1000, true,
				    &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, 900);
	ck_assert(eof);
	ck_assert_mem_eq(out, in + 100, 900);

	ck_assert_int_eq(ec_io_read(&g_l, 1000, out, sizeof(out), 1000, true,
				    &nread, &eof),
			 0);
	ck_assert_uint_eq(nread, 0);
	ck_assert(eof);
}
END_TEST

START_TEST(test_coded_read_rebuilds_m_lost_shards)
{
	static uint8_t in[2 * WIDTH], out[sizeof(in)];

	coded(_i);
	fill(in, sizeof(in), 17);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);

	g_mf[1].mf_read_err = -ETIMEDOUT; /* a data shard */
	g_mf[CK].mf_read_err = -ETIMEDOUT; /* and a parity shard */
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
	/* Each once: a file that failed is not asked again in the call. */
	ck_assert_uint_eq(g_reports, 2);
	ck_assert(!g_report_write);
}
END_TEST

/*
 * Healthy files answer a coded read: k whole shards are read per
 * stripe, data before parity, and a file that failed once in the call
 * is not waited on again for the next stripes.
 */
START_TEST(test_coded_read_reads_k_and_skips_a_failed_file)
{
	static uint8_t in[3 * WIDTH], out[sizeof(in)];

	coded(0);
	fill(in, sizeof(in), 19);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);
	for (int i = 0; i < NFILES; i++)
		g_mf[i].mf_reads = 0;

	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
	for (int i = 0; i < CK; i++)
		ck_assert_uint_eq(g_mf[i].mf_reads, 3);
	for (int i = CK; i < NFILES; i++)
		ck_assert_uint_eq(g_mf[i].mf_reads, 0);

	for (int i = 0; i < NFILES; i++)
		g_mf[i].mf_reads = 0;
	g_mf[1].mf_read_err = -ETIMEDOUT;
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
	ck_assert_uint_eq(g_mf[1].mf_reads, 1);
	ck_assert_uint_eq(g_mf[CK].mf_reads, 3); /* stands in for it */
	ck_assert_uint_eq(g_reports, 1);
}
END_TEST

/* A file marked to avoid is read only if the others fall short. */
START_TEST(test_coded_read_avoided_file_is_a_last_resort)
{
	static uint8_t in[2 * WIDTH], out[sizeof(in)];

	coded(0);
	fill(in, sizeof(in), 23);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);
	for (int i = 0; i < NFILES; i++)
		g_mf[i].mf_reads = 0;

	g_files[0].eif_avoid = true;
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
	ck_assert_uint_eq(g_mf[0].mf_reads, 0);

	/*
	 * One other file failing makes the read go on past k shards; the
	 * avoided file is still not read, so its bytes cannot take part.
	 */
	g_mf[CK - 1].mf_read_err = -ETIMEDOUT;
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
	ck_assert_uint_eq(g_mf[0].mf_reads, 0);
	ck_assert_uint_eq(g_mf[0].mf_reads, 0);
	g_mf[CK - 1].mf_read_err = 0;

	/* With m others down too, it is the one left to read. */
	for (int i = 1; i <= CM; i++)
		g_mf[i].mf_read_err = -ETIMEDOUT;
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
	ck_assert_uint_gt(g_mf[0].mf_reads, 0);
}
END_TEST

START_TEST(test_coded_read_more_than_m_lost_is_eio)
{
	static uint8_t in[WIDTH], out[sizeof(in)];
	uint32_t nread = 0;
	bool eof = false;

	coded(_i);
	fill(in, sizeof(in), 19);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);

	for (int i = 0; i <= CM; i++)
		g_mf[i].mf_read_err = -ETIMEDOUT;
	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), sizeof(in), true,
				    &nread, &eof),
			 -EIO);
	ck_assert_uint_eq(nread, 0);
}
END_TEST

/* Too many lost, some to a refusal: the caller can tell, and try again. */
START_TEST(test_coded_read_refused_shards_is_eacces)
{
	static uint8_t in[WIDTH], out[sizeof(in)];
	uint8_t patch[10] = { 0 };
	uint32_t nread = 0;
	bool eof = false;

	coded(0);
	fill(in, sizeof(in), 37);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);

	for (int i = 0; i <= CM; i++)
		g_mf[i].mf_read_err = -EACCES;
	ck_assert_int_eq(ec_io_read(&g_l, 0, out, sizeof(out), sizeof(in), true,
				    &nread, &eof),
			 -EACCES);
	/* The read ahead of a write inside a stripe, too. */
	ck_assert_int_eq(ec_io_write(&g_l, 5, patch, sizeof(patch)), -EACCES);
}
END_TEST

/* A shard file that ends where the others go on: lost, and said so. */
START_TEST(test_coded_short_shard_file_is_rebuilt)
{
	static uint8_t in[2 * WIDTH], out[sizeof(in)];

	coded(0);
	fill(in, sizeof(in), 23);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);

	g_mf[2].mf_size = SHARD; /* stripe 1's shard is gone */
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
	ck_assert_uint_eq(g_reports, 1);
	ck_assert_uint_eq(g_report_idx, 2);
}
END_TEST

START_TEST(test_coded_write_shard_failure_is_an_error)
{
	static uint8_t in[WIDTH];

	coded(0);
	fill(in, sizeof(in), 29);
	g_mf[3].mf_write_err = -ENOSPC;

	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), -ENOSPC);
	ck_assert_uint_eq(g_reports, 1);
	ck_assert_uint_eq(g_report_idx, 3);
	ck_assert(g_report_write);
	/* The others were still written. */
	for (int i = 0; i < CK + CM; i++)
		ck_assert_uint_eq(g_mf[i].mf_size, i == 3 ? 0 : SHARD);
}
END_TEST

/* A stripe that cannot be read is not overwritten in part. */
START_TEST(test_coded_rmw_read_failure_fails_the_write)
{
	static uint8_t in[WIDTH];
	uint8_t patch[10] = { 0 };

	coded(0);
	fill(in, sizeof(in), 31);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);

	for (int i = 0; i <= CM; i++)
		g_mf[i].mf_read_err = -ETIMEDOUT;
	ck_assert_int_eq(ec_io_write(&g_l, 5, patch, sizeof(patch)), -EIO);
	for (int i = 0; i < CK + CM; i++)
		ck_assert_uint_eq(g_mf[i].mf_writes, 1);
}
END_TEST

/*
 * A write that failed on more shards than can be rebuilt leaves a new
 * stripe in some files and not in others.  It is past the end of the
 * file, so the next write there has nothing to read back.
 */
START_TEST(test_coded_new_stripe_is_not_read_back)
{
	static uint8_t in[2 * WIDTH], out[3 * WIDTH], want[sizeof(out)];
	uint8_t patch[100];
	uint32_t reads = 0;

	coded(_i);
	fill(in, sizeof(in), 53);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);
	memcpy(want, in, sizeof(in));

	/* Stripe 2: three files took a shard of it, three did not. */
	for (int i = 0; i < 3; i++) {
		uint64_t end = g_mf[i].mf_size + g_mf[i].mf_size / 2;

		memset(g_mf[i].mf_data + g_mf[i].mf_size, 0xee,
		       end - g_mf[i].mf_size);
		g_mf[i].mf_size = end;
	}

	fill(patch, sizeof(patch), 59);

	/* Not knowing the length, it is a stripe that lost too much. */
	ck_assert_int_eq(
		ec_io_write(&g_l, 2 * WIDTH + 10, patch, sizeof(patch)), -EIO);

	g_l.eil_size_known = true;
	g_l.eil_size = 2 * WIDTH;
	for (int i = 0; i < NFILES; i++)
		reads += g_mf[i].mf_reads;
	ck_assert_int_eq(
		ec_io_write(&g_l, 2 * WIDTH + 10, patch, sizeof(patch)), 0);
	for (int i = 0; i < NFILES; i++)
		reads -= g_mf[i].mf_reads;
	ck_assert_uint_eq(reads, 0);

	memcpy(want + 2 * WIDTH + 10, patch, sizeof(patch));
	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, want, sizeof(out));
}
END_TEST

/* A stripe the file's end is inside still holds data to keep. */
START_TEST(test_coded_stripe_under_the_size_is_read_back)
{
	static uint8_t in[WIDTH + 500], out[2 * WIDTH];
	uint8_t patch[100];

	coded(0);
	fill(in, sizeof(in), 61);
	ck_assert_int_eq(ec_io_write(&g_l, 0, in, sizeof(in)), 0);

	g_l.eil_size_known = true;
	g_l.eil_size = sizeof(in);
	fill(patch, sizeof(patch), 67);
	ck_assert_int_eq(ec_io_write(&g_l, WIDTH + 1000, patch, sizeof(patch)),
			 0);

	coded_read_all(out, sizeof(out));
	ck_assert_mem_eq(out, in, sizeof(in));
	ck_assert_mem_eq(out + WIDTH + 1000, patch, sizeof(patch));
}
END_TEST

START_TEST(test_coded_bad_arguments)
{
	uint8_t buf[8] = { 0 };

	coded(0);
	g_l.eil_nfiles = CK + CM - 1;
	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, 8), -EINVAL);

	g_l.eil_nfiles = NFILES;
	g_l.eil_shard_size = 4095;
	ck_assert_int_eq(ec_io_write(&g_l, 0, buf, 8), -EINVAL);

	g_l.eil_shard_size = SHARD;
	g_l.eil_m = 0;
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

	tc = tcase_create("coded");
	tcase_add_checked_fixture(tc, setup, coded_teardown);
	tcase_add_loop_test(tc, test_coded_roundtrip, 0, 3);
	tcase_add_test(tc, test_coded_rs_shard_placement);
	tcase_add_loop_test(tc, test_coded_partial_stripe_rmw, 0, 3);
	tcase_add_loop_test(tc, test_coded_write_into_empty_stripe, 0, 3);
	tcase_add_loop_test(tc, test_coded_read_past_shard_end_is_zeros, 0, 3);
	tcase_add_test(tc, test_coded_read_is_bounded_by_file_size);
	tcase_add_loop_test(tc, test_coded_read_rebuilds_m_lost_shards, 0, 3);
	tcase_add_test(tc, test_coded_read_reads_k_and_skips_a_failed_file);
	tcase_add_test(tc, test_coded_read_avoided_file_is_a_last_resort);
	tcase_add_loop_test(tc, test_coded_read_more_than_m_lost_is_eio, 0, 3);
	tcase_add_test(tc, test_coded_read_refused_shards_is_eacces);
	tcase_add_test(tc, test_coded_short_shard_file_is_rebuilt);
	tcase_add_test(tc, test_coded_write_shard_failure_is_an_error);
	tcase_add_test(tc, test_coded_rmw_read_failure_fails_the_write);
	tcase_add_loop_test(tc, test_coded_new_stripe_is_not_read_back, 0, 3);
	tcase_add_test(tc, test_coded_stripe_under_the_size_is_read_back);
	tcase_add_test(tc, test_coded_bad_arguments);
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
