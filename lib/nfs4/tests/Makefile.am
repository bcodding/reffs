# SPDX-FileCopyrightText: 2023 Tom Haynes <loghyr@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

AM_CFLAGS = -Im4 -I$(top_srcdir)/lib/nfs4/include @CHECK_CFLAGS@	\
	$(URCU_CFLAGS) $(URCU_CDS_CFLAGS) $(FUSE_CFLAGS)	\
	$(TIRPC_CFLAGS) $(ZLIB_CFLAGS) $(UUID_CFLAGS)		\
	$(JEMALLOC_CFLAGS) $(HDR_HISTOGRAM_CFLAGS)		\
	$(OPENSSL_CFLAGS) $(ZSTD_CFLAGS)			\
	$(URING_CFLAGS)						\
	-I$(top_srcdir)/lib/include				\
	-I$(top_srcdir)/lib/tests				\
	-I$(top_srcdir)/lib/fs/tests				\
	-I$(top_builddir)/lib/xdr

reflected_getattr_test_LDADD = \
	$(builddir)/libdstore_mock.la			\
	$(LDADD)

layout_conflict_scan_test_LDADD = \
	$(builddir)/libdstore_mock.la			\
	$(LDADD)

# inband_io_test.c and inband_layout_test.c are each built once per
# part (INBAND_PART) to keep every binary inside the 2 s test budget.
inband_io_test_SOURCES = inband_io_test.c
inband_io_test_CFLAGS = $(AM_CFLAGS) -DINBAND_PART=1
inband_io_test_LDADD = \
	$(builddir)/libdstore_mock.la			\
	$(LDADD)
inband_io_ops_test_SOURCES = inband_io_test.c
inband_io_ops_test_CFLAGS = $(AM_CFLAGS) -DINBAND_PART=2
inband_io_ops_test_LDADD = $(inband_io_test_LDADD)

open_trunc_test_LDADD = \
	$(builddir)/libdstore_mock.la			\
	$(LDADD)

# The NFSv3 handlers, entered through their dispatch table.
nfs3_inband_test_LDADD = \
	$(builddir)/libdstore_mock.la			\
	$(top_builddir)/lib/nfs3/libreffs_nfs3.la	\
	$(LDADD)

# Mock dstores, plus the in-process NFSv3 data server from the PS tests
# for the dstore type that does its I/O on the wire.
INBAND_LAYOUT_CFLAGS = $(AM_CFLAGS)		\
	-I$(top_srcdir)/lib/nfs4/ps/tests \
	-I$(top_srcdir)/lib/nfs4/client \
	-I$(top_srcdir)/lib/nfs4/dstore
INBAND_LAYOUT_LDADD = \
	$(builddir)/libdstore_mock.la			\
	$(top_builddir)/lib/nfs4/ps/tests/libfake_ds3.la \
	$(LDADD)
inband_layout_test_SOURCES = inband_layout_test.c
inband_layout_test_CFLAGS = $(INBAND_LAYOUT_CFLAGS) -DINBAND_PART=1
inband_layout_test_LDADD = $(INBAND_LAYOUT_LDADD)
inband_layout_coded_test_SOURCES = inband_layout_test.c
inband_layout_coded_test_CFLAGS = $(INBAND_LAYOUT_CFLAGS) -DINBAND_PART=2
inband_layout_coded_test_LDADD = $(INBAND_LAYOUT_LDADD)
inband_layout_coded_size_test_SOURCES = inband_layout_test.c
inband_layout_coded_size_test_CFLAGS = $(INBAND_LAYOUT_CFLAGS) -DINBAND_PART=3
inband_layout_coded_size_test_LDADD = $(INBAND_LAYOUT_LDADD)
inband_layout_truncate_test_SOURCES = inband_layout_test.c
inband_layout_truncate_test_CFLAGS = $(INBAND_LAYOUT_CFLAGS) -DINBAND_PART=4
inband_layout_truncate_test_LDADD = $(INBAND_LAYOUT_LDADD)
inband_layout_v3_test_SOURCES = inband_layout_test.c
inband_layout_v3_test_CFLAGS = $(INBAND_LAYOUT_CFLAGS) -DINBAND_PART=5
inband_layout_v3_test_LDADD = $(INBAND_LAYOUT_LDADD)

LDADD = \
	@CHECK_LIBS@					\
	$(top_builddir)/lib/tests/libreffs_test.la	\
	$(top_builddir)/lib/fs/tests/libreffs_fs_test.la	\
	$(top_builddir)/lib/nfs4/server/libreffs_nfs4_server.la	\
	$(top_builddir)/lib/nfs4/dstore/libreffs_dstore.la	\
	$(top_builddir)/lib/nfs4/ps/libreffs_nfs4_ps.la	\
	$(top_builddir)/lib/ec/libreffs_ec.la		\
	$(top_builddir)/lib/nfs4/client/libreffs_nfs4_client.la \
	$(top_builddir)/lib/tls/libreffs_tls.la	\
	$(top_builddir)/lib/nlm/libnlm.la		\
	$(top_builddir)/lib/nsm/libnsm.la		\
	$(top_builddir)/lib/fs/libreffs_fs.la		\
	$(top_builddir)/lib/rpc/libreffs_rpc.la		\
	$(top_builddir)/lib/io/libreffs_io.la		\
	$(top_builddir)/lib/utils/libreffs_utils.la	\
	$(top_builddir)/lib/trace/libreffs_trace.la	\
	$(top_builddir)/lib/backends/libbackends.la	\
	$(top_builddir)/lib/xdr/libreffs_xdr.la		\
	-lxxhash -lpthread				\
	$(URCU_LIBS) $(URCU_CDS_LIBS) $(FUSE_LIBS)	\
	$(TIRPC_LIBS) $(ZLIB_LIBS) $(UUID_LIBS)		\
	$(OPENSSL_LIBS)					\
	$(URING_LIBS)					\
	$(ZSTD_LIBS)					\
	$(HDR_HISTOGRAM_LIBS) $(JEMALLOC_LIBS)

noinst_LTLIBRARIES = libdstore_mock.la
libdstore_mock_la_SOURCES = dstore_mock.c dstore_mock.h
libdstore_mock_la_CFLAGS = $(AM_CFLAGS)

check_PROGRAMS = $(TESTS)
LOG_COMPILER = $(top_srcdir)/scripts/timed-test.sh

# cb_pending is standalone — doesn't use the test harness.
cb_pending_LDADD = \
	@CHECK_LIBS@					\
	$(top_builddir)/lib/nfs4/server/libreffs_nfs4_server.la	\
	$(top_builddir)/lib/nfs4/dstore/libreffs_dstore.la	\
	$(top_builddir)/lib/nfs4/ps/libreffs_nfs4_ps.la	\
	$(top_builddir)/lib/ec/libreffs_ec.la		\
	$(top_builddir)/lib/nfs4/client/libreffs_nfs4_client.la \
	$(top_builddir)/lib/tls/libreffs_tls.la	\
	$(top_builddir)/lib/nlm/libnlm.la		\
	$(top_builddir)/lib/nsm/libnsm.la		\
	$(top_builddir)/lib/fs/libreffs_fs.la		\
	$(top_builddir)/lib/rpc/libreffs_rpc.la		\
	$(top_builddir)/lib/io/libreffs_io.la		\
	$(top_builddir)/lib/utils/libreffs_utils.la	\
	$(top_builddir)/lib/trace/libreffs_trace.la	\
	$(top_builddir)/lib/backends/libbackends.la	\
	$(top_builddir)/lib/xdr/libreffs_xdr.la		\
	-lxxhash -lpthread				\
	$(URCU_LIBS) $(URCU_CDS_LIBS) $(FUSE_LIBS)	\
	$(TIRPC_LIBS) $(ZLIB_LIBS) $(UUID_LIBS)		\
	$(OPENSSL_LIBS)					\
	$(URING_LIBS)					\
	$(ZSTD_LIBS)					\
	$(HDR_HISTOGRAM_LIBS) $(JEMALLOC_LIBS)

proxy_registration_test_LDADD = \
	@CHECK_LIBS@					\
	$(top_builddir)/lib/tests/libreffs_test.la	\
	$(top_builddir)/lib/fs/tests/libreffs_fs_test.la	\
	$(top_builddir)/lib/nfs4/server/libreffs_nfs4_server.la	\
	$(top_builddir)/lib/nfs4/dstore/libreffs_dstore.la	\
	$(top_builddir)/lib/nfs4/ps/libreffs_nfs4_ps.la	\
	$(top_builddir)/lib/ec/libreffs_ec.la		\
	$(top_builddir)/lib/nfs4/client/libreffs_nfs4_client.la \
	$(top_builddir)/lib/tls/libreffs_tls.la	\
	$(top_builddir)/lib/nlm/libnlm.la		\
	$(top_builddir)/lib/nsm/libnsm.la		\
	$(top_builddir)/lib/fs/libreffs_fs.la		\
	$(top_builddir)/lib/rpc/libreffs_rpc.la		\
	$(top_builddir)/lib/io/libreffs_io.la		\
	$(top_builddir)/lib/utils/libreffs_utils.la	\
	$(top_builddir)/lib/trace/libreffs_trace.la	\
	$(top_builddir)/lib/backends/libbackends.la	\
	$(top_builddir)/lib/xdr/libreffs_xdr.la		\
	-lxxhash -lpthread				\
	$(URCU_LIBS) $(URCU_CDS_LIBS) $(FUSE_LIBS)	\
	$(TIRPC_LIBS) $(ZLIB_LIBS) $(UUID_LIBS)		\
	$(OPENSSL_LIBS)					\
	$(URING_LIBS)					\
	$(ZSTD_LIBS)					\
	$(HDR_HISTOGRAM_LIBS) $(JEMALLOC_LIBS)

trust_stateid_test_LDADD = \
	@CHECK_LIBS@					\
	$(top_builddir)/lib/tests/libreffs_test.la	\
	$(top_builddir)/lib/fs/tests/libreffs_fs_test.la	\
	$(top_builddir)/lib/nfs4/server/libreffs_nfs4_server.la	\
	$(top_builddir)/lib/nfs4/dstore/libreffs_dstore.la	\
	$(top_builddir)/lib/nfs4/ps/libreffs_nfs4_ps.la	\
	$(top_builddir)/lib/ec/libreffs_ec.la		\
	$(top_builddir)/lib/nfs4/client/libreffs_nfs4_client.la \
	$(top_builddir)/lib/tls/libreffs_tls.la	\
	$(top_builddir)/lib/nlm/libnlm.la		\
	$(top_builddir)/lib/nsm/libnsm.la		\
	$(top_builddir)/lib/fs/libreffs_fs.la		\
	$(top_builddir)/lib/rpc/libreffs_rpc.la		\
	$(top_builddir)/lib/io/libreffs_io.la		\
	$(top_builddir)/lib/utils/libreffs_utils.la	\
	$(top_builddir)/lib/trace/libreffs_trace.la	\
	$(top_builddir)/lib/backends/libbackends.la	\
	$(top_builddir)/lib/xdr/libreffs_xdr.la		\
	-lxxhash -lpthread				\
	$(URCU_LIBS) $(URCU_CDS_LIBS) $(FUSE_LIBS)	\
	$(TIRPC_LIBS) $(ZLIB_LIBS) $(UUID_LIBS)		\
	$(OPENSSL_LIBS)					\
	$(URING_LIBS)					\
	$(ZSTD_LIBS)					\
	$(HDR_HISTOGRAM_LIBS) $(JEMALLOC_LIBS)

# migration_record_test exercises the dual-index lfht primitives;
# parallel LDADD to trust_stateid_test for consistency.
migration_record_test_LDADD = \
	@CHECK_LIBS@					\
	$(top_builddir)/lib/tests/libreffs_test.la	\
	$(top_builddir)/lib/nfs4/server/libreffs_nfs4_server.la	\
	$(top_builddir)/lib/nfs4/dstore/libreffs_dstore.la	\
	$(top_builddir)/lib/nfs4/ps/libreffs_nfs4_ps.la	\
	$(top_builddir)/lib/ec/libreffs_ec.la		\
	$(top_builddir)/lib/nfs4/client/libreffs_nfs4_client.la \
	$(top_builddir)/lib/tls/libreffs_tls.la	\
	$(top_builddir)/lib/nlm/libnlm.la		\
	$(top_builddir)/lib/nsm/libnsm.la		\
	$(top_builddir)/lib/fs/libreffs_fs.la		\
	$(top_builddir)/lib/rpc/libreffs_rpc.la		\
	$(top_builddir)/lib/io/libreffs_io.la		\
	$(top_builddir)/lib/utils/libreffs_utils.la	\
	$(top_builddir)/lib/trace/libreffs_trace.la	\
	$(top_builddir)/lib/backends/libbackends.la	\
	$(top_builddir)/lib/xdr/libreffs_xdr.la		\
	-lxxhash -lpthread				\
	$(URCU_LIBS) $(URCU_CDS_LIBS) $(FUSE_LIBS)	\
	$(TIRPC_LIBS) $(ZLIB_LIBS) $(UUID_LIBS)		\
	$(OPENSSL_LIBS)					\
	$(URING_LIBS)					\
	$(ZSTD_LIBS)					\
	$(HDR_HISTOGRAM_LIBS) $(JEMALLOC_LIBS)

# proxy_stateid_test is a pure value-primitive unit test; it does not
# need the fs / nfs4 harnesses but does pull in libreffs_test for the
# reffs_test_run_suite wrapper (which configures Check for CK_NOFORK
# and registers the thread for RCU).  Keeping the LDADD parallel to
# trust_stateid_test makes it easy to diff when the two slices'
# implementations need to share helpers.
proxy_stateid_test_LDADD = \
	@CHECK_LIBS@					\
	$(top_builddir)/lib/tests/libreffs_test.la	\
	$(top_builddir)/lib/nfs4/server/libreffs_nfs4_server.la	\
	$(top_builddir)/lib/nfs4/dstore/libreffs_dstore.la	\
	$(top_builddir)/lib/nfs4/ps/libreffs_nfs4_ps.la	\
	$(top_builddir)/lib/ec/libreffs_ec.la		\
	$(top_builddir)/lib/nfs4/client/libreffs_nfs4_client.la \
	$(top_builddir)/lib/tls/libreffs_tls.la	\
	$(top_builddir)/lib/nlm/libnlm.la		\
	$(top_builddir)/lib/nsm/libnsm.la		\
	$(top_builddir)/lib/fs/libreffs_fs.la		\
	$(top_builddir)/lib/rpc/libreffs_rpc.la		\
	$(top_builddir)/lib/io/libreffs_io.la		\
	$(top_builddir)/lib/utils/libreffs_utils.la	\
	$(top_builddir)/lib/trace/libreffs_trace.la	\
	$(top_builddir)/lib/backends/libbackends.la	\
	$(top_builddir)/lib/xdr/libreffs_xdr.la		\
	-lxxhash -lpthread				\
	$(URCU_LIBS) $(URCU_CDS_LIBS) $(FUSE_LIBS)	\
	$(TIRPC_LIBS) $(ZLIB_LIBS) $(UUID_LIBS)		\
	$(OPENSSL_LIBS)					\
	$(URING_LIBS)					\
	$(ZSTD_LIBS)					\
	$(HDR_HISTOGRAM_LIBS) $(JEMALLOC_LIBS)

TESTS = \
	bitmap \
	cb_pending \
	chunk_checksum_test \
	chunk_test \
	chunk_repair_test \
	compound_async \
	default_coding_dispatch_test \
	delegation_lifecycle \
	errors \
	file_ops \
	getdeviceinfo_notify_test \
	inband_io_test \
	inband_io_ops_test \
	inband_layout_test \
	inband_layout_coded_test \
	inband_layout_coded_size_test \
	inband_layout_truncate_test \
	inband_layout_v3_test \
	layout_conflict_scan_test \
	layout_shard_size_test \
	lock_test \
	nfs3_inband_test \
	nfs4_client_persist \
	nfs4_session \
	migration_record_test \
	namespace_layout_guard_test \
	open_trunc_test \
	proxy_registration_test \
	proxy_stateid_test \
	reflected_getattr_test \
	sec_label \
	setattr_layouthint_test \
	stateid_unhash \
	task_state \
	trust_stateid_test \
	wrongsec_test
