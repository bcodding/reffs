<!--
SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Plan: MDS InBand I/O through the PS engine

Status: **design decisions taken by Ben 2026-11-18** (all twelve as
recommended, section 7). First rig run passed 2026-11-18
(findings/rig-run-1.md). Decision 3 answered by Tom 2026-11-18: (a),
on AUTH_SYS (section 4.7). **Slices 1-11 are committed on the branch
(nineteen commits, head 2ea2bd955498, 2026-11-19).** Where the code
differs from this text, section 10 ("As built") is right; the
passages it overrides carry an "As built" note.
Written 2026-11-18 against reffs `main`
872381182c8ed72cf2562853e0b8335fd9fa9c69. Worktree
/devel/reffs-worktrees/mds-inband-engine (branch `mds-inband-engine`)
holds a copy at `.claude/design/mds-inband-engine.md`, uncommitted.

Supporting findings (file:line for every claim below) are in
/home/bcodding/reffs-mds-io/findings/:
engine-fit.md (planner's own reading, and the answers to the [?]
items), engine-callers.md, mds-data-paths.md, mds-layout-machinery.md,
ffv2-chunk-trust.md, test-infra.md.

Paths below are relative to /devel/reffs unless absolute.

## 0. What the reading changed

Four findings shape the plan. All are in findings/engine-fit.md.

1. **The engine has no range I/O for layouts without parity.** The
   per-stripe primitives return -EINVAL when `m <= 0`
   (`lib/nfs4/ps/ec_pipeline.c:1418`, `:1758`). Mirrored layouts, the
   default shape and the rig's shape, are handled only by the
   whole-file entry points. The rig fix therefore adds byte-range
   mirror I/O to the engine; it does not reuse existing stripe code.
2. **The engine has never done RFC 8435 striping.** Its ffv1 decode
   keeps only the first data server of each mirror
   (`lib/nfs4/client/mds_layout.c:321-337`), and its own STRIPE
   encoding is dense, where RFC 8435 S6 is sparse. What
   `layoutget_build_v1` hands a Linux client (M mirrors x W sparse
   stripes) has no engine code today.
3. **ffv2 CHUNK I/O needs a stateid the DS trusts, and the MDS has
   none.** Every CHUNK op rejects special stateids
   (`lib/nfs4/server/chunk.c:120-123`). The engine's FINALIZE and
   COMMIT always send zeros (`lib/nfs4/ps/chunk_io.c:711-715`,
   `:803-807`). By reading, they fail against a reffs DS on this
   commit; not run. MDS-originated ffv2 I/O needs an identity of the
   MDS's own (decision 3, settled as (a) in 4.7).
4. **DS replies are thrown away.** `ds_write` ignores count, committed
   and the verifier; `ds_read` ignores eof (`lib/nfs4/ps/ds_io.c:152-236`).

The consequence for the ordering: slices 1-5 fix every ffv1 layout
without parity (single file, N mirrors, striped) on NFSv3, NFSv4 and
local dstores. The engine's existing EC code comes into play at slice
10. ffv2 is slice 12, gated.

## 1. Tests first

### 1.1 Test infrastructure (new; each item is a plan deliverable)

| # | Item | Where | Why |
|---|---|---|---|
| T1 | In-process fake NFSv3 DS: a libtirpc `svctcp` server on an ephemeral loopback port in a test thread, serving NULL / READ / WRITE / COMMIT from memory. Knobs: short write, UNSTABLE reply, verifier change, fixed nfsstat3, delay. Records the AUTH_SYS uid/gid of every call. | `lib/nfs4/ps/tests/fake_ds3.c`, `.h` | `ds_io.c` has no seam (findings/test-infra.md 1.0). Needed to test reply parsing and that fenced credentials reach the wire. |
| T2 | Memory transport for the engine's new transport vtable (4.1): N in-memory "files", per-file fault injection, call log. | `lib/nfs4/ps/tests/mem_xprt.c`, `.h` | Drives every layout shape end to end in a unit test without sockets. |
| T3 | `dstore_mock` read/write/commit, opt-in. Reused from notes/narrow-fix.patch (`dstore_mock_enable_io()`, 64 KiB store, counters, last uid/gid), extended to one store per FH so N-mirror segments work. `mock_layout_segments_alloc_shape(nfiles, k, m, type, stripe_unit)`. | `lib/nfs4/tests/dstore_mock.c`, `.h` | The existing helper builds only one segment with one file and zero FH/uid/k/m. |
| T4 | Shared compound builder for op-handler tests, lifted from the private `cm_alloc` in `open_trunc_test.c:62`. New tests use it; existing tests are not converted. | `lib/nfs4/tests/nfs4_test_harness.h` | No shared builder exists; `nfs4_op_read` / `nfs4_op_write` are called by no test today. |
| T5 | NFSv3 op harness: `lib/nfs3/nfs3_internal.h` declaring `nfs3_op_read` / `nfs3_op_write` (made non-static), plus a helper that builds an `rpc_trans` with args/res. Re-enable `TESTS` in `lib/nfs3/tests/Makefile.am`. | `lib/nfs3/`, `lib/nfs3/tests/` | No NFSv3 handler test exists (findings/test-infra.md 3.4). Open decision 10. |
| T6 | `ec_demo mds-read --file N --output F [--offset --size]` and `mds-write --file N --input F [--offset]`, wrapping the existing `mds_file_read` / `mds_file_write`. | `tools/ec_demo.c` | `bigfile` is the only MDS-I/O subcommand and it only writes and re-reads its own pattern. CI needs "write by layout, read by MDS" and the reverse without a kernel mount. |
| T7 | `scripts/test_inband_local.sh`: one DS reffsd and one MDS reffsd on loopback ports (the rig's topology), driven by ec_demo and by reading the DS backing files. Target `inband` in `Makefile.ci`, added to `full`. | `scripts/`, `Makefile.ci` | Default CI is standalone and never reaches an InBand site (findings/test-infra.md 6.2). |

### 1.2 Unit tests

Names are final; each is written failing before its slice's code.

**`lib/nfs4/ps/tests/ds_io_test.c`** (slice 1, uses T1)
- `test_ds_write_reports_count_committed_verf`
- `test_ds_write_short_count_returned` (DS writes half; caller sees half)
- `test_ds_write_unstable_reply_commits_and_checks_verf` (reply UNSTABLE: COMMIT sent, verifier compared)
- `test_ds_write_verf_change_is_eio`
- `test_ds_write_nospc_maps_to_enospc`, `test_ds_write_acces_maps_to_eacces`
- `test_ds_read_reports_eof`, `test_ds_read_short_without_eof`
- `test_ds_conn_uses_given_cred` (uid/gid on the wire), `test_ds_conn_set_cred_changes_cred`
- `test_ds_call_timeout_is_per_conn` (fake delays; 1 s timeout returns -ETIMEDOUT inside the 2 s budget)
- `test_legacy_ds_write_fails_on_short_count` (the old signature no longer reports a short write as success)

**`lib/nfs4/ps/tests/ec_io_test.c`** (slice 2, uses T2)

Single file:
- `test_single_write_then_read_roundtrip`
- `test_single_read_at_eof_returns_zero_eof_true`
- `test_single_read_clamped_to_size`, `test_single_read_hole_zero_filled`
- `test_single_write_short_is_continued`, `test_single_write_no_progress_is_eio`

N mirrors:
- `test_mirror_write_reaches_every_mirror` (N = 2, 3, 6)
- `test_mirror_write_one_fails_returns_eio_and_reports` (error callback called once, with that mirror index)
- `test_mirror_write_min_count_wins`
- `test_mirror_read_uses_one_mirror`
- `test_mirror_read_fails_over`, `test_mirror_read_all_fail_is_eio`
- `test_mirror_read_prefers_efficiency`
- `test_mirror_read_never_zero_bytes_without_eof`

Striped (RFC 8435 S6 sparse), M x W:
- `test_stripe_map_offsets` (table: unit 4096, W = 3; logical offset L lands in file `(L / unit) % W` at physical offset L)
- `test_stripe_write_spans_units` (one write over three stripe units touches three files at the right offsets)
- `test_stripe_mirrored_grid` (M = 2, W = 3: file index `m * W + w`, both mirrors written)
- `test_stripe_read_reassembles`, `test_stripe_read_hole_in_one_file`
- `test_stripe_remainder_files_untouched` (ls_nfiles % W files never addressed)

General:
- `test_log_sink_receives_messages`, `test_default_log_sink_is_stderr`
- `test_zero_length_io_is_noop`, `test_offset_overflow_is_einval`

**`lib/nfs4/tests/inband_layout_test.c`** (slice 3; pure functions plus T3)
- `test_v1_grid_matches_layoutget` (the same segment through `layoutget_build_v1` and through the snapshot; decode the XDR body and compare file order, M, W, stripe unit, uid/gid, FH)
- `test_v1_grid_width_clamped`, `test_v1_grid_width1_unit_zero`
- `test_coding_resolve_shared_with_layoutget` (default_coding set / unset / REPLICATED)
- `test_snapshot_copies_under_attr_mutex` (snapshot survives the segment array being rewritten afterwards)
- `test_snapshot_no_segments_is_enoent`
- `test_snapshot_multi_segment_is_refused`
- `test_snapshot_v1_with_parity_is_refused_until_slice10`
- `test_snapshot_ffv2_is_refused_until_slice12`
- `test_snapshot_files_layout_is_sparse_stripe`
- `test_resolve_picks_transport_per_dstore` (nfsv3 -> conn, nfsv4 -> vtable, local -> vtable)
- `test_resolve_missing_dstore_is_eio`, `test_resolve_disconnected_dstore_fails_fast`

**`lib/nfs4/tests/inband_io_test.c`** (slice 4; test shape reused from the narrow fix, uses T3 and T4)
- `test_write_reaches_ds_not_local` (asserts `i_db` stays NULL)
- `test_read_comes_from_ds`
- `test_write_six_mirrors_all_written` (default `layout_width`)
- `test_read_six_mirrors_nfsv4_vtable_still_works` (the regression the narrow fix's review found)
- `test_write_striped_grid`
- `test_write_uses_fenced_creds` (ldf_uid / ldf_gid, not the caller's)
- `test_write_ds_down_is_nfs4err_io_not_delay`
- `test_read_ds_down_is_nfs4err_io`
- `test_unsupported_shape_is_io_not_local` (ffv2 segment: NFS4ERR_IO, `i_db` NULL, no DS call)
- `test_write_updates_size_mtime_ctime_change`
- `test_write_reply_file_sync_and_verifier`
- `test_write_clears_suid_sgid`
- `test_read_eof_from_inode_size`, `test_read_zero_length`
- `test_no_layout_uses_local_path` (unchanged behaviour)
- `test_fence_race_retries_once` (first DS reply EACCES, creds rotated, second attempt succeeds)
- `test_concurrent_mirror_writes_serialised` (two threads, overlapping range, both mirrors end identical)

**`lib/nfs4/dstore/tests/dstore_local_io_test.c`** (slice 4a)
- `test_local_write_then_read`, `test_local_read_past_eof`, `test_local_stale_fh`, `test_local_write_extends_ds_inode_size`

**`lib/nfs3/tests/nfs3_inband_test.c`** (slice 5, uses T5)
- `test_v3_write_reaches_ds`, `test_v3_read_comes_from_ds`
- `test_v3_write_reply_has_verifier`, `test_v3_write_fills_wcc_before`
- `test_v3_write_clears_suid_sgid`
- `test_v3_read_count_clamped`
- `test_v3_ds_down_is_nfs3err_io_not_jukebox`
- `test_v3_unsupported_shape_is_io_not_local`

**`lib/nfs4/dstore/tests/dstore_conn_pool_test.c`** (slice 6, uses T1)
- `test_checkout_connects_once_then_reuses`
- `test_checkout_sets_cred_each_time`
- `test_concurrent_checkouts_get_distinct_conns`
- `test_pool_cap_overflow_conn_is_closed_on_checkin`
- `test_failed_conn_is_not_returned`
- `test_reconnect_generation_discards_idle`
- `test_pool_destroyed_with_dstore` (LSAN)
- `test_checkout_on_disconnected_dstore_is_enotconn`

Later slices list their tests in section 6.

### 1.3 Functional tests on Ben's rig

The rig runs a build of `/devel/reffs-worktrees/bulk-layoutrecall`,
so they need the MDS swapped for a build of `mds-inband-engine`. Since
2026-11-18 Ben allows the agent to do that and to mount from this host
(DIRECTIVES.md).

**Run 2026-11-18, slices 1-5: findings/rig-run-1.md.** What it changed
here:
- F1 as written cannot run on this branch: `errinject` and
  `layoutrecall` are probe commands of bulk-layoutrecall only. Use
  `sb-set-layout-types --id 1 --layout-types none` around the I/O to
  push a 4.2 client onto the MDS for a file that has a segment.
  Passed that way, and F2 with it.
- F3's mount options work. F3 must write to a file that already has
  a layout (create and write it on the 4.2 mount first); passed that
  way. Written as below, on a new file, it shows the 4.10 case and
  fails until slice 7, for the NFSv3 reader too. With slice 7
  (4afe6e633d48) it passes: run 2 in findings/rig-run-1.md.

F1, the original repro (ffv1, one NFSv3 dstore, NFSv4.2 client). After slice 4:

    sudo mount -t nfs -o vers=4.2 127.0.0.1:/ /mnt/reffs
    python3 - <<'EOF'
    import os, mmap, subprocess
    P = ['python3', '/devel/reffs-worktrees/mds-inband-engine/build/scripts/reffs-probe.py', '--host', '127.0.0.1']
    F = '/mnt/reffs/mds-coherence'
    buf = mmap.mmap(-1, 1 << 20); buf.write(os.urandom(1 << 20))
    fd = os.open(F, os.O_RDWR | os.O_CREAT | os.O_DIRECT, 0o644); ino = os.fstat(fd).st_ino
    os.pwrite(fd, buf, 0)                                   # via DS
    subprocess.run(P + ['layoutrecall', '--type', 'file', '--sb-id', '1', '--ino', str(ino),
                        '--interval-ms', '1000', '--limit-ms', '10000', '--wait'])
    subprocess.run(P + ['errinject', '--sb-id', '1', '--ino', str(ino), '--ops', 'layoutget',
                        '--status', '10059', '--client-addr', '127.0.0.1'])
    pat = mmap.mmap(-1, 4096); pat.write(b'M' * 4096)
    os.pwrite(fd, pat, 4096)                                # via MDS
    got = os.pread(fd, 4096, 4096)                          # via MDS
    print('ino', ino, 'mds-read-ok', got == b'M' * 4096)
    EOF

Expected:

    grep -rlc 'MMMMMMMMMMMMMMMM' /tmp/reffs-bulk-recall/ds/data      # one file
    ls -l /tmp/reffs-bulk-recall/mds/data/sb_1/ino_<ino>.dat         # absent, or unchanged from before the write

F2, read back through the DS. Clear the injection the same way it was
set (Ben knows the probe's clear form), then:

    echo 3 | sudo tee /proc/sys/vm/drop_caches
    dd if=/mnt/reffs/mds-coherence bs=4096 skip=1 count=1 iflag=direct | od -c | head -2   # 'M'

F3, NFSv3 client (never has a layout). After slice 5. The mount
options are not verified against a server with
`register_with_rpcbind = false`:

    sudo mount -t nfs -o vers=3,proto=tcp,port=2049,mountport=2049,nolock 127.0.0.1:/ /mnt/reffs3
    dd if=/dev/urandom of=/tmp/v3.bin bs=1M count=4
    dd if=/tmp/v3.bin of=/mnt/reffs3/v3-inband bs=64k oflag=direct
    cmp /tmp/v3.bin /mnt/reffs3/v3-inband
    cmp /tmp/v3.bin /mnt/reffs/v3-inband        # 4.2 mount: through the DS layout

F4, N mirrors and stripes. Needs a second rig config (Ben's choice
whether to run): `scripts/run_mds_validate.sh --layout ffv1
--layout-width 3` with three DS exports for mirrors, and
`--layout-width 6 --stripe-width 3` for a 2 x 3 grid. Then F1-F3
again, plus `scripts/stripe_pattern.py write` on the 4.2 mount,
`verify` on the v3 mount, and `verify-ds` on the DS backing
directories.

### 1.4 CI

- `make check`: all unit tests above; each under 2 s (T1 uses 1 s
  timeouts and loopback).
- `make -f Makefile.ci inband` (new, T7), also run by `full`:

  | Case | Config | Write | Read / verify |
  |---|---|---|---|
  | single | ffv1, 1 NFSv3 DS | `ec_demo mds-write` | DS backing file bytes; `ec_demo get --layout v1` |
  | single, reverse | same | `ec_demo put --layout v1` | `ec_demo mds-read` + `cmp` |
  | 3 mirrors | ffv1, layout_width 3 | `ec_demo mds-write` | all three DS backing files identical; `mds-read` |
  | 2 x 3 grid | ffv1, layout_width 6, stripe_width 3 | `ec_demo mds-write` of a `stripe_pattern.py` file | `stripe_pattern.py verify-ds`; `mds-read` |
  | combined | role combined, local dstore, ffv1 | `mds-write` | `mds-read`; DS sb backing file |
  | DS down | single, DS killed | `mds-write` | exits non-zero with NFS4ERR_IO inside 15 s; MDS local store has no data file for the inode |
  | ffv1 RS 4+2, Mojette 4+2 | default_coding set | slice 10 | slice 10 |
  | ffv2 RS, Mojette, mirrored | ffv2 | slice 12 | slice 12 |

- `make -f Makefile.ci full` and the GitHub workflow keep passing; no
  RPC wire format of reffsd changes, so `ci_integration_test.sh` is a
  regression check only.

## 2. Impact on existing tests

Baseline: `make -j4 check`, 172 programs, all passing on this commit
(DIRECTIVES.md; the survey counted 175 `TESTS` names; the difference is
optional features and was not chased).

| Test | Compiles | Passes | Why |
|---|---|---|---|
| `lib/nfs4/ps/tests/ec_pipeline_dispatch_test.c` | yes | yes | Slice 10 makes `ec_pipeline.c` include `ec_pipeline_internal.h` so there is one `struct ec_context`; new fields go at the end and the test's stack context zero-fills them. Until slice 10 the struct is untouched. |
| `ps_proxy_pipeline_write_test`, `_commit_test`, `ps_proxy_creds_forward_test`, `ps_proxy_kick_test` | yes | yes | They override the weak `mds_compound_send_with_auth` and stop at the first LAYOUTGET. The existing entry points keep their signatures and still call LAYOUTGET first. |
| `ec_pipeline_range_test`, `ec_pipeline_stripe_test` | yes | yes | Pure arithmetic replicas; they call no reffs code. |
| `ps_shortcircuit_test` | yes | yes | Not touched; the MDS does not use ps_shortcircuit (4.4). |
| `lib/nfs4/tests/reflected_getattr_test.c` (`test_layoutget_build_v1_grid` and others) | yes | yes | Slice 3 extracts the grid arithmetic from `layoutget_build_v1` into a helper; the emitted XDR is identical and this test is the check. |
| `default_coding_dispatch_test` | yes | yes | `default_coding_resolve_segment` is unchanged; a new helper wraps the dispatch at `layout.c:2944-2955`. |
| `layout_conflict_scan_test`, `reflected_getattr_test` (dstore_mock users) | yes | yes | Mock I/O is opt-in; default vtable still has NULL read/write. |
| `lib/nfs4/dstore/tests/dstore_test.c`, `ds_renewal_test.c` | yes | yes | They assert vtable selection, which does not change. Slice 6 adds pool init/teardown inside `dstore_alloc` / `dstore_free_rcu`; LSAN covers it. |
| `chunk_test.c` `test_named_non_chunk_ops_rejected_on_chunked_file` | yes | yes | DS-side gate, untouched. Relevant to slice 12: plain READ/WRITE on a chunked DS file is refused except on the control session. |
| `lib/nfs4/tests/file_ops.c` | yes | yes | Works on `i_db` of an inode with no layout; slice 8's guards fire only when layout segments exist. |
| `lib/fs/tests/layout_segment_test.c`, `rocksdb_test.c` | yes | yes | No on-disk change in this series (open decision 4 would change that). |
| `scripts/ec_failure_modes_bitflip.sh` and other ec_demo scripts | n/a | unchanged | Default log sink stays stderr with the same text. |

No existing test needs editing. One behaviour of existing code changes
on purpose: the legacy `ds_write` returns -EIO on a short DS write
instead of 0 (slice 1). ec_demo and the PS get that; it is covered by
`test_legacy_ds_write_fails_on_short_count`.

## 3. RFC citations

| Topic | Citation |
|---|---|
| I/O goes to the MDS after NFS4ERR_LAYOUTUNAVAILABLE | RFC 8435 S5.1.1 |
| NO_IO_THRU_MDS is a hint | RFC 8435 S5.1.2 |
| Stripe count is the length of ffm_data_servers; unit 0 when one stripe | RFC 8435 S5.1 |
| Sparse mapping: physical offset = logical offset | RFC 8435 S6 |
| Writes update every mirror; one failure fails the operation | RFC 8435 S8.2.2 |
| MDS decides what to do with an errant mirror | RFC 8435 S8.2.3 |
| A stable write to the MDS must be propagated stably before the reply; after COMMIT all replicas hold the data | RFC 8435 S8.2.4 |
| Reads may use any mirror | RFC 8435 S8.1 |
| MDS must recall writable layouts while it repairs / rewrites | RFC 8435 S7, S8.3 |
| Loosely coupled: DS I/O uses the anonymous stateid; fencing by synthetic uid/gid | RFC 8435 S2.2, S2.3.1 |
| Tightly coupled: stateids made known to the DS by the control protocol | RFC 8435 S2.3.2; draft-haynes-nfsv4-flexfiles-v2 (tight-coupling control session, TRUST_STATEID) |
| After a recall the client continues through the MDS | RFC 8881 S12.5.1 |
| Modifying a file does not by itself conflict with a layout on it | RFC 8881 S12.5.1 |
| Recall when the layout cannot serve its function | RFC 8881 S12.5.5 |
| MDS write propagation: after a synchronous WRITE or COMMIT the storage devices must give out the new data, else recall before replying | RFC 8881 S12.5.7 |
| WRITE reply: count, committed, writeverf | RFC 8881 S18.32.3-4; RFC 1813 S3.3.7 |
| READ eof | RFC 8881 S18.22.3; RFC 1813 S3.3.6 |
| COMMIT and the verifier | RFC 8881 S18.3.3; RFC 1813 S3.3.21 |
| READ_PLUS, SEEK, ALLOCATE, DEALLOCATE, COPY, CLONE | RFC 7862 S15.10, S15.11, S15.1, S15.4, S15.2, S15.13 |
| NFS4ERR_DELAY only for transient server conditions | RFC 8881 S15.1.1.3 |

RFC 1813 is not in ~/rfcs/wg/rfc/ (the prompt lists it; only 7862,
8435 and 8881 are there). Its three section numbers above are from
memory and were not checked against the text. All other citations
were checked against the local files.

## 4. Design, by question

### 4.1 Entry point (question 1)

As built: the glue is `lib/nfs4/dstore/mds_inband.c`
(`mds_inband_read/write/truncate`), not `lib/nfs4/server`, so lib/nfs3
can call it; and CODED does not go through the stripe primitives or a
"layout source" in `struct ec_context` (10.5). `ec_pipeline.c` is
untouched by the whole series.

New public header `lib/nfs4/ps/ec_pipeline.h` (the header
proxy-server.md action item 1 and mirror-lifecycle slices F / G2b wait
for). New source `lib/nfs4/ps/ec_io.c` in `libreffs_nfs4_ps.la`.

    struct ec_io_file {                 /* one DS data file */
            uint8_t   eif_fh[128];
            uint32_t  eif_fh_len;
            uint32_t  eif_uid, eif_gid; /* fenced credentials */
            uint32_t  eif_efficiency;
            uint32_t  eif_flags;        /* FFV2_DS_FLAGS_* */
            const struct ec_io_xprt_ops *eif_ops;
            void     *eif_xprt;         /* owned by the caller */
    };

    enum ec_io_shape {
            EC_IO_MIRROR,   /* M full copies; W == 1 */
            EC_IO_SPARSE,   /* M mirrors x W sparse stripes (RFC 8435 S6) */
            EC_IO_CODED,    /* k data + m parity shards (slice 10) */
    };

    struct ec_io_xprt_ops {             /* byte transport for one file */
            int (*read)(void *xprt, const struct ec_io_file *f, uint64_t off,
                        void *buf, uint32_t len, uint32_t *nread, bool *eof);
            int (*write)(void *xprt, const struct ec_io_file *f, uint64_t off,
                         const void *buf, uint32_t len, uint32_t *nwritten);
    };

    struct ec_io_layout {
            enum ec_io_shape     eil_shape;
            layouttype4          eil_layout_type;
            uint32_t             eil_nmirrors;     /* M */
            uint32_t             eil_width;        /* W */
            uint32_t             eil_stripe_unit;
            uint32_t             eil_k, eil_m;     /* CODED */
            enum ec_encoding_type eil_encoding;    /* CODED */
            uint32_t             eil_shard_size;   /* CODED */
            uint32_t             eil_nfiles;
            struct ec_io_file   *eil_files;        /* index m * W + w */
            void (*eil_report)(void *arg, uint32_t file_idx, int err,
                               bool is_write);
            int  (*eil_refresh)(void *arg, struct ec_io_layout *l);
            void  *eil_arg;
    };

    int ec_io_read(struct ec_io_layout *l, uint64_t off, void *buf,
                   uint32_t len, uint64_t file_size, bool size_is_exact,
                   uint32_t *nread, bool *eof);
    int ec_io_write(struct ec_io_layout *l, uint64_t off, const void *buf,
                    uint32_t len, uint32_t *nwritten);
    void ec_log_set_sink(void (*sink)(int level, const char *msg));

The MDS calls `ec_io_read` / `ec_io_write` with a layout it built
(4.2) and transports it resolved (4.3). No `mds_session`, no
`mds_file`, no LAYOUTGET.

Separation from `mds_session`:
- Slices 2-9 do not touch `ec_pipeline.c` at all. MIRROR and SPARSE
  need none of its code; they need `ds_io.c` (slice 1) and new range
  logic.
- Slice 10 gives `struct ec_context` a small "layout source" (refresh
  and report callbacks) so `ec_read_stripe_with_file` /
  `ec_write_stripe_with_file` stop calling `mds_layout_get` /
  `mds_layout_error` directly when a prebuilt context is passed. The
  upstream source is the default and wraps today's calls, so the
  existing signatures and behaviour stay. `ec_pipeline.c` includes
  `ec_pipeline_internal.h` and the hand-mirrored struct goes away.
  `EC_IO_CODED` is then built on the two stripe primitives with a
  shared context, the way `ec_write_encoding_range` does it
  (`ec_pipeline.c:2367-2516`).

Every current caller (full inventory: findings/engine-callers.md):

| Caller | Entry | Effect |
|---|---|---|
| `lib/nfs4/ps/ps_proxy_ops.c:2319` `ps_proxy_pipeline_read` | `ec_read_encoding_with_file` | None. Signature and LAYOUTGET path unchanged. |
| `ps_proxy_ops.c:2605`, `:2639`, `:2659` `pwb_flush_range_locked` | `ec_read_stripe_with_file`, `ec_write_stripe_with_file` (ctx NULL) | None until slice 10; then same behaviour through the default upstream source. |
| `ps_proxy_ops.c:3110` close flush | `ec_write_encoding_with_file` | None. |
| `tools/ec_demo.c` `write` / `read` / `verify` / `write_verify` / `repair` / `put` / `get` / `check` | path-based `ec_*_encoding`, `_range`, `ec_repair_encoding`, `plain_*` | None, except slice 1: a short DS write is now an error. Slice T6 adds two subcommands. |
| `lib/nfs4/ps/tests/ec_pipeline_dispatch_test.c` | `ec_chunk_write` / `ec_chunk_read` with a stack `ec_context` | Compiles and passes; see section 2. |
| `lib/nfs4/client/tests/ec_layout_checksum_test.c` | `ec_layout_validate_checksums` | None. |
| `ec_write`, `ec_read` | no callers | Left alone. |

Linking: reffsd already links the ps, client and ec libraries, and
`lib/nfs4/server/file.c` already calls `ps_proxy_pipeline_*`
(findings/engine-callers.md item 9). `lib/nfs4/tests` already has
`libreffs_nfs4_ps.la` in its LDADD. No new library dependency.

### 4.2 Layout construction (question 2)

New `lib/nfs4/server/mds_inband.c` (+ `lib/nfs4/include/nfs4/mds_inband.h`).

`mds_inband_snapshot(inode, &snap)`:
1. Lock `i_attr_mutex`. If `i_layout_segments` is NULL or
   `lss_count == 0`: unlock, return -ENOENT (the caller uses the local
   path, as today).
2. `lss_count != 1`: unlock, -ENOTSUP. Nothing creates a second
   segment today (findings/mds-layout-machinery.md 5.6);
   NOT_NOW_BROWN_COW marker for continuations. One sanity check on the
   single segment: `ls_offset == 0`.
3. Copy the segment header and all `ls_nfiles` entries (dstore id, FH,
   uid, gid, flags, `ldf_stale`) into the snapshot. Record `lss_gen`.
   Unlock. Nothing points into `i_layout_segments` after this.
4. Derive the shape with the **same functions LAYOUTGET uses**, so the
   two cannot drift:
   - `layout_v1_grid(ls_nfiles, ss_stripe_width, ls_stripe_unit, &M,
     &W, &unit)`: extracted verbatim from `layout.c:1546-1571` and
     called from `layoutget_build_v1` and from here.
   - `layout_segment_coding(sb, seg)`: extracted from
     `layout.c:2944-2955`, called from the LAYOUTGET dispatch and from
     here.

Mapping:

| `ls_layout_type` | Condition | Shape | Geometry |
|---|---|---|---|
| LAYOUT4_FLEX_FILES | `ls_m == 0` | MIRROR if W == 1, else SPARSE | M, W, unit from `layout_v1_grid`; file index `m * W + w`; remainder files excluded |
| LAYOUT4_FLEX_FILES | `ls_m > 0` | CODED (slice 10; -ENOTSUP before) | k = ls_k, m = ls_m, encoding from `layout_segment_coding`, shard size 4096, files 0..k+m-1, NFSv3 placement `stripe * ds_stride` |
| LAYOUT4_NFSV4_1_FILES | any | SPARSE, M = 1 | W = ls_nfiles, unit = ls_stripe_unit or 1 MiB (`layout.c:1468-1472`) |
| LAYOUT4_FLEX_FILES_V2 | any | CODED over CHUNK (slice 12; -ENOTSUP before) | k, m, encoding as above; chunk size 4096 (the hard-coded `ffv2m_striping_unit_size`); REPLICATED / PASSTHROUGH as the engine defines them |

Points that need saying:
- **ffv1 with `ls_m == 0` is read as RFC 8435 says**, because that is
  what LAYOUTGET told the client. Files written by `ec_demo --layout
  v1 --encoding stripe|rs` on an export with no `default_coding` use
  the engine's private dense placement and will not read correctly
  through the MDS; neither will a file written by `ec_demo put`, which
  fills mirror 0 only. Open decision 1.
- **ffv1 with `ls_m > 0`** means the export declared a coding. The v1
  body still tells a Linux client "k+m mirrors". The plan follows
  `ls_k` / `ls_m` (what ec_demo and `layout_shard_to_file_size` do).
  Open decision 2.
- **Stripe width is server-wide and not stored.** The snapshot reads
  `ss_stripe_width` at I/O time exactly as LAYOUTGET does at grant
  time. If an admin changes `stripe_width` in the TOML and restarts,
  both change together; existing files are then misread by clients and
  MDS alike. Pre-existing; noted, not fixed here.
- **Encoding type is not stored** either; it follows the export's
  current `default_coding`. Same caveat. Open decision 4.
- **Shard size** is not on the wire. The MDS assumes 4096 (the PS
  constant and the ffv2 striping unit). Files written with another
  `--shard-size` are outside what the layout describes.

### 4.3 Devices and connections (question 3)

Resolution: `dstore_find(ldf_dstore_id)` per file, reference held for
the I/O, `dstore_put` after. No GETDEVICEINFO; the device id is just
the dstore id (`layout.c:816-837`).

Transport per file, chosen from the dstore:

| Dstore | Transport | Credentials |
|---|---|---|
| `dstore_ops_nfsv3` | engine `ds_conn` + `ds_io.c` (slice 1) | AUTH_SYS `ldf_uid` / `ldf_gid` |
| `dstore_ops_nfsv4` | adapter over the existing vtable `.read` / `.write` | session default, anonymous stateid (as today) |
| `dstore_ops_local` | adapter over new vtable `.read` / `.write` (slice 4a) | none; see 4.4 |
| mock (tests) | vtable | recorded |

So NFSv4 dstores keep working exactly as before, now for every mirror
instead of file 0.

Connections for NFSv3 dstores. Three options were weighed:

| Option | Cost per I/O | Locking | Verdict |
|---|---|---|---|
| The dstore's `ds_clnt` with a per-call AUTH swap (the narrow fix) | none | `ds_clnt_mutex` held for the whole RPC; data I/O queues behind and ahead of control ops and the keep-alive | Rejected; this is the hold-time concern. |
| Per-call `ds_connect` / `ds_disconnect` | TCP connect (+ portmap when port is 0 or 2049) per mirror per I/O | none | Used in slices 4-5 only, as the simplest correct thing. |
| A pool of data connections per dstore | none in steady state; one `authsys_create` per checkout | pool mutex held only to pop / push, never across an RPC | Slice 6. |

Slice 6 design, `lib/nfs4/dstore/dstore_conn_pool.c`:
- `struct dstore` gains `ds_io_pool`: a mutex, an idle list of
  `struct ds_conn`, an idle count, and `ds_io_gen`.
- `dstore_io_checkout(ds, uid, gid, &dc)`: pop an idle connection or
  `ds_connect` a new one; set its AUTH to (uid, gid). The caller owns
  it exclusively until checkin, so `ds_read` / `ds_write` need no lock.
- `dstore_io_checkin(ds, dc, ok)`: if `!ok`, or the connection's
  generation is not `ds_io_gen`, or the idle list already holds
  `DSTORE_IO_POOL_MAX` (8): `ds_disconnect`. Otherwise push.
- Keyed by dstore only, not (dstore, uid, gid): a fence rotates the
  uid, and per-credential entries would strand connections. The AUTH
  handle is replaced at checkout instead.
- Lifetime: the pool is embedded in the dstore, whose lifetime is
  already the Rule 6 pattern (`dstore_find` takes a ref; release
  unhashes then `call_rcu`). A checkout requires a dstore ref, so the
  pool cannot be freed under a holder. `dstore_free_rcu` drains the
  idle list. No new hash table and no new RCU-visible object, so the
  patterns/ref-counting.md rules are met by construction; the review
  still treats it as a lifecycle change.
- Reconnect: `dstore_reconnect` bumps `ds_io_gen` and drains the idle
  list. A checked-out connection that fails is closed at checkin. One
  retry with a fresh connection for READ and for WRITE (FILE_SYNC
  writes of the same bytes at the same offset are idempotent).
- Fail fast: checkout returns -ENOTCONN when `!dstore_is_connected(ds)`
  (the renewal thread detects a dead NFSv3 DS within its keep-alive),
  without waiting for an RPC timeout.
- Timeout: per connection, 10 s (`DS_RPC_TIMEOUT_SEC` of the control
  plane), not the engine's 30 s.
- States of a pooled connection:

      (none) --connect ok--> CHECKED_OUT --checkin ok, gen current, room--> IDLE
      IDLE --checkout--> CHECKED_OUT
      CHECKED_OUT --checkin !ok | stale gen | pool full--> CLOSED
      IDLE --reconnect / dstore free--> CLOSED
      (none) --connect fails--> error to caller (-ECONNREFUSED / -ENOTCONN)

  Invalid: checkin of a connection not checked out (asserted in debug
  builds). Client-visible meaning: none; a CLOSED connection costs the
  next I/O one connect.

### 4.4 Combined mode (question 4)

Not `ps_shortcircuit`. Reasons, from the code:
- It is installed per PS listener and reached through
  `pls_sc_write_fn`; the MDS has no listener state to hang it on.
- Its checks are the PS's: forwarded client uid/gid and the client's
  layout stateid (findings/ffv2-chunk-trust.md item 17). MDS I/O has
  neither.
- It writes the raw data block with no chunk-store state, so it is
  wrong for chunked (ffv2) files in any case.

Instead, slice 4a adds `.read` / `.write` to `dstore_ops_local`, taken
from notes/narrow-fix.patch: `local_fh_to_inode`, then
`data_block_read` / `data_block_write` on the DS inode under its
`i_db_rwlock`, growing the DS inode's `i_size`.

Checks: the client was already authorised by the MDS (stateid and
access checks sit before the InBand branch and do not move). On the
local path the MDS additionally compares the snapshot's fenced uid/gid
with the DS inode's owner and fails with -EACCES on mismatch, so a
fence takes effect on the local path the same way it does over NFSv3
and the fence-race retry (4.9) is exercised identically. No stateid
check: ffv1 local files are loosely coupled data; ffv2 local files are
not handled until slice 13.

### 4.5 WRITE semantics (question 5)

**Fan-out and failure.** MIRROR and SPARSE write every mirror, in
order, on the calling thread (parallel fan-out is NOT_NOW_BROWN_COW).
All mirrors are attempted even after a failure, so the error report is
complete (RFC 8435 S8.2.2). Then:
- All succeed: reply count = the count every mirror accepted.
- Any mirror fails: the client gets NFS4ERR_IO / NFS3ERR_IO (mds.md:
  "ALL DSes in the mirror set must succeed"; RFC 8435 S8.2.2). The MDS
  inode's size and times are **not** updated. The failure is counted
  in the same four-scope `reffs_layout_error_stats` LAYOUTERROR feeds
  (`les_io`, or `les_access` for EACCES) and TRACEd; the first failure
  after a success on a dstore is LOGged once.
- `ldf_stale` is not set. In the code it means "last GETATTR to this
  DS failed" and only steers the max-size computation
  (findings/mds-layout-machinery.md 3.3). Overloading it would change
  GETATTR behaviour. Mirrors that missed a failed write hold old data
  until the client retries; the content of a range after a failed
  WRITE is undefined to the client. Marking and resilvering a stale
  mirror belongs to mirror-lifecycle slice G. NOT_NOW_BROWN_COW. Open
  decision 5.

**Serialisation.** Two MDS writers overlapping on a mirrored file could
land in different orders on different mirrors. InBand writes on a
layout with more than one file take the MDS inode's `i_db_rwlock` for
write around the fan-out; reads take nothing. Order: snapshot under
`i_attr_mutex`, unlock, `i_db_rwlock`, I/O, unlock, `i_attr_mutex` for
the size update. The two are never nested here, which satisfies the
documented order (`lib/nfs3/server.c:50-58`).

**Read-modify-write.**
- MIRROR, SPARSE: none. Bytes go to their logical offset.
- CODED (slice 10): per-stripe RMW through `ec_read_stripe_with_file`
  + `ec_write_stripe_with_file` on a shared context, as
  `ec_write_encoding_range` does. Two gaps are closed in slice 10:
  a stripe with no prior data, or one that straddles the end of the DS
  shard files, reads as zeros instead of "lost shards" when the
  context carries the MDS's file size; and the write is serialised by
  `i_db_rwlock` as above. ffv1 has no CAS guard, so layout holders are
  dealt with by recall (4.8). ffv2 uses the engine's `cwa_guard`.

**Stability.** The DS write is FILE_SYNC. If the DS answers with less,
the transport sends COMMIT and compares verifiers; a mismatch is -EIO.
That logic is reused from the narrow fix and moves into `ds_io.c`. The
MDS then replies FILE_SYNC4 / FILE_SYNC whatever `stable` asked, as
every non-proxy reffs write path does today
(findings/mds-data-paths.md A.2 item 10). RFC 8435 S8.2.4 requires
exactly this for stable writes; for UNSTABLE it is allowed (a server
may always commit more). Verifier: the MDS's own
(`nfs4_write_verf`, `file.c:175-180`; `ss_uuid + 8` for v3). Since
nothing is ever left unstable on a DS, no DS verifier needs composing
in, and COMMIT on a layout-backed inode stays a verifier-only reply.
Buffered UNSTABLE writes are NOT_NOW_BROWN_COW.

**Short writes.** The transport returns the DS's count. The range code
continues from the short point, up to 3 rounds; a round with no
progress is -EIO. A mirror that ends short fails the operation.

**MDS inode.** After a fully successful write, under `i_attr_mutex`:
grow `i_size` / `i_used` if the write extended the file, then
`inode_update_times_now(MTIME | CTIME)` (which bumps the change
attribute and syncs). This fixes the v4 InBand path, which today skips
times and change attribute (`file.c:2358-2376`). SUID/SGID clearing
stays where it is for v4 and is added for v3. `sb_bytes_used` is not
adjusted for DS data today and is left alone.

### 4.6 READ semantics (question 6)

- **Mirror choice.** Candidates are ordered: connected dstores first,
  then by efficiency (local 255, others 1, matching what LAYOUTGET
  advertises at `layout.c:1605-1607`), then index. Files with
  `ldf_stale` or FFV2_DS_FLAGS_REPAIR go last.
- **Failover.** On any transport error the next candidate is tried for
  the whole request. All fail: -EIO. Each failure is reported once.
- **SPARSE.** Per stripe unit, the file is chosen by `(L / unit) % W`
  inside the chosen mirror; failover is per mirror row.
- **EC reconstruction** (slice 10): all k+m shards are read; up to m
  missing are reconstructed by the encoding's decode, as today. More
  than m missing: -EIO.
- **EOF.**
  - No write layout outstanding (`inode_has_write_layout()` false):
    the MDS `i_size` is exact. `offset >= i_size` returns 0 bytes, eof
    true, without an RPC. Otherwise the request is clamped to
    `i_size`; a DS read that comes back short **with** eof inside that
    range is zero-filled (the DS file is shorter than the MDS size,
    i.e. a hole); eof = `offset + n >= i_size`.
  - A write layout is outstanding: clients hold NO_LAYOUTCOMMIT
    layouts and may have extended the DS files. The read is not
    clamped; the DS's byte count and eof are used as they come
    (MIRROR / SPARSE only; CODED always uses `i_size`).
- **Short reads without eof** are continued, up to 3 rounds; no
  progress is -EIO.
- **Never 0 bytes with eof false.** The range code returns either at
  least one byte, or eof true, or an error. `ec_io_read` asserts it
  and `test_mirror_read_never_zero_bytes_without_eof` covers it.
- atime is updated as the local path does.

### 4.7 ffv2 / CHUNK (question 7)

What the code requires (findings/ffv2-chunk-trust.md):
- Every CHUNK op needs a non-special stateid with an ACTIVE trust-table
  entry for that (sb, inode) on the DS. Anonymous is rejected.
- CHUNK_WRITE needs a writer id that is neither 0 nor 0xFFFFFFFF, and
  it must match the entry's registered id unless that is NONE.
- Trust entries are installed only by TRUST_STATEID on the MDS control
  session, today only for a client's layout stateid at LAYOUTGET.
- No MDS-own stateid or writer id exists.
- The engine's FINALIZE / COMMIT send no stateid.
- `ps_shortcircuit` does not maintain the chunk store.

So MDS-originated CHUNK I/O cannot work without new protocol-visible
behaviour. Two ways were put to Tom through Ben (decision 3; (a) was
chosen, see "Decided" below):

(a) **MDS-own layout identity.** The MDS mints a per-inode stateid of
    its own, registers it with TRUST_STATEID (iomode RW, a reserved
    MDS writer id in the ordinary range, expiry one lease, renewed
    while in use) on each DS of the segment before the first I/O, and
    uses it for WRITE / READ / FINALIZE / COMMIT. Needs: a reserved
    writer id; `ds_chunk_finalize` / `ds_chunk_commit` taking a
    stateid; REVOKE when the inode's layout changes. New lifecycle:

        ABSENT --first InBand I/O: TRUST_STATEID to all DSes ok--> TRUSTED
        ABSENT --any TRUST fails--> ABSENT (I/O fails NFS4ERR_IO)
        TRUSTED --I/O; expiry < lease/2: re-TRUST--> TRUSTED
        TRUSTED --DS says BAD_STATEID: re-TRUST once--> TRUSTED | ABSENT
        TRUSTED --inode idle past lease, or layout mutated (lss_gen)--> REVOKE --> ABSENT

    Clients see nothing of it except NFS4ERR_IO when it cannot be
    established.
(b) **Control-session exemption.** The DS accepts CHUNK ops without a
    trust entry when they arrive on the USE_PNFS_MDS control session,
    as it already exempts that session from the chunked-file op gate.
    Smaller, but a DS behaviour change and a statement about the draft.

Recommendation: (a), because it needs nothing from the DS that the
draft does not already describe.

**Decided 2026-11-18.** Tom: "I'd do (a) as well - but what does it do
for identity/authentication with kerberos? Probably same as the PS?"
Ben then took the planner's answer to the Kerberos part without going
back to Tom:

- (a) it is. Slice 12 is no longer blocked on a decision. Until it
  lands an ffv2 segment gets NFS4ERR_IO / NFS3ERR_IO, with a
  NOT_NOW_BROWN_COW marker; it is never served from the local
  data_block.
- **Flavor and principal.** The MDS's data sessions to the DS use
  AUTH_SYS and the MDS stateid is registered with an empty
  `tsa_principal`. That is what every MDS-to-DS and PS-to-DS leg does
  today: the PS's CHUNK ops go out under the session's default
  AUTH_SYS (`lib/nfs4/client/mds_session.c:1103-1115`), the LAYOUTGET
  fan-out registers client layout stateids with an empty principal
  (`layout.c:3082-3173`), and no flavor is set up on the control
  session (`lib/nfs4/dstore/ds_session.c`). Read, not run.
- **No forwarding problem.** The PS refuses RPCSEC_GSS end-client
  compounds (`lib/nfs4/ps/ps_security.h`) because upstream it would
  stand in for the client's principal. The MDS does not: the client
  authenticated to the MDS, krb5 included, and was authorised before
  the InBand branch; toward the DS the MDS acts as itself. No
  RPCSEC_GSSv3 assertion is needed, now or later.
- **Deferred, NOT_NOW_BROWN_COW in slice 12:** binding the MDS stateid
  to the MDS's machine principal. The DS side exists (a non-empty
  `te_principal` must match the compound's GSS principal, else
  NFS4ERR_ACCESS, `chunk.c:166-168`), but a DS refuses TRUST_STATEID
  with a principal on a non-GSS session
  (`trust_stateid_ops.c:166-178`), so it needs RPCSEC_GSS on the
  MDS-to-DS control and data sessions first (already deferred in
  dstore-vtable-v2.md). Once those exist the change is the principal
  string passed to TRUST_STATEID.
- **Consequence.** A deployment whose DS exports accept only krb5
  gets NFS4ERR_IO for MDS I/O on ffv2 files, as 4.14 already says for
  the NFSv3 path.
- **To check by reading when slice 12 starts:** that such a DS rejects
  the AUTH_SYS CHUNK compound cleanly, before or at the trust check.
  Not checked.

Interactions, once enabled:
- **Tight coupling.** The MDS identity is one more trust entry; client
  entries are untouched. Fencing a client (REVOKE of its stateid) does
  not affect the MDS's.
- **Concurrent RW layout holders.** CHUNK_WRITE's guard (CAS on the
  generation read during the RMW prefix) makes one writer retry; the
  engine already retries -EAGAIN with backoff
  (`ec_pipeline.c:2483-2508`). A PENDING block of another writer gives
  DELAY to the MDS's CHUNK op; after the engine's retry budget the
  client gets NFS4ERR_IO, not DELAY.
- **CB_LAYOUTRECALL.** Not required for ffv2: the guard gives the
  exclusion that a recall gives ffv1 (4.8).
- **FINALIZE / COMMIT.** Per write: FINALIZE then COMMIT for the
  touched block range on every shard, as `ec_write_stripe_with_file`
  does (`ec_pipeline.c:1655-1701`), before the reply (FILE_SYNC).
- **Transport.** CHUNK needs an NFSv4.1 session to the DS. The
  dstore's control session is single-slot and borrow-per-RPC; slice 12
  adds pooled data sessions per dstore on the slice 6 pattern rather
  than queueing data behind control ops.

### 4.8 Coherence with layout holders (question 8)

MIRROR and SPARSE (all of slices 1-9): **no recall.**
- The MDS writes the same DS files the layout names, FILE_SYNC, before
  it replies. RFC 8881 S12.5.7 requires that after a synchronous WRITE
  through the MDS "storage devices give out the new data"; it demands
  a recall only "if the server implements its storage in any way such
  that it cannot obey these constraints". Writing through to the DS
  obeys them.
- RFC 8881 S12.5.1: "the act of modifying a file for which a layout is
  held does not necessarily conflict with the holding of the layout".
  The layout's content (device, FH, credentials) is unchanged.
- A layout holder with cached data learns of the change the way it
  learns of any other client's write: change attribute and ctime,
  which the MDS now bumps (4.5).
- A client that itself holds a layout and still writes through the MDS
  is covered by RFC 8435 S8.2.4 (reads from the node it wrote to until
  COMMIT); with FILE_SYNC replies there is nothing unstable.

CODED on ffv1 (slice 10-11): **recall first.** A partial-stripe write
is a read-modify-write of parity. A layout holder doing its own RMW on
the same stripe has no guard on NFSv3, so the two can interleave and
leave parity inconsistent. RFC 8435 S7 / S8.3 set the pattern: the MDS
"MUST recall any outstanding layouts to allow it exclusive write
access". Slice 11: before a CODED ffv1 write, if another client holds a
RW layout (`stateid_inode_collect_layouts_excluding`, filtered on the
RW bit), send CB_LAYOUTRECALL(RW) and answer the WRITE with
NFS4ERR_DELAY / NFS3ERR_JUKEBOX until the layouts are returned, bounded
by the recall deadline, after which the holders are fenced (uid/gid
rotation, the existing `layouterror_fence_and_revoke`) and the write
proceeds. DELAY is correct here and does not contradict the settled
rule: the condition is transient and the server itself ends it. State
machine in section 6, slice 11. Until slice 11, slice 10 refuses a
CODED ffv1 write while another client holds a RW layout (NFS4ERR_IO).
Open decision 8.

CODED on ffv2: guard, no recall (4.7).

### 4.9 Errors (question 9)

On the MDS, `mds_layout_error` becomes the `eil_report` callback:
- bump `reffs_layout_error_stats` at server, dstore and sb scope (the
  client scope is skipped: the client did nothing wrong);
- TRACE every failure; LOG on a dstore's first failure after a
  success;
- `ds_renewal_kick(ds)` on connection-class errors;
- no fencing. Fencing punishes a client's credentials; here the MDS is
  the one doing I/O;
- one special case: -EACCES from a DS means the snapshot's fenced
  uid/gid is stale (a fence ran between snapshot and RPC;
  `ldf_uid` / `ldf_gid` have no lock,
  findings/mds-layout-machinery.md 4.4). The MDS re-snapshots once and
  retries. A second -EACCES is a real mismatch: counted in
  `les_access`, LOGged, failed.

`ds_io.c` (slice 1) stops flattening NFS3 statuses to -EIO.

| Condition | errno from engine / glue | NFSv4 | NFSv3 |
|---|---|---|---|
| RPC failure, DS returns NFS3ERR_IO / other | -EIO | NFS4ERR_IO | NFS3ERR_IO |
| Dstore not connected, connect refused, gate closed | -ENOTCONN, -ECONNREFUSED, -ESHUTDOWN | NFS4ERR_IO | NFS3ERR_IO |
| RPC timeout | -ETIMEDOUT | NFS4ERR_IO | NFS3ERR_IO |
| Dstore id not in the table | -EIO | NFS4ERR_IO | NFS3ERR_IO |
| DS out of space | -ENOSPC | NFS4ERR_NOSPC | NFS3ERR_NOSPC |
| DS quota | -EDQUOT | NFS4ERR_DQUOT | NFS3ERR_DQUOT |
| DS file too big | -EFBIG | NFS4ERR_FBIG | NFS3ERR_FBIG |
| DS denies fenced creds, after one re-snapshot | -EACCES | NFS4ERR_IO | NFS3ERR_IO |
| DS file handle stale | -ESTALE | NFS4ERR_IO | NFS3ERR_IO |
| DS read-only | -EROFS | NFS4ERR_IO | NFS3ERR_IO |
| Short I/O without progress, verifier changed across COMMIT | -EIO | NFS4ERR_IO | NFS3ERR_IO |
| More than m shards lost (CODED) | -EIO | NFS4ERR_IO | NFS3ERR_IO |
| CHUNK guard / PENDING contention after retries | -EAGAIN | NFS4ERR_IO | NFS3ERR_IO |
| Layout shape not supported yet | -ENOTSUP | NFS4ERR_IO | NFS3ERR_IO |
| MDS buffer allocation | -ENOMEM | NFS4ERR_DELAY | NFS3ERR_JUKEBOX |
| Recall outstanding (slice 11 only) | -EJUKEBOX | NFS4ERR_DELAY | NFS3ERR_JUKEBOX |

The mapping is a function in `mds_inband.c`. `errno_to_nfs4` is not
used: it would turn a DS's ESTALE / EACCES into NFS4ERR_STALE /
NFS4ERR_ACCESS, which would be statements about the MDS file handle
and the client's rights. The -ENOMEM row keeps what the handlers do
today for a failed buffer allocation; it is a local, transient
condition and not the unreachable-DS case the settled rule is about.

### 4.10 Data written before the first layout (question 10)

Recommendation: **refuse the layout.** In LAYOUTGET, where the first
segment would be created (`layout.c:2487-2796`), if the inode has no
segments and has local data (`i_db` and `i_size > 0`), return
NFS4ERR_LAYOUTUNAVAILABLE. The client then does its I/O through the
MDS (RFC 8435 S5.1.1), the MDS serves it from the local data_block as
it does for any file with no layout, and nothing diverges. An empty
file gets a layout as before.

Why not copy on first LAYOUTGET: the copy would block LAYOUTGET on a
whole-file transfer, needs the write path for every shape (including
CODED and ffv2), and needs failure handling for a half-copied file.
Why not leave it: pNFS readers see an empty DS file, and once MDS
reads come from the DS, MDS readers would lose the data too.

Cost: such a file stays MDS-local for its lifetime. Moving it to DSes
is a mirror-lifecycle / CB_PROXY_MOVE job. NOT_NOW_BROWN_COW. Slice 7.
Open decision 6.

### 4.11 Other data paths (question 11)

"Layout-backed" = `i_layout_segments` with `lss_count > 0`.

| Path | Today on a layout-backed inode | This plan | Until then / instead |
|---|---|---|---|
| READ, WRITE (v4, v3) | first file only, or local data | slices 4, 5 | - |
| COMMIT (v4, v3) | returns the verifier | No change needed: every InBand write is FILE_SYNC on the DSes before its reply. Slice 4 adds a comment and a test. | - |
| READ_PLUS | reads local `i_db` | slice 8: served by the InBand read as one data segment | - |
| SEEK | scans local `i_db` | slice 8: whole file reported as data (SEEK_DATA at off < size returns off; SEEK_HOLE returns size, eof). Holes are optional to report. | - |
| ALLOCATE | creates a local `i_db` | deferred, NOT_NOW_BROWN_COW | NFS4ERR_IO (slice 8) |
| DEALLOCATE | punches local `i_db` | deferred | NFS4ERR_IO (slice 8) |
| COPY (src or dst layout-backed) | local `i_db`; creates one on the destination | deferred | NFS4ERR_OFFLOAD_DENIED (10.8): the Linux client falls back to READ / WRITE without clearing its COPY capability |
| CLONE | local | deferred | NFS4ERR_IO |
| EXCHANGE_RANGE | local | deferred | NFS4ERR_IO |
| WRITE_SAME, COPY_NOTIFY, OFFLOAD_* | NFS4ERR_NOTSUPP | unchanged | - |
| NFSv4 SETATTR(size) | FANOUT_TRUNCATE to every file | As built: the fan-out stays for mirrors and stripes, inside the size gate (10.3); coded ffv1 segments use the synchronous `mds_inband_truncate()`, which cuts shards per stripe (10.5). Both check the stateid and write permission before any data file is cut (10.8). | - |
| OPEN with truncate | `vfs_setattr` only; DSes keep the data | slice 9. As built: synchronous `mds_inband_truncate()`, only the size applied to an existing layout-backed file, after the delegation check (10.2) | pre-existing behaviour |
| NFSv3 SETATTR(size), CREATE with size | `vfs_setattr` only | slice 9 | pre-existing behaviour |
| `vfs_setattr` growing a layout-backed file | allocates a local `i_db` | slice 9: no local block when layout-backed | pre-existing |

Caveat on NOTSUPP: Linux clears the capability for the whole mount
when ALLOCATE / DEALLOCATE / CLONE / COPY return NFS4ERR_NOTSUPP
(`fs/nfs/nfs42proc.c`, confirmed by the Linux client session
2026-11-19), so after one such call on a layout-backed file the client
stops sending the op for local files too. That is why READ_PLUS and
SEEK are given real answers. **As built: decision 9 was changed on
2026-11-19 and the five deferred ops answer NFS4ERR_IO**, which the
client maps per call.

### 4.12 Logging (question 12)

`ec_log` and the six `fprintf(stderr)` sites in `ds_io.c` /
`chunk_io.c` go through one static sink pointer with a level (error /
debug). Default sink: today's timestamped stderr line, byte for byte,
so ec_demo and the scripts that grep its output see no change.
`ec_log_set_sink()` replaces it. reffsd installs a sink at startup, in
the nfs4 module init next to the PS setup (not in `main()`), that
sends everything to TRACE. The engine never LOGs on its own: its
messages are per-shard progress. Actionable conditions (a dstore
going unreachable, a verifier change, a persistent EACCES) are LOGged
by `mds_inband.c`, once per transition. A function pointer rather
than a weak symbol: the sink is chosen at run time by a binary that
links the same archive ec_demo does. The tree has no precedent either
way (findings/mds-layout-machinery.md 10.4).

Message formatting cost: the sink is consulted before formatting; the
debug level is skipped when tracing is off.

### 4.13 Concurrency (question 13)

As built: see 10.3 for the size gate and 10.4 for the connection pool;
both add waits on the worker thread that this section does not list.

**Synchronous on the worker** for this series. It is what the InBand
sites do today and what dstore-vtable-v2.md accepts for BAT. The
alternative, `task_pause` + an I/O thread + `task_resume`, has a
copyable pattern (`attr.c:3660-3695`, `:3213-3233`) but adds an
ownership hand-off to four handlers, two of them NFSv3 handlers with
the `went_async` rules. It is the last slice (14), NOT_NOW_BROWN_COW
until asked for. Open decision 7.

Starvation, stated plainly: workers default to the CPU count. Each
InBand op holds a worker for up to (mirrors x RPC time). Mitigations
in this series:
- 10 s timeout on data connections, not 30 s;
- fail fast when the dstore is already marked disconnected (no RPC);
- no sleeping retry loops in MIRROR / SPARSE (the engine's backoff
  loops are CODED-only);
- reads stop at the first good mirror.
What remains: a DS that accepts connections and then hangs costs each
I/O 10 s per mirror until the keep-alive (5 s timeout, interval
lease/3, floor 30 s) marks it down. With 8 workers, 8 such I/Os stall
the server for that window.

Locks held across DS RPCs: `i_db_rwlock` (write) on the MDS inode for
multi-file writes only. Never `i_attr_mutex`, never `ds_clnt_mutex`,
never an RCU read lock. The pool mutex is not held across an RPC.

RCU / ref-counting: no new hash table. Dstore references are taken
with `dstore_find` (inside which the RCU read section begins and
ends) and held across the I/O; the inode is held by the compound /
the v3 handler as today. The snapshot removes every pointer into
`i_layout_segments` before blocking. The pool rules are in 4.3.

### 4.14 Security model (roles.md rule 7)

- **Client authorisation is unchanged.** Stateid, share and access
  checks run before the InBand branch in all four handlers and are not
  moved. The NFSv3 export check stays where it is.
- **DS credentials.** Data I/O uses the layout's fenced `ldf_uid` /
  `ldf_gid` (settled). The client's own credentials are never sent to
  a DS. Control-plane ops stay root.
- **Backend unavailable.** DS unreachable, refusing, or hanging:
  NFS4ERR_IO / NFS3ERR_IO, never DELAY and never the local data_block
  (settled). The client sees an I/O error on that file and nothing
  else changes for it.
- **Client-side security backends** (krb5 keytab, TLS certificates):
  untouched. The DELAY-not-WRONGSEC rule in standards.md governs the
  client's flavor negotiation with the MDS, which this plan does not
  alter.
- **Kerberos-only DS exports.** `ds_connect` is AUTH_SYS only. A DS
  that requires krb5 (the `ffv1-stress` configuration) refuses the
  MDS's data I/O; the client gets NFS4ERR_IO. RPCSEC_GSS from MDS to
  DS is already NOT_NOW_BROWN_COW in dstore-vtable-v2.md.
- **Fence race.** One re-snapshot and retry on EACCES (4.9); no window
  in which the MDS writes with credentials it did not read from the
  segment.
- **Local path.** Compares fenced ids with the DS inode owner (4.4).
- **Untrusted input.** NFSv3 READ count is clamped to
  NFS4_MAX_RW_SIZE-equivalent before allocation (slice 5; today it is
  `calloc(args->count)`). Offsets are checked for overflow in
  `ec_io_*`. DS replies are bounded by the request length.
- **Wire format.** No XDR change. No on-disk change (unless open
  decision 4 is taken).

Admin interface (rule 9): the plan adds no state an administrator must
create or change. No probe op. The existing LAYOUTERROR counters,
already readable by probe, gain the MDS's own DS errors.

Persistence (rule 6): none.

## 5. Deferred, marked NOT_NOW_BROWN_COW in code

- Stale-mirror marking and resilvering after a failed fan-out
  (mirror-lifecycle slice G).
- Parallel mirror fan-out.
- Buffered UNSTABLE writes with a composed verifier.
- Asynchronous InBand I/O (slice 14).
- More than one layout segment per inode.
- ALLOCATE, DEALLOCATE, COPY, CLONE, EXCHANGE_RANGE on layout-backed
  files.
- Moving MDS-local data to DSes when a layout is first wanted.
- ffv2 on local dstores (slice 13).
- RPCSEC_GSS and reserved source ports for MDS-to-DS data connections.
- Binding the MDS's own ffv2 stateid to its machine principal (4.7);
  needs RPCSEC_GSS on the MDS-to-DS sessions.
- Persisting stripe width and encoding per segment.
- Shard sizes other than 4096.
- SETATTR(size) for CODED layouts.
- InBand counters of their own in probe.

## 6. Slices

Each builds and keeps `make check` green on its own. Sizes are
substantive lines, tests and fixtures excluded. "Agent" means the
reviewer agent is triggered under CLAUDE.md; otherwise inline review.

| # | Commit subject | Size | Reviewer triggers | Fixes on the rig |
|---|---|---|---|---|
| 1 | `ps: report count, committed, verifier and eof from DS I/O` | ~170 (+T1 ~350 test) | over 150 LOC: agent | nothing visible |
| 2 | `ps: add ec_pipeline.h and range I/O over a prebuilt layout` | ~450 (+T2) | over 150 LOC, new public header: agent | nothing visible |
| 3 | `nfs4: build the InBand I/O layout from i_layout_segments` | ~320 (+T3, T4) | over 150 LOC, touches layout.c builders, lock discipline (`i_attr_mutex` snapshot): agent | nothing visible |
| 4a | `dstore: add read and write to the local vtable` | ~120 | single file under 150, but locking on the DS inode: ask | nothing (rig is not combined) |
| 4 | `nfs4: send InBand READ and WRITE to the data servers` | ~220 | over 150 LOC, cross-layer (server -> ps), locking (`i_db_rwlock` around fan-out): agent | **The repro.** A 4.2 client's WRITE after LAYOUTUNAVAILABLE lands on the DS; READ returns DS data; nothing goes to the MDS data_block. |
| 5 | `nfs3: send InBand READ and WRITE to the data servers` | ~180 (+T5) | over 150 LOC, cross-layer: agent | NFSv3 mounts of the MDS; write verifier, wcc and the READ count clamp |
| 6 | `dstore: pool NFSv3 data connections per dstore` | ~260 | lifecycle / ref-counting, locking, over 150 LOC: agent | one TCP connect per I/O becomes none |
| 7 | `nfs4: refuse a layout for a file with MDS-local data` | ~40 | NFSv4 protocol behaviour (LAYOUTGET status): ask | files first written through the MDS stay consistent |
| 8 | `nfs4: guard the other data ops on layout-backed files` | ~160 | over 150 LOC: agent | READ_PLUS / SEEK correct; ALLOCATE etc. stop creating local blocks |
| 9 | `nfs4,nfs3: fan out truncate from OPEN and NFSv3 SETATTR` | ~200 | async pause/resume in NFSv3 handlers, over 150 LOC: agent | `> file` truncates the DS copy |
| T6/T7 | `tools,ci: ec_demo mds-read/mds-write and an InBand CI target` | ~150 tool, script | tools / CI only: inline | - |
| 10 | As built, three commits: `ps: add coded range I/O over a prebuilt layout`, `dstore: do InBand I/O on flex files v1 with parity`, `dstore: cut coded shards at their own length on a size change`. The stripe primitives are not used (10.5). | - | agent, done | not the rig's shape |
| 11 | `nfs4: recall RW layouts before a coded InBand write` | ~250 | NFSv4 state, callbacks, async, fencing: agent | not the rig's shape |
| 12 | `nfs4: InBand I/O on ffv2 layouts` (series; decision 3 settled as (a), AUTH_SYS) | ~600 | wire behaviour toward the DS, trust state lifecycle, sessions: agent | not the rig's shape |
| 13 | `dstore: CHUNK I/O on local dstores` | not sized | - | - |
| 14 | `nfs4,nfs3: asynchronous InBand I/O` | not sized | - | - |

As built there is one more commit between 9 and 10, `nfs4,nfs3: keep
a size change and an InBand write apart` (10.3), and slice 3's
subject is `dstore: add InBand I/O over an inode's own layout
segment`; the commit list is in 10.1.

Slices 1-5 are the first batch proposed for approval: they fix the
rig and every ffv1 layout without parity. T6/T7 can follow slice 5
directly. 6-9 are independent of each other. 10-14 each need their own
go-ahead.

Per-slice notes.

**Slice 1.** `ds_write_res(dc, fh, off, buf, len, &count, &committed,
verf)`, `ds_read_res(..., &nread, &eof)`, `ds_commit(...)`,
`ds_conn_set_cred(dc, uid, gid)`, `dc_timeout`. NFS3 status to errno
table. `ds_write` / `ds_read` become wrappers (short write = -EIO).
The "less than FILE_SYNC: COMMIT and compare verifiers" logic is the
narrow fix's, moved here. Tests: ds_io_test.

**Slice 2.** `ec_io.c`, MIRROR and SPARSE only; CODED returns -ENOTSUP.
Log sink. Tests: ec_io_test.

**Slice 3.** `mds_inband_snapshot`, `layout_v1_grid`,
`layout_segment_coding`, transport resolution (per-call `ds_connect`
for NFSv3; vtable adapter otherwise), error mapping. `layoutget_build_v1`
and the LAYOUTGET dispatch call the extracted helpers. No handler calls
it yet. Reuses the narrow fix's `dstore_inband_target()` idea (snapshot
under `i_attr_mutex`, -ENOENT / error split), generalised to all files.
Tests: inband_layout_test.

**Slice 4a.** From the narrow fix, plus the owner comparison.

**Slice 4.** `nfs4_op_read` / `nfs4_op_write`: the InBand block becomes
`mds_inband_read` / `mds_inband_write`; -ENOENT falls to the local
path; any other error is mapped and returned; the fall-through to
`i_db` is gone. Size / time update per 4.5. Tests: inband_io_test.

**Slice 5.** Same for NFSv3, plus verifier, `wcc.before`, SUID/SGID,
count clamp. Tests: nfs3_inband_test.

**Slice 10 tests** (`ec_io_test` additions with T2, `inband_io_test`
additions): `test_coded_rs_roundtrip`, `test_coded_mojette_sys_roundtrip`,
`test_coded_mojette_nonsys_roundtrip`, `test_coded_partial_stripe_rmw`,
`test_coded_write_into_empty_stripe`, `test_coded_read_past_shard_eof_zero_fills`,
`test_coded_read_reconstructs_m_missing`, `test_coded_read_m_plus_one_missing_is_eio`,
`test_coded_write_shard_failure_is_eio`, `test_coded_writes_serialised`,
`test_upstream_source_still_calls_layoutget` (PS path unchanged),
`test_coded_write_refused_with_foreign_rw_layout`.

**Slice 11 state machine** (per inode, in memory):

    IDLE --CODED ffv1 write, foreign RW layout present--> RECALLING
         (CB_LAYOUTRECALL(RW) sent; deadline = now + lease)
    IDLE --CODED write, no foreign RW layout--> write proceeds, stays IDLE
    RECALLING --all foreign RW layouts returned--> IDLE (next retry writes)
    RECALLING --deadline passed--> FENCING
    FENCING --fence + revoke done--> IDLE (next retry writes)
    FENCING --fence fails on any DS--> FAILED
    FAILED --next write--> NFS4ERR_IO; back to IDLE after one lease

    Client view: RECALLING / FENCING = NFS4ERR_DELAY (NFS3ERR_JUKEBOX);
    FAILED = NFS4ERR_IO. A LAYOUTGET(RW) from another client while
    RECALLING gets NFS4ERR_RECALLCONFLICT.
    Invalid: a second recall while RECALLING (the write just gets DELAY).

Tests: `test_coded_write_recalls_foreign_rw`, `test_coded_write_delay_while_recalling`,
`test_coded_write_proceeds_after_return`, `test_coded_write_fences_after_deadline`,
`test_own_layout_not_recalled`, `test_read_layouts_not_recalled`,
`test_layoutget_rw_conflict_while_recalling`.

**Slice 12 tests**: `test_mds_trust_registers_empty_principal`, `test_mds_trust_installed_before_first_chunk_io`,
`test_mds_trust_failure_is_io`, `test_mds_trust_renewed`, `test_mds_trust_revoked_on_layout_change`,
`test_ffv2_rs_roundtrip`, `test_ffv2_mojette_roundtrip`, `test_ffv2_replicated_roundtrip`,
`test_ffv2_finalize_commit_carry_stateid`, `test_ffv2_guard_conflict_retries`,
`test_ffv2_pending_exhausted_is_io`, plus the `inband` CI rows.

## 7. Decisions (taken 2026-11-18)

Ben, 2026-11-18: "Let's go with your recommendations on the
decisions." Each item below is therefore settled as its
recommendation reads. Items 1-4 still have a part that goes to Tom
through Ben. Item 3 was answered by Tom on 2026-11-18 and no longer
blocks slice 12.

1. **ffv1 without parity is read as RFC 8435 mirrors and sparse
   stripes.** Files that ec_demo wrote on such an export with
   `--encoding stripe|rs` (dense, private) or with `put` (mirror 0
   only) will not read correctly through the MDS; `deploy/sanity`'s
   `/ffv1-stripes` and `/ffv1-csm` cases are of that kind.
   Recommendation: accept; the wire contract is what a real client
   follows. Tell Tom.
2. **ffv1 with `ls_m > 0`** (export has `default_coding`): treat the
   files as k+m shards (slice 10), or refuse MDS I/O on them for good.
   Recommendation: treat as shards, but only after slices 1-9; it is
   the only reading under which such a file is readable at all.
3. **Identity for MDS-originated CHUNK I/O** (needs Tom): (a) MDS-own
   trusted stateid and reserved writer id, or (b) control-session
   exemption on the DS. Recommendation: (a). **Tom, 2026-11-18: (a).**
   Kerberos, settled by Ben on the planner's recommendation: AUTH_SYS
   and an empty principal, as the PS does today; machine-principal
   binding deferred (4.7). Also for Tom, as a
   finding and not a request: by reading, the engine's FINALIZE /
   COMMIT (zero stateid) and any CHUNK op to a non-tight mirror are
   rejected by a reffs DS on main
   (`chunk.c:120-123`, `chunk_io.c:711-715`, `:803-807`). Not run.
4. **Persist stripe width and encoding on the segment.** It would
   remove the "config changed under existing files" hazard, and it is
   an on-disk format change (no deployments, so no migration).
   Recommendation: not in this series; raise with Tom.
5. **A mirror that misses a failed fan-out write**: fail the WRITE,
   count and log, mark nothing. Recommendation: yes for now; marking
   and resilvering is mirror-lifecycle work.
6. **Data written before the first layout**: refuse the layout with
   NFS4ERR_LAYOUTUNAVAILABLE (slice 7). Recommendation: yes.
7. **Synchronous I/O on the worker**, 10 s DS timeout, async deferred
   to slice 14. Recommendation: yes; revisit if the rig shows stalls.
8. **Coded ffv1 writes while another client holds a RW layout**:
   refuse in slice 10, recall-and-wait in slice 11. Recommendation:
   as planned; alternatively stop at "refuse" and drop slice 11.
   As built (slice 10): refused while *any* client holds one; the
   glue has no client identity. Slice 11 chosen as the next slice
   2026-11-19.
9. **Interim statuses for the other ops** (4.11), in particular
   NFS4ERR_NOTSUPP for ALLOCATE / DEALLOCATE / COPY / CLONE /
   EXCHANGE_RANGE despite Linux disabling the op mount-wide.
   Recommendation: as tabled; the alternative is NFS4ERR_IO per file.
   **Changed by Ben 2026-11-19 to NFS4ERR_IO** once the client session
   confirmed the mount-wide effect.
10. **NFSv3 test harness**: make `nfs3_op_read` / `nfs3_op_write`
    non-static behind `nfs3_internal.h`. Recommendation: yes; the
    alternative is no unit coverage of the NFSv3 sites.
11. **First batch**: approve slices 1-5 (then T6/T7) as one unit of
    work, with a stop for review after slice 5. Recommendation: yes.
12. **Fake NFSv3 DS in unit tests** (T1, an in-process libtirpc
    server thread). Recommendation: yes. If it proves unstable under
    ASAN the fallback is a function-pointer seam in `ds_io.c` and no
    wire-level credential test.

## 8. Reuse from the narrow fix (notes/narrow-fix.patch)

| Piece | Reused | Where |
|---|---|---|
| `dstore_inband_target()` seam: snapshot under `i_attr_mutex`, -ENOENT vs error | yes, generalised to all files and shapes | slice 3, `mds_inband_snapshot` |
| dstore mock read/write (`dstore_mock_enable_io`) | yes, extended per FH | T3 |
| `inband_io_test.c` shape (direct handler call, hand-built compound) | yes | slice 4, on T4 |
| NFSv3 FILE_SYNC / COMMIT / verifier logic | yes, moved into `ds_io.c` | slice 1 |
| `dstore_ops_local` read/write | yes | slice 4a |
| NFS4ERR_IO instead of the local fallback, in all four sites | yes | slices 4, 5 |
| `dstore_ops_nfsv3` read/write/commit under `ds_clnt_mutex` with an AUTH swap | no (lock hold time) | - |
| Refusing multi-file layouts | no | - |

## 9. Critique of the first draft, and what it changed

The first draft was reviewed against the code before this version was
written. Changes it forced:

1. **Mirrors through the stripe primitives.** The draft mapped a
   mirrored layout to `EC_ENCODING_REPLICATED` and called
   `ec_write_stripe_with_file`. The code rejects `m <= 0` there, pads
   to the shard size, and counts a short read at EOF as a lost shard.
   Changed to a separate byte-range path for MIRROR / SPARSE; the
   stripe primitives are used only for CODED.
2. **"The engine already maps stripes."** It does not for ffv1; its
   decode drops all but the first data server of a mirror. SPARSE
   became new code with its own tests, and the claim was removed.
3. **CHUNK over the control session with the anonymous stateid.**
   Invalid: `chunk.c:120-123`. ffv2 moved to a gated slice with a
   decision for Tom.
4. **ps_shortcircuit for combined mode.** Its checks are the PS's and
   it skips the chunk store. Replaced by local vtable read/write for
   ffv1; ffv2-local deferred.
5. **Connection pool keyed by (dstore, uid, gid) and placed before the
   handler change.** A fence would strand entries; and the rig fix
   would have depended on a new lifecycle. Now keyed by dstore with a
   per-checkout credential, and moved after the fix (slice 6).
6. **NFSv4 dstores.** The draft's transport list had only NFSv3 and
   CHUNK, which would have repeated the narrow fix's regression (MDS
   READ on mirrored layouts over NFSv4 dstores). A vtable adapter was
   added from slice 3.
7. **Duplicated layout arithmetic.** The draft recomputed M, W and the
   coding type in the new file. Changed to helpers extracted from
   `layout.c` and shared with LAYOUTGET, with a test that decodes the
   LAYOUTGET body and compares.
8. **EOF from `i_size` alone.** Wrong while a NO_LAYOUTCOMMIT write
   layout is out. Added the unclamped rule in 4.6.
9. **Concurrent MDS writers on mirrors.** Not considered in the draft.
   Added `i_db_rwlock` serialisation and a test.
10. **`errno_to_nfs4`.** Would leak NFS4ERR_STALE / NFS4ERR_ACCESS for
    DS-side conditions. Own mapping, table in 4.9.
11. **Silent failure.** The draft handled "shape not supported" in the
    v4 handlers only. All four sites now fail with IO, and each has a
    test asserting `i_db` stays NULL and no DS call is made.
12. **Scope.** The draft carried ffv2, recall and async in the main
    line. They are now separately approved slices; the first batch is
    five commits.
13. **A simpler alternative, considered and not proposed:** leave the
    engine alone and loop over mirrors in the handlers through the
    dstore vtable. That is the narrow route under another name, and
    the route is settled. What this plan keeps from it is only the
    vtable adapter for dstore types the engine has no transport for.

Residual risks the critique did not remove:
- ffv1 semantics rest on decision 1; if Tom reads ffv1 `ls_m == 0`
  differently, slice 3's mapping table changes, not its structure.
- T1 (a libtirpc server thread in a unit test) is unproven in this
  tree.
- Synchronous I/O can stall the server behind a hung DS for up to the
  keep-alive detection window.
- Nothing in this plan has been compiled.

## 10. As built (2026-11-19)

What the branch does where it differs from the text above. The log in
STATE.md has the history; findings/review-1.md and review-2.md have
the two reviewer-agent passes; findings/rig-run-1.md has rig runs 1-3.

### 10.1 Commits (main 872381182c8e .. 2ea2bd955498, local only)

| Slice | Commit | Subject |
|---|---|---|
| 1 | bb618b7cd039 | ps: report count, committed, verifier and eof from DS I/O |
| 2 | 3458e7c853d4 | ps: add ec_pipeline.h and range I/O over a prebuilt layout |
| 3 | 034206146d1b | dstore: add InBand I/O over an inode's own layout segment |
| 4a | e37d918c3f63 | dstore: add read and write to the local vtable |
| 4 | 8a5ac409fd18 | nfs4: send InBand READ and WRITE to the data servers |
| 5 | ed5165c163e2 | nfs3: send InBand READ and WRITE to the data servers |
| 7 | bfbee9143775 | nfs4: refuse a layout for a file with MDS-local data |
| T6 | 1574b4985f6d | tools: add ec_demo mds-write and mds-read |
| T7 | a2356c904bc0 | ci: add an inband target for READ and WRITE through the MDS |
| 6 | 59105fb1687a | dstore: pool NFSv3 data connections per dstore |
| 8 | 22f8be5767e3 | nfs4: keep the other data ops off a layout-backed file's local block |
| 9 | 63d3acd40e2f | nfs4,nfs3: truncate the data files from OPEN and NFSv3 SETATTR |
| gate | c331fcb8ffae | nfs4,nfs3: keep a size change and an InBand write apart |
| 10 | 9e8381cd1ef9 | ps: add coded range I/O over a prebuilt layout |
| 10 | a65b15fd7f3e | dstore: do InBand I/O on flex files v1 with parity |
| 10 | 912a974caff1 | dstore: cut coded shards at their own length on a size change |
| 11 | d86e3fb58053 | nfs4: recall write layouts before a coded InBand write |
| W4 fix | 88ba97c0ec2c | dstore: let a coded write be sent again after a failed new stripe |
| 11 | 2ea2bd955498 | nfs4: fence write layouts a coded InBand write has waited a lease for |

Each builds, is fix-style clean and passes `make -j4 -k check` on its
own (178 at the head). Not started: 12, 13, 14.

### 10.2 Slices 1-9

- **Range I/O (slice 2).** A striped read without an exact size is
  refused in `ec_io`; the glue passes `i_size` for striped layouts
  even while a write layout is out, so such a read is clamped to the
  MDS's size (4.6's "not clamped" holds for single files and mirrors
  only). Short transport I/O is continued while it makes progress;
  there is no 3-round cap. `ec_io_write` is all or error.
- **Glue (slice 3).** `ds_connect_timeout()`: 10 s on connect, on
  sending a call (SO_SNDTIMEO) and on its reply. An inode with a
  migration record, more than one segment, or ffv2 is refused
  (NFS4ERR_IO). File layouts use the first file's dstore for every
  file. ENOSPC / EDQUOT / EFBIG pass up for writes only. A WRITE's
  post-op attributes update the segment's cached size and times.
  Failures count server-wide, per export and per dstore; one LOG per
  outage, cleared only by a request that used the dstore.
- **LAYOUTGET refusal (slice 7).** Also closes the race with a first
  WRITE: the first segment is added under `i_attr_mutex` with
  `i_db_rwlock` held for read, in LAYOUTGET and in the ffv2
  fixed-inventory path; local WRITE paths look again under the write
  lock. The predicate looks at the data block's size as well as
  `i_size`.
- **Pool (slice 6).** Checkout and checkin are per RPC, so mirrors on
  one dstore share a connection. A reused connection that fails in
  transport is retried once on a fresh one and the pool is drained.
  Drained on keep-alive failure, reconnect, gate close, dstore free.
- **Other ops (slice 8).** ALLOCATE, DEALLOCATE, COPY, CLONE,
  EXCHANGE_RANGE answer NFS4ERR_IO (decision 9 changed). ALLOCATE,
  DEALLOCATE, COPY, EXCHANGE_RANGE look again under `i_db_rwlock`;
  CLONE's window against a first LAYOUTGET is left.
- **Truncate (slice 9).** Synchronous (Ben), not the async fan-out:
  `mds_inband_truncate()`. `vfs_setattr_check()` in lib/fs lets NFSv3
  refuse before any data is cut. OPEN applies only the size to an
  existing layout-backed file and does so after the delegation check;
  the share reservation still comes later. Refuses while a fixed
  layout's barrier is up (NOTSUPP), and for a migrating inode or more
  than one segment (IO).
- **CI (T7).** `scripts/test_inband_local.sh`, cases single, mirrors,
  grid, combined, coded, ds-down. Each case first gives the file a
  layout through `ec_demo`, because a new file written through the MDS
  stays MDS-local (slice 7). The docker targets were never run.

### 10.3 Size gate (not in the plan)

A size change (cut the data files, then set `i_size`) and an InBand
WRITE (write the data files, then grow `i_size`) could interleave.
`i_db_rwlock` cannot cover both steps: `i_size` is set under
`i_attr_mutex`, which orders first, and NFSv4 SETATTR ends on the
thread its fan-out resumes on.

`mds_inband_resize_begin()` / `_end()`: fields in `struct inode`
(`i_inband_writers`, `i_inband_resizing`) guarded by one of 64 shared
mutex and condition pairs. begin waits for the writes in flight;
until end, `mds_inband_write()` and a second begin return -EJUKEBOX
(NFS4ERR_DELAY / NFS3ERR_JUKEBOX). Nothing waits for a size change to
end, because the paused NFSv4 SETATTR needs a worker to resume on (the
first form waited, and could wedge the worker pool: review-2 B1).
`mds_inband_write()` grows `i_size` and `i_used` itself, inside the
gate. Held by NFSv4 SETATTR(size), OPEN with truncate, NFSv3
SETATTR(size), NFSv3 CREATE UNCHECKED.

Cost, measured on the rig: a colliding request makes the Linux client
sleep about 5 s before it retries. Ben, 2026-11-19: leave it.

In reffs EJUKEBOX is EAGAIN. A data server's EAGAIN must never go
through a path that passes -EJUKEBOX up; `inband_errno()` turns it
into -EIO and the gate and recall answers bypass it.

### 10.4 Decisions changed or added since section 7

- Decision 9: NFS4ERR_IO, not NFS4ERR_NOTSUPP (2026-11-19).
- Slice 9 truncate synchronous (2026-11-19).
- Size gate built; "retry" instead of waiting (2026-11-19).
- Slice 10 on the codec library, not the stripe primitives
  (plan-slice-10.md, approved 2026-11-19).
- Next slice: 11 (2026-11-19); done, plan-slice-11.md, two commits.
- Half-written stripe (review-2 W4): fix the new-stripe cases
  (2026-11-19); as built it is its own commit and applies only where
  the metadata server knows the file's length (10.7).
- Five reviewer-agent passes on the coded work (findings/review-2.md
  to review-5.md); a small fix round after the fifth and no sixth
  pass (2026-11-19).
- No heads-up to Tom for now (Ben, 2026-11-19); decisions 1 and 2
  (how ffv1 is read) are therefore still unseen by him.

### 10.5 Slice 10 as built

- `EC_IO_CODED` in `ec_io.c` on lib/ec alone (`ec_encode`,
  `ec_decode`, `ec_shard_size`), with the same per-file transports as
  mirrors. Shard i of stripe s is in file i at s * stride, stride =
  the longest shard the encoding makes from 4096 data bytes: the
  placement of `ec_write_stripe_with_file` (v1 branch). Checked in
  both directions against `ec_demo write` / `read` at RS 4+2, and by
  the reviewer's reading for both Mojette encodings.
- READ gets all k+m shards and rebuilds up to m. A stripe none of
  whose shards holds a byte reads as zeros, so no exact size is
  needed; `i_size` always bounds the read. More than m lost is
  NFS4ERR_IO; if a data server refused one for credentials the
  segment is copied again once.
- WRITE reads a partly covered stripe first, then writes all k+m
  shards, under `i_db_rwlock` for write; coded READs take it for read.
- WRITE, and a truncate that has to zero the tail of a kept stripe,
  are refused (NFS4ERR_IO) while any client holds a write layout.
- k and m come from the segment; the encoding from the export's
  current `default_coding`; the shard size is 4096. Created per
  request.
- Truncate cuts each shard at ceil(size / (k * 4096)) * stride and
  zeroes the tail of a stripe kept in part when shrinking. Size 0
  needs no encoding. NFSv4 SETATTR(size) on a coded segment calls it
  synchronously.

### 10.6 Slice 11 and the half-written-stripe fix, as built

- **Recall (slice 11, first commit).** A coded WRITE, or a truncate
  that must rewrite a stripe tail, that finds a write layout out has
  CB_LAYOUTRECALL(RW) sent to each holder (fire-and-forget, outside
  any RCU section, one new seqid per layout, at most once in 5 s per
  inode) through a hook the NFSv4 server registers
  (`mds_inband_set_recall_fn`, `nfs4_layout_recall_write_layouts`),
  and is answered -EJUKEBOX. The look for write layouts is made with
  `i_db_rwlock` held for write, and LAYOUTGET marks a layout of a
  coded file as a write layout with it held for read, so a layout is
  there before the look or comes after the write. LAYOUTGET(RW)
  answers NFS4ERR_RECALLCONFLICT while such a write is waiting and was
  last seen within 20 s. A wait nobody came back to within 20 s is
  forgotten.
- **Fence (slice 11, second commit).** Once the write has been coming
  back for a lease period, the data files' owners are changed
  (`dstore_data_file_fence` + chmod, not under `i_attr_mutex`), the
  write layouts are taken for returned (RW bit cleared; the stateids
  stay), and the next retry goes through. A fence that fails is
  NFS4ERR_IO and is tried again.
- **Known length.** `i_size` is not a coded file's length right after
  a write layout comes back: reffs adopts the data files' sizes
  asynchronously after LAYOUTRETURN, or never if that fan-out fails
  (review-3 B1). `i_inband_size_known` is true only from a size change
  made through the metadata server with no write layout out, until
  LAYOUTGET next marks a write layout on the file; it is read and set
  under `i_db_rwlock`.
- **Half-written stripe.** Where the length is known, a stripe that
  starts at or past it is written without being read back (so a write
  that failed on more than m shards can be sent again), and a grow
  first cuts the shard files at the old end. Where it is not known, a
  write reads back, a grow only extends, and a truncate into a stripe
  always zeroes the tail. Coded writes to one file run one at a time
  through to their `i_size` update.
- No end-to-end test: no client holds and returns a coded v1 layout.
  Unit tests cover the glue, a real LAYOUTGET clearing the flag, and
  the fence with a real layout stateid. Nothing tests the recall on
  the wire or the seqid bump.

### 10.7 Known gaps in what is built

- The half-written-stripe fix is rarely active (only after a size
  change through the metadata server and before the next write
  layout); a write that extends the file past such a stripe puts it
  inside the file; the cut before a grow uses the export's current
  encoding.
- A LAYOUTGET that read the data files' owners just before a fence
  can still mark its layout for writing just after it.
- After a fence the fenced client's writes past `i_size` are adopted
  only if it later returns the layout; its stateid, left with no
  mode, stays until then or lease expiry; a tightly coupled data
  server is not told to drop it.
- NFSv4 SETATTR(size) on a coded file is synchronous.
- OPEN checks share reservations before it cuts data, but a
  conflicting OPEN that lands between the check and its own
  reservation still leaves it refused with the data cut.
- A data file marked FFV2_DS_FLAGS_REPAIR after a failed InBand
  write is not rebuilt by anything yet; reads use it only as a last
  resort.
- A pNFS client holding a write layout on a mirrored file can write
  between the mirrors of one InBand write; only coded writes recall
  layouts first.
- The fixed-inventory path can still claim a record in the window
  between its early look for local data and the locked one.
- InBand WRITE grows `i_size` without `sb_bytes_used`.
- Not run: the docker CI targets; striped layouts or more than one
  dstore on the rig; a data server failing or a fence under a kernel
  client; a data server that stops reading (the send timeout).

### 10.8 Review fixes (2026-12-02)

Folded into the commits above, except the bounded wait, which is its
own commit at the end.

- Coded read: reads k whole shards per stripe from healthy files,
  data before parity, and goes to the others only while fewer than k
  are in hand (a decode takes the first k present, so a marked file
  read anyway could stand in for a good one).  A file that failed once in a call is not asked again for
  later stripes; files with `ldf_stale` or FFV2_DS_FLAGS_REPAIR are
  read last.
- Failed InBand write: each data file it did not reach is marked
  FFV2_DS_FLAGS_REPAIR (persisted with the inode), mirrors and shards
  alike.  The mark needs `i_attr_mutex`, which cannot be taken under
  `i_db_rwlock`, so a coded write that missed files sets
  `i_inband_repair_pending` (under the gate mutex) before it drops
  the rwlock; a coded read that finds it set answers DELAY / JUKEBOX
  until the mark is down.  The layout is copied before the lock is
  taken, so `i_inband_repair_gen` (gate mutex) is snapshotted before
  the copy and bumped with each mark; a coded read or write that finds
  it moved once it has the lock answers DELAY / JUKEBOX too.  A file
  refused with -EACCES on the first try is marked as well when another
  file's error ends the write without the retry.
- OPEN with truncate checks share reservations
  (`reffs_share_conflicts()`) before it cuts the data files.
- NFSv4 SETATTR(size), coded branch and fan-out: stateid, and
  `vfs_setattr_check()` over every POSIX attribute in the request
  (`nattr_to_sattr()`), before any data file is cut.  The fan-out
  half was pre-existing.  The stateid result is carried across the
  fan-out's pause (`COMPOUND_SETATTR_WRITE_STATEID`), not looked up
  again after it.  NFSv4-only attributes are still validated only as
  they are applied.
- The coded write gate and `i_db_rwlock` waits are bounded at
  100 ms, then DELAY / JUKEBOX.  Plain try-lock was the first plan;
  it would turn away every parallel WRITE a Linux client sends to
  one mirrored file, and NFSv3 waits 5 s per JUKEBOX.  The rwlock is
  polled, as Darwin has no timed rwlock; a try-lock never queues, so
  coded readers stand aside while a writer is waiting
  (`i_inband_db_writers`).
- COPY of a layout-backed file: NFS4ERR_OFFLOAD_DENIED, not IO.
  Linux falls back to a read/write copy on OFFLOAD_DENIED, XDEV or
  NOTSUPP (fs/nfs/nfs42proc.c, nfs4file.c), but NOTSUPP also clears
  NFS_CAP_COPY for the mount.  CLONE and EXCHANGE_RANGE keep IO.
- `test_inband_local.sh coded-lost`: two of six RS 4+2 shard files
  deleted while the data server is down; the InBand read rebuilds
  them.
