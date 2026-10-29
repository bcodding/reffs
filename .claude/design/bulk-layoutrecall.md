<!--
SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# On-demand CB_LAYOUTRECALL (FILE / FSID / ALL) test trigger

## Goal

Let a test fire CB_LAYOUTRECALL of type FILE, FSID or ALL at one
client on demand, resend it after every NFS4ERR_DELAY at a fixed
interval up to a time/count limit, finish on NFS4ERR_NOMATCHING_LAYOUT
or a covering LAYOUTRETURN, and record every send and reply so the
exact sequence can be read back.  The consumer is a Linux client
series that changes how the client answers bulk recalls while
flexfiles DS I/O is in flight.

## What exists today

- `nfs4_cb_layoutrecall_send()` / `_fnf()` (`lib/nfs4/server/cb.c`)
  hard-code `LAYOUTRECALL4_FILE`.
- The only DELAY-resend logic is in `nfs4_layout_barrier_resume()`
  (`layout.c`): FFv2 fixed-layout barrier only, tied to a paused
  compound (`cp_task`), exponential 0.5s..4s backoff, 30s deadline,
  fences on expiry.  Wrong shape for a probe-driven recall: no task,
  fixed interval wanted, no fencing wanted.
- `cb_timeout.c` already tracks cb_pending reply deadlines; on
  completion it calls `task_resume(cp->cp_task)`.
- Layout state: one `struct layout_stateid` per (inode, client),
  hashed in both `inode->i_stateids` and `client->c_stateids`;
  `ls_state` carries READ/RW iomode bits.  Layout type is not
  recorded per stateid.  fsid4 is `{ sb_id, 0 }` (`attr.c`).
- LAYOUTRETURN4_FSID / _ALL decode via XDR but the handler only
  ACKs them ("just acknowledge them without stateid tracking"); no
  state is dropped.
- LAYOUTGET returns RECALLCONFLICT only for the fixed-layout barrier.
- Probe op 39 NOTIFY_DEVICEID is the precedent for a probe-driven
  callback test trigger.  No probe op lists clients.

## Design

### Engine: `lib/nfs4/server/layout_recall.c` (new)

A small table of outstanding recalls (`struct layout_recall`), one
per (client, scope).  Each has: target clientid, type, sb_id / ino,
layout type, iomode, changed, interval, limits, state, send count,
and a bounded event log (256 entries).

A driver thread (started from the module's init, per the
module-init rule) owns all sends.  Completions from
`cb_reply_handler` / the timeout thread only record the result and
signal the driver.  The driver never holds its own mutex across a
send, so there is no ordering against `cb_timeout_mutex`.

Change to cb plumbing: add `void (*cp_complete)(struct cb_pending *)`
to `struct cb_pending`; `cb_pending_resume()` / `cb_submit_done()`
call it instead of `task_resume()` when set.  Existing callers leave
it NULL -- no behaviour change.

`nfs4_cb_layoutrecall_send()` grows a `layoutrecall4 *` (or a
recall-type + fsid argument) so FSID and ALL bodies can be encoded;
existing callers pass FILE as today.

### State machine

```
            trigger
  (none) ----------> SENDING --send fails--> FAILED
                        |
                    reply / timeout
                        v
   +---- DELAY -----> WAIT_RESEND --interval elapsed, within limit--> SENDING
   |                    |
   |              limit reached
   |                    v
   |                 EXPIRED            (log, stop; no revoke/fence)
   |
   +-- NOMATCHING_LAYOUT ---------------> DONE  (drop layouts in scope)
   +-- NFS4_OK --------> ACKED --covering LAYOUTRETURN--> DONE
   +-- other status / no reply ---------> FAILED (log, stop)
```

DONE/EXPIRED/FAILED records stay queryable until replaced by a new
trigger for the same client, or cancelled.

### Scope and completion

- FILE: (client, sb_id, ino).  FSID: (client, sb_id).  ALL: (client).
- NOMATCHING_LAYOUT: drop every layout stateid of that client in
  scope (unhash, same as the existing "remaining == 0" path), masked
  by iomode.
- LAYOUTRETURN4_ALL from the client completes any recall of that
  client; LAYOUTRETURN4_FSID completes an FSID recall on the same
  sb; a FILE return of the recalled inode completes a FILE recall.

### Protocol changes in the NFS ops

- LAYOUTRETURN FSID / ALL: actually drop that client's layout
  stateids in scope (current FH's sb for FSID), honouring
  lora_iomode.  RFC 8881 S18.44.3.
- LAYOUTGET: NFS4ERR_RECALLCONFLICT if the caller has an outstanding
  recall (SENDING / WAIT_RESEND / ACKED) whose scope covers the file.
  RFC 8881 S12.5.5.2.1.5.
- LAYOUTRETURN while a bulk recall is outstanding: S12.5.5.2.1.5
  also says FILE returns (with a stateid) and returns of a different
  type get RECALLCONFLICT; enforced.

### Trigger: probe ops 41 / 42 / 43

- `LAYOUTRECALL` (41): clientid (0 = match by IPv4 address string;
  both empty = the single client, error if more than one), recall
  type, layout type (0 = FLEX_FILES), iomode, changed, sb_id, ino
  (FILE), offset/length (FILE), interval_ms (default 1000),
  limit_ms (default 60000), limit_count (0 = no count limit).
  Returns recall id and resolved clientid.  Returns immediately.
- `LAYOUTRECALL_STATUS` (42): recall id (0 = latest) -> state, sends,
  and the event log.
- `LAYOUTRECALL_CANCEL` (43): stop resending, drop the record.

C CLI (`reffs_probe1_clnt --op layoutrecall ...`) and Python
(`reffs-probe.py layoutrecall ...`) ship together.  Every event is
also emitted to the trace file (`REFFS_TRACE_CAT_NFS`, prefix
`layoutrecall:`), one line per event:

```
layoutrecall: id=1 clid=0x... type=FSID sb=1 ino=0 SEND n=1 cb=NFS4_OK(0) op=NFS4_OK(0) dropped=0
layoutrecall: id=1 clid=0x... type=FSID sb=1 ino=0 REPLY n=1 cb=NFS4ERR_DELAY(10008) op=NFS4ERR_DELAY(10008) dropped=0
...
layoutrecall: id=1 clid=0x... type=FSID sb=1 ino=0 DONE n=3 cb=NFS4_OK(0) op=NFS4ERR_NOMATCHING_LAYOUT(10060) dropped=2
```

(CLOCK_REALTIME timestamps come from the trace line prefix and are
also returned by STATUS.)

## Tests (written first)

New `lib/nfs4/tests/layout_recall_test.c`, using a send seam
(engine-level function pointer) and an injected clock, so no
network and no sleeps:

| Test | Intent |
|------|--------|
| `test_fsid_delay_delay_nomatching` | FSID recall: SEND, DELAY, resend after interval, DELAY, resend, NOMATCHING -> DONE; 3 sends; layouts on that sb dropped, other sb untouched; event log exact |
| `test_all_encodes_all` | ALL recall puts LAYOUTRECALL4_ALL on the wire with chosen iomode/changed |
| `test_file_recall_delay_then_ok_return` | FILE recall: DELAY, resend, OK -> ACKED; FILE LAYOUTRETURN -> DONE |
| `test_resend_not_before_interval` | tick before interval elapses sends nothing |
| `test_limit_time_expires` | DELAY forever: EXPIRED at limit_ms, no further sends, layouts NOT dropped |
| `test_limit_count_expires` | same with limit_count |
| `test_layoutget_recallconflict` | LAYOUTGET in scope while outstanding -> RECALLCONFLICT; out of scope (other sb / other client) -> proceeds; after DONE -> proceeds |
| `test_layoutreturn_all_completes` | OK reply then LAYOUTRETURN4_ALL -> DONE, stateids freed |
| `test_layoutreturn_fsid_drops_state` | LAYOUTRETURN4_FSID frees only that sb's stateids for that client |
| `test_cancel` | cancel stops resends |

Existing tests: none should change.  `cp_complete` is NULL for all
existing callers; the send-signature change is mechanical.

## As built (differences from the plan above)

- Lock order is `cb_timeout_mutex -> lr_mutex` (the hook runs on the
  timeout thread under `cb_timeout_mutex`).  Nothing calls into `cb_*`
  while holding `lr_mutex`; `layout_recall_fini()` detaches in-flight
  callbacks first and reclaims them unlocked.
- A NOMATCHING reply marks the recall draining; the drop runs outside
  `lr_mutex` and the recall stays outstanding (LAYOUTGET keeps getting
  RECALLCONFLICT) until it finishes.
- FILE recall: the layout stateid's seqid is bumped once, after the
  table slot is reserved, so a refused start never consumes a seqid.
  DELAY resends reuse it (a resend is the same recall, not a new one;
  sec 12.5.3 read that way).  On NOMATCHING the stateid is freed only
  if its seqid is still the recall's (sec 12.5.5.2.1.3); a newer grant
  is left alone.
- Completion by LAYOUTRETURN requires the return's layout type to
  match the recall's and its iomode to cover the recall's (ANY covers
  all).  Byte ranges are not compared.
- Layout state is per type.  `ls_state` holds a READ and an RW bit
  for each layout type (`layout_stateid_bits()`); LAYOUTGET sets the
  granted type's bit and a return or a NOMATCHING drop clears only
  its own type's.  A stateid is freed when no bits of any type
  remain, so a FLEX_FILES_V2 layout survives a FLEX_FILES bulk
  return on the same file (sec 18.44.3).
- LAYOUTRETURN FSID / ALL with `lora_reclaim` set is NFS4ERR_INVAL
  (sec 18.44.3).
- Bulk admission (sec 12.5.5.2.1.5).  LAYOUTGET and LAYOUTRETURN
  count themselves per client (`nc_layout_ops_inflight`) before the
  recall-conflict check, until `compound_free()`.  A file-scope
  CB_LAYOUTRECALL sent through `nfs4_cb_layoutrecall_send()` (the
  FFv2 barrier and trust-stateid conflict paths) counts in
  `nc_layout_recalls_inflight` until its `cb_pending` is freed,
  across DELAY resends.  A bulk recall reserves its slot at once (new
  LAYOUTGETs get RECALLCONFLICT) but its first send is held while
  either count is non-zero, rechecked every 10 ms (so a send can lag
  the counts draining by up to that), and expires unsent at its time
  limit.  An op refused with RECALLCONFLICT stops counting at once,
  so a client's retries do not hold the recall they conflict with.
  The counts are per client, not per fsid, so an FSID recall is also
  held by work on other fsids; for that reason, and for an op paused
  a long time, the hold ends after one resend interval and the recall
  is sent anyway.  The counters and `lr_outstanding` are
  seq_cst on both sides, so an op either sees the reservation or is
  seen by the hold.  FILE recalls are not held: their stateid seqid
  orders them against a racing grant.
- If the driver thread cannot be started, `layout_recall_start()`
  returns -EAGAIN (probe: PROBE1ERR_AGAIN) before reserving a slot.
- The DELAY interval is measured from when the reply is processed.
- Only one recall per client may be outstanding (`-EBUSY`).
- Probe ops: 41 LAYOUTRECALL, 42 LAYOUTRECALL_STATUS,
  43 LAYOUTRECALL_CANCEL; C (`reffs_probe1_clnt --op layoutrecall*`)
  and Python (`reffs-probe.py layoutrecall*`, with `--wait`).
- Also fixed on the way: FILE LAYOUTRETURN and the implicit RW return
  could both put a stateid's state ref when racing; now only the
  caller that unhashes it does.

## Deliberately not done

- Revoke / fence on expiry (log-and-stop only; NOT_NOW_BROWN_COW).
- Byte-range matching for FILE (whole-file only for completion).
- Device-ID mapping invalidation on bulk return (S20.3.3) -- reffs
  keeps no per-client deviceid mapping state other than notify
  subscriptions, which are left alone.
- Backchannel slot contention: all CBs use slot 0; a concurrent CB
  to the same client during a resend can draw SEQ_MISORDERED.
  Pre-existing.
- FFv2 fixed-layout barrier interaction: a bulk drop does not run
  the barrier's commit/return bookkeeping.
- Persistence: recalls are in-memory only.
- A bulk drop (NOMATCHING, or LAYOUTRETURN FSID/ALL) does not run the
  reflected-GETATTR fan-out that a FILE RW return does, so MDS size and
  mtime can lag until the next LAYOUTCOMMIT or fan-out; nor does it run
  the FFv2 fixed-dstore barrier bookkeeping.
- RECALLCONFLICT is scoped: during an FSID recall, LAYOUTGET and FILE
  returns on other fsids proceed.  Sec 12.5.5.2.1.5's last paragraph
  reads literally as "any".
- Not every internal recall holds off a bulk one (NOT_NOW_BROWN_COW):
  the send-and-forget recalls in `migration_record.c` and
  `proxy_registration.c` are not counted; a waited file recall stops
  counting when its `cb_pending` is freed, which can be after the
  client's ACK but before its LAYOUTRETURN; and a file recall sent
  after a bulk recall's first send is not refused (the client answers
  it with DELAY and the engine resends).
- A FILE NOMATCHING frees the recalled type's state regardless of the
  recalled byte range.
- A stateid that a failed LAYOUTGET created but never granted on
  keeps no bits and stays hashed until a FILE return or client expiry
  (NOT_NOW_BROWN_COW: unhash it on the failure path).  Bulk drops
  only free stateids they cleared bits on, so they no longer sweep
  it up as they did before per-type tracking; that is what keeps
  them off a stateid a concurrent LAYOUTGET has not published yet.
- Sole-client selection looks at the first 64 clients.
- If `fini` finds a callback whose reply path already owns it, its
  reference is leaked rather than raced (shutdown only).
