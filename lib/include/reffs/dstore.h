/* SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com> */
/* SPDX-License-Identifier: AGPL-3.0-or-later */

/*
 * Data store (dstore) -- an NFSv3 data server export used by the MDS.
 *
 * Each dstore represents an address:path pair from the [[data_server]]
 * config.  At startup the MDS uses the MOUNT protocol to obtain the
 * root filehandle, then uses the stored CLIENT handle for NFSv3
 * control operations (CREATE, REMOVE, GETATTR).
 *
 * Dstores are RCU-protected and refcounted, stored in a global
 * cds_lfht keyed by ds_id.  Layouts reference dstores by ID.
 */

#ifndef _REFFS_DSTORE_H
#define _REFFS_DSTORE_H

#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include <rpc/rpc.h>

#include "reffs/nfs4_stats.h"
#include "reffs/rcu.h"
#include "reffs/settings.h"

#define DSTORE_MAX_FH 64 /* NFSv3 FHSIZE3 */
#define DSTORE_REVOKE_MAX REFFS_CONFIG_MAX_DSTORES /* bulk revoke scan bound */

#define DSTORE_IS_HASHED (1ULL << 0)
#define DSTORE_IS_MOUNTED (1ULL << 1)
#define DSTORE_IS_RECONNECTING (1ULL << 2)

struct dstore_ops;
struct runway;
struct ffv2_prototype_snapshot;
struct ffv2_fixed_inventory_record;

enum dstore_ordinary_state {
	DSTORE_ORDINARY_PREFLIGHT_OPEN = 0,
	DSTORE_ORDINARY_REGISTRATION_PENDING,
	DSTORE_ORDINARY_SERVICE_ACTIVE,
	DSTORE_ORDINARY_RETIRING,
};

enum dstore_ordinary_op {
	DSTORE_ORDINARY_CREATE = 0,
	DSTORE_ORDINARY_REMOVE,
	DSTORE_ORDINARY_CHMOD,
	DSTORE_ORDINARY_TRUNCATE,
	DSTORE_ORDINARY_FENCE,
	DSTORE_ORDINARY_SET_CHUNKED,
	DSTORE_ORDINARY_GETATTR,
	DSTORE_ORDINARY_READ,
	DSTORE_ORDINARY_WRITE,
	DSTORE_ORDINARY_COMMIT,
	DSTORE_ORDINARY_PROBE,
	DSTORE_ORDINARY_TRUST,
	DSTORE_ORDINARY_REVOKE,
	DSTORE_ORDINARY_BULK_REVOKE,
	DSTORE_ORDINARY_NULL,
	DSTORE_ORDINARY_OP_COUNT,
};

struct ds_ordinary_gate {
	pthread_mutex_t mutex;
	pthread_cond_t condition;
	enum dstore_ordinary_state state;
	uint64_t in_flight;
	_Atomic uint64_t admitted[DSTORE_ORDINARY_OP_COUNT];
	_Atomic uint64_t refused[DSTORE_ORDINARY_OP_COUNT];
};

struct dstore {
	uint32_t ds_id; /* unique ID (from config) */

	/* Config (immutable after alloc) */
	char ds_address[REFFS_CONFIG_MAX_HOST]; /* hostname or IP from config */
	char ds_ip[INET_ADDRSTRLEN]; /* resolved dotted-decimal IP */
	uint16_t ds_port; /* explicit port; 0 = portmap default */
	uint16_t ds_mount_port; /* explicit mountd port; 0 = same as ds_port */
	char ds_path[REFFS_CONFIG_MAX_PATH];

	/* DS protocol: nfsv3 (flex files) or nfsv4 (file layouts). */
	enum reffs_ds_protocol ds_protocol;

	/* Ops vtable: local (VFS), nfsv3, or nfsv4. */
	const struct dstore_ops *ds_ops;

	/*
	 * Pre-created file pool.
	 *
	 * _Atomic because it is published by whoever first finds the
	 * dstore mounted -- startup for a data server that was up
	 * then, otherwise the renewal thread -- while LAYOUTGET reads
	 * it on the request path without a lock.
	 */
	_Atomic(struct runway *) ds_runway;

	/*
	 * Runway size from config, kept here so the renewal thread can
	 * build the pool without reaching back into reffs_config.
	 * Zero means RUNWAY_DEFAULT_SIZE.
	 */
	uint32_t ds_runway_size;

	/* MOUNT result (valid when DSTORE_IS_MOUNTED is set) */
	uint8_t ds_root_fh[DSTORE_MAX_FH]; /* NFSv3 root filehandle */
	uint32_t ds_root_fh_len; /* actual FH length */

	/*
	 * NFSv3 client handle for control-plane ops (nfsv3 vtable).
	 * Protected by ds_clnt_mutex -- readers must hold the mutex
	 * while using the handle, reconnect holds it exclusively.
	 */
	CLIENT *ds_clnt;
	pthread_mutex_t ds_clnt_mutex;

	/*
	 * NFSv4.2 session for control-plane + InBand I/O (nfsv4 vtable).
	 * The MDS acts as a plain NFSv4 client (USE_NON_PNFS) to the DS.
	 * NULL when the dstore uses NFSv3 or local VFS.
	 *
	 * Synchronised by ds_v4_session_rwlock:
	 * - Readers (control-plane ops, InBand I/O, renewal tick) take
	 *   the rdlock via dstore_session_borrow() and hold it across the
	 *   RPC, then release via dstore_session_release().  This pins
	 *   the pointer for the duration of the call.
	 * - Reconnect / shutdown take the wrlock via dstore_session_replace()
	 *   to swap or NULL the pointer.  The old session is destroyed
	 *   OUTSIDE the wlock so a DESTROY_SESSION RPC does not block
	 *   every borrower for RPC-timeout-many seconds.
	 *
	 * Mirrors the ps_listener_session_* pattern at
	 * lib/nfs4/ps/ps_state.c.
	 */
	struct mds_session *ds_v4_session;
	pthread_rwlock_t ds_v4_session_rwlock;

	/*
	 * Renewal / reconnect backoff state (keep-alive slice).
	 *
	 * ds_reconnect_backoff_sec is the current delay (0, 1, 2, 4, 8,
	 * 16, 32, 60-capped).  Bumped by mds_reconnect_backoff_next()
	 * on every dead-session classification; reset to 0 by
	 * mds_reconnect_backoff_reset() after a successful renewal or
	 * reconnect.
	 *
	 * ds_reconnect_next_attempt_ns is the CLOCK_MONOTONIC ns deadline
	 * before which the renewal thread skips this dstore.  Computed
	 * as reffs_now_ns() + backoff_sec*1e9 when a dead session is
	 * observed.  Relaxed memory order -- read-mostly hot path,
	 * dirty reads are tolerated (worst case: one extra skipped tick).
	 */
	_Atomic uint32_t ds_reconnect_backoff_sec;
	_Atomic uint64_t ds_reconnect_next_attempt_ns;

	/* RCU + refcount infrastructure */
	struct rcu_head ds_rcu;
	struct urcu_ref ds_ref;
	uint64_t ds_state; /* atomic flag word */
	struct cds_lfht_node ds_node; /* hash table node */

	/*
	 * Tight coupling (pNFS Flex Files v2): true if the DS responded to
	 * the capability probe (TRUST_STATEID with anonymous stateid) with
	 * NFS4ERR_INVAL, indicating it supports TRUST_STATEID / REVOKE_STATEID.
	 * Set once in dstore_alloc after the NFSv4 session is established.
	 * Read-only after that; no synchronization needed.
	 */
	bool ds_tight_coupled;

	/* Optional local-kernel provider registration for this exact dstore. */
	struct reffs_prototype_registration_config ds_prototype_config;
	pthread_mutex_t ds_prototype_mutex;
	pthread_rwlock_t ds_prototype_lock;
	struct ffv2_prototype_snapshot *ds_prototype_snapshot;
	struct ffv2_fixed_inventory_record *ds_fixed_inventory;
	char ds_state_dir[REFFS_CONFIG_MAX_PATH];
	struct ds_ordinary_gate ds_ordinary_gate;

	/*
	 * Drain flag.  When true, LAYOUTGET /
	 * runway-pop excludes this dstore from new placements.  Existing
	 * instances on the dstore remain reachable until migrated off
	 * or the dstore is destroyed.
	 *
	 * Declared as a separate _Atomic bool rather than a bit in
	 * ds_state because ds_state uses GCC __atomic_* builtins (a
	 * existing field uses GCC __atomic_* builtins).  C11 _Atomic
	 * separate field is the right precedent
	 * for fresh state -- "Do not add new GCC-builtin atomic fields."
	 *
	 * The flag currently resets on boot; persistence is a future
	 * storage change.
	 */
	_Atomic bool ds_drained;

	/*
	 * Cached count of (sb, inum) entries indexed against this dstore
	 * across all SBs.  The persistent
	 * reverse index is the source of truth; this is a hot-path cache
	 * for DSTORE_INSTANCE_COUNT and DSTORE_DESTROY
	 * admission control.  Bumped/decremented in the same code path
	 * that adds/removes index entries.  Memory order is relaxed --
	 * no synchronization-with semantics required since the index is
	 * authoritative.  Rebuilt at server startup by walking SBs and
	 * summing dstore_index_count() per (sb, this dstore).
	 */
	_Atomic uint64_t ds_instance_count;

	/* Layout error stats reported by clients for this dstore. */
	struct reffs_layout_error_stats ds_layout_errors;

	/*
	 * Set by the first failed InBand I/O after a good one, so the
	 * failure is logged once per outage and not once per request.
	 */
	_Atomic bool ds_inband_failing;

	/* Idle data connections; see reffs/dstore_io_pool.h. */
	pthread_mutex_t ds_io_mutex;
	struct dstore_io_conn *ds_io_idle;
	uint32_t ds_io_nidle;
	uint64_t ds_io_gen; /* bumped by a drain; under ds_io_mutex */
};

/* ------------------------------------------------------------------ */
/* Module lifecycle                                                    */

/*
 * dstore_init -- create the global dstore hash table.
 * Call once at startup before dstore_alloc.
 */
int dstore_init(void);
int dstore_startup_result(const struct reffs_config *cfg, int load_result);

/*
 * dstore_fini -- drain and destroy the global hash table.
 * Call at shutdown after all dstore references are released.
 */
void dstore_fini(void);

/* ------------------------------------------------------------------ */
/* Lifetime                                                            */

/*
 * dstore_alloc -- allocate a dstore, mount it, and insert into the
 * global hash table.
 *
 * If mount is true, connect to the DS via MOUNT to obtain the root
 * FH.  If false, the dstore is inserted unmounted (for unit tests
 * or deferred mount).
 *
 * Returns a ref-bumped pointer on success (caller must dstore_put),
 * or NULL on failure (duplicate ID).
 */
/*
 * tight_coupling: trust-stateid opt-in for NFSv3 dstores
 * known to be reffsd.  When true, ds_tight_coupled is set true at
 * alloc time (before the dstore is published to the hash table) so
 * the MDS advertises ffdv_tightly_coupled=true in GETDEVICEINFO and
 * ec_demo uses the real layout stateid in CHUNK ops.  Local dstores
 * always set ds_tight_coupled=true regardless of this flag (combined
 * mode is structurally tight); NFSv4 dstores rely on probe_tight_coupling
 * at session-setup time and ignore this flag.
 */
struct dstore *dstore_alloc(uint32_t id, const char *address, uint16_t port,
			    uint16_t mount_port, const char *path,
			    enum reffs_ds_protocol protocol, bool mount,
			    bool tight_coupling);

/*
 * dstore_find -- look up by id.
 * Returns a ref-bumped pointer or NULL.  Caller must dstore_put().
 */
struct dstore *dstore_find(uint32_t id);

/*
 * ds_session_create -- establish an NFSv4.2 session to a DS.
 * Used for NFSv4 dstores (control plane + InBand I/O).
 * Sets ds->ds_v4_session and ds->ds_root_fh on success.
 *
 * Keep-alive slice: this is the legacy entrypoint used at
 * dstore_alloc() time when no other thread can yet see ds.  The
 * renewal / reconnect path goes through dstore_session_replace()
 * which serialises pointer publication via ds_v4_session_rwlock.
 */
int ds_session_create(struct dstore *ds);
void ds_session_destroy(struct dstore *ds);

/*
 * Borrow / release the NFSv4.2 session pointer under
 * ds_v4_session_rwlock.  Mirrors ps_listener_session_borrow / release
 * (lib/nfs4/ps/ps_state.c:507-549) but takes a struct dstore *
 * directly because callers already hold an RCU ref via dstore_find().
 *
 * Pairing contract:
 *   ms = dstore_session_borrow(ds);
 *   if (!ms) return NFS4ERR_DELAY;
 *   ... use ms for one RPC round-trip ...
 *   dstore_session_release(ds);
 *
 * Never hold the borrow across two RPCs (a slow remote DS would
 * starve dstore_session_replace and stall every reconnect attempt
 * across the renewal thread).
 *
 * borrow returns NULL when:
 *   - ds is NULL,
 *   - the dstore has no NFSv4 session yet (NFSv3 or local dstore),
 *   - the previous session was torn down (reconnect in progress).
 * On NULL return, the rwlock is NOT held -- do not call release.
 */
struct mds_session *dstore_session_borrow(struct dstore *ds);
void dstore_session_release(struct dstore *ds);

/*
 * Atomically swap the NFSv4.2 session pointer.  Takes the wrlock,
 * publishes new_session (may be NULL to "park" the dstore during
 * reconnect), releases the wrlock, then destroys the OLD session
 * outside the lock -- mds_session_destroy sends DESTROY_SESSION
 * + DESTROY_CLIENTID and on a dead DS that round-trip blocks for
 * RPC-timeout-many seconds; holding the wrlock that long stalls
 * every borrower.
 *
 * Returns 0 on success, -EINVAL if ds is NULL.
 */
int dstore_session_replace(struct dstore *ds, struct mds_session *new_session);

/* Bump / drop ref.  NULL-safe. */
struct dstore *dstore_get(struct dstore *ds);
void dstore_put(struct dstore *ds);

/* Remove from hash table (idempotent). */
bool dstore_unhash(struct dstore *ds);

/*
 * dstore_probe_root_access -- verify MDS can CREATE with uid=0 on a DS.
 * Removes any stale .root_probe breadcrumb before the new probe.
 * Returns 0 (root confirmed), -EACCES (root squashed, LOG emitted),
 * or another negative errno for unexpected failures.
 *
 * Called from dstore_alloc() after a successful NFSv3 MOUNT.  Exposed
 * for unit testing -- production callers use dstore_alloc().
 */
int dstore_probe_root_access(struct dstore *ds);

int dstore_ordinary_get(struct dstore *ds, enum dstore_ordinary_op op);
void dstore_ordinary_put(struct dstore *ds);
int dstore_ordinary_close(struct dstore *ds);
void dstore_ordinary_activate(struct dstore *ds);
void dstore_ordinary_retire(struct dstore *ds);
int dstore_ordinary_reopen(struct dstore *ds);
int dstore_fixed_status_write(struct dstore *ds);

int dstore_mount_preflight(struct dstore *ds);
int dstore_fixed_inventory_preflight(struct dstore *ds);
int dstore_fixed_inventory_recover(struct dstore *ds);

/* ------------------------------------------------------------------ */
/* Connection management                                               */

/*
 * dstore_is_available -- true if the dstore is mounted, not
 * currently reconnecting, and not flagged for drain.  Lock-free
 * atomic check; used by LAYOUTGET / runway-pop to exclude dstores
 * that should not receive new placements.
 *
 * Drain semantics: a drained dstore is
 * unavailable for NEW placements; existing instances are still
 * reachable via the normal data path -- this helper governs only
 * placement, not I/O.
 */
static inline bool dstore_is_available(const struct dstore *ds)
{
	uint64_t s;

	__atomic_load(&ds->ds_state, &s, __ATOMIC_ACQUIRE);
	if (!(s & DSTORE_IS_MOUNTED) || (s & DSTORE_IS_RECONNECTING))
		return false;
	return !atomic_load_explicit(&ds->ds_drained, memory_order_acquire);
}

/*
 * dstore_is_connected -- true if the dstore is mounted and not
 * currently reconnecting.  Ignores the drain flag.
 *
 * Use this for connection-liveness checks (e.g. dstore_reconnect's
 * already-up short-circuit) and for any fan-out that must reach
 * existing instances on a drained dstore (e.g. lease-expiry
 * TRUST_STATEID bulk-revoke).  Use dstore_is_available() only for
 * placement decisions (LAYOUTGET, runway-pop).
 */
static inline bool dstore_is_connected(const struct dstore *ds)
{
	uint64_t s;

	__atomic_load(&ds->ds_state, &s, __ATOMIC_ACQUIRE);
	return (s & DSTORE_IS_MOUNTED) && !(s & DSTORE_IS_RECONNECTING);
}

/*
 * dstore_reconnect -- tear down the existing CLIENT handle and
 * re-MOUNT the data server.  Called when an NFSv3 RPC to this
 * dstore fails.
 *
 * Serialised by ds_clnt_mutex -- concurrent callers block until
 * the first one finishes.  Callers should retry their operation
 * after this returns.
 *
 * Returns 0 on success, negative errno on failure (dstore remains
 * in the table with DSTORE_IS_MOUNTED cleared so callers can
 * distinguish "never mounted" from "was mounted, now down").
 */
int dstore_reconnect(struct dstore *ds);

/*
 * dstore_collect_available -- gather refs to all mounted dstores.
 *
 * Fills out[] with ref-bumped dstore pointers (caller must put each).
 * max: size of out[].  Returns the number of dstores collected.
 */
uint32_t dstore_collect_available(struct dstore **out, uint32_t max);

/*
 * dstore_collect_all -- gather refs to every dstore, regardless of
 * mount / drain / reconnecting state.  Used by the DSTORE_LIST probe
 * op for the operator dashboard.  Caller drops each ref via
 * dstore_put().
 */
uint32_t dstore_collect_all(struct dstore **out, uint32_t max);

/* ------------------------------------------------------------------ */
/* Bulk operations                                                     */

/*
 * dstore_load_config -- create and mount all dstores from config.
 * Continues past individual mount failures (logs errors).
 * Returns 0 on success, negative errno if the hash table is not
 * initialized or no data servers are configured.
 */
int dstore_load_config(const struct reffs_config *cfg);

/*
 * dstore_unload_all -- unhash and release all dstores.
 */
void dstore_unload_all(void);

#endif /* _REFFS_DSTORE_H */
