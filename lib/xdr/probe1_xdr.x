/*
 * SPDX-FileCopyrightText: 2025 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * Gather stats from the reffs server
 */

/* INET6_ADDRSTRLEN + 8: %s.%hhu.%hhu */
const PROBE1_ADDR_LEN = 54;

typedef opaque probe1_address_string[PROBE1_ADDR_LEN];

struct probe_time1 {
	unsigned int seconds;
	unsigned int nseconds;
};

enum probe_stat1 {
        PROBE1_OK = 0,                      /* no error */
        PROBE1ERR_PERM = 1,                /* Not owner */
        PROBE1ERR_NOENT = 2,               /* No such file or directory */
        PROBE1ERR_IO = 5,                  /* I/O error */
        PROBE1ERR_ENXIO = 6,               /* No such device or address */
        PROBE1ERR_BADF = 9,                /* Bad file number */
        PROBE1ERR_AGAIN = 11,              /* Try again */
        PROBE1ERR_NOMEM = 12,              /* Out of memory */
        PROBE1ERR_ACCES = 13,              /* Permission denied */
        PROBE1ERR_BUSY = 16,               /* Device or resource busy */
        PROBE1ERR_EXIST = 17,              /* File exists */
        PROBE1ERR_NOTDIR = 20,             /* Not a directory */
        PROBE1ERR_INVAL = 22,              /* Invalid argument */
        PROBE1ERR_NOSPC = 28,              /* No space left for device */
        PROBE1ERR_STALE = 70,              /* shr/ino combination is stale */
        PROBE1ERR_ALREADY = 114,           /* Operation already in progress */
        PROBE1ERR_NOTSUPP = 10004,         /* Operation not supported */
        PROBE1ERR_SERVERFAULT = 10006,     /* A failure on the server */
        PROBE1ERR_DELAY = 10008,           /* Busy, try again */
        PROBE1ERR_BADXDR = 10036,          /* XDR decode failed */
        PROBE1ERR_BADNAME = 10041          /* name not supported */
};

struct probe_op1 {
	unsigned int	po_op;
	string		po_name<>;
	unsigned hyper	po_calls;
	unsigned hyper	po_errors;
	unsigned hyper	po_max_duration;
	unsigned hyper	po_total_duration;
	unsigned hyper	po_bucket_1ms;
	unsigned hyper	po_bucket_10ms;
	unsigned hyper	po_bucket_100ms;
	unsigned hyper	po_bucket_1s;
	unsigned hyper	po_bucket_10s;
	unsigned hyper	po_bucket_rest;
	unsigned hyper	po_median_ns;
	unsigned hyper	po_p90_ns;
	unsigned hyper	po_p99_ns;
	unsigned hyper	po_p999_ns;
	unsigned hyper	po_min_ns;
	unsigned hyper	po_max_ns;
	unsigned hyper	po_mean_ns;
};

struct probe_program1 {
	unsigned int	pp_program;
	unsigned int	pp_version;
	unsigned hyper	pp_count;
	unsigned hyper	pp_replied_errors;
	unsigned hyper	pp_rejected_errors;
	unsigned hyper	pp_accepted_errors;
	unsigned hyper	pp_authed_errors;
	probe_op1	pp_ops<>;
};

struct STATS_GATHER1args {
	unsigned int	psga_program;
	unsigned int	psga_version;
};

struct STATS_GATHER1resok {
	probe_program1	psgr_program;
};

union STATS_GATHER1res switch (probe_stat1 psgr_status) {
	case PROBE1_OK:
		STATS_GATHER1resok	psgr_resok;
	default:
		void;
};

struct CONTEXT1resok {
	unsigned hyper	pcr_created;
	unsigned hyper	pcr_freed;
	unsigned hyper	pcr_active_cancelled;
	unsigned hyper	pcr_active_destroyed;
	unsigned hyper	pcr_cancelled_freed;
	unsigned hyper	pcr_destroyed_freed;
};

union CONTEXT1res switch (probe_stat1 pcr_status) {
	case PROBE1_OK:
		CONTEXT1resok	pcr_resok;
	default:
		void;
};

typedef unsigned int probe_dump1;

enum probe_trace_category1 {
        PROBE1_TRACE_CAT_GENERAL = 0,
        PROBE1_TRACE_CAT_IO = 1,
        PROBE1_TRACE_CAT_RPC = 2,
        PROBE1_TRACE_CAT_NFS = 3,
        PROBE1_TRACE_CAT_NLM = 4,
        PROBE1_TRACE_CAT_FS = 5,
        PROBE1_TRACE_CAT_LOG = 6,
        PROBE1_TRACE_CAT_SECURITY = 7,
        PROBE1_TRACE_CAT_LIFECYCLE = 8,
        PROBE1_TRACE_CAT_ALL = 9
};

struct TRACE_SET1args {
	probe_trace_category1	tsa_cat;
	unsigned int		tsa_set;
};

struct TRACES_LIST1args {
	probe_trace_category1	tla_cat;
};

struct probe_trace_list1 {
	probe_trace_category1	ptl_cat;
	unsigned int 		ptl_set;
};

struct TRACES_LIST1resok {
	probe_trace_list1	tlr_list<>;
};

union TRACES_LIST1res switch (probe_stat1 tlr_status) {
	case PROBE1_OK:
		TRACES_LIST1resok	tlr_resok;
	default:
		void;
};

struct HEARTBEAT1args {
	unsigned int		hba_period;
	unsigned int		hba_period_set;
};

struct HEARTBEAT1resok {
	unsigned int		hbr_period;
};

union HEARTBEAT1res switch (probe_stat1 hbr_status) {
	case PROBE1_OK:
		HEARTBEAT1resok		hbr_resok;
	default:
		void;
};

enum probe_op_type1 {
	PROBE1_OP_TYPE_ACCEPT = 1,
	PROBE1_OP_TYPE_READ = 2,
	PROBE1_OP_TYPE_WRITE = 3,
	PROBE1_OP_TYPE_CONNECT = 4,
	PROBE1_OP_TYPE_RPC_REQ = 5,
	PROBE1_OP_TYPE_HEARTBEAT = 6,
	PROBE1_OP_TYPE_ALL = 7
};

const PROBE1_IO_CONTEXT_ENTRY_STATE_ACTIVE           = 0x00000001;
const PROBE1_IO_CONTEXT_ENTRY_STATE_MARKED_DESTROYED = 0x00000002;
const PROBE1_IO_CONTEXT_ENTRY_STATE_PENDING_FREE     = 0x00000004;
const PROBE1_IO_CONTEXT_DIRECT_TLS_DATA              = 0x00000008;
const PROBE1_IO_CONTEXT_TLS_BIO_PROCESSED            = 0x00000010;

struct probe_io_context1 {
	probe_op_type1		pic_op_type;
	int			pic_fd;
	unsigned int		pic_id;
	unsigned int		pic_xid;

	unsigned hyper		pic_buffer_len;
	unsigned hyper		pic_position;
	unsigned hyper		pic_expected_len;

	unsigned hyper		pic_state;
	unsigned hyper		pic_count;

	probe_time1		pic_action_time;
};

struct probe_fd1 {
	int			pf_fd;
	unsigned int		pf_server_port;
	probe1_address_string	pf_client;
};

/* 0 means all fds */
struct IO_CONTEXTS_LIST1args {
	int			icla_fd;
	probe_op_type1		icla_op;
	unsigned hyper		icla_state;
};

struct IO_CONTEXTS_LIST1resok {
	probe_io_context1	iclr_pic<>;
	probe_time1		iclr_now;
};

union IO_CONTEXTS_LIST1res switch (probe_stat1 iclr_status) {
	case PROBE1_OK:
		IO_CONTEXTS_LIST1resok	iclr_resok;
	default:
		void;
};

/* 0 means all fds */
struct FD_INFOS_LIST1args {
	int			fila_fd;
};

struct FD_INFOS_LIST1resok {
	probe_fd1		filr_pf<>;
};

union FD_INFOS_LIST1res switch (probe_stat1 filr_status) {
	case PROBE1_OK:
		FD_INFOS_LIST1resok	filr_resok;
	default:
		void;
};

/* ------------------------------------------------------------------ */
/* Superblock management types                                         */
/* ------------------------------------------------------------------ */

enum probe_storage_type1 {
	PROBE1_STORAGE_RAM     = 0,
	PROBE1_STORAGE_POSIX   = 1,
	PROBE1_STORAGE_ROCKSDB = 2,
	PROBE1_STORAGE_FUSE    = 3
};

enum probe_sb_lifecycle1 {
	PROBE1_SB_CREATED   = 0,
	PROBE1_SB_MOUNTED   = 1,
	PROBE1_SB_UNMOUNTED = 2,
	PROBE1_SB_DESTROYED = 3
};

enum probe_auth_flavor1 {
	PROBE1_AUTH_SYS   = 1,
	PROBE1_AUTH_KRB5  = 390003,
	PROBE1_AUTH_KRB5I = 390004,
	PROBE1_AUTH_KRB5P = 390005,
	PROBE1_AUTH_TLS   = 0x40000001
};

const PROBE1_MAX_FLAVORS = 8;
const PROBE1_MAX_DSTORES = 16;

/* Per-client export rule -- mirrors struct sb_client_rule */
const PROBE1_MAX_CLIENT_RULES = 32;
const PROBE1_MAX_MATCH = 128;

struct probe_client_rule1 {
	string			pcr_match<PROBE1_MAX_MATCH>;
	bool			pcr_rw;
	bool			pcr_root_squash;
	bool			pcr_all_squash;
	probe_auth_flavor1	pcr_flavors<PROBE1_MAX_FLAVORS>;
};

/*
 * Per-export default erasure-coding spec -- mirrors
 * struct reffs_coding_spec in lib/include/reffs/coding_spec.h.
 * pcs_encoding_type values are the FFV2_ENCODING_* wire constants
 * (PASSTHROUGH=1, MOJETTE_SYS=2, MOJETTE_NONSYS=3, RS_VANDERMONDE=4,
 * REPLICATED=5).  An all-zero spec (cs_encoding_type == 0) is the
 * "unset" sentinel: LAYOUTGET falls back to the legacy
 * ls_k = nfiles, ls_m = 0 path.
 */
struct probe_coding_spec1 {
	unsigned int	pcs_encoding_type;
	unsigned int	pcs_k;
	unsigned int	pcs_m;
};

/*
 * Chunk activity counters (per-sb).  The probe client can read these
 * before and after a workload to measure contention and repair activity.
 * Fields for paths not enabled by the server remain zero.
 */
struct probe_chunk_stats1 {
	unsigned hyper		pcs_writes;
	unsigned hyper		pcs_pending_displaced;
	unsigned hyper		pcs_finalize_crc_fail;
	unsigned hyper		pcs_commit_crc_recompute;
	unsigned hyper		pcs_rollback_invoked;
	unsigned hyper		pcs_repair_initiated;
	unsigned hyper		pcs_repair_completed;
	unsigned hyper		pcs_fences_rotated;
	/*
	 * Partial-stripe write instrumentation (appended for
	 * wire compat; probe is internal-only and client/server ship
	 * together).
	 */
	unsigned hyper		pcs_blocks_full;
	unsigned hyper		pcs_blocks_partial;
	unsigned hyper		pcs_blocks_first_write;
	unsigned hyper		pcs_blocks_overwrite;
	unsigned hyper		pcs_writes_1block;
	unsigned hyper		pcs_writes_2to7;
	unsigned hyper		pcs_writes_8to31;
	unsigned hyper		pcs_writes_32plus;
	unsigned hyper		pcs_fragmentation_runs;
};

struct probe_sb_info1 {
	unsigned hyper		psi_id;
	opaque			psi_uuid[16];
	string			psi_path<>;
	probe_sb_lifecycle1	psi_state;
	probe_storage_type1	psi_storage_type;
	probe_auth_flavor1	psi_flavors<PROBE1_MAX_FLAVORS>;
	unsigned hyper		psi_bytes_max;
	unsigned hyper		psi_bytes_used;
	unsigned hyper		psi_inodes_max;
	unsigned hyper		psi_inodes_used;
	/* Per-client export rules (appended for wire compat). */
	probe_client_rule1	psi_client_rules<PROBE1_MAX_CLIENT_RULES>;
	/* pNFS configuration (appended for wire compat). */
	unsigned int		psi_layout_types;
	unsigned int		psi_ndstores;
	unsigned int		psi_dstore_ids<PROBE1_MAX_DSTORES>;
	unsigned int		psi_stripe_unit;
	/* Chunk activity counters (appended for wire compat). */
	probe_chunk_stats1	psi_chunk_stats;
	/*
	 * MDS-side checksum algorithm policy.
	 * CHECKSUM_ALG_* wire value; 0 means "no policy, use default".
	 * Appended for wire compat.
	 */
	unsigned int		psi_checksum_algorithm;
	/*
	 * Per-export default erasure-coding spec.  An all-zero
	 * spec is the "unset" sentinel -- LAYOUTGET falls back to the
	 * legacy nfiles-driven path.  Appended for wire compat.
	 */
	probe_coding_spec1	psi_default_coding;
};

/* SB_LIST (op 13) */
struct SB_LIST1resok {
	probe_sb_info1	slr_sbs<>;
};
union SB_LIST1res switch (probe_stat1 slr_status) {
	case PROBE1_OK:
		SB_LIST1resok	slr_resok;
	default:
		void;
};

/* SB_CREATE (op 14) -- server assigns the sb_id from monotonic counter */
struct SB_CREATE1args {
	string			sca_path<>;
	probe_storage_type1	sca_storage_type;
};
union SB_CREATE1res switch (probe_stat1 scr_status) {
	case PROBE1_OK:
		probe_sb_info1	scr_resok;
	default:
		void;
};

/* SB_MOUNT (op 15) -- returns probe_stat1 directly (no resok) */
struct SB_MOUNT1args {
	unsigned hyper	sma_id;
	string		sma_path<>;
};

/* SB_UNMOUNT (op 16) -- returns probe_stat1 directly */
struct SB_UNMOUNT1args {
	unsigned hyper	sua_id;
};

/* SB_DESTROY (op 17) -- returns probe_stat1 directly */
struct SB_DESTROY1args {
	unsigned hyper	sda_id;
};

/* SB_GET (op 18) */
struct SB_GET1args {
	unsigned hyper	sga_id;
};
union SB_GET1res switch (probe_stat1 sgr_status) {
	case PROBE1_OK:
		probe_sb_info1	sgr_resok;
	default:
		void;
};

/* SB_SET_FLAVORS (op 19) -- returns probe_stat1 directly */
struct SB_SET_FLAVORS1args {
	unsigned hyper		sfa_id;
	probe_auth_flavor1	sfa_flavors<PROBE1_MAX_FLAVORS>;
};

/* SB_SET_LAYOUT_TYPES (op 24) -- returns probe_stat1 directly */
struct SB_SET_LAYOUT_TYPES1args {
	unsigned hyper		sla_id;
	unsigned int		sla_layout_types;  /* bitmask: 1=FFv1, 2=FFv2 */
};

/* SB_SET_DSTORES (op 25) -- returns probe_stat1 directly */
struct SB_SET_DSTORES1args {
	unsigned hyper		sda_id;
	unsigned int		sda_dstore_ids<16>;
};

/* SB_SET_CLIENT_RULES (op 26) -- returns probe_stat1 directly */
struct SB_SET_CLIENT_RULES1args {
	unsigned hyper		scra_id;
	probe_client_rule1	scra_rules<PROBE1_MAX_CLIENT_RULES>;
};

/*
 * SB_GET_CLIENT_RULES (op 29) -- read-side counterpart of
 * SB_SET_CLIENT_RULES.  Returns the matched sb's rule list verbatim.
 * SB_GET (op 18) returns the same rules embedded in probe_sb_info1
 * but with the rest of the sb summary attached; this op lets the PS
 * pull just the rules without paying for the full info encode.
 *
 * Access to this operation should be restricted by the [[allowed_ps]] allowlist
 * once the probe transport surfaces the caller's mTLS fingerprint /
 * GSS principal.  Today the op
 * is reachable from any probe caller; that matches the rest of the
 * probe protocol's open-by-default posture, but is wider than the
 * design ultimately wants.
 */
struct SB_GET_CLIENT_RULES1args {
	unsigned hyper		sgcra_id;
};
struct SB_GET_CLIENT_RULES1resok {
	probe_client_rule1	sgcrr_rules<PROBE1_MAX_CLIENT_RULES>;
};
union SB_GET_CLIENT_RULES1res switch (probe_stat1 sgcrr_status) {
	case PROBE1_OK:
		SB_GET_CLIENT_RULES1resok	sgcrr_resok;
	default:
		void;
};

/* SB_SET_STRIPE_UNIT (op 27) -- returns probe_stat1 directly */
struct SB_SET_STRIPE_UNIT1args {
	unsigned hyper		ssu_id;
	unsigned int		ssu_stripe_unit;
};

/*
 * SB_SET_CHECKSUM_ALGORITHM (op 38) -- per-export checksum policy
 * for MDS-issued layouts.  Values are the
 * checksum_algorithm4 wire constants (CHECKSUM_ALG_NONE / CRC32 /
 * CRC32C / FLETCHER4 / SHA256 / SHA512 / BLAKE3).
 *
 * The MDS stores this on the super_block and stamps it onto every
 * new layout_segment at LAYOUTGET-creation time; the segment then
 * echoes the value through ffm_checksum_algorithm on subsequent
 * LAYOUTGETs.  Setting CHECKSUM_ALG_NONE (0) clears the policy --
 * the LAYOUTGET path falls back to the implementation default
 * (CRC32 today).  Returns probe_stat1 directly.
 */
struct SB_SET_CHECKSUM_ALGORITHM1args {
	unsigned hyper		sca_id;
	unsigned int		sca_checksum_algorithm;
};

/*
 * SB_SET_DEFAULT_CODING (op 31) -- per-export default
 * erasure-coding policy.
 *
 * The MDS stores this on the super_block and consults it from
 * LAYOUTGET (lib/nfs4/server/layout.c
 * default_coding_resolve_target / _resolve_segment) to drive the
 * issued layout's (ls_k, ls_m, ffm_coding_type) without using
 * the runway-pop count as the encoding geometry.
 *
 * Validation in the handler:
 *   - scda_coding.pcs_encoding_type must be a known
 *     FFV2_ENCODING_* value
 *   - pcs_k >= 1, pcs_k <= LAYOUT_SEG_MAX_FILES (32)
 *   - pcs_k + pcs_m <= LAYOUT_SEG_MAX_FILES
 *   - PASSTHROUGH iff pcs_m == 0 (setter invariant)
 *   - File-layout cross-check: if the sb's sb_layout_types includes
 *     SB_LAYOUT_FILE, only PASSTHROUGH
 *     with pcs_m == 0 is accepted -- file layouts require a
 *     single DS per export.
 *
 * Setting an all-zero spec (pcs_encoding_type == 0, k == 0,
 * m == 0) clears the policy: LAYOUTGET falls back to the legacy
 * nfiles-driven path.  Returns probe_stat1 directly.
 */
struct SB_SET_DEFAULT_CODING1args {
	unsigned hyper		scda_id;
	probe_coding_spec1	scda_coding;
};

/*
 * SB_GET_DEFAULT_CODING (op 32) -- read-side counterpart of
 * SB_SET_DEFAULT_CODING.  Returns the matched sb's
 * sb_default_coding verbatim.  SB_GET (op 18) returns the same
 * spec embedded in probe_sb_info1 via psi_default_coding; this
 * dedicated op lets an integration test round-trip
 * the value without walking the full sb summary.
 */
struct SB_GET_DEFAULT_CODING1args {
	unsigned hyper		sgda_id;
};
struct SB_GET_DEFAULT_CODING1resok {
	probe_coding_spec1	sgda_coding;
};
union SB_GET_DEFAULT_CODING1res switch (probe_stat1 sgda_status) {
	case PROBE1_OK:
		SB_GET_DEFAULT_CODING1resok	sgda_resok;
	default:
		void;
};

/*
 * INODE_LAYOUT_LIST (op 28) -- read-only enumeration of an inode's
 * mirror set.
 *
 * Resolves an inode by (sb_id, inum).  Returns:
 *   - ill_lss_gen   -- per-inode layout-segments generation counter,
 *                      bumped on every mutation.
 *   - ill_mirrors[] -- one entry per layout_data_file, exposing the
 *                      dstore_id, DS-side filehandle, and cached
 *                      size/mtime.  Cached times reflect the last
 *                      reflected GETATTR; admin reads them as a
 *                      snapshot, not a live query.
 */
const PROBE1_MAX_LAYOUT_FH = 128;	/* matches LAYOUT_SEG_MAX_FH */

struct probe_layout_mirror1 {
	unsigned int		plm_dstore_id;
	opaque			plm_ds_fh<PROBE1_MAX_LAYOUT_FH>;
	hyper			plm_size;
	hyper			plm_mtime_sec;
	unsigned int		plm_mtime_nsec;
};

struct INODE_LAYOUT_LIST1args {
	unsigned hyper		ill_sb_id;
	unsigned hyper		ill_inum;
};

struct INODE_LAYOUT_LIST1resok {
	unsigned hyper		ill_lss_gen;
	probe_layout_mirror1	ill_mirrors<>;
};

union INODE_LAYOUT_LIST1res switch (probe_stat1 ill_status) {
	case PROBE1_OK:
		INODE_LAYOUT_LIST1resok	ill_resok;
	default:
		void;
};

/*
 * DSTORE_LIST (op 33) -- read-only operator dashboard.  Returns one
 * entry per dstore in the global pool.
 */
enum probe_dstore_state1 {
	PROBE1_DSTORE_ALIVE	= 0,
	PROBE1_DSTORE_DRAINING	= 1,
	PROBE1_DSTORE_DRAINED	= 2,
	PROBE1_DSTORE_LOST	= 3,
	PROBE1_DSTORE_DESTROYED	= 4
};

const PROBE1_DSTORE_ADDR_MAX = 256;
const PROBE1_DSTORE_PATH_MAX = 1024;

struct probe_dstore_info1 {
	unsigned int		pdi_id;
	string			pdi_address<PROBE1_DSTORE_ADDR_MAX>;
	string			pdi_path<PROBE1_DSTORE_PATH_MAX>;
	probe_dstore_state1	pdi_state;
	bool			pdi_drained;
	bool			pdi_lost;
	unsigned hyper		pdi_instance_count;
	unsigned int		pdi_runway_capacity;
};

struct DSTORE_LIST1resok {
	probe_dstore_info1	dlr_dstores<>;
};

union DSTORE_LIST1res switch (probe_stat1 dlr_status) {
	case PROBE1_OK:
		DSTORE_LIST1resok	dlr_resok;
	default:
		void;
};

/*
 * DSTORE_DRAIN (op 34) -- mark a dstore as drained (no new
 * placements; existing instances stay reachable).  Returns
 * probe_stat1 directly.  Idempotent: DRAIN on a draining dstore is
 * a no-op (returns OK).
 */
struct DSTORE_DRAIN1args {
	unsigned int		dda_id;
};

/*
 * DSTORE_UNDRAIN (op 35) -- clear the drained flag.  Already-migrated
 * files stay on their new dstores; in-flight autopilot workers detect
 * the UNDRAIN at the post-ADD checkpoint and abort the REMOVE
 * Returns probe_stat1 directly.
 */
struct DSTORE_UNDRAIN1args {
	unsigned int		dua_id;
};

/*
 * DSTORE_INSTANCE_COUNT (op 36) -- read the cached count of (sb, inum)
 * entries indexed against this dstore.
 * Admin's fast "is the drain complete?" query (DSTORE_LIST is the
 * dashboard form).  Returns the count via the resok branch when the
 * dstore exists; PROBE1ERR_NOENT in the error branch otherwise.
 */
struct DSTORE_INSTANCE_COUNT1args {
	unsigned int		dica_id;
};
struct DSTORE_INSTANCE_COUNT1resok {
	unsigned hyper		dicr_count;
};
union DSTORE_INSTANCE_COUNT1res switch (probe_stat1 dicr_status) {
	case PROBE1_OK:
		DSTORE_INSTANCE_COUNT1resok dicr_resok;
	default:
		void;
};

/* ------------------------------------------------------------------ */
/* PS_LISTENER_LIST (op 30) -- per-listener PS upstream-session and    */
/* reconnect schedule snapshot for runtime introspection.              */
/*                                                                     */
/* Each entry mirrors the relevant                                    */
/* fields from struct ps_listener_state (lib/nfs4/ps/ps_state.h):      */
/*   - ppli_session_present: snapshot of whether pls_session != NULL   */
/*     at the moment the handler ran (atomic via the borrow API)       */
/*   - ppli_reconnect_backoff_sec: current backoff counter             */
/*   - ppli_reconnect_next_attempt_ns: CLOCK_MONOTONIC deadline (0 =   */
/*     "no wait scheduled")                                            */
/*                                                                     */
/* Internal-only protocol (probe1 ships C+Python clients with the      */
/* server) so this is wire-additive without back-compat constraints.   */
/* ------------------------------------------------------------------ */

const PROBE1_PS_UPSTREAM_MAX = 256;

struct probe_ps_listener_info1 {
	unsigned int	ppli_listener_id;
	string		ppli_upstream<PROBE1_PS_UPSTREAM_MAX>;
	unsigned int	ppli_upstream_port;
	bool		ppli_session_present;
	unsigned int	ppli_reconnect_backoff_sec;
	unsigned hyper	ppli_reconnect_next_attempt_ns;
	/*
	 * Wire-additive observability fields.  Probe1 is internal-only and
	 * clients are rebuilt with the server, so these fields require no
	 * migration.
	 *
	 *   ppli_sc_installed -- pls_sc_write_fn != NULL.  False on a
	 *     listener that registered but never ran
	 *     ps_shortcircuit_install (the ec_demo path, or a test
	 *     fixture that omits the install step).
	 *   ppli_root_fh_resolved -- pls_mds_root_fh_len != 0.  False
	 *     between ps_state_register and the first successful
	 *     upstream PUTROOTFH+GETFH.  Distinguishes "session up,
	 *     discovery not yet run" from "session up, discovery
	 *     completed".
	 *   ppli_nexports -- count of paths discovered from the
	 *     upstream MDS's MOUNT3 EXPORT reply.  Zero means
	 *     discovery has not happened or returned no paths.
	 *   ppli_nlocal_addrs -- size of the per-listener local-
	 *     address table that gates em_local on the dispatch hook
	 *     (short-circuit dispatch).  Zero means short-circuit will
	 *     never fire even when pls_sc_write_fn is non-NULL.
	 */
	bool		ppli_sc_installed;
	bool		ppli_root_fh_resolved;
	unsigned int	ppli_nexports;
	unsigned int	ppli_nlocal_addrs;
};

struct PS_LISTENER_LIST1resok {
	probe_ps_listener_info1	pllr_listeners<>;
};

union PS_LISTENER_LIST1res switch (probe_stat1 pllr_status) {
	case PROBE1_OK:
		PS_LISTENER_LIST1resok	pllr_resok;
	default:
		void;
};

/* ------------------------------------------------------------------ */
/* PS_WRITE_BUFFER_STATS (op 37) -- per-listener write-buffer counters */
/* and live-state snapshot.                                           */
/*                                                                     */
/* Per-listener fields:                                                */
/*   ppwbs_active_buffers              count of live entries in the    */
/*                                     listener's pls_write_buffer_ht  */
/*                                     at the moment the handler ran  */
/*                                     (lazy walk -- no maintained    */
/*                                     counter)                       */
/*   ppwbs_total_bytes_buffered        sum of pwb_high_water across   */
/*                                     all live buffers; reserved 0   */
/*                                     until delta tracking adds the  */
/*                                     tracking under pwb_mutex       */
/*   ppwbs_peak_bytes_buffered         high watermark; reserved 0     */
/*                                     until that mechanism is enabled */
/*   ppwbs_cap_rejections_total        WRITEs rejected with            */
/*                                     NFS4ERR_DELAY because           */
/*                                     offset+count > cap              */
/*   ppwbs_close_flush_timeouts_total  reserved 0 until the design's  */
/*                                     watchdog-thread close-on-      */
/*                                     deadline mechanism lands       */
/*   ppwbs_fbig_rejections_total       WRITEs rejected with           */
/*                                     NFS4ERR_FBIG because           */
/*                                     data_len > cap                 */
/*                                                                     */
/* Additional fields (wire-additive append; probe is internal-only,   */
/* only, client + server ship together):                              */
/*                                                                     */
/*   ppwbs_dirty_stripes_total         sum of dirty-stripe entries    */
/*                                     across every live buffer on    */
/*                                     this listener.  Lazy walk --   */
/*                                     no maintained counter; cost is */
/*                                     O(buffers * dirty stripes).    */
/*                                     Operator signal "stuff is      */
/*                                     buffered and waiting to flush".*/
/*   ppwbs_rmw_reads_total             CHUNK_READ count for partial-  */
/*                                     stripe RMW prefixes.  High on  */
/*                                     non-RMW-heavy workloads flags  */
/*                                     unexpected partial-stripe      */
/*                                     patterns from the client.     */
/*   ppwbs_rmw_read_failures_total     RMW prefix CHUNK_READ          */
/*                                     failures.  Surfaces DS         */
/*                                     degradation the WRITE-side    */
/*                                     counters miss.                 */
/*                                                                     */
/* Additional fields (wire-additive append; probe is internal-only,   */
/* client + server ship together):                                    */
/*                                                                     */
/*   ppwbs_shortcircuit_total          CHUNK read/write calls the     */
/*                                     ec_pipeline dispatch hook     */
/*                                     routed through the local-VFS  */
/*                                     short-circuit (em_local +     */
/*                                     pls_sc_*_fn installed) rather */
/*                                     than the RPC fanout.          */
/*                                     Benchmarks read it before /   */
/*                                     after a workload to prove the */
/*                                     short path actually fired --  */
/*                                     when it stays zero on a       */
/*                                     combined DS+PS box the        */
/*                                     deployment is silently        */
/*                                     misconfigured.                */
/* ------------------------------------------------------------------ */

struct probe_ps_write_buffer_stats1 {
	unsigned int	ppwbs_listener_id;
	unsigned hyper	ppwbs_active_buffers;
	unsigned hyper	ppwbs_total_bytes_buffered;
	unsigned hyper	ppwbs_peak_bytes_buffered;
	unsigned hyper	ppwbs_cap_rejections_total;
	unsigned hyper	ppwbs_close_flush_timeouts_total;
	unsigned hyper	ppwbs_fbig_rejections_total;
	unsigned hyper	ppwbs_dirty_stripes_total;
	unsigned hyper	ppwbs_rmw_reads_total;
	unsigned hyper	ppwbs_rmw_read_failures_total;
	unsigned hyper	ppwbs_shortcircuit_total;
};

struct PS_WRITE_BUFFER_STATS1resok {
	probe_ps_write_buffer_stats1	pwbsr_listeners<>;
};

union PS_WRITE_BUFFER_STATS1res switch (probe_stat1 pwbsr_status) {
	case PROBE1_OK:
		PS_WRITE_BUFFER_STATS1resok	pwbsr_resok;
	default:
		void;
};

/* ------------------------------------------------------------------ */
/* TRUST_STATEID_STATS (op 40) -- tight-coupling trust-table counters. */
/*                                                                     */
/* The trust table is silent on success: registration, renewal, and    */
/* every accepted validation emit no trace, so a tightly-coupled       */
/* deployment and one where clients quietly fell back to the anonymous */
/* stateid look identical in a log.  These counters are how an         */
/* operator (or a test) tells them apart.                              */
/*                                                                     */
/* All fields are monotonic totals since server start except           */
/* ptss_entries, the live entry count at the moment the handler ran    */
/* (lazy walk, like ppwbs_active_buffers above).                       */
/*                                                                     */
/* The validation fields partition every gated operation:              */
/*   ptss_validate_special    bypassed -- special stateid, or the      */
/*                            proxy short-circuit passing none         */
/*                            (a large value here against a small      */
/*                            ptss_validate_ok is the signature of     */
/*                            tight coupling NOT engaging)             */
/*   ptss_validate_ok         real stateid, accepted                   */
/*   ptss_validate_no_entry   no trust entry -- NFS4ERR_BAD_STATEID    */
/*   ptss_validate_expired    entry past its expiry, or not ACTIVE     */
/*   ptss_validate_pending    TRUST_PENDING -- NFS4ERR_DELAY           */
/*   ptss_validate_iomode     read-only entry, write attempted         */
/*   ptss_validate_identity   presented writer identity did not match  */
/*                            the one the metadata server registered   */
struct TRUST_STATEID_STATS1resok {
	unsigned hyper	ptss_registers;
	unsigned hyper	ptss_renewals;
	unsigned hyper	ptss_revokes;
	unsigned hyper	ptss_bulk_revokes;
	unsigned hyper	ptss_expired;
	unsigned hyper	ptss_lookups;
	unsigned hyper	ptss_lookup_misses;
	unsigned hyper	ptss_validate_special;
	unsigned hyper	ptss_validate_ok;
	unsigned hyper	ptss_validate_no_entry;
	unsigned hyper	ptss_validate_expired;
	unsigned hyper	ptss_validate_pending;
	unsigned hyper	ptss_validate_iomode;
	unsigned hyper	ptss_validate_identity;
	unsigned hyper	ptss_entries;
};

union TRUST_STATEID_STATS1res switch (probe_stat1 ptssr_status) {
	case PROBE1_OK:
		TRUST_STATEID_STATS1resok	ptssr_resok;
	default:
		void;
};

/* SB_LINT_FLAVORS (op 20) */
struct SB_LINT_FLAVORS1resok {
	unsigned int	lfr_warnings;
	string		lfr_messages<>;
};
union SB_LINT_FLAVORS1res switch (probe_stat1 lfr_status) {
	case PROBE1_OK:
		SB_LINT_FLAVORS1resok	lfr_resok;
	default:
		void;
};

/* ------------------------------------------------------------------ */
/* Per-sb stats types (extend existing resok structs)                  */
/* ------------------------------------------------------------------ */

struct probe_sb_fs_usage1 {
	unsigned hyper	sfu_sb_id;
	string		sfu_sb_path<>;
	unsigned hyper	sfu_total_bytes;
	unsigned hyper	sfu_free_bytes;
	unsigned hyper	sfu_used_bytes;
	unsigned hyper	sfu_total_files;
	unsigned hyper	sfu_free_files;
	unsigned hyper	sfu_used_files;
};

struct FS_USAGE1resok {
	unsigned hyper		fur_total_bytes;
	unsigned hyper		fur_free_bytes;
	unsigned hyper		fur_used_bytes;
	unsigned hyper		fur_total_files;
	unsigned hyper		fur_free_files;
	unsigned hyper		fur_used_files;
	probe_sb_fs_usage1	fur_per_sb<>;
};

union FS_USAGE1res switch (probe_stat1 fur_status) {
	case PROBE1_OK:
		FS_USAGE1resok	fur_resok;
	default:
		void;
};

struct probe_nfs4_op1 {
	unsigned int	pno_op;
	string		pno_name<>;
	unsigned hyper	pno_calls;
	unsigned hyper	pno_errors;
	unsigned hyper	pno_bytes_in;
	unsigned hyper	pno_bytes_out;
	unsigned hyper	pno_duration_total;
	unsigned hyper	pno_duration_max;
};

struct probe_sb_nfs4_op_stats1 {
	unsigned hyper	sns_sb_id;
	string		sns_sb_path<>;
	probe_nfs4_op1	sns_ops<>;
};

struct NFS4_OP_STATS1resok {
	probe_nfs4_op1			nosr_ops<>;
	probe_sb_nfs4_op_stats1		nosr_per_sb<>;
};

union NFS4_OP_STATS1res switch (probe_stat1 nosr_status) {
	case PROBE1_OK:
		NFS4_OP_STATS1resok	nosr_resok;
	default:
		void;
};

struct probe_layout_error1 {
	unsigned int	ple_id;
	string		ple_name<>;
	unsigned hyper	ple_total;
	unsigned hyper	ple_access;
	unsigned hyper	ple_io;
	unsigned hyper	ple_other;
};

struct LAYOUT_ERRORS1resok {
	probe_layout_error1	ler_global;
	probe_layout_error1	ler_dstores<>;
	probe_layout_error1	ler_clients<>;
	probe_layout_error1	ler_sbs<>;
};

union LAYOUT_ERRORS1res switch (probe_stat1 ler_status) {
	case PROBE1_OK:
		LAYOUT_ERRORS1resok	ler_resok;
	default:
		void;
};

/* ------------------------------------------------------------------ */
/* Identity management ops                                            */
/* ------------------------------------------------------------------ */

struct probe_id_domain1 {
        uint32_t        pid_index;
        string          pid_name<256>;
        uint32_t        pid_type;
};

struct IDENTITY_DOMAIN_LIST1resok {
        probe_id_domain1 idl_domains<64>;
};

union IDENTITY_DOMAIN_LIST1res switch (probe_stat1 idl_status) {
        case PROBE1_OK:
                IDENTITY_DOMAIN_LIST1resok idl_resok;
        default:
                void;
};

struct probe_id_mapping1 {
        uint64_t        pim_from;
        uint64_t        pim_to;
        string          pim_name<256>;
};

struct IDENTITY_MAP_LIST1resok {
        probe_id_mapping1 iml_mappings<1024>;
};

union IDENTITY_MAP_LIST1res switch (probe_stat1 iml_status) {
        case PROBE1_OK:
                IDENTITY_MAP_LIST1resok iml_resok;
        default:
                void;
};

struct IDENTITY_MAP_REMOVE1args {
        uint64_t        imr_from;
};

/*
 * NOTIFY_DEVICEID (op 39) -- fire a CB_NOTIFY_DEVICEID at every
 * client subscribed (via GETDEVICEINFO, RFC 8881 sec 18.40) to the
 * deviceID backed by the selected dstore.  Test trigger: it does NOT
 * check whether clients still hold layouts referring to the device,
 * so a DELETE can deliberately violate the sec 20.12 prohibition to
 * exercise client race handling.
 *
 * Enum values mirror notify_deviceid_type4 (CHANGE=1, DELETE=2);
 * nd_immediate maps to ndc_immediate and is consumed only for
 * CHANGE.  nd_layout_type 0 selects LAYOUT4_FLEX_FILES.
 */
enum probe_notify_deviceid_type1 {
	PROBE1_NOTIFY_DEVICEID_CHANGE = 1,
	PROBE1_NOTIFY_DEVICEID_DELETE = 2
};

struct NOTIFY_DEVICEID1args {
	unsigned int			nd_dstore_id;
	probe_notify_deviceid_type1	nd_notify_type;
	bool				nd_immediate;
	unsigned int			nd_layout_type;
};

struct NOTIFY_DEVICEID1resok {
	unsigned int			ndr_queued;
};

union NOTIFY_DEVICEID1res switch (probe_stat1 ndr_status) {
	case PROBE1_OK:
		NOTIFY_DEVICEID1resok	ndr_resok;
	default:
		void;
};

/*
 * LAYOUTRECALL (op 41) -- on-demand CB_LAYOUTRECALL test trigger.
 * Sends one FILE, FSID or ALL recall to one client and resends it
 * every lra_interval_ms while the client answers NFS4ERR_DELAY.  It
 * completes on NFS4ERR_NOMATCHING_LAYOUT (the layouts in scope are
 * then freed) or on a covering LAYOUTRETURN after NFS4_OK.  At
 * lra_limit_ms / lra_limit_count it logs and stops: nothing is
 * revoked or fenced.
 *
 * Target client: lra_clientid; else lra_client_addr (dotted IPv4);
 * else the only client with a callback channel.  lra_sb_id names the
 * fsid for FSID, and with lra_ino the file for FILE.  Zero selects a
 * default: lra_layout_type LAYOUT4_FLEX_FILES, lra_interval_ms 1000,
 * lra_length to end of file, lra_limit_* no limit.  Type and iomode
 * values mirror layoutrecall_type4 and layoutiomode4.
 *
 * Returns at once with an id; LAYOUTRECALL_STATUS (op 42) reads the
 * send/reply log and LAYOUTRECALL_CANCEL (op 43) stops resending.
 */
enum probe_layoutrecall_type1 {
	PROBE1_LAYOUTRECALL_FILE = 1,
	PROBE1_LAYOUTRECALL_FSID = 2,
	PROBE1_LAYOUTRECALL_ALL = 3
};

const PROBE1_MAX_ADDR = 64;

struct LAYOUTRECALL1args {
	unsigned hyper			lra_clientid;
	string				lra_client_addr<PROBE1_MAX_ADDR>;
	probe_layoutrecall_type1	lra_type;
	unsigned int			lra_layout_type;
	unsigned int			lra_iomode;
	bool				lra_changed;
	unsigned hyper			lra_sb_id;
	unsigned hyper			lra_ino;
	unsigned hyper			lra_offset;
	unsigned hyper			lra_length;
	unsigned int			lra_interval_ms;
	unsigned int			lra_limit_ms;
	unsigned int			lra_limit_count;
};

struct LAYOUTRECALL1resok {
	unsigned int			lrr_id;
	unsigned hyper			lrr_clientid;
};

union LAYOUTRECALL1res switch (probe_stat1 lrr_status) {
	case PROBE1_OK:
		LAYOUTRECALL1resok	lrr_resok;
	default:
		void;
};

/* Values mirror enum layout_recall_state. */
enum probe_layoutrecall_state1 {
	PROBE1_LAYOUTRECALL_SENDING = 1,
	PROBE1_LAYOUTRECALL_WAIT_RESEND = 2,
	PROBE1_LAYOUTRECALL_ACKED = 3,
	PROBE1_LAYOUTRECALL_DONE = 4,
	PROBE1_LAYOUTRECALL_EXPIRED = 5,
	PROBE1_LAYOUTRECALL_FAILED = 6,
	PROBE1_LAYOUTRECALL_CANCELLED = 7
};

/* Values mirror enum layout_recall_event_kind. */
enum probe_layoutrecall_event1 {
	PROBE1_LRE_SEND = 1,
	PROBE1_LRE_REPLY = 2,
	PROBE1_LRE_TIMEOUT = 3,
	PROBE1_LRE_RETURN = 4,
	PROBE1_LRE_DONE = 5,
	PROBE1_LRE_EXPIRED = 6,
	PROBE1_LRE_FAILED = 7,
	PROBE1_LRE_CANCELLED = 8
};

/*
 * One logged event.  plre_time_ns is CLOCK_REALTIME.  plre_send is the
 * 1-based send it belongs to.  plre_cb_status is the CB_COMPOUND
 * status, or -errno for a timeout or send failure; plre_op_status is
 * the CB_LAYOUTRECALL status.  plre_dropped counts layout stateids
 * freed when a NOMATCHING_LAYOUT reply completes the recall.
 */
struct probe_layoutrecall_ev1 {
	unsigned hyper			plre_time_ns;
	probe_layoutrecall_event1	plre_kind;
	unsigned int			plre_send;
	int				plre_cb_status;
	int				plre_op_status;
	unsigned int			plre_dropped;
};

struct LAYOUTRECALL_STATUS1args {
	unsigned int			lrsa_id;	/* 0: most recent */
};

struct LAYOUTRECALL_STATUS1resok {
	unsigned int			lrs_id;
	probe_layoutrecall_state1	lrs_state;
	unsigned hyper			lrs_clientid;
	probe_layoutrecall_type1	lrs_type;
	unsigned int			lrs_layout_type;
	unsigned int			lrs_iomode;
	bool				lrs_changed;
	unsigned hyper			lrs_sb_id;
	unsigned hyper			lrs_ino;
	unsigned int			lrs_interval_ms;
	unsigned int			lrs_limit_ms;
	unsigned int			lrs_limit_count;
	unsigned int			lrs_sends;
	unsigned int			lrs_events_lost;
	probe_layoutrecall_ev1		lrs_events<>;
};

union LAYOUTRECALL_STATUS1res switch (probe_stat1 lrsr_status) {
	case PROBE1_OK:
		LAYOUTRECALL_STATUS1resok	lrsr_resok;
	default:
		void;
};

struct LAYOUTRECALL_CANCEL1args {
	unsigned int			lrca_id;	/* 0: most recent */
};

/*
 * ERRINJECT (op 44) -- one-shot NFSv4 error injection, a test trigger.
 * The next NFSv4 op whose current filehandle is (eia_sb_id, eia_ino)
 * fails with eia_status, and the injection disarms.  Zero selects a
 * default: eia_status NFS4ERR_BADHANDLE; eia_ops empty means any op
 * except SEQUENCE, PUTFH, PUTPUBFH, PUTROOTFH, SAVEFH and RESTOREFH.
 * Client: eia_clientid, else eia_client_addr (dotted IPv4), else any.
 * eia_count ops fail before it disarms (0: one), or every matching op
 * within eia_duration_ms of arming; with both, whichever ends first.
 * Arming replaces an earlier injection.  ERRINJECT_STATUS (op 45)
 * reports whether and where it fired; ERRINJECT_DISARM (op 46) clears.
 */
const PROBE1_ERRINJECT_MAX_OPS = 16;

struct ERRINJECT1args {
	unsigned hyper			eia_clientid;
	string				eia_client_addr<PROBE1_MAX_ADDR>;
	unsigned hyper			eia_sb_id;
	unsigned hyper			eia_ino;
	unsigned int			eia_status;
	unsigned int			eia_ops<PROBE1_ERRINJECT_MAX_OPS>;
	unsigned int			eia_count;
	unsigned int			eia_duration_ms;
};

struct ERRINJECT1resok {
	unsigned int			eir_id;
};

union ERRINJECT1res switch (probe_stat1 eir_status) {
	case PROBE1_OK:
		ERRINJECT1resok		eir_resok;
	default:
		void;
};

/* Values mirror enum error_inject_state. */
enum probe_errinject_state1 {
	PROBE1_ERRINJECT_ARMED = 1,
	PROBE1_ERRINJECT_FIRED = 2,
	PROBE1_ERRINJECT_DISARMED = 3
};

/*
 * Times are CLOCK_REALTIME ns.  eis_fired_* describe the last firing
 * and are zero before the first;
 * eis_fired_opidx is the op's index in its COMPOUND.  eis_skipped
 * counts ops on the file, from the matching client, that eia_ops
 * excluded.
 */
struct ERRINJECT_STATUS1resok {
	unsigned int			eis_id;
	probe_errinject_state1		eis_state;
	unsigned hyper			eis_clientid;
	unsigned int			eis_client_addr;	/* network order */
	unsigned hyper			eis_sb_id;
	unsigned hyper			eis_ino;
	unsigned int			eis_status;
	unsigned int			eis_ops<PROBE1_ERRINJECT_MAX_OPS>;
	unsigned hyper			eis_armed_ns;
	unsigned hyper			eis_fired_ns;
	unsigned int			eis_fired_op;
	unsigned int			eis_fired_opidx;
	unsigned int			eis_fired_xid;
	unsigned hyper			eis_fired_clientid;
	unsigned int			eis_skipped;
	unsigned int			eis_count;
	unsigned int			eis_duration_ms;
	unsigned int			eis_fired_count;
};

union ERRINJECT_STATUS1res switch (probe_stat1 eisr_status) {
	case PROBE1_OK:
		ERRINJECT_STATUS1resok	eisr_resok;
	default:
		void;
};

const PROBE_PORT = 20490;

/*
 * All ops MUST have the first four bytes reserved for status.
 * By default, return a probe_stat1, not a void.
 */
program PROBE_PROGRAM {
	version PROBE_V1 {
		void PROBEPROC1_NULL(void) = 0;
		STATS_GATHER1res PROBEPROC1_STATS_GATHER(STATS_GATHER1args) = 1;
		CONTEXT1res PROBEPROC1_CONTEXT(void) = 2;
		probe_stat1 PROBEPROC1_RPC_DUMP_SET(probe_dump1) = 3;
		probe_stat1 PROBEPROC1_TRACE_SET(TRACE_SET1args) = 4;
		TRACES_LIST1res PROBEPROC1_TRACES_LIST(TRACES_LIST1args) = 5;
		probe_stat1 PROBEPROC1_GRACEFUL_CLEANUP(void) = 6;
		HEARTBEAT1res PROBEPROC1_HEARTBEAT(HEARTBEAT1args) = 7;
		IO_CONTEXTS_LIST1res PROBEPROC1_IO_CONTEXTS_LIST(IO_CONTEXTS_LIST1args) = 8;
		FD_INFOS_LIST1res PROBEPROC1_FD_INFOS_LIST(FD_INFOS_LIST1args) = 9;
		FS_USAGE1res PROBEPROC1_FS_USAGE(void) = 10;
		NFS4_OP_STATS1res PROBEPROC1_NFS4_OP_STATS(void) = 11;
		LAYOUT_ERRORS1res PROBEPROC1_LAYOUT_ERRORS(void) = 12;

		/* Superblock management ops (added for multi-export) */
		SB_LIST1res PROBEPROC1_SB_LIST(void) = 13;
		SB_CREATE1res PROBEPROC1_SB_CREATE(SB_CREATE1args) = 14;
		probe_stat1 PROBEPROC1_SB_MOUNT(SB_MOUNT1args) = 15;
		probe_stat1 PROBEPROC1_SB_UNMOUNT(SB_UNMOUNT1args) = 16;
		probe_stat1 PROBEPROC1_SB_DESTROY(SB_DESTROY1args) = 17;
		SB_GET1res PROBEPROC1_SB_GET(SB_GET1args) = 18;
		probe_stat1 PROBEPROC1_SB_SET_FLAVORS(SB_SET_FLAVORS1args) = 19;
		SB_LINT_FLAVORS1res PROBEPROC1_SB_LINT_FLAVORS(void) = 20;

		/* Identity management ops */
		IDENTITY_DOMAIN_LIST1res PROBEPROC1_IDENTITY_DOMAIN_LIST(void) = 21;
		IDENTITY_MAP_LIST1res PROBEPROC1_IDENTITY_MAP_LIST(void) = 22;
		probe_stat1 PROBEPROC1_IDENTITY_MAP_REMOVE(IDENTITY_MAP_REMOVE1args) = 23;
		probe_stat1 PROBEPROC1_SB_SET_LAYOUT_TYPES(SB_SET_LAYOUT_TYPES1args) = 24;
		probe_stat1 PROBEPROC1_SB_SET_DSTORES(SB_SET_DSTORES1args) = 25;
		probe_stat1 PROBEPROC1_SB_SET_CLIENT_RULES(SB_SET_CLIENT_RULES1args) = 26;
		probe_stat1 PROBEPROC1_SB_SET_STRIPE_UNIT(SB_SET_STRIPE_UNIT1args) = 27;

		/* Mirror lifecycle ops */
		INODE_LAYOUT_LIST1res PROBEPROC1_INODE_LAYOUT_LIST(INODE_LAYOUT_LIST1args) = 28;

		/* Read-side rules pull (PS-side rule cache hydration) */
		SB_GET_CLIENT_RULES1res
		PROBEPROC1_SB_GET_CLIENT_RULES(SB_GET_CLIENT_RULES1args) = 29;

		/* PS reconnect-state introspection */
		PS_LISTENER_LIST1res PROBEPROC1_PS_LISTENER_LIST(void) = 30;

		/* Dstore lifecycle ops */
		DSTORE_LIST1res PROBEPROC1_DSTORE_LIST(void) = 33;
		probe_stat1 PROBEPROC1_DSTORE_DRAIN(DSTORE_DRAIN1args) = 34;
		probe_stat1 PROBEPROC1_DSTORE_UNDRAIN(DSTORE_UNDRAIN1args) = 35;

		/* Dstore reverse-index instance counter */
		DSTORE_INSTANCE_COUNT1res
		PROBEPROC1_DSTORE_INSTANCE_COUNT(DSTORE_INSTANCE_COUNT1args)
			= 36;

		/* PS write-buffer observability */
		PS_WRITE_BUFFER_STATS1res
		PROBEPROC1_PS_WRITE_BUFFER_STATS(void) = 37;

		/* Per-SB checksum algorithm policy for MDS layouts */
		probe_stat1 PROBEPROC1_SB_SET_CHECKSUM_ALGORITHM(
			SB_SET_CHECKSUM_ALGORITHM1args) = 38;

		/* Per-SB default erasure-coding policy for MDS layouts.
		 * Operations 31 and 32 are reserved for set and get. */
		probe_stat1 PROBEPROC1_SB_SET_DEFAULT_CODING(
			SB_SET_DEFAULT_CODING1args) = 31;
		SB_GET_DEFAULT_CODING1res
		PROBEPROC1_SB_GET_DEFAULT_CODING(
			SB_GET_DEFAULT_CODING1args) = 32;

		/* Deterministic CB_NOTIFY_DEVICEID test trigger */
		NOTIFY_DEVICEID1res
		PROBEPROC1_NOTIFY_DEVICEID(NOTIFY_DEVICEID1args) = 39;

		/* Tight-coupling trust-table counters */
		TRUST_STATEID_STATS1res
		PROBEPROC1_TRUST_STATEID_STATS(void) = 40;

		/* On-demand CB_LAYOUTRECALL test trigger */
		LAYOUTRECALL1res
		PROBEPROC1_LAYOUTRECALL(LAYOUTRECALL1args) = 41;
		LAYOUTRECALL_STATUS1res
		PROBEPROC1_LAYOUTRECALL_STATUS(LAYOUTRECALL_STATUS1args) = 42;
		probe_stat1
		PROBEPROC1_LAYOUTRECALL_CANCEL(LAYOUTRECALL_CANCEL1args) = 43;

		/* One-shot NFSv4 error injection test trigger */
		ERRINJECT1res
		PROBEPROC1_ERRINJECT(ERRINJECT1args) = 44;
		ERRINJECT_STATUS1res
		PROBEPROC1_ERRINJECT_STATUS(void) = 45;
		probe_stat1
		PROBEPROC1_ERRINJECT_DISARM(void) = 46;
	} = 1;
} = 211768;
