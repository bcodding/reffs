/*
 * SPDX-FileCopyrightText: 2023 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef _REFFS_INODE_H
#define _REFFS_INODE_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <pthread.h>
#include <urcu.h>
#include <urcu/rculist.h>
#include <urcu/rculfhash.h>
#include <urcu/ref.h>
#include "reffs/backend.h"
#include "reffs/identity_types.h"

struct super_block;
struct data_block;
struct reffs_dirent;
struct layout_segments;
struct chunk_store;

struct ffv2_layout_barrier {
	bool active;
	bool uncertain;
	bool commit_seen;
	bool return_seen;
	bool recall_in_flight;
	bool recall_acked;
	bool recall_sent;
	bool fenced;
	uint64_t dirty_epoch;
	uint64_t commit_epoch;
	uint64_t return_epoch;
	uint64_t deadline_ns;
	uint64_t clientid;
	uint32_t stateid_seqid;
	uint32_t latest_grant_seqid;
	uint32_t recall_seqid;
	uint8_t stateid_other[12];
	uint8_t sessionid[16];
};

/* Forward declaration only; weak stub lives in lib/fs/inode.c. */

struct reffs_file_handle {
	uint64_t rfh_ino;
	uint64_t rfh_sb;
};

/* Maximum inline security label length (RFC 7861 Labeled NFS). */
#define REFFS_SEC_LABEL_MAX 256

#define INODE_ROOT_ID (1)

struct inode {
	struct rcu_head i_rcu;
	struct urcu_ref i_ref; /* memory lifetime */
	struct cds_lfht_node i_node;

	/*
	 * i_active counts callers that are actively using this inode
	 * (NFS operations in flight, open state, etc).  When it reaches
	 * zero the inode is eligible for LRU eviction.  It is separate
	 * from i_ref so that the eviction path can drop i_ref without
	 * racing with a live caller.
	 */
	int64_t i_active;

	/* LRU eviction list -- sb->sb_inode_lru, protected by sb_inode_lru_lock */
	struct cds_list_head i_lru;

#define INODE_IS_HASHED (1ULL << 0)
#define INODE_IS_ON_LRU (1ULL << 1)
#define INODE_IS_SHUTTING_DOWN (1ULL << 2)
	uint64_t i_state;

	uint64_t i_ino;
	uint64_t i_parent_ino; /* authoritative even when i_parent is NULL */

	struct reffs_file_handle i_on;
	struct super_block *i_sb;
	struct data_block *i_db;

	void *i_storage_private;

	uint32_t i_stateid_next;
	struct cds_lfht *i_stateids;

	/*
	 * Weak back-pointer to the single dirent that names this inode.
	 * Valid for both file and directory inodes (reffs does not support
	 * hard links -- every inode has exactly one dirent).
	 * May be NULL if the dirent has been evicted or the inode is the
	 * superblock root (which has no parent dirent).
	 * NULLed by inode_release() before call_rcu so that rd_inode on
	 * the dirent is guaranteed NULL by the time inode_free_rcu runs.
	 * Only the dirent_parent_attach / dirent_parent_release paths write
	 * this field.
	 */
	struct reffs_dirent *i_dirent; /* weak, nullable */

	pthread_rwlock_t i_db_rwlock;
	/* Serializes fixed-layout ownership and metadata-barrier state. */
	pthread_mutex_t i_layout_sync_mutex;
	struct ffv2_layout_barrier i_layout_barrier;
	pthread_mutex_t i_attr_mutex;
	/* A coded write missed data files not yet marked for repair. */
	bool i_inband_repair_pending;
	uint32_t i_inband_repair_gen; /* bumped as data files are marked */
	uint32_t i_inband_db_writers; /* waiting for i_db_rwlock */
	/* InBand writes and a size change in flight; see mds_inband.c. */
	uint32_t i_inband_writers;
	bool i_inband_resizing;
	bool i_inband_coded_write; /* one at a time, to its size update */
	bool i_inband_size_known; /* i_size is a coded file's length */
	uint64_t i_inband_recall_ns; /* last layout recall; 0 if none */
	uint64_t i_inband_recall_first_ns; /* when the wait for them began */
	bool i_inband_recall_failed; /* the holders could not be fenced */

	/* locking */
	pthread_mutex_t i_lock_mutex;
	struct cds_list_head i_locks; /* List of struct reffs_lock */
	struct cds_list_head i_shares; /* List of struct reffs_share */

	/* attributes */
	pthread_mutex_t i_attrs_lock;
	reffs_id i_uid;
	reffs_id i_gid;
	_Atomic uint32_t i_nlink;
	_Atomic uint64_t i_changeid; /* monotonic change counter for NFSv4 */
	uint16_t i_mode;
	uint16_t i_unused;
	int64_t i_size;
	int64_t i_used;
	struct timespec i_atime;
	struct timespec i_btime; /* Birth time */
	struct timespec i_ctime;
	struct timespec i_mtime;

	uint32_t i_dev_major;
	uint32_t i_dev_minor;

#define INODE_IS_OFFLINE (1ULL << 0)
#define INODE_IS_HIDDEN (1ULL << 1)
#define INODE_IS_ARCHIVED (1ULL << 2)
#define INODE_IS_SYSTEM (1ULL << 3)
#define INODE_IS_UNCACHEABLE_FILE_DATA (1ULL << 4)
#define INODE_IS_UNCACHEABLE_DIRENT_METADATA (1ULL << 5)
/*
 * Set by the metadata server on data-server files it allocates as
 * chunked-encoding data files.  A data server that sees this bit
 * enforces the CHUNK-family restrictions in
 * draft-haynes-nfsv4-flexfiles-v2 sec-fattr4_chunked_data_file
 * (attribute 90).  Persists via id_attr_flags in the on-disk inode.
 */
#define INODE_IS_CHUNKED_DATA_FILE (1ULL << 6)
/*
 * Set when the metadata server has actually told this data server
 * what the file is, so that INODE_IS_CHUNKED_DATA_FILE can be read
 * as a real FALSE rather than as "nobody has said".
 *
 * The distinction is load-bearing.  Settling attribute 90 at layout
 * assignment is best effort -- a data server may not support the
 * attribute, or the SETATTR may simply fail -- and without this bit
 * a failure to reach the data server is indistinguishable from an
 * explicit FALSE.  Enforcement keyed on the value bit alone would
 * then reject every CHUNK operation against a genuinely chunked
 * file whose SETATTR happened to be lost, putting its data out of
 * reach.
 *
 * draft-haynes-nfsv4-flexfiles-v2 sec-data-file-identification is
 * explicit that the reject rules apply only to files the data
 * server has identified, and that a data server which cannot
 * identify a file relies on the client-side MUST NOT instead.  This
 * bit is how reffs tells those two states apart.
 */
#define INODE_CHUNKED_ATTR_PRESENT (1ULL << 7)

	uint64_t i_attr_flags;

	/* Security label (RFC 7861 Labeled NFS) */
	uint32_t i_sec_label_lfs;
	uint32_t i_sec_label_pi;
	uint16_t i_sec_label_len;
	char i_sec_label[REFFS_SEC_LABEL_MAX];

	char *i_symlink;

	/* MDS layout segments (NULL for standalone/DS roles). */
	struct layout_segments *i_layout_segments;

	/* DS chunk metadata (NULL until first CHUNK_WRITE). */
	struct chunk_store *i_chunk_store;
};

/*
 * Three-state answer to "what is this data file?", for enforcement
 * of the CHUNK / non-CHUNK operation restrictions in
 * draft-haynes-nfsv4-flexfiles-v2 sec-ops-client.  Callers MUST
 * treat UNIDENTIFIED as "do not enforce" -- that is the draft's
 * fallback, not a defaulted FALSE.
 */
enum inode_chunked_state {
	INODE_CHUNKED_UNIDENTIFIED = 0,
	INODE_CHUNKED_NO,
	INODE_CHUNKED_YES,
};

static inline enum inode_chunked_state
inode_chunked_state(const struct inode *inode)
{
	if (!(inode->i_attr_flags & INODE_CHUNKED_ATTR_PRESENT))
		return INODE_CHUNKED_UNIDENTIFIED;
	return (inode->i_attr_flags & INODE_IS_CHUNKED_DATA_FILE) ?
		       INODE_CHUNKED_YES :
		       INODE_CHUNKED_NO;
}

struct inode_disk {
	uint64_t id_uid; /* reffs_id */
	uint64_t id_gid; /* reffs_id */
	uint32_t id_nlink;
	uint16_t id_mode;
	int64_t id_size;
	struct timespec id_atime;
	struct timespec id_ctime;
	struct timespec id_mtime;
	struct timespec id_btime;
	uint64_t id_changeid; /* monotonic change counter */
	uint64_t id_attr_flags;
	uint64_t id_parent_ino; /* 0 = root/unknown */
	uint32_t id_dev_major; /* for S_IFCHR / S_IFBLK; 0 otherwise */
	uint32_t id_dev_minor;
	/* Security label (RFC 7861 Labeled NFS) */
	uint32_t id_sec_label_lfs; /* labelformat_spec4.lfs_lfs */
	uint32_t id_sec_label_pi; /* labelformat_spec4.lfs_pi */
	uint16_t id_sec_label_len; /* 0 = no label; max REFFS_SEC_LABEL_MAX */
	/* Reserved for future ACL/xattr sidecar support */
	uint16_t id_dacl_count; /* 0 = use POSIX mode only */
	uint16_t id_sacl_count; /* 0 = none */
	uint16_t id_xattr_count; /* 0 = none */
	char id_sec_label[REFFS_SEC_LABEL_MAX];
};

/*
 * Set the default SELinux security label on a new inode.
 * lfs=0, pi=0, label="unconfined_u:object_r:unlabeled_t:s0".
 * The Linux NFS client overrides this via SETATTR at CREATE/OPEN.
 */
void inode_set_default_sec_label(struct inode *inode);

/* Alloc (new) or find-and-load (existing) an inode.  Returns with
 * i_active already incremented -- caller must call inode_active_put(). */
struct inode *inode_alloc(struct super_block *sb, uint64_t ino);
struct inode *inode_find(struct super_block *sb, uint64_t ino);

/* Raw memory-lifetime ref; rarely needed directly. */
struct inode *inode_get(struct inode *inode);
void inode_put(struct inode *inode);

/*
 * Active-use reference: prevents LRU eviction while held.
 * inode_active_get() returns NULL if the inode is already being torn down.
 */
struct inode *inode_active_get(struct inode *inode);
void inode_active_put(struct inode *inode);

/*
 * inode_active_get_rcu -- pin an inode for active use from within an
 * rcu_read_lock critical section.  The caller must hold rcu_read_lock
 * for the duration of this call.
 *
 * Unlike inode_active_get(), the LRU pull is NOT performed here because
 * that requires taking sb_inode_lru_lock (a blocking mutex), which is
 * illegal inside rcu_read_lock.  After dropping rcu_read_lock, the caller
 * must call inode_active_lru_pull() to complete the activation.
 *
 * Returns NULL if the inode is already being torn down (tombstone).
 */
struct inode *inode_active_get_rcu(struct inode *inode);

/*
 * inode_active_lru_pull -- remove inode from the LRU after a successful
 * inode_active_get_rcu().  Must be called outside rcu_read_lock.
 */
void inode_active_lru_pull(struct inode *inode);

bool inode_unhash(struct inode *inode);

#define REFFS_INODE_UPDATE_ATIME (1ULL << 0)
#define REFFS_INODE_UPDATE_CTIME (1ULL << 1)
#define REFFS_INODE_UPDATE_MTIME (1ULL << 2)
void inode_update_times_now(struct inode *inode, uint64_t flags);

bool inode_name_is_child(struct inode *inode, char *name);
struct inode *inode_name_get_inode(struct inode *inode, char *name);

/*
 * Schedule this inode for eviction from the LRU after delay_seconds,
 * provided i_active has reached zero by then.
 */
#define INODE_RELEASE_HARVEST (2)
void inode_schedule_delayed_release(struct inode *inode, int delay_seconds);

void inode_sync_to_disk(struct inode *inode);

/*
 * Ensure the parent dirent of this inode is available and return a ref-held dirent.
 * The dirent ref must be released with dirent_put().
 * Returns NULL only on OOM / corrupt fs.
 */
struct reffs_dirent *inode_ensure_parent_dirent(struct inode *inode);

/*
 * inode_reconstruct_path_to_root -- rebuild the dirent branch from this
 * inode up to either an already-resident ancestor or the superblock root.
 *
 * After a PUTFH the inode is loaded but its dirent may have been evicted.
 * This function walks upward via i_parent_ino, reads each parent's .dir
 * file to recover the child's name and cookie, then replays the chain
 * downward attaching dirents with reffs_life_action_load.
 *
 * Returns 0 on success, ENOENT if any link in the chain cannot be found
 * on disk (stale handle), or another errno on I/O failure.
 *
 * Callers (e.g. the NFSv4 PUTFH / LOOKUPP dispatcher) should treat a
 * non-zero return as NFS4ERR_STALE / NFS3ERR_STALE.
 */
int inode_reconstruct_path_to_root(struct inode *inode);

/*
 * reffsd is coming down - unload all of the stateids
 * for an inode.
 */
void inode_remove_all_stateids(struct inode *inode);

#endif /* _REFFS_INODE_H */
