/* SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com> */
/* SPDX-License-Identifier: AGPL-3.0-or-later */

/*
 * MDS layout segments -- per-inode data placement metadata.
 *
 * Each layout segment describes how a byte range of an MDS file is
 * distributed across data servers.  The segment records the dstore
 * IDs (not addresses/paths) and NFSv3 filehandles for the data files,
 * plus cached DS-side attributes for GETATTR aggregation.
 *
 * Designed for striping and continuations from the start:
 * - Each segment covers a byte range (offset + length)
 * - Each segment has its own stripe config (unit, k, m)
 * - Multiple segments per inode support continuations
 * - The demo uses a single segment covering the whole file
 */

#ifndef _REFFS_LAYOUT_SEGMENT_H
#define _REFFS_LAYOUT_SEGMENT_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>

#define LAYOUT_SEG_MAX_FH 128 /* NFSv4 NFS4_FHSIZE; was 64 (NFSv3 FHSIZE3) */
#define LAYOUT_SEG_MAX_FILES 32 /* max data files per segment */

/*
 * checksum_algorithm4 wire values, replicated here so files that
 * can't include the generated nfsv42_xdr.h (backends, registry,
 * tests) can still reference the algorithm tag.  Kept in lock-step
 * with the XDR const declarations in lib/xdr/nfsv42_xdr.x; the
 * MDS-side use site has a _Static_assert that catches drift.
 */
#define LAYOUT_CHECKSUM_ALG_NONE 0
#define LAYOUT_CHECKSUM_ALG_CRC32 1
#define LAYOUT_CHECKSUM_ALG_CRC32C 2
#define LAYOUT_CHECKSUM_ALG_FLETCHER4 3
#define LAYOUT_CHECKSUM_ALG_SHA256 4
#define LAYOUT_CHECKSUM_ALG_SHA512 5
#define LAYOUT_CHECKSUM_ALG_BLAKE3 6

/*
 * On-disk: cached attributes for a single data file on a DS.
 * Refreshed at LAYOUTRETURN time.
 */
struct layout_data_file_disk {
	uint32_t ldf_dstore_id;
	uint32_t ldf_fh_len;
	uint8_t ldf_fh[LAYOUT_SEG_MAX_FH];
	int64_t ldf_size;
	struct timespec ldf_atime;
	struct timespec ldf_mtime;
	struct timespec ldf_ctime;
	uint32_t ldf_uid;
	uint32_t ldf_gid;
	uint16_t ldf_mode;
	uint16_t ldf_pad;
	/*
	 * Per-mirror flag bits.  Currently only
	 * FFV2_DS_FLAGS_REPAIR -- ACTIVE/PARITY are derived
	 * positionally at LAYOUTGET time.  Existing in-memory tests
	 * calloc-default to 0.
	 */
	uint32_t ldf_flags;
};

/*
 * On-disk: a layout segment header followed by nfiles data file entries.
 * Written as: layout_segment_disk + nfiles * layout_data_file_disk
 *
 * ls_checksum_algorithm holds the CHECKSUM_ALG_* value the MDS picked
 * for this segment at creation time; the value is carried into every
 * LAYOUTGET response on the segment's mirrors (ffm_checksum_algorithm)
 * so the client and DSes agree on which algorithm bytes get computed
 * over.  A stored value of 0 (CHECKSUM_ALG_NONE) is treated as
 * CHECKSUM_ALG_CRC32 on load -- a hold-over for segments persisted
 * before this field existed; no deployment exists so no migration
 * code is needed.
 */
struct layout_segment_disk {
	uint64_t ls_offset; /* byte range start */
	uint64_t ls_length; /* byte range length (0 = entire file) */
	uint32_t ls_stripe_unit; /* bytes per stripe (0 = whole file) */
	uint16_t ls_k; /* data devices */
	uint16_t ls_m; /* parity devices */
	uint32_t ls_nfiles; /* number of data file entries */
	uint32_t ls_layout_type; /* layouttype4: LAYOUT4_FLEX_FILES, etc. */
	uint32_t ls_checksum_algorithm; /* CHECKSUM_ALG_* */
};

/*
 * In-memory: a layout data file reference.
 * Same content as disk form but with explicit struct for clarity.
 */
struct layout_data_file {
	uint32_t ldf_dstore_id;
	uint8_t ldf_fh[LAYOUT_SEG_MAX_FH];
	uint32_t ldf_fh_len;
	int64_t ldf_size;
	struct timespec ldf_atime;
	struct timespec ldf_mtime;
	struct timespec ldf_ctime;
	uint32_t ldf_uid;
	uint32_t ldf_gid;
	uint16_t ldf_mode;
	bool ldf_stale; /* true if last GETATTR to this DS failed */
	/*
	 * Per-mirror flag bits (FFV2_DS_FLAGS_REPAIR / SPARE).  Both read
	 * and write paths are i_attr_mutex-protected:
	 * the LAYOUTGET encoder at layout.c:824 reads it under
	 * c_inode->i_attr_mutex while building ffv2ds_flags; OP_CHUNK_REPAIRED
	 * at chunk.c clears it under the same mutex; posix / rocksdb backends
	 * persist + reload it as part of the synchronous
	 * inode_sync_to_disk + inode_alloc paths which also hold
	 * i_attr_mutex.  Do NOT add a lock-free reader without revisiting
	 * this invariant.
	 */
	uint32_t ldf_flags;

	/*
	 * Timestamps for the last dstore op (monotonic ns, in-memory only).
	 * Written by the per-slot fanout thread -- each ldf is owned by
	 * exactly one slot per fanout, so no synchronization needed.
	 */
	uint64_t ldf_last_op_sent_ns;
	uint64_t ldf_last_op_recv_ns;
};

/*
 * In-memory: a layout segment with its data file array.
 */
struct layout_segment {
	uint64_t ls_offset;
	uint64_t ls_length;
	uint32_t ls_stripe_unit;
	uint16_t ls_k;
	uint16_t ls_m;
	uint32_t ls_nfiles;
	uint32_t ls_layout_type; /* layouttype4: LAYOUT4_FLEX_FILES, etc. */
	uint32_t ls_checksum_algorithm; /* CHECKSUM_ALG_* (see disk twin) */
	struct layout_data_file *ls_files; /* array of ls_nfiles entries */
};

/*
 * In-memory: all layout segments for an inode.
 *
	 * lss_gen is the per-inode layout generation counter, monotonically
	 * bumped on every mutation (add/remove segment and mirror
	 * mutations).  Used by the INODE_LAYOUT_* probe ops as a TOCTOU
 * defence: LIST returns it, ADD/REMOVE require expected_gen to
	 * match.
 *
 * Persisted with the layout segments on-disk (after lss_count in
 * both POSIX .layouts files and the RocksDB layouts CF value).  No
	 * SB_REGISTRY version bump is required when this persisted shape
	 * changes.
 *
 * _Atomic so the field is race-safe under TSan even if a future
 * reader appears outside i_attr_mutex.  Today the only reader is
 * the INODE_LAYOUT_LIST handler, which snapshots under
 * i_attr_mutex.  Writes (in layout_segments_add) and persistence
 * snapshots in the backends use atomic_*_explicit with relaxed
 * memory order: the gen has no consumer that requires happens-before
 * ordering against the segment array, which is read in the same
 * unprotected window today (notably LAYOUTCOMMIT drops i_attr_mutex
 * before calling inode_sync_to_disk).  If a future caller reads gen
 * AND requires it to be coherent with a paired write to lss_segs /
 * lss_count, the matching site needs an explicit acquire/release
 * pair, not a tightening of the field's memory order alone.
 */
struct layout_segments {
	uint32_t lss_count;
	_Atomic uint64_t lss_gen;
	struct layout_segment *lss_segs; /* array of lss_count entries */
};

/* Allocate an empty layout_segments container. */
struct layout_segments *layout_segments_alloc(void);

/* An inode with a segment keeps its data on data servers. */
static inline bool layout_segments_present(const struct layout_segments *lss)
{
	return lss && lss->lss_count > 0;
}

/* Free a layout_segments container and all its segments/files. */
void layout_segments_free(struct layout_segments *lss);

/*
 * Add a segment to the container.  The segment's ls_files array
 * is owned by the container after this call.
 * Returns 0 on success, -ENOMEM on failure.
 */
int layout_segments_add(struct layout_segments *lss,
			const struct layout_segment *seg);

#endif /* _REFFS_LAYOUT_SEGMENT_H */
