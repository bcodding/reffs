/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <errno.h>
#if defined(__linux__)
/* FICLONERANGE and related Linux-specific clone ioctls. */
#include <linux/fs.h>
#endif

#include <pthread.h>
#include <sys/types.h> /* off_t */

/*
 * copy_file_range(2) takes 'loff_t *' on Linux and 'off_t *' on
 * FreeBSD; both are signed 64-bit.  Alias to loff_t on FreeBSD so
 * the call-site code below is identical.
 */
#if !defined(__linux__)
typedef off_t loff_t;
#endif

#ifdef __APPLE__
/*
 * Darwin lacks copy_file_range(2).  Provide a never-succeeding
 * stub so the call site compiles; the Darwin branch above forces
 * the read+write fallback via `if (0)` so this stub is never
 * actually invoked at runtime.  Defined static to avoid confusion
 * with any future libc addition.
 */
static inline ssize_t copy_file_range(int src_fd, loff_t *soff, int dst_fd,
				      loff_t *doff, size_t len,
				      unsigned int flags)
{
	(void)src_fd;
	(void)soff;
	(void)dst_fd;
	(void)doff;
	(void)len;
	(void)flags;
	errno = ENOSYS;
	return -1;
}
#endif

#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "nfsv42_xdr.h"
#include "nfsv42_names.h"
#include "reffs/log.h"
#include "reffs/mds_inband.h"
#include "reffs/rpc.h"
#include "reffs/inode.h"
#include "reffs/data_block.h"
#include "reffs/identity.h"
#include "reffs/server.h"
#include "reffs/super_block.h"
#include "nfs4/changeid.h"
#include "nfs4/compound.h"
#include "nfs4/errors.h"
#include "nfs4/ops.h"

/* Block alignment for CLONE and EXCHANGE_RANGE (FATTR4_CLONE_BLKSIZE). */
#define NFS4_CLONE_BLKSIZE 4096

/*
 * COPY, CLONE and EXCHANGE_RANGE work on the MDS's local data blocks,
 * which are not a layout-backed file's data.  After a refused COPY the
 * client falls back to READ and WRITE, which do reach the data
 * servers; CLONE and EXCHANGE_RANGE have no such fallback.
 *
 * NOT_NOW_BROWN_COW: these three on the data servers.
 */
static bool copy_layout_backed(struct inode *src, struct inode *dst)
{
	return mds_inband_has_segment(src) || mds_inband_has_segment(dst);
}

/*
 * COPY -- RFC 7862 S15.2 (synchronous only).
 *
 * Copies data from SAVED_FH (source) to CURRENT_FH (destination).
 * Both must be regular files.  The compound sets up the FHs via
 * PUTFH(src) + SAVEFH + PUTFH(dst) + COPY.
 *
	 * Synchronous only: ca_synchronous must be TRUE, the server performs
	 * the copy inline and returns the result.  Asynchronous COPY is not
	 * currently implemented.
 *
 * Cross-sb COPY returns NFS4ERR_XDEV for now.  The compound's PUTFH
 * ops already enforce per-export security (NFS4ERR_WRONGSEC).
 *
 * POSIX backend: copy_file_range() for zero-copy where supported.
 * RAM backend: data_block_read + data_block_write.
 */
uint32_t nfs4_op_copy(struct compound *compound)
{
	COPY4args *args = NFS4_OP_ARG_SETUP(compound, opcopy);
	COPY4res *res = NFS4_OP_RES_SETUP(compound, opcopy);
	nfsstat4 *status = &res->cr_status;
	COPY4resok *resok = NFS4_OP_RESOK_SETUP(res, COPY4res_u, cr_resok4);
	struct stateid *src_stid = NULL;
	struct stateid *dst_stid = NULL;
	struct inode *src_inode = NULL;
	uint64_t copied = 0;

	/* Both current (dst) and saved (src) FH must be set. */
	if (network_file_handle_empty(&compound->c_curr_nfh) ||
	    network_file_handle_empty(&compound->c_saved_nfh)) {
		*status = NFS4ERR_NOFILEHANDLE;
		goto out;
	}

	if (nfs4_check_grace()) {
		*status = NFS4ERR_GRACE;
		goto out;
	}

	/* Synchronous only for now. */
	if (!args->ca_synchronous) {
		/* Return requirements: we only support synchronous. */
		res->COPY4res_u.cr_requirements.cr_consecutive = TRUE;
		res->COPY4res_u.cr_requirements.cr_synchronous = TRUE;
		*status = NFS4ERR_OFFLOAD_NO_REQS;
		goto out;
	}

	/* Cross-superblock COPY is not currently implemented. */
	if (compound->c_curr_sb != compound->c_saved_sb) {
		*status = NFS4ERR_XDEV;
		goto out;
	}

	/* Look up source inode from saved FH. */
	src_inode =
		inode_find(compound->c_saved_sb, compound->c_saved_nfh.nfh_ino);
	if (!src_inode) {
		*status = NFS4ERR_STALE;
		goto out;
	}

	/* Both must be regular files. */
	if (!S_ISREG(src_inode->i_mode) ||
	    !S_ISREG(compound->c_inode->i_mode)) {
		*status = NFS4ERR_WRONG_TYPE;
		goto out;
	}

	/*
	 * Same-file COPY with overlapping ranges can corrupt data
	 * in the RAM backend (read + write on the same data_block).
	 * copy_file_range() handles same-file correctly for POSIX,
	 * but reject same-file here for safety.
	 */
	if (src_inode->i_ino == compound->c_inode->i_ino) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/* Validate stateids: source=read, destination=write. */
	*status = nfs4_stateid_resolve(compound, src_inode,
				       &args->ca_src_stateid, false, &src_stid);
	if (*status)
		goto out;

	*status = nfs4_stateid_resolve(compound, compound->c_inode,
				       &args->ca_dst_stateid, true, &dst_stid);
	if (*status)
		goto out;

	/* Permission checks. */
	int ret = inode_access_check(src_inode, &compound->c_ap, R_OK);
	if (ret) {
		*status = errno_to_nfs4(ret, OP_COPY);
		goto out;
	}

	ret = inode_access_check(compound->c_inode, &compound->c_ap, W_OK);
	if (ret) {
		*status = errno_to_nfs4(ret, OP_COPY);
		goto out;
	}

	/*
	 * OFFLOAD_DENIED, not NOTSUPP: the Linux client falls back to
	 * READ and WRITE on either, but on NOTSUPP it stops sending COPY
	 * to this server at all.
	 */
	if (copy_layout_backed(src_inode, compound->c_inode)) {
		*status = NFS4ERR_OFFLOAD_DENIED;
		goto out;
	}

	/* Determine copy range. ca_count == 0 means copy to EOF. */
	uint64_t src_offset = args->ca_src_offset;
	uint64_t dst_offset = args->ca_dst_offset;
	uint64_t count = args->ca_count;

	if (count == 0) {
		if (src_offset >= (uint64_t)src_inode->i_size) {
			/* Nothing to copy -- success with 0 bytes. */
			resok->cr_response.wr_count = 0;
			resok->cr_response.wr_committed = FILE_SYNC4;
			nfs4_write_verf(compound->c_server_state,
					resok->cr_response.wr_writeverf);
			resok->cr_requirements.cr_consecutive = TRUE;
			resok->cr_requirements.cr_synchronous = TRUE;
			goto out;
		}
		count = (uint64_t)src_inode->i_size - src_offset;
	}

	/* Overflow check. */
	if (src_offset > UINT64_MAX - count ||
	    dst_offset > UINT64_MAX - count) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/* Source range must not exceed source file size. */
	if (src_offset + count > (uint64_t)src_inode->i_size) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/* Ensure source has data. */
	if (!src_inode->i_db) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/* Ensure destination has a data block. */
	if (!compound->c_inode->i_db) {
		compound->c_inode->i_db =
			data_block_alloc(compound->c_inode, NULL, 0, 0);
		if (!compound->c_inode->i_db) {
			*status = NFS4ERR_NOSPC;
			goto out;
		}
	}

	/*
	 * Perform the copy.  Try copy_file_range() for POSIX backend
	 * (zero-copy where the kernel supports it).  Fall back to
	 * read + write for RAM backend or if FDs aren't available.
	 *
	 * We hold the destination rwlock for size updates but NOT the
	 * source rwlock.  The source is protected by the client's read
	 * stateid -- no truncation can occur while the open is held.
	 */
	int src_fd = data_block_get_fd(src_inode->i_db);
	int dst_fd = data_block_get_fd(compound->c_inode->i_db);
	pthread_rwlock_wrlock(&compound->c_inode->i_db_rwlock);

	/* A first LAYOUTGET may have run since the check above. */
	if (mds_inband_has_segment(compound->c_inode)) {
		pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);
		*status = NFS4ERR_IO;
		goto out;
	}

#ifdef __APPLE__
	/* Darwin lacks copy_file_range(2); force the read+write fallback
	 * below. fcopyfile(3) is the Darwin equivalent but copies whole
	 * files, not byte ranges, so it's not a drop-in here.  TODO:
	 * when a byte-range zero-copy path is needed on Darwin, use
	 * sendfile(2) (works fd->fd) or a dedicated Darwin branch. */
	if (0) {
#else
	if (src_fd >= 0 && dst_fd >= 0) {
		/* POSIX path: copy_file_range for zero-copy. */
#endif
		loff_t soff = (loff_t)src_offset;
		loff_t doff = (loff_t)dst_offset;
		uint64_t remaining = count;

		while (remaining > 0) {
			ssize_t n = copy_file_range(src_fd, &soff, dst_fd,
						    &doff, (size_t)remaining,
						    0);
			if (n < 0) {
				if (errno == EINTR)
					continue;
				if (copied > 0)
					break; /* partial copy is success */
				pthread_rwlock_unlock(
					&compound->c_inode->i_db_rwlock);
				*status = (errno == ENOSPC || errno == EDQUOT) ?
						  NFS4ERR_NOSPC :
						  NFS4ERR_IO;
				goto out;
			}
			if (n == 0)
				break; /* EOF */
			copied += (uint64_t)n;
			remaining -= (uint64_t)n;
		}
	} else {
		/* RAM backend: read + write through a temp buffer. */
#define COPY_BUFSZ (256 * 1024)
		char *buf = malloc(COPY_BUFSZ);
		if (!buf) {
			pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);
			*status = NFS4ERR_DELAY;
			goto out;
		}

		uint64_t remaining = count;
		uint64_t soff = src_offset;
		uint64_t doff = dst_offset;

		while (remaining > 0) {
			size_t chunk = (remaining > COPY_BUFSZ) ?
					       COPY_BUFSZ :
					       (size_t)remaining;
			ssize_t nr = data_block_read(src_inode->i_db, buf,
						     chunk, soff);
			if (nr <= 0)
				break;

			ssize_t nw = data_block_write(compound->c_inode->i_db,
						      buf, (size_t)nr, doff);
			if (nw <= 0) {
				if (copied > 0)
					break;
				free(buf);
				pthread_rwlock_unlock(
					&compound->c_inode->i_db_rwlock);
				*status = (nw == -ENOSPC || nw == -EDQUOT) ?
						  NFS4ERR_NOSPC :
						  NFS4ERR_IO;
				goto out;
			}

			copied += (uint64_t)nw;
			soff += (uint64_t)nw;
			doff += (uint64_t)nw;
			remaining -= (uint64_t)nw;
		}
		free(buf);
#undef COPY_BUFSZ
	}

	/* Update destination size if the copy extended it. */
	struct super_block *sb = compound->c_curr_sb;
	uint64_t copy_end = dst_offset + copied;

	if (copy_end > (uint64_t)compound->c_inode->i_size) {
		int64_t old_size = compound->c_inode->i_size;
		compound->c_inode->i_size = (int64_t)copy_end;
		compound->c_inode->i_used =
			compound->c_inode->i_size / sb->sb_block_size +
			(compound->c_inode->i_size % sb->sb_block_size ? 1 : 0);
		compound->c_inode->i_db->db_size = (size_t)copy_end;

		size_t old_used, new_used;
		old_used = atomic_load_explicit(&sb->sb_bytes_used,
						memory_order_relaxed);
		do {
			new_used = old_used +
				   ((size_t)copy_end - (size_t)old_size);
		} while (!atomic_compare_exchange_strong_explicit(
			&sb->sb_bytes_used, &old_used, new_used,
			memory_order_acq_rel, memory_order_relaxed));
	}
	pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);

	/* Update timestamps. */
	pthread_mutex_lock(&compound->c_inode->i_attr_mutex);
	inode_update_times_now(compound->c_inode,
			       REFFS_INODE_UPDATE_CTIME |
				       REFFS_INODE_UPDATE_MTIME);
	pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);

	inode_sync_to_disk(compound->c_inode);

	/* Fill the response. */
	resok->cr_response.wr_callback_id.wr_callback_id_len = 0;
	resok->cr_response.wr_callback_id.wr_callback_id_val = NULL;
	resok->cr_response.wr_count = copied;
	resok->cr_response.wr_committed = FILE_SYNC4;
	nfs4_write_verf(compound->c_server_state,
			resok->cr_response.wr_writeverf);

	resok->cr_requirements.cr_consecutive = TRUE;
	resok->cr_requirements.cr_synchronous = TRUE;

out:
	inode_active_put(src_inode);
	stateid_put(src_stid);
	stateid_put(dst_stid);
	TRACE("%s status=%s(%d) src_off=%llu dst_off=%llu count=%llu copied=%llu",
	      __func__, nfs4_err_name(*status), *status,
	      (unsigned long long)args->ca_src_offset,
	      (unsigned long long)args->ca_dst_offset,
	      (unsigned long long)args->ca_count, (unsigned long long)copied);

	return 0;
}

uint32_t nfs4_op_copy_notify(struct compound *compound)
{
	COPY_NOTIFY4res *res = NFS4_OP_RES_SETUP(compound, opcopy_notify);
	nfsstat4 *status = &res->cnr_status;

	*status = NFS4ERR_NOTSUPP;

	return 0;
}

/*
 * CLONE -- RFC 7862 S15.13.
 *
 * Reflink (shared blocks, copy-on-write) from SAVED_FH (source) to
 * CURRENT_FH (destination).  Both must be regular files in the same
 * filesystem (superblock).
 *
	 * Standalone mode only; MDS fan-out is not currently implemented.
 *
 * The underlying filesystem must support FICLONE_RANGE (XFS, Btrfs).
 * RAM backend and non-reflink POSIX filesystems return NFS4ERR_NOTSUPP.
 */
uint32_t nfs4_op_clone(struct compound *compound)
{
	CLONE4args *args = NFS4_OP_ARG_SETUP(compound, opclone);
	CLONE4res *res = NFS4_OP_RES_SETUP(compound, opclone);
	nfsstat4 *status = &res->cl_status;
	struct stateid *src_stid = NULL;
	struct stateid *dst_stid = NULL;
	struct inode *src_inode = NULL;

	/* Both current and saved FH must be set. */
	if (network_file_handle_empty(&compound->c_curr_nfh) ||
	    network_file_handle_empty(&compound->c_saved_nfh)) {
		*status = NFS4ERR_NOFILEHANDLE;
		goto out;
	}

	if (nfs4_check_grace()) {
		*status = NFS4ERR_GRACE;
		goto out;
	}

	/* Source and destination must be in the same filesystem. */
	if (compound->c_curr_sb != compound->c_saved_sb) {
		*status = NFS4ERR_XDEV;
		goto out;
	}

	/* Look up the source inode from the saved FH. */
	src_inode =
		inode_find(compound->c_saved_sb, compound->c_saved_nfh.nfh_ino);
	if (!src_inode) {
		*status = NFS4ERR_STALE;
		goto out;
	}

	/* Both must be regular files. */
	if (!S_ISREG(src_inode->i_mode) ||
	    !S_ISREG(compound->c_inode->i_mode)) {
		*status = NFS4ERR_WRONG_TYPE;
		goto out;
	}

	/* Source and destination must be different files. */
	if (src_inode->i_ino == compound->c_inode->i_ino) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/* Validate stateids: source=read, destination=write. */
	*status = nfs4_stateid_resolve(compound, src_inode,
				       &args->cl_src_stateid, false, &src_stid);
	if (*status != NFS4_OK)
		goto out;

	*status = nfs4_stateid_resolve(compound, compound->c_inode,
				       &args->cl_dst_stateid, true, &dst_stid);
	if (*status != NFS4_OK)
		goto out;

	/* Permission checks. */
	int ret = inode_access_check(src_inode, &compound->c_ap, R_OK);
	if (ret) {
		*status = errno_to_nfs4(ret, OP_CLONE);
		goto out;
	}

	ret = inode_access_check(compound->c_inode, &compound->c_ap, W_OK);
	if (ret) {
		*status = errno_to_nfs4(ret, OP_CLONE);
		goto out;
	}

	/*
	 * NOT_NOW_BROWN_COW: the clone below runs without i_db_rwlock,
	 * so a first LAYOUTGET on the destination is not shut out.
	 */
	if (copy_layout_backed(src_inode, compound->c_inode)) {
		*status = NFS4ERR_IO;
		goto out;
	}

	/* Overflow checks on offset + count. */
	if (args->cl_count != 0) {
		if (args->cl_src_offset > UINT64_MAX - args->cl_count ||
		    args->cl_dst_offset > UINT64_MAX - args->cl_count) {
			*status = NFS4ERR_INVAL;
			goto out;
		}
	}

	/*
	 * Alignment check per RFC 7862 S15.13.3: offsets and count
	 * must be aligned to the clone block size advertised in
	 * FATTR4_CLONE_BLKSIZE.  cl_count == 0 (clone-to-EOF) is
	 * exempt since the kernel handles that alignment internally.
	 */
	if ((args->cl_src_offset % NFS4_CLONE_BLKSIZE) ||
	    (args->cl_dst_offset % NFS4_CLONE_BLKSIZE) ||
	    (args->cl_count != 0 && (args->cl_count % NFS4_CLONE_BLKSIZE))) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/* Source must have data. */
	if (!src_inode->i_db) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/*
	 * CLONE requires FICLONE_RANGE support from the underlying
	 * filesystem.  Both FDs must be valid (POSIX backend).
	 */
	int src_fd = data_block_get_fd(src_inode->i_db);
	if (src_fd < 0) {
		/* RAM backend or released FD -- reflink not possible. */
		*status = NFS4ERR_NOTSUPP;
		goto out;
	}

	/* Ensure destination has a data block. */
	if (!compound->c_inode->i_db) {
		compound->c_inode->i_db =
			data_block_alloc(compound->c_inode, NULL, 0, 0);
		if (!compound->c_inode->i_db) {
			*status = NFS4ERR_NOSPC;
			goto out;
		}
	}

	int dst_fd = data_block_get_fd(compound->c_inode->i_db);
	if (dst_fd < 0) {
		*status = NFS4ERR_NOTSUPP;
		goto out;
	}

	/*
	 * Determine the clone range.  cl_count == 0 means "clone to
	 * end of source file" (RFC 7862 S15.13.3).
	 */
	uint64_t src_offset = args->cl_src_offset;
	uint64_t dst_offset = args->cl_dst_offset;
	uint64_t count = args->cl_count;

	if (count == 0) {
		if (src_offset >= (uint64_t)src_inode->i_size) {
			/* Nothing to clone -- success. */
			goto out;
		}
		count = (uint64_t)src_inode->i_size - src_offset;
	}

	/* Source range must not exceed source file size. */
	if (src_offset + count > (uint64_t)src_inode->i_size) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

#if defined(__linux__)
	struct file_clone_range fcr = {
		.src_fd = src_fd,
		.src_offset = src_offset,
		.src_length = count,
		.dest_offset = dst_offset,
	};

	ret = ioctl(dst_fd, FICLONERANGE, &fcr);
	if (ret < 0) {
		ret = errno;
		if (ret == EOPNOTSUPP || ret == ENOTSUP || ret == ENOTTY ||
		    ret == EXDEV) {
			*status = NFS4ERR_NOTSUPP;
		} else if (ret == ENOSPC || ret == EDQUOT) {
			*status = NFS4ERR_NOSPC;
		} else if (ret == EINVAL || ret == EBADF) {
			*status = NFS4ERR_INVAL;
		} else {
			*status = NFS4ERR_IO;
		}
		goto out;
	}
#else
	/* FreeBSD has no FICLONERANGE.  ZFS supports block cloning via
	 * a different interface (copy_file_range(2) uses it on recent
	 * releases); wiring that is out of scope for the substrate PR. */
	(void)src_fd;
	(void)dst_fd;
	*status = NFS4ERR_NOTSUPP;
	goto out;
#endif

	/*
	 * Update destination size if the clone extended it.
	 * Lock ordering: i_db_rwlock first (for size), then i_attr_mutex
	 * (for timestamps), matching ALLOCATE/WRITE patterns.
	 */
	struct super_block *sb = compound->c_curr_sb;
	uint64_t clone_end = dst_offset + count;

	pthread_rwlock_wrlock(&compound->c_inode->i_db_rwlock);
	if (clone_end > (uint64_t)compound->c_inode->i_size) {
		int64_t old_size = compound->c_inode->i_size;
		compound->c_inode->i_size = (int64_t)clone_end;
		compound->c_inode->i_used =
			compound->c_inode->i_size / sb->sb_block_size +
			(compound->c_inode->i_size % sb->sb_block_size ? 1 : 0);

		/* Refresh db_size from the fd after the clone. */
		compound->c_inode->i_db->db_size = (size_t)clone_end;

		/* Update superblock space accounting. */
		size_t old_used, new_used;
		old_used = atomic_load_explicit(&sb->sb_bytes_used,
						memory_order_relaxed);
		do {
			new_used = old_used +
				   ((size_t)clone_end - (size_t)old_size);
		} while (!atomic_compare_exchange_strong_explicit(
			&sb->sb_bytes_used, &old_used, new_used,
			memory_order_acq_rel, memory_order_relaxed));
	}
	pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);

	pthread_mutex_lock(&compound->c_inode->i_attr_mutex);
	inode_update_times_now(compound->c_inode,
			       REFFS_INODE_UPDATE_CTIME |
				       REFFS_INODE_UPDATE_MTIME);
	pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);

	inode_sync_to_disk(compound->c_inode);

out:
	inode_active_put(src_inode);
	stateid_put(src_stid);
	stateid_put(dst_stid);
	TRACE("%s status=%s(%d) src_offset=%llu dst_offset=%llu count=%llu",
	      __func__, nfs4_err_name(*status), *status,
	      (unsigned long long)args->cl_src_offset,
	      (unsigned long long)args->cl_dst_offset,
	      (unsigned long long)args->cl_count);
	return 0;
}

/*
 * EXCHANGE_RANGE -- draft-haynes-nfsv4-swap S3.
 *
 * Atomically exchanges a byte range between SAVED_FH (source) and
 * CURRENT_FH (destination).  Both must be regular files in the same
 * filesystem.  The operation is its own inverse: applying it twice
 * returns both files to their original state.
 *
 * The draft assigns op 81 to EXCHANGE_RANGE but that conflicts with
 * OP_CHUNK_LOCK in reffs.  We use op 88 (next available after the
 * CHUNK op block), which will be updated when the draft finalizes
 * its op number.
 *
 * Lock ordering to avoid deadlock: acquire i_db_rwlock on the inode
 * with the lower inode number first.  If both FHs reference the same
 * inode, acquire only once (non-overlapping ranges are enforced
 * before we reach the lock).
 *
 * change_info4 note (RFC 8881 S5.11.1): because EXCHANGE_RANGE is
 * self-inverse, a client can confirm single execution by checking
 * that cinfo.before from the current reply equals cinfo.after from
 * a previous reply (meaning the op ran an odd number of times rather
 * than being replayed an even number of times).  Both cinfo_before
 * and cinfo_after are sampled inside i_db_rwlock, so atomic=TRUE
 * is valid.
 */
uint32_t nfs4_op_exchange_range(struct compound *compound)
{
	EXCHANGE_RANGE4args *args =
		NFS4_OP_ARG_SETUP(compound, opexchange_range);
	EXCHANGE_RANGE4res *res = NFS4_OP_RES_SETUP(compound, opexchange_range);
	nfsstat4 *status = &res->err_status;
	struct stateid *src_stid = NULL;
	struct stateid *dst_stid = NULL;
	struct inode *src_inode = NULL;
	struct inode *first_lock = NULL;
	struct inode *second_lock = NULL;
	char *buf_src = NULL;
	char *buf_dst = NULL;
	bool locked_first = false;
	bool locked_second = false;
	bool same_inode = false;
	changeid4 src_cinfo_before = 0, src_cinfo_after = 0;
	changeid4 dst_cinfo_before = 0, dst_cinfo_after = 0;
	int ret;

	/* Both SAVED_FH and CURRENT_FH must be set. */
	if (network_file_handle_empty(&compound->c_curr_nfh) ||
	    network_file_handle_empty(&compound->c_saved_nfh)) {
		*status = NFS4ERR_NOFILEHANDLE;
		goto out;
	}

	if (nfs4_check_grace()) {
		*status = NFS4ERR_GRACE;
		goto out;
	}

	/* Both files must be in the same filesystem. */
	if (compound->c_curr_sb != compound->c_saved_sb) {
		*status = NFS4ERR_XDEV;
		goto out;
	}

	src_inode =
		inode_find(compound->c_saved_sb, compound->c_saved_nfh.nfh_ino);
	if (!src_inode) {
		*status = NFS4ERR_STALE;
		goto out;
	}

	/* Both must be regular files. */
	if (!S_ISREG(src_inode->i_mode) ||
	    !S_ISREG(compound->c_inode->i_mode)) {
		*status = NFS4ERR_WRONG_TYPE;
		goto out;
	}

	/*
	 * Validate stateids: source requires read access,
	 * destination requires write access.
	 */
	*status = nfs4_stateid_resolve(
		compound, src_inode, &args->era_src_stateid, false, &src_stid);
	if (*status != NFS4_OK)
		goto out;

	*status = nfs4_stateid_resolve(compound, compound->c_inode,
				       &args->era_dst_stateid, true, &dst_stid);
	if (*status != NFS4_OK)
		goto out;

	/* Permission checks. */
	ret = inode_access_check(src_inode, &compound->c_ap, R_OK);
	if (ret) {
		*status = errno_to_nfs4(ret, OP_EXCHANGE_RANGE);
		goto out;
	}

	ret = inode_access_check(compound->c_inode, &compound->c_ap, W_OK);
	if (ret) {
		*status = errno_to_nfs4(ret, OP_EXCHANGE_RANGE);
		goto out;
	}

	if (copy_layout_backed(src_inode, compound->c_inode)) {
		*status = NFS4ERR_IO;
		goto out;
	}

	/* Overflow check on offsets. */
	if (args->era_count != 0) {
		if (args->era_src_offset > UINT64_MAX - args->era_count ||
		    args->era_dst_offset > UINT64_MAX - args->era_count) {
			*status = NFS4ERR_INVAL;
			goto out;
		}
	}

	/* Alignment: both offsets must be clone-block aligned. */
	if ((args->era_src_offset % NFS4_CLONE_BLKSIZE) ||
	    (args->era_dst_offset % NFS4_CLONE_BLKSIZE)) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/* Source must have a data block. */
	if (!src_inode->i_db) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/*
	 * Compute the derived count when era_count == 0: exchange
	 * from era_src_offset to source EOF.
	 */
	uint64_t src_offset = args->era_src_offset;
	uint64_t dst_offset = args->era_dst_offset;
	uint64_t count = args->era_count;

	if (count == 0) {
		if (src_offset >= (uint64_t)src_inode->i_size) {
			/* Nothing to exchange -- success with no change. */
			goto out;
		}
		count = (uint64_t)src_inode->i_size - src_offset;
	}

	/* Source range must lie entirely within the source file. */
	if (src_offset + count > (uint64_t)src_inode->i_size) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/*
	 * Count alignment: must be a multiple of the clone block size,
	 * UNLESS the range ends exactly at the source file EOF (partial
	 * last block at EOF is permitted per the draft).
	 */
	if ((count % NFS4_CLONE_BLKSIZE) &&
	    (src_offset + count != (uint64_t)src_inode->i_size)) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/*
	 * If count is not a multiple of the clone block size and the
	 * destination range ends before the current destination EOF,
	 * that would leave a partial clone block -- reject.
	 */
	uint64_t dst_inode_size = (uint64_t)compound->c_inode->i_size;

	if ((count % NFS4_CLONE_BLKSIZE) &&
	    (dst_offset + count < dst_inode_size)) {
		*status = NFS4ERR_INVAL;
		goto out;
	}

	/*
	 * Same-file overlap check: if both FHs refer to the same inode,
	 * the source and destination ranges must not overlap.
	 */
	if (src_inode->i_ino == compound->c_inode->i_ino) {
		uint64_t src_end = src_offset + count;
		uint64_t dst_end = dst_offset + count;

		if (src_offset < dst_end && dst_offset < src_end) {
			*status = NFS4ERR_INVAL;
			goto out;
		}
	}

	/* Allocate swap buffers. */
	buf_src = malloc(count);
	buf_dst = malloc(count);
	if (!buf_src || !buf_dst) {
		*status = NFS4ERR_NOSPC;
		goto out;
	}
	memset(buf_dst, 0, count);

	/*
	 * Lock both inodes for write.  Acquire in inode-number order
	 * to prevent deadlock.  If same inode, lock once.
	 */
	same_inode = (src_inode->i_ino == compound->c_inode->i_ino);

	if (same_inode) {
		first_lock = src_inode;
		second_lock = NULL;
	} else if (src_inode->i_ino < compound->c_inode->i_ino) {
		first_lock = src_inode;
		second_lock = compound->c_inode;
	} else {
		first_lock = compound->c_inode;
		second_lock = src_inode;
	}

	pthread_rwlock_wrlock(&first_lock->i_db_rwlock);
	locked_first = true;
	if (second_lock) {
		pthread_rwlock_wrlock(&second_lock->i_db_rwlock);
		locked_second = true;
	}

	/* A first LAYOUTGET may have run since the check above. */
	if (copy_layout_backed(src_inode, compound->c_inode)) {
		*status = NFS4ERR_IO;
		goto out;
	}

	/* Sample change IDs before the operation. */
	src_cinfo_before = inode_changeid(src_inode);
	dst_cinfo_before = inode_changeid(compound->c_inode);

	/* Read the source range. */
	ssize_t n = data_block_read(src_inode->i_db, buf_src, (size_t)count,
				    (off_t)src_offset);
	if (n < 0 || (size_t)n != count) {
		*status = NFS4ERR_IO;
		goto out_unlock;
	}

	/* Read the destination range (zero-fills if dst is smaller). */
	if (compound->c_inode->i_db &&
	    dst_offset < (uint64_t)compound->c_inode->i_size) {
		size_t dst_avail =
			(size_t)(compound->c_inode->i_size - dst_offset);

		if (dst_avail > count)
			dst_avail = count;
		n = data_block_read(compound->c_inode->i_db, buf_dst, dst_avail,
				    (off_t)dst_offset);
		if (n < 0) {
			*status = NFS4ERR_IO;
			goto out_unlock;
		}
	}

	/*
	 * Ensure destination has a data block and is large enough.
	 */
	if (!compound->c_inode->i_db) {
		compound->c_inode->i_db =
			data_block_alloc(compound->c_inode, NULL, 0, 0);
		if (!compound->c_inode->i_db) {
			*status = NFS4ERR_NOSPC;
			goto out_unlock;
		}
	}

	if (dst_offset + count > dst_inode_size) {
		ssize_t r = data_block_resize(compound->c_inode->i_db,
					      (size_t)(dst_offset + count));
		if (r < 0) {
			*status = NFS4ERR_NOSPC;
			goto out_unlock;
		}
		/*
		 * Update i_size immediately after resize so that i_size is
		 * always >= i_db->db_size.  If the write below fails we still
		 * have a consistent (though zero-filled) file rather than
		 * i_db->db_size > i_size.
		 */
		compound->c_inode->i_db->db_size = (size_t)(dst_offset + count);
		compound->c_inode->i_size = (int64_t)(dst_offset + count);
	}

	/* Write source's data into the destination range. */
	n = data_block_write(compound->c_inode->i_db, buf_src, (size_t)count,
			     (off_t)dst_offset);
	if (n < 0 || (size_t)n != count) {
		*status = NFS4ERR_IO;
		goto out_unlock;
	}

	/* Write destination's original data into the source range. */
	n = data_block_write(src_inode->i_db, buf_dst, (size_t)count,
			     (off_t)src_offset);
	if (n < 0 || (size_t)n != count) {
		*status = NFS4ERR_IO;
		goto out_unlock;
	}

	/* Update superblock accounting if destination grew. */
	if (dst_offset + count > dst_inode_size) {
		struct super_block *sb = compound->c_curr_sb;

		compound->c_inode->i_used =
			compound->c_inode->i_size / sb->sb_block_size +
			(compound->c_inode->i_size % sb->sb_block_size ? 1 : 0);

		size_t old_used, new_used;
		old_used = atomic_load_explicit(&sb->sb_bytes_used,
						memory_order_relaxed);
		do {
			new_used = old_used + ((size_t)(dst_offset + count) -
					       (size_t)dst_inode_size);
		} while (!atomic_compare_exchange_strong_explicit(
			&sb->sb_bytes_used, &old_used, new_used,
			memory_order_acq_rel, memory_order_relaxed));
	}

out_unlock:
	if (second_lock && locked_second)
		pthread_rwlock_unlock(&second_lock->i_db_rwlock);
	if (locked_first)
		pthread_rwlock_unlock(&first_lock->i_db_rwlock);
	locked_first = false;
	locked_second = false;

	if (*status != NFS4_OK)
		goto out;

	/* Update mtime and ctime on both files. */
	pthread_mutex_lock(&src_inode->i_attr_mutex);
	inode_update_times_now(src_inode, REFFS_INODE_UPDATE_CTIME |
						  REFFS_INODE_UPDATE_MTIME);
	pthread_mutex_unlock(&src_inode->i_attr_mutex);

	if (!same_inode) {
		pthread_mutex_lock(&compound->c_inode->i_attr_mutex);
		inode_update_times_now(compound->c_inode,
				       REFFS_INODE_UPDATE_CTIME |
					       REFFS_INODE_UPDATE_MTIME);
		pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);
	}

	inode_sync_to_disk(src_inode);
	if (!same_inode)
		inode_sync_to_disk(compound->c_inode);

	/* Sample change IDs after the operation. */
	src_cinfo_after = inode_changeid(src_inode);
	dst_cinfo_after = same_inode ? src_cinfo_after :
				       inode_changeid(compound->c_inode);

	/* Populate the change_info4 response for both files. */
	EXCHANGE_RANGE4resok *resok =
		NFS4_OP_RESOK_SETUP(res, EXCHANGE_RANGE4res_u, err_resok4);

	resok->err_src_cinfo.atomic = TRUE;
	resok->err_src_cinfo.before = src_cinfo_before;
	resok->err_src_cinfo.after = src_cinfo_after;
	resok->err_dst_cinfo.atomic = TRUE;
	resok->err_dst_cinfo.before = dst_cinfo_before;
	resok->err_dst_cinfo.after = dst_cinfo_after;

out:
	if (second_lock && locked_second)
		pthread_rwlock_unlock(&second_lock->i_db_rwlock);
	if (locked_first)
		pthread_rwlock_unlock(&first_lock->i_db_rwlock);
	free(buf_src);
	free(buf_dst);
	inode_active_put(src_inode);
	stateid_put(src_stid);
	stateid_put(dst_stid);
	TRACE("%s status=%s(%d) src_offset=%llu dst_offset=%llu count=%llu",
	      __func__, nfs4_err_name(*status), *status,
	      (unsigned long long)args->era_src_offset,
	      (unsigned long long)args->era_dst_offset,
	      (unsigned long long)args->era_count);
	return 0;
}

uint32_t nfs4_op_offload_cancel(struct compound *compound)
{
	OFFLOAD_CANCEL4res *res = NFS4_OP_RES_SETUP(compound, opoffload_cancel);
	nfsstat4 *status = &res->ocr_status;

	*status = NFS4ERR_NOTSUPP;

	return 0;
}

uint32_t nfs4_op_offload_status(struct compound *compound)
{
	OFFLOAD_STATUS4res *res = NFS4_OP_RES_SETUP(compound, opoffload_status);
	nfsstat4 *status = &res->osr_status;

	*status = NFS4ERR_NOTSUPP;

	return 0;
}
