/* SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com> */
/* SPDX-License-Identifier: AGPL-3.0-or-later */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

/*
 * Local dstore operations -- VFS direct path.
 *
 * When the dstore address resolves to the same server (127.0.0.1,
 * ::1, or the configured bind address), operations bypass NFSv3 RPC
 * and call the VFS layer directly.  This avoids the overhead of
 * XDR encoding, TCP loopback, and RPC processing.
 *
 * The dstore's ds_sb points to the local super_block for the export.
 * Filehandles are our own network_file_handle format (ino + sb_id).
 */

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "nfsv42_xdr.h"
#include "reffs/data_block.h"
#include "reffs/dstore.h"
#include "reffs/identity.h"
#include "reffs/dstore_ops.h"
#include "nfs4/client.h" /* ffv2_writer_id */
#include "reffs/filehandle.h"
#include "reffs/inode.h"
#include "reffs/layout_segment.h"
#include "reffs/log.h"
#include "reffs/super_block.h"
#include "reffs/time.h"
#include "reffs/vfs.h"
#include "nfs4/trust_stateid.h"

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

/*
 * Resolve a filehandle to an inode.  For local dstores, the FH
 * contains our own network_file_handle (ino + sb_id).
 * Returns a ref-bumped inode or NULL.
 */
static struct inode *local_fh_to_inode(const uint8_t *fh, uint32_t fh_len)
{
	struct network_file_handle *nfh;
	struct super_block *sb;
	struct inode *inode;

	if (fh_len != sizeof(*nfh))
		return NULL;

	nfh = (struct network_file_handle *)fh;
	sb = super_block_find(nfh->nfh_sb);
	if (!sb)
		return NULL;

	inode = inode_find(sb, nfh->nfh_ino);
	super_block_put(sb);
	return inode;
}

/*
 * Resolve a directory FH + name to a parent inode for create/remove.
 */
static struct inode *local_dir_fh_to_inode(const uint8_t *dir_fh,
					   uint32_t dir_fh_len)
{
	return local_fh_to_inode(dir_fh, dir_fh_len);
}

/* ------------------------------------------------------------------ */
/* CREATE                                                              */
/* ------------------------------------------------------------------ */

static int local_create(struct dstore *ds __attribute__((unused)),
			const uint8_t *dir_fh, uint32_t dir_fh_len,
			const char *name, uint8_t *out_fh, uint32_t *out_fh_len)
{
	struct inode *parent = local_dir_fh_to_inode(dir_fh, dir_fh_len);
	struct inode *child = NULL;
	struct authunix_parms ap = { 0 };
	int ret;

	if (!parent)
		return -ESTALE;

	ret = vfs_create(parent, name, 0640, &ap, &child, NULL, NULL);
	if (ret == -EEXIST) {
		/*
		 * UNCHECKED semantics: if the file already exists
		 * (e.g., runway restart), look it up and return its FH.
		 */
		child = inode_name_get_inode(parent, (char *)name);
		if (!child) {
			inode_active_put(parent);
			return -ENOENT;
		}
	} else if (ret) {
		inode_active_put(parent);
		return ret;
	}

	/* Build the FH from the child inode. */
	struct network_file_handle nfh = {
		.nfh_vers = FILEHANDLE_VERSION_CURR,
		.nfh_ino = child->i_ino,
		.nfh_sb = child->i_sb->sb_id,
	};

	if (sizeof(nfh) > DSTORE_MAX_FH) {
		inode_active_put(child);
		inode_active_put(parent);
		return -EOVERFLOW;
	}

	memcpy(out_fh, &nfh, sizeof(nfh));
	*out_fh_len = sizeof(nfh);

	inode_active_put(child);
	inode_active_put(parent);
	return 0;
}

/* ------------------------------------------------------------------ */
/* REMOVE                                                              */
/* ------------------------------------------------------------------ */

static int local_remove(struct dstore *ds __attribute__((unused)),
			const uint8_t *dir_fh, uint32_t dir_fh_len,
			const char *name)
{
	struct inode *parent = local_dir_fh_to_inode(dir_fh, dir_fh_len);
	struct authunix_parms ap = { 0 };
	int ret;

	if (!parent)
		return -ESTALE;

	ret = vfs_remove(parent, name, &ap, NULL, NULL);
	inode_active_put(parent);
	return ret;
}

/* ------------------------------------------------------------------ */
/* CHMOD                                                               */
/* ------------------------------------------------------------------ */

static int local_chmod(struct dstore *ds __attribute__((unused)),
		       const uint8_t *fh, uint32_t fh_len,
		       struct dstore_wcc *wcc __attribute__((unused)))
{
	struct inode *inode = local_fh_to_inode(fh, fh_len);

	if (!inode)
		return -ESTALE;

	pthread_mutex_lock(&inode->i_attr_mutex);
	inode->i_mode = (inode->i_mode & S_IFMT) | 0640;
	pthread_mutex_unlock(&inode->i_attr_mutex);

	inode_sync_to_disk(inode);
	inode_active_put(inode);
	return 0;
}

/* ------------------------------------------------------------------ */
/* TRUNCATE                                                            */
/* ------------------------------------------------------------------ */

static int local_truncate(struct dstore *ds __attribute__((unused)),
			  const uint8_t *fh, uint32_t fh_len, uint64_t size,
			  struct dstore_wcc *wcc __attribute__((unused)))
{
	struct inode *inode = local_fh_to_inode(fh, fh_len);
	struct authunix_parms ap = { 0 };
	struct reffs_sattr sattr = { 0 };

	if (!inode)
		return -ESTALE;

	sattr.size = size;
	sattr.size_set = true;

	int ret = vfs_setattr(inode, &sattr, &ap);

	inode_active_put(inode);
	return ret;
}

/* ------------------------------------------------------------------ */
/* FENCE                                                               */
/* ------------------------------------------------------------------ */

/*
 * Settle attribute 90 on a combined-mode (local VFS) data file.
 * Same contract as the NFSv4.2 backend, applied straight to the
 * inode instead of over the wire.  Without this, combined-mode
 * files would stay permanently unidentified and any future
 * enforcement would have to special-case which vtable created a
 * file.
 */
static int local_set_chunked(struct dstore *ds __attribute__((unused)),
			     const uint8_t *fh, uint32_t fh_len, bool chunked,
			     struct dstore_wcc *wcc __attribute__((unused)))
{
	struct inode *inode = local_fh_to_inode(fh, fh_len);

	if (!inode)
		return -ESTALE;

	pthread_mutex_lock(&inode->i_attr_mutex);
	/*
	 * Mark the answer known as well as recording it -- the wire
	 * path does the same in nattr_to_inode(), and enforcement must
	 * not be able to tell combined mode from a real data server.
	 */
	inode->i_attr_flags |= INODE_CHUNKED_ATTR_PRESENT;
	if (chunked)
		inode->i_attr_flags |= INODE_IS_CHUNKED_DATA_FILE;
	else
		inode->i_attr_flags &= ~INODE_IS_CHUNKED_DATA_FILE;
	pthread_mutex_unlock(&inode->i_attr_mutex);

	inode_sync_to_disk(inode);
	inode_active_put(inode);
	return 0;
}

static int local_fence(struct dstore *ds __attribute__((unused)),
		       const uint8_t *fh, uint32_t fh_len,
		       struct layout_data_file *ldf, uint32_t fence_min,
		       uint32_t fence_max,
		       struct dstore_wcc *wcc __attribute__((unused)))
{
	struct inode *inode;
	uint32_t new_uid, new_gid;

	if (fence_min > fence_max)
		return -EINVAL;

	inode = local_fh_to_inode(fh, fh_len);
	if (!inode)
		return -ESTALE;

	new_uid = ldf->ldf_uid + 1;
	new_gid = ldf->ldf_gid + 1;
	if (new_uid > fence_max || new_uid < fence_min)
		new_uid = fence_min;
	if (new_gid > fence_max || new_gid < fence_min)
		new_gid = fence_min;

	pthread_mutex_lock(&inode->i_attr_mutex);
	inode->i_uid = REFFS_ID_MAKE(REFFS_ID_SYNTH, 0, new_uid);
	inode->i_gid = REFFS_ID_MAKE(REFFS_ID_SYNTH, 0, new_gid);
	pthread_mutex_unlock(&inode->i_attr_mutex);

	inode_sync_to_disk(inode);

	ldf->ldf_uid = new_uid;
	ldf->ldf_gid = new_gid;

	inode_active_put(inode);
	return 0;
}

/* ------------------------------------------------------------------ */
/* GETATTR                                                             */
/* ------------------------------------------------------------------ */

static int local_getattr(struct dstore *ds __attribute__((unused)),
			 const uint8_t *fh, uint32_t fh_len,
			 struct layout_data_file *ldf)
{
	struct inode *inode = local_fh_to_inode(fh, fh_len);

	if (!inode) {
		ldf->ldf_stale = true;
		return -ESTALE;
	}

	pthread_mutex_lock(&inode->i_attr_mutex);
	ldf->ldf_size = inode->i_size;
	ldf->ldf_uid = reffs_id_to_uid(inode->i_uid);
	ldf->ldf_gid = reffs_id_to_uid(inode->i_gid);
	ldf->ldf_mode = inode->i_mode;
	ldf->ldf_atime = inode->i_atime;
	ldf->ldf_mtime = inode->i_mtime;
	ldf->ldf_ctime = inode->i_ctime;
	pthread_mutex_unlock(&inode->i_attr_mutex);

	ldf->ldf_stale = false;

	inode_active_put(inode);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Tight-coupling control plane (direct trust table calls)            */
/* ------------------------------------------------------------------ */

/*
 * local_probe_tight_coupling -- always returns 0 (supported).
 *
 * The local dstore IS the DS; the trust table lives in the same
 * process.  No RPC probe needed.
 */
static int local_probe_tight_coupling(struct dstore *ds __attribute__((unused)))
{
	return 0;
}

/*
 * local_trust_stateid -- register a layout stateid in the local trust
 * table.
 *
 * Converts the wall-clock expiry to CLOCK_MONOTONIC and registers the
 * stateid with the file identity carried by the local filehandle.
 */
static int local_trust_stateid(struct dstore *ds __attribute__((unused)),
			       const uint8_t *fh, uint32_t fh_len,
			       uint32_t stid_seqid, const uint8_t *stid_other,
			       uint32_t iomode, uint64_t clientid,
			       int64_t expire_sec, uint32_t expire_nsec,
			       const char *principal)
{
	stateid4 stid;
	nfstime4 expire;
	struct timespec wall, mono;
	uint64_t wall_ns, mono_ns, expire_mono_ns;
	struct inode *inode;
	int ret;

	inode = local_fh_to_inode(fh, fh_len);
	if (!inode)
		return -ESTALE;

	stid.seqid = stid_seqid;
	memcpy(stid.other, stid_other, NFS4_OTHER_SIZE);

	/*
	 * Convert wall-clock expiry to CLOCK_MONOTONIC using the same
	 * dual-clock snapshot technique as the DS-side op handler.
	 */
	clock_gettime(CLOCK_REALTIME, &wall);
	clock_gettime(CLOCK_MONOTONIC, &mono);
	wall_ns =
		(uint64_t)wall.tv_sec * 1000000000ULL + (uint64_t)wall.tv_nsec;
	mono_ns =
		(uint64_t)mono.tv_sec * 1000000000ULL + (uint64_t)mono.tv_nsec;

	expire.seconds = expire_sec;
	expire.nseconds = expire_nsec;

	expire_mono_ns =
		trust_stateid_convert_expire(&expire, wall_ns, mono_ns);
	if (expire_mono_ns == 0) {
		inode_active_put(inode);
		return -EINVAL;
	}

	/*
	 * Combined mode registers by direct call rather than over the
	 * wire, so it has to derive the writer identity here that
	 * Combined mode has one local MDS/DS authority, represented by issuer
	 * clientid 0.  The layout holder remains the target clientid4 and its
	 * 32-bit ffv2 writer identity is derived independently.
	 */
	ret = trust_stateid_register_fh(&stid, inode->i_sb->sb_id, inode->i_ino,
					0, (clientid4)clientid,
					ffv2_writer_id((clientid4)clientid),
					(layoutiomode4)iomode, expire_mono_ns,
					principal);
	inode_active_put(inode);
	return ret;
}

/*
 * local_revoke_stateid -- remove a single stateid from the local trust
 * table.
 */
static int local_revoke_stateid(struct dstore *ds __attribute__((unused)),
				const uint8_t *fh, uint32_t fh_len,
				uint32_t stid_seqid, const uint8_t *stid_other)
{
	stateid4 stid;
	struct inode *inode = local_fh_to_inode(fh, fh_len);

	if (!inode)
		return -ESTALE;

	stid.seqid = stid_seqid;
	memcpy(stid.other, stid_other, NFS4_OTHER_SIZE);

	/* Combined mode uses the single local MDS issuer identity. */
	trust_stateid_revoke_fh(&stid, inode->i_sb->sb_id, inode->i_ino, 0);
	inode_active_put(inode);
	return 0;
}

/*
 * local_bulk_revoke_stateid -- revoke all stateids for a client.
 */
static int local_bulk_revoke_stateid(struct dstore *ds __attribute__((unused)),
				     uint64_t clientid)
{
	trust_stateid_bulk_revoke_scoped(0, (clientid4)clientid);
	return 0;
}

/* ------------------------------------------------------------------ */
/* InBand READ / WRITE                                                 */
/* ------------------------------------------------------------------ */

/*
 * The data file is an inode in the DS super_block, not the MDS inode
 * the client named, so InBand I/O must land here.
 *
 * The caller presents the layout's fenced uid; it must own the file,
 * as it would have to over NFSv3.  That keeps a fence effective on
 * this path too: I/O carrying the pre-fence id is refused.
 */
static bool local_owner_ok(struct inode *inode, uint32_t uid)
{
	bool ok;

	pthread_mutex_lock(&inode->i_attr_mutex);
	ok = reffs_id_to_uid(inode->i_uid) == uid;
	pthread_mutex_unlock(&inode->i_attr_mutex);
	return ok;
}

static ssize_t local_read(struct dstore *ds __attribute__((unused)),
			  const uint8_t *fh, uint32_t fh_len, void *buf,
			  size_t len, uint64_t offset, uint32_t uid,
			  uint32_t gid __attribute__((unused)))
{
	struct inode *inode = local_fh_to_inode(fh, fh_len);
	ssize_t ret = 0;

	if (!inode)
		return -ESTALE;
	if (!local_owner_ok(inode, uid)) {
		inode_active_put(inode);
		return -EACCES;
	}

	pthread_rwlock_rdlock(&inode->i_db_rwlock);
	if (inode->i_db && offset < (uint64_t)inode->i_size)
		ret = data_block_read(inode->i_db, buf, len, (off_t)offset);
	pthread_rwlock_unlock(&inode->i_db_rwlock);

	inode_active_put(inode);
	return ret;
}

static ssize_t local_write(struct dstore *ds __attribute__((unused)),
			   const uint8_t *fh, uint32_t fh_len, const void *buf,
			   size_t len, uint64_t offset, uint32_t uid,
			   uint32_t gid __attribute__((unused)))
{
	struct inode *inode = local_fh_to_inode(fh, fh_len);
	struct super_block *sb;
	ssize_t ret;

	if (!inode)
		return -ESTALE;
	if (!local_owner_ok(inode, uid)) {
		inode_active_put(inode);
		return -EACCES;
	}
	sb = inode->i_sb;

	pthread_rwlock_wrlock(&inode->i_db_rwlock);
	size_t old_size = (size_t)inode->i_size;

	if (!inode->i_db) {
		inode->i_db = data_block_alloc(inode, buf, len, (off_t)offset);
		ret = inode->i_db ? (ssize_t)len : -ENOSPC;
	} else {
		ret = data_block_write(inode->i_db, buf, len, (off_t)offset);
	}

	if (ret >= 0) {
		size_t new_size = data_block_get_size(inode->i_db);

		inode->i_size = (int64_t)new_size;
		inode->i_used = new_size / sb->sb_block_size +
				(new_size % sb->sb_block_size ? 1 : 0);

		size_t old_used = atomic_load_explicit(&sb->sb_bytes_used,
						       memory_order_relaxed);
		size_t new_used;

		do {
			if (new_size >= old_size)
				new_used = old_used + (new_size - old_size);
			else if (old_used > old_size - new_size)
				new_used = old_used - (old_size - new_size);
			else
				new_used = 0;
		} while (!atomic_compare_exchange_strong_explicit(
			&sb->sb_bytes_used, &old_used, new_used,
			memory_order_seq_cst, memory_order_relaxed));
	}
	pthread_rwlock_unlock(&inode->i_db_rwlock);

	if (ret >= 0) {
		pthread_mutex_lock(&inode->i_attr_mutex);
		inode_update_times_now(inode, REFFS_INODE_UPDATE_MTIME |
						      REFFS_INODE_UPDATE_CTIME);
		pthread_mutex_unlock(&inode->i_attr_mutex);
	}

	inode_active_put(inode);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Vtable                                                              */
/* ------------------------------------------------------------------ */

const struct dstore_ops dstore_ops_local = {
	.name = "local",
	.create = local_create,
	.remove = local_remove,
	.chmod = local_chmod,
	.truncate = local_truncate,
	.fence = local_fence,
	.set_chunked = local_set_chunked,
	.getattr = local_getattr,
	.read = local_read,
	.write = local_write,
	.probe_tight_coupling = local_probe_tight_coupling,
	.trust_stateid = local_trust_stateid,
	.revoke_stateid = local_revoke_stateid,
	.bulk_revoke_stateid = local_bulk_revoke_stateid,
};
