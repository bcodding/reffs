/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <arpa/inet.h>
#include <assert.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <rpc/xdr.h>

#include "nfsv42_xdr.h"
#include "nfsv42_names.h"
#include "reffs/darwin_rpc_compat.h" /* xdr_sizeof shim on __APPLE__ */
#include "reffs/coding_spec.h"
#include "reffs/data_block.h"
#include "reffs/dstore.h"
#include "dstore_fanout.h"
#include "reffs/dstore_ops.h"
#include "reffs/ffv2_prototype.h"
#include "reffs/fixed_inventory.h"
#include "reffs/fixed_layout.h"
#include "reffs/inode.h"
#include "reffs/layout_segment.h"
#include "reffs/log.h"
#include "reffs/mds_inband.h"
#include "reffs/rpc.h"
#include "reffs/runway.h"
#include "reffs/server.h"
#include "reffs/settings.h"
#include "reffs/stateid.h"
#include "reffs/task.h"
#include "reffs/time.h"
#include "nfs4/attr.h"
#include "nfs4/cb.h"
#include "nfs4/client.h"
#include "nfs4/compound.h"
#include "nfs4/session.h"
#include "nfs4/migration_record.h"
#include "nfs4/ops.h"
#include "nfs4/errors.h"
#include "ps_inode.h"
#include "ps_proxy_ops.h"
#include "ps_sb.h"
#include "ps_state.h"
#include "nfs4/stateid.h"

static struct dstore *fixed_dstore_for_inode(const struct inode *inode,
					     bool *configured)
{
	struct dstore *selected = NULL;
	struct super_block *sb = inode->i_sb;
	bool ambiguous = false;

	*configured = false;
	if (sb->sb_ndstores) {
		for (uint32_t i = 0; i < sb->sb_ndstores; i++) {
			struct dstore *ds = dstore_find(sb->sb_dstore_ids[i]);

			if (!ds)
				continue;
			if (!ds->ds_prototype_config.fixed_inventory) {
				dstore_put(ds);
				continue;
			}
			*configured = true;
			if (selected) {
				dstore_put(ds);
				dstore_put(selected);
				return NULL;
			}
			selected = ds;
		}
		return selected;
	}

	struct dstore *dstores[DSTORE_REVOKE_MAX];
	uint32_t count = dstore_collect_all(dstores, DSTORE_REVOKE_MAX);

	for (uint32_t i = 0; i < count; i++) {
		if (dstores[i]->ds_prototype_config.fixed_inventory &&
		    !selected) {
			*configured = true;
			selected = dstores[i];
			continue;
		}
		if (dstores[i]->ds_prototype_config.fixed_inventory) {
			*configured = true;
			ambiguous = true;
		}
		dstore_put(dstores[i]);
	}
	if (ambiguous) {
		dstore_put(selected);
		return NULL;
	}
	return selected;
}

static bool fixed_segment_equal(const struct layout_segment *segment,
				const struct layout_segment *expected)
{
	if (!segment || segment->ls_offset != expected->ls_offset ||
	    segment->ls_length != expected->ls_length ||
	    segment->ls_stripe_unit != expected->ls_stripe_unit ||
	    segment->ls_k != expected->ls_k ||
	    segment->ls_m != expected->ls_m ||
	    segment->ls_nfiles != expected->ls_nfiles ||
	    segment->ls_layout_type != expected->ls_layout_type ||
	    segment->ls_checksum_algorithm != expected->ls_checksum_algorithm)
		return false;
	for (uint32_t i = 0; i < expected->ls_nfiles; i++) {
		const struct layout_data_file *left = &segment->ls_files[i];
		const struct layout_data_file *right = &expected->ls_files[i];

		if (left->ldf_dstore_id != right->ldf_dstore_id ||
		    left->ldf_fh_len != right->ldf_fh_len ||
		    memcmp(left->ldf_fh, right->ldf_fh, left->ldf_fh_len))
			return false;
	}
	return true;
}

static bool
fixed_record_segment_equal(const struct ffv2_fixed_inventory_record *record,
			   const struct layout_segment *segment)
{
	return record->segment_offset == segment->ls_offset &&
	       record->segment_length == segment->ls_length &&
	       record->segment_stripe_unit == segment->ls_stripe_unit &&
	       record->segment_layout_type == segment->ls_layout_type &&
	       record->segment_checksum_algorithm ==
		       segment->ls_checksum_algorithm;
}

static int fixed_inventory_fence(struct dstore *ds, struct inode *inode)
{
	struct ffv2_fixed_inventory_record *record = ds->ds_fixed_inventory;
	int ret;

	if (record->state != FFV2_INVENTORY_CLAIMED &&
	    record->state != FFV2_INVENTORY_ASSIGNED)
		return -ESTALE;
	ret = ffv2_fixed_inventory_transition(record, FFV2_INVENTORY_FENCED,
					      inode->i_sb->sb_uuid,
					      inode->i_ino);
	if (ret)
		return ret;
	ret = ffv2_fixed_inventory_save(ds->ds_state_dir, record);
	return ret ? ret : -ESTALE;
}

/*
 * Caller holds i_attr_mutex and i_db_rwlock.  A WRITE in flight has
 * grown the data block before it grows i_size, so look at both.
 */
static bool layout_blocked_by_local_data(struct inode *inode)
{
	return !mds_inband_has_segment(inode) && inode->i_db &&
	       (inode->i_size > 0 || data_block_get_size(inode->i_db) > 0);
}

int ffv2_fixed_layout_assign(struct inode *inode, uint32_t layout_type,
			     uint32_t writer_id)
{
	struct ffv2_prototype_snapshot const *snapshot = NULL;
	struct ffv2_fixed_inventory_record *record;
	struct layout_data_file *files = NULL;
	struct dstore *snapshot_ds = NULL;
	struct dstore *ds;
	struct layout_segment expected = { 0 };
	bool fixed_configured;
	bool inode_changed = false;
	bool layout_locked = false;
	uint32_t checksum;
	int selected, ret = -ESTALE;

	if (!inode || !inode->i_sb)
		return -EINVAL;
	ds = fixed_dstore_for_inode(inode, &fixed_configured);
	if (!ds)
		return fixed_configured ? -ESTALE : 0;
	if (!ds->ds_fixed_inventory || layout_type != LAYOUT4_FLEX_FILES_V2) {
		ret = -ESTALE;
		goto out_ds;
	}
	files = calloc(ds->ds_prototype_config.object_count, sizeof(*files));
	if (!files) {
		ret = -ENOMEM;
		goto out_ds;
	}
	for (uint32_t i = 0; i < ds->ds_prototype_config.object_count; i++) {
		const struct reffs_prototype_object_config *object =
			&ds->ds_prototype_config.objects[i];

		files[i].ldf_dstore_id = ds->ds_id;
		files[i].ldf_fh_len = object->ordinary_handle_len;
		memcpy(files[i].ldf_fh, object->ordinary_handle,
		       object->ordinary_handle_len);
	}
	checksum = inode->i_sb->sb_checksum_algorithm;
	if (checksum == LAYOUT_CHECKSUM_ALG_NONE)
		checksum = LAYOUT_CHECKSUM_ALG_CRC32;
	expected = (struct layout_segment){
		.ls_offset = 0,
		.ls_length = 0,
		.ls_stripe_unit = ds->ds_prototype_config.chunk_size,
		.ls_k = ds->ds_prototype_config.data_count,
		.ls_m = ds->ds_prototype_config.parity_count,
		.ls_nfiles = ds->ds_prototype_config.object_count,
		.ls_layout_type = layout_type,
		.ls_checksum_algorithm = checksum,
		.ls_files = files,
	};
	selected = ffv2_prototype_snapshot_select(&expected, writer_id,
						  &snapshot_ds, &snapshot);
	if (selected != 1 || snapshot_ds != ds) {
		if (selected == 1) {
			ffv2_prototype_snapshot_release(snapshot_ds);
			dstore_put(snapshot_ds);
		}
		ret = selected < 0 ? selected : -ESTALE;
		goto out_files;
	}
	ffv2_prototype_snapshot_release(snapshot_ds);
	dstore_put(snapshot_ds);

	ffv2_fixed_inventory_lock();
	record = ds->ds_fixed_inventory;
	if (!record || record->state == FFV2_INVENTORY_RETIRED ||
	    record->state == FFV2_INVENTORY_FENCED) {
		ret = -ENOSPC;
		goto out_inventory;
	}
	if (record->state != FFV2_INVENTORY_FREE &&
	    (record->owner_ino != inode->i_ino ||
	     uuid_compare(record->owner_sb_uuid, inode->i_sb->sb_uuid))) {
		ret = -ENOSPC;
		goto out_inventory;
	}
	pthread_mutex_lock(&inode->i_layout_sync_mutex);
	layout_locked = true;
	if (!atomic_load_explicit(&inode->i_nlink, memory_order_acquire)) {
		ret = -ESTALE;
		goto out_inventory;
	}

	if (record->state == FFV2_INVENTORY_FREE) {
		pthread_mutex_lock(&inode->i_attr_mutex);
		bool empty = !inode->i_layout_segments ||
			     inode->i_layout_segments->lss_count == 0;
		bool local;

		/* A claim is never given back, so look before making it. */
		pthread_rwlock_rdlock(&inode->i_db_rwlock);
		local = layout_blocked_by_local_data(inode);
		pthread_rwlock_unlock(&inode->i_db_rwlock);
		pthread_mutex_unlock(&inode->i_attr_mutex);
		if (!empty) {
			ret = -ESTALE;
			goto out_inventory;
		}
		if (local) {
			ret = -ENOSPC;
			goto out_inventory;
		}
		ret = ffv2_fixed_inventory_transition(record,
						      FFV2_INVENTORY_CLAIMED,
						      inode->i_sb->sb_uuid,
						      inode->i_ino);
		if (ret)
			goto out_inventory;
		record->segment_offset = expected.ls_offset;
		record->segment_length = expected.ls_length;
		record->segment_stripe_unit = expected.ls_stripe_unit;
		record->segment_layout_type = expected.ls_layout_type;
		record->segment_checksum_algorithm =
			expected.ls_checksum_algorithm;
		ret = ffv2_fixed_inventory_save(ds->ds_state_dir, record);
		if (ret)
			goto out_inventory;
	}
	if (!fixed_record_segment_equal(record, &expected)) {
		ret = fixed_inventory_fence(ds, inode);
		goto out_inventory;
	}

	pthread_mutex_lock(&inode->i_attr_mutex);
	/* As in LAYOUTGET's own first-segment path; see there. */
	pthread_rwlock_rdlock(&inode->i_db_rwlock);
	if (layout_blocked_by_local_data(inode)) {
		ret = -ENOSPC;
		goto out_inode;
	}
	if (!inode->i_layout_segments) {
		inode->i_layout_segments = layout_segments_alloc();
		if (!inode->i_layout_segments) {
			ret = -ENOMEM;
			goto out_inode;
		}
		inode_changed = true;
	}
	if (!inode->i_layout_segments->lss_count) {
		ret = layout_segments_add(inode->i_layout_segments, &expected);
		if (ret)
			goto out_inode;
		files = NULL;
		inode_changed = true;
	} else if (inode->i_layout_segments->lss_count != 1 ||
		   !fixed_segment_equal(&inode->i_layout_segments->lss_segs[0],
					&expected)) {
		ret = -ESTALE;
		goto out_inode;
	}
	if (inode_changed)
		inode_sync_to_disk(inode);
	ret = 0;
out_inode:
	pthread_rwlock_unlock(&inode->i_db_rwlock);
	pthread_mutex_unlock(&inode->i_attr_mutex);
	if (ret) {
		if (ret == -ESTALE)
			ret = fixed_inventory_fence(ds, inode);
		goto out_inventory;
	}
	if (record->state == FFV2_INVENTORY_CLAIMED) {
		ret = ffv2_fixed_inventory_transition(record,
						      FFV2_INVENTORY_ASSIGNED,
						      inode->i_sb->sb_uuid,
						      inode->i_ino);
		if (!ret)
			ret = ffv2_fixed_inventory_save(ds->ds_state_dir,
							record);
	}
	if (!ret)
		inode->i_layout_barrier.active = true;
	if (!ret)
		ret = 1;
out_inventory:
	if (layout_locked)
		pthread_mutex_unlock(&inode->i_layout_sync_mutex);
	ffv2_fixed_inventory_unlock();
out_files:
	free(files);
out_ds:
	if (ds)
		(void)dstore_fixed_status_write(ds);
	dstore_put(ds);
	return ret;
}

bool nfs4_layout_remove_lock(struct inode *inode)
{
	if (!inode)
		return true;
	pthread_mutex_lock(&inode->i_layout_sync_mutex);
	if (inode->i_layout_barrier.active) {
		pthread_mutex_unlock(&inode->i_layout_sync_mutex);
		return false;
	}
	return true;
}

void nfs4_layout_remove_unlock(struct inode *inode)
{
	if (inode)
		pthread_mutex_unlock(&inode->i_layout_sync_mutex);
}

bool nfs4_layout_barrier_active(struct inode *inode)
{
	bool active;

	if (!inode)
		return false;
	pthread_mutex_lock(&inode->i_layout_sync_mutex);
	active = inode->i_layout_barrier.active;
	pthread_mutex_unlock(&inode->i_layout_sync_mutex);
	return active;
}

static void fixed_layout_retire(struct inode *inode)
{
	bool configured;
	struct dstore *ds = fixed_dstore_for_inode(inode, &configured);

	if (!ds)
		return;
	ffv2_fixed_inventory_lock();
	struct ffv2_fixed_inventory_record *record = ds->ds_fixed_inventory;

	if (record &&
	    (record->state == FFV2_INVENTORY_CLAIMED ||
	     record->state == FFV2_INVENTORY_ASSIGNED) &&
	    record->owner_ino == inode->i_ino &&
	    !uuid_compare(record->owner_sb_uuid, inode->i_sb->sb_uuid)) {
		if (!ffv2_fixed_inventory_transition(
			    record, FFV2_INVENTORY_FENCED, inode->i_sb->sb_uuid,
			    inode->i_ino))
			(void)ffv2_fixed_inventory_save(ds->ds_state_dir,
							record);
	}
	ffv2_fixed_inventory_unlock();
	ffv2_prototype_snapshot_clear(ds);
	(void)ffv2_prototype_disable();
	(void)dstore_fixed_status_write(ds);
	dstore_put(ds);
}

static bool
fixed_barrier_stateid_other_equal(const struct ffv2_layout_barrier *barrier,
				  const stateid4 *stateid)
{
	return stateid->seqid && !memcmp(barrier->stateid_other, stateid->other,
					 sizeof(barrier->stateid_other));
}

static bool
fixed_barrier_commit_stateid_equal(const struct ffv2_layout_barrier *barrier,
				   const stateid4 *stateid)
{
	return fixed_barrier_stateid_other_equal(barrier, stateid) &&
	       (stateid->seqid == barrier->stateid_seqid ||
		stateid->seqid == barrier->latest_grant_seqid ||
		(barrier->recall_sent &&
		 stateid->seqid == barrier->recall_seqid));
}

static bool
fixed_barrier_return_stateid_equal(const struct ffv2_layout_barrier *barrier,
				   const stateid4 *stateid)
{
	return fixed_barrier_stateid_other_equal(barrier, stateid) &&
	       stateid->seqid == (barrier->recall_sent ?
					  barrier->recall_seqid :
					  barrier->latest_grant_seqid);
}

static uint32_t fixed_layout_next_seqid(uint32_t seqid)
{
	seqid++;
	return seqid ? seqid : 1;
}

/* Called with i_layout_sync_mutex after the grant body was built. */
void nfs4_fixed_layout_grant_publish_locked(struct inode *inode, uint32_t seqid)
{
	struct ffv2_layout_barrier *barrier = &inode->i_layout_barrier;

	if ((int32_t)(seqid - barrier->latest_grant_seqid) > 0)
		barrier->latest_grant_seqid = seqid;
}

/* Called with i_layout_sync_mutex.  The lookup ref pins the stateid. */
bool nfs4_fixed_layout_recall_advance_locked(struct inode *inode,
					     stateid4 *stateid)
{
	struct ffv2_layout_barrier *barrier = &inode->i_layout_barrier;
	stateid4 saved = { .seqid = barrier->stateid_seqid };
	uint32_t seqid, id, type, cookie;

	if (!barrier->active || !barrier->uncertain)
		return false;
	if (barrier->recall_sent) {
		stateid->seqid = barrier->recall_seqid;
		memcpy(stateid->other, barrier->stateid_other,
		       sizeof(stateid->other));
		return true;
	}
	memcpy(saved.other, barrier->stateid_other, sizeof(saved.other));
	unpack_stateid4(&saved, &seqid, &id, &type, &cookie);
	if (type != Layout_Stateid)
		return false;
	struct stateid *stid = stateid_find(inode, id);

	if (!stid)
		return false;
	bool valid = stid->s_tag == Layout_Stateid &&
		     stid->s_cookie == cookie && stid->s_client &&
		     stid->s_client->c_id == barrier->clientid;

	if (valid) {
		uint32_t current =
			__atomic_load_n(&stid->s_seqid, __ATOMIC_RELAXED);

		barrier->recall_seqid = fixed_layout_next_seqid(current);
		__atomic_store_n(&stid->s_seqid, barrier->recall_seqid,
				 __ATOMIC_RELAXED);
		barrier->recall_sent = true;
		stateid->seqid = barrier->recall_seqid;
		memcpy(stateid->other, barrier->stateid_other,
		       sizeof(stateid->other));
	}
	stateid_put(stid);
	return valid;
}

static bool
fixed_record_owner_equal(const struct ffv2_fixed_inventory_record *record,
			 const struct inode *inode)
{
	return record && record->state == FFV2_INVENTORY_ASSIGNED &&
	       record->owner_ino == inode->i_ino &&
	       !uuid_compare(record->owner_sb_uuid, inode->i_sb->sb_uuid);
}

int nfs4_fixed_layout_barrier_begin(struct inode *inode, clientid4 clientid,
				    const stateid4 *stateid,
				    const sessionid4 sessionid)
{
	bool configured;
	struct dstore *ds = fixed_dstore_for_inode(inode, &configured);
	int ret = -ESTALE;

	if (!ds)
		return ret;
	ffv2_fixed_inventory_lock();
	pthread_mutex_lock(&inode->i_layout_sync_mutex);
	struct ffv2_fixed_inventory_record *record = ds->ds_fixed_inventory;
	struct ffv2_layout_barrier *barrier = &inode->i_layout_barrier;

	if (!fixed_record_owner_equal(record, inode) ||
	    record->metadata_state != FFV2_METADATA_CLEAN || barrier->uncertain)
		goto out;
	ret = ffv2_fixed_metadata_transition(record, FFV2_METADATA_DIRTY);
	if (ret)
		goto out;
	ret = ffv2_fixed_inventory_save(ds->ds_state_dir, record);
	if (ret)
		goto out;
	barrier->active = true;
	barrier->dirty_epoch = record->metadata_epoch;
	barrier->uncertain = true;
	barrier->commit_seen = false;
	barrier->return_seen = false;
	barrier->recall_in_flight = false;
	barrier->recall_acked = false;
	barrier->recall_sent = false;
	barrier->fenced = false;
	barrier->deadline_ns = 0;
	barrier->clientid = clientid;
	barrier->stateid_seqid = stateid->seqid;
	barrier->latest_grant_seqid = stateid->seqid;
	barrier->recall_seqid = 0;
	memcpy(barrier->stateid_other, stateid->other,
	       sizeof(barrier->stateid_other));
	memcpy(barrier->sessionid, sessionid, sizeof(barrier->sessionid));
out:
	pthread_mutex_unlock(&inode->i_layout_sync_mutex);
	ffv2_fixed_inventory_unlock();
	if (ret)
		fixed_layout_retire(inode);
	(void)dstore_fixed_status_write(ds);
	dstore_put(ds);
	return ret;
}

static bool fixed_recall_matches(const struct ffv2_layout_barrier *barrier,
				 const struct cb_pending *cp)
{
	return barrier->active && barrier->dirty_epoch == cp->cp_dirty_epoch &&
	       barrier->clientid == cp->cp_recall_clientid &&
	       barrier->recall_seqid == cp->cp_recall_stateid.seqid &&
	       !memcmp(barrier->stateid_other, cp->cp_recall_stateid.other,
		       sizeof(barrier->stateid_other));
}

/* The test binary may replace an unlocked callback-session lookup boundary. */
extern void nfs4_layout_lookup_test_hook(bool retry) __attribute__((weak));

uint32_t nfs4_layout_barrier_resume(struct rpc_trans *rt)
{
	struct compound *compound = rt->rt_compound;
	struct cb_pending *cp = rt->rt_async_data;
	struct inode *inode = cp->cp_barrier_inode;
	uint32_t (*resume_action)(struct compound *compound) =
		cp->cp_resume_action;
	int cb_status =
		atomic_load_explicit(&cp->cp_status, memory_order_acquire);
	bool retry_ready = cb_status == CB_PENDING_RETRY_READY;
	bool callback_delay = cb_status == 0 &&
			      cp->cp_res.status == NFS4ERR_DELAY;
	bool failed = cb_status != 0 || cp->cp_res.status != NFS4_OK;
	stateid4 stateid;
	sessionid4 sessionid;
	bool completed, expired;
	uint64_t delay_ns = 0;

	pthread_mutex_lock(&inode->i_layout_sync_mutex);
	struct ffv2_layout_barrier *barrier = &inode->i_layout_barrier;

	if (!fixed_recall_matches(barrier, cp)) {
		failed = false;
		pthread_mutex_unlock(&inode->i_layout_sync_mutex);
		goto done;
	}
	completed = barrier->commit_seen && barrier->return_seen;
	expired = barrier->deadline_ns &&
		  reffs_now_ns() >= barrier->deadline_ns;
	if ((retry_ready || callback_delay) && !completed && !barrier->fenced &&
	    !expired) {
		if (callback_delay) {
			uint32_t shift =
				cp->cp_retry_count < 3 ? cp->cp_retry_count : 3;

			delay_ns = 500000000ULL << shift;
			cp->cp_retry_count++;
		} else {
			stateid.seqid = barrier->recall_seqid;
			memcpy(stateid.other, barrier->stateid_other,
			       sizeof(stateid.other));
			memcpy(sessionid, barrier->sessionid,
			       sizeof(sessionid));
		}
		pthread_mutex_unlock(&inode->i_layout_sync_mutex);
		if (callback_delay) {
			xdr_free((xdrproc_t)xdr_CB_COMPOUND4res,
				 (caddr_t)&cp->cp_res);
			memset(&cp->cp_res, 0, sizeof(cp->cp_res));
			rt->rt_next_action = nfs4_layout_barrier_resume;
			rt->rt_async_data = cp;
			task_pause(rt->rt_task);
			cb_retry_register(cp, delay_ns);
			return NFS4_OP_FLAG_ASYNC;
		}
		struct nfs4_session *session;

		if (nfs4_layout_lookup_test_hook)
			nfs4_layout_lookup_test_hook(true);
		session =
			nfs4_session_find(compound->c_server_state, sessionid);

		if (session) {
			struct network_file_handle callback_handle = {
				.nfh_ino = inode->i_ino,
				.nfh_sb = inode->i_sb->sb_id,
			};
			nfs_fh4 callback_fh = {
				.nfs_fh4_len = sizeof(callback_handle),
				.nfs_fh4_val = (char *)&callback_handle,
			};

			atomic_store_explicit(&cp->cp_status,
					      CB_PENDING_INFLIGHT,
					      memory_order_release);
			rt->rt_next_action = nfs4_layout_barrier_resume;
			rt->rt_async_data = cp;
			task_pause(rt->rt_task);
			int ret = nfs4_cb_layoutrecall_send(
				session, LAYOUT4_FLEX_FILES_V2,
				LAYOUTIOMODE4_RW, true, &callback_fh, 0,
				NFS4_UINT64_MAX, &stateid, cp);

			nfs4_session_put(session);
			if (!ret)
				return NFS4_OP_FLAG_ASYNC;
			/* Submission failed: no callback owns the paused task. */
			if (!task_unpause(rt->rt_task))
				return NFS4_OP_FLAG_ASYNC;
			rt->rt_next_action = NULL;
			atomic_store_explicit(&cp->cp_status, -ret,
					      memory_order_release);
			cb_status = -ret;
			failed = true;
			pthread_mutex_lock(&inode->i_layout_sync_mutex);
			if (!fixed_recall_matches(barrier, cp)) {
				failed = false;
				pthread_mutex_unlock(
					&inode->i_layout_sync_mutex);
				goto done;
			}
			completed = barrier->commit_seen &&
				    barrier->return_seen;
		} else {
			failed = true;
			pthread_mutex_lock(&inode->i_layout_sync_mutex);
			if (!fixed_recall_matches(barrier, cp)) {
				failed = false;
				pthread_mutex_unlock(
					&inode->i_layout_sync_mutex);
				goto done;
			}
			completed = barrier->commit_seen &&
				    barrier->return_seen;
		}
	}
	if (!completed && (failed || expired || barrier->fenced)) {
		barrier->fenced = true;
		barrier->recall_in_flight = false;
		failed = true;
	} else if (!completed) {
		barrier->recall_acked = true;
		failed = false;
	} else {
		failed = false;
	}
	pthread_mutex_unlock(&inode->i_layout_sync_mutex);
	TRACE("fixed recall resume xid=0x%08x decode=%d compound=%u "
	      "completed=%d fenced=%d",
	      cp->cp_xid, cb_status, cp->cp_res.status, completed, failed);
done:
	rt->rt_async_data = NULL;
	cp->cp_barrier_inode = NULL;
	cb_pending_free(cp);
	if (failed)
		fixed_layout_retire(inode);
	uint32_t ret = resume_action(compound);

	inode_active_put(inode);
	return ret;
}

uint32_t nfs4_layout_metadata_barrier_inode(
	struct compound *compound, struct inode *inode, nfsstat4 *status,
	uint32_t (*resume_action)(struct compound *compound))
{
	struct ffv2_layout_barrier *barrier;
	stateid4 stateid;
	sessionid4 sessionid;
	uint64_t now = reffs_now_ns();
	uint64_t deadline_ns;

	if (!inode)
		return 0;
	pthread_mutex_lock(&inode->i_layout_sync_mutex);
	barrier = &inode->i_layout_barrier;
	if (!barrier->active || !barrier->uncertain) {
		pthread_mutex_unlock(&inode->i_layout_sync_mutex);
		return 0;
	}
	if (barrier->commit_seen && barrier->return_seen) {
		barrier->uncertain = false;
		barrier->recall_in_flight = false;
		pthread_mutex_unlock(&inode->i_layout_sync_mutex);
		return 0;
	}
	if (barrier->fenced ||
	    (barrier->deadline_ns && now >= barrier->deadline_ns)) {
		barrier->fenced = true;
		barrier->recall_in_flight = false;
		pthread_mutex_unlock(&inode->i_layout_sync_mutex);
		fixed_layout_retire(inode);
		*status = NFS4ERR_IO;
		return 0;
	}
	if (barrier->recall_in_flight) {
		pthread_mutex_unlock(&inode->i_layout_sync_mutex);
		*status = NFS4ERR_DELAY;
		return 0;
	}
	if (!nfs4_fixed_layout_recall_advance_locked(inode, &stateid)) {
		barrier->fenced = true;
		pthread_mutex_unlock(&inode->i_layout_sync_mutex);
		fixed_layout_retire(inode);
		*status = NFS4ERR_IO;
		return 0;
	}
	barrier->recall_in_flight = true;
	barrier->deadline_ns = now + 30ULL * 1000000000ULL;
	deadline_ns = barrier->deadline_ns;
	uint64_t dirty_epoch = barrier->dirty_epoch;
	clientid4 recall_clientid = barrier->clientid;
	memcpy(sessionid, barrier->sessionid, sizeof(sessionid));
	pthread_mutex_unlock(&inode->i_layout_sync_mutex);

	if (nfs4_layout_lookup_test_hook)
		nfs4_layout_lookup_test_hook(false);
	struct nfs4_session *session =
		nfs4_session_find(compound->c_server_state, sessionid);
	struct cb_pending *cp =
		session ? cb_pending_alloc(compound->c_rt->rt_task, compound,
					   OP_CB_LAYOUTRECALL) :
			  NULL;
	if (!session || !cp) {
		if (session)
			nfs4_session_put(session);
		pthread_mutex_lock(&inode->i_layout_sync_mutex);
		if (!barrier->active || barrier->dirty_epoch != dirty_epoch ||
		    barrier->clientid != recall_clientid ||
		    barrier->recall_seqid != stateid.seqid ||
		    memcmp(barrier->stateid_other, stateid.other,
			   sizeof(stateid.other))) {
			pthread_mutex_unlock(&inode->i_layout_sync_mutex);
			*status = NFS4ERR_DELAY;
			return 0;
		}
		barrier->fenced = true;
		barrier->recall_in_flight = false;
		pthread_mutex_unlock(&inode->i_layout_sync_mutex);
		fixed_layout_retire(inode);
		*status = NFS4ERR_IO;
		return 0;
	}
	cp->cp_resume_action = resume_action;
	cp->cp_barrier_inode = inode;
	cp->cp_hard_deadline_ns = deadline_ns;
	cp->cp_dirty_epoch = dirty_epoch;
	cp->cp_recall_clientid = recall_clientid;
	cp->cp_recall_stateid = stateid;
	inode_active_get(inode);
	struct network_file_handle callback_handle = {
		.nfh_ino = inode->i_ino,
		.nfh_sb = inode->i_sb->sb_id,
	};
	nfs_fh4 callback_fh = {
		.nfs_fh4_len = sizeof(callback_handle),
		.nfs_fh4_val = (char *)&callback_handle,
	};
	struct rpc_trans *rt = compound->c_rt;

	rt->rt_next_action = nfs4_layout_barrier_resume;
	rt->rt_async_data = cp;
	task_pause(rt->rt_task);
	int ret = nfs4_cb_layoutrecall_send(session, LAYOUT4_FLEX_FILES_V2,
					    LAYOUTIOMODE4_RW, true,
					    &callback_fh, 0, NFS4_UINT64_MAX,
					    &stateid, cp);
	nfs4_session_put(session);
	if (ret) {
		atomic_store_explicit(&cp->cp_status, -ret,
				      memory_order_release);
		task_resume(rt->rt_task);
	}
	return NFS4_OP_FLAG_ASYNC;
}

uint32_t nfs4_layout_metadata_barrier(
	struct compound *compound, nfsstat4 *status,
	uint32_t (*resume_action)(struct compound *compound))
{
	return nfs4_layout_metadata_barrier_inode(
		compound, compound ? compound->c_inode : NULL, status,
		resume_action);
}

/* ------------------------------------------------------------------ */
/* Device ID encoding                                                  */
/*                                                                     */
/* 16 bytes: first 12 zero, last 4 are the dstore_id in network       */
/* byte order.                                                         */
/* ------------------------------------------------------------------ */

static void deviceid_from_dstore(deviceid4 out, uint32_t dstore_id)
{
	uint32_t net_id = htonl(dstore_id);

	memset(out, 0, NFS4_DEVICEID4_SIZE);
	memcpy(out + 12, &net_id, sizeof(net_id));
}

static uint32_t deviceid_to_dstore(const deviceid4 devid)
{
	uint32_t net_id;

	memcpy(&net_id, devid + 12, sizeof(net_id));
	return ntohl(net_id);
}

/* ------------------------------------------------------------------ */
/* GETDEVICEINFO                                                       */
/*                                                                     */
/* Returns the NFSv3 data server address for a given device ID.        */
/* The device address body is XDR-encoded ff_device_addr4.             */
/* ------------------------------------------------------------------ */

uint32_t nfs4_op_getdeviceinfo(struct compound *compound)
{
	GETDEVICEINFO4args *args = NFS4_OP_ARG_SETUP(compound, opgetdeviceinfo);
	GETDEVICEINFO4res *res = NFS4_OP_RES_SETUP(compound, opgetdeviceinfo);
	nfsstat4 *status = &res->gdir_status;
	GETDEVICEINFO4resok *resok =
		NFS4_OP_RESOK_SETUP(res, GETDEVICEINFO4res_u, gdir_resok4);

	if (args->gdia_layout_type != LAYOUT4_NFSV4_1_FILES &&
	    args->gdia_layout_type != LAYOUT4_FLEX_FILES &&
	    args->gdia_layout_type != LAYOUT4_FLEX_FILES_V2) {
		*status = NFS4ERR_UNKNOWN_LAYOUTTYPE;
		return 0;
	}

	/*
	 * Proxy-SB fast path: forward GETDEVICEINFO to
	 * upstream MDS.  The compound has no PUTFH (deviceids are not
	 * filehandles), so c_curr_sb is not set when GETDEVICEINFO
	 * runs.  Detect proxy-ness via the connection's listener_id
	 * instead: if the listener has a proxy MDS session, this is a
	 * proxy listener and the GETDEVICEINFO must forward.
	 *
	 * Asymmetry note: LAYOUTGET / LAYOUTRETURN below key off the
	 * current FH's sb_proxy_binding; only GETDEVICEINFO uses
	 * c_listener_id, because no PUTFH is in this op's compound.
	 */
	if (compound->c_listener_id != 0) {
		struct mds_session *ms =
			ps_listener_session_borrow(compound->c_listener_id);

		if (!ms) {
			TRACE("GETDEVICEINFO listener_id=%u not registered as PS, treating as native",
			      compound->c_listener_id);
		} else {
			struct ps_proxy_getdeviceinfo_reply gdireply;

			memset(&gdireply, 0, sizeof(gdireply));
			int fret = ps_proxy_forward_getdeviceinfo(
				ms, (const uint8_t *)args->gdia_device_id,
				args->gdia_layout_type, args->gdia_maxcount,
				&compound->c_ap, &gdireply);
			ps_listener_session_release(compound->c_listener_id);
			if (fret < 0) {
				*status = errno_to_nfs4(fret, OP_GETDEVICEINFO);
				ps_proxy_getdeviceinfo_reply_free(&gdireply);
				return 0;
			}
			resok->gdir_device_addr.da_layout_type =
				gdireply.da_layout_type;
			resok->gdir_device_addr.da_addr_body.da_addr_body_len =
				gdireply.da_addr_body_len;
			resok->gdir_device_addr.da_addr_body.da_addr_body_val =
				(char *)gdireply.da_addr_body;
			gdireply.da_addr_body = NULL;
			gdireply.da_addr_body_len = 0;
			resok->gdir_notification.bitmap4_len = 0;
			resok->gdir_notification.bitmap4_val = NULL;
			*status = NFS4_OK;
			ps_proxy_getdeviceinfo_reply_free(&gdireply);
			return 0;
		}
	}

	uint32_t dstore_id = deviceid_to_dstore(args->gdia_device_id);
	struct dstore *ds = dstore_find(dstore_id);

	if (!ds) {
		*status = NFS4ERR_NOENT;
		return 0;
	}

	/*
	 * The universal address format for TCP/IPv4 is:
	 *   "h1.h2.h3.h4.p1.p2" where p1*256+p2 = NFS port (default 2049 = 8.1).
	 *
	 * If the dstore was configured with an explicit port (ds_port > 0),
	 * encode that port; otherwise use the standard 2049.  Cross-host
	 * benchmarks pack multiple DSes onto one host with distinct ports.
	 */
	char uaddr[64];
	uint16_t ds_port;

	if (ds->ds_port > 0) {
		ds_port = ds->ds_port;
	} else if (ds->ds_ops == &dstore_ops_local) {
		/*
		 * A local dstore IS this server, so the address handed
		 * to the client has to be the port this server is
		 * actually listening on.  Defaulting to 2049 here sends
		 * combined-mode clients to a port nothing is on whenever
		 * reffsd runs anywhere else, and the failure surfaces
		 * far away, as a connection refused inside the client's
		 * mirror resolution.
		 */
		ds_port = compound->c_server_state ?
				  (uint16_t)compound->c_server_state->ss_port :
				  2049;
	} else {
		ds_port = 2049;
	}

	snprintf(uaddr, sizeof(uaddr), "%s.%u.%u", ds->ds_ip,
		 (ds_port >> 8) & 0xff, ds_port & 0xff);

	netaddr4 na;
	char *netid = "tcp";

	na.na_r_netid = netid;
	na.na_r_addr = uaddr;

	/* File layouts: nfsv4_1_file_layout_ds_addr4 */
	nfsv4_1_file_layout_ds_addr4 flda;
	uint32_t stripe_idx = 0;
	multipath_list4 mpl;

	/* Flexible file v1: ff_device_addr4 */
	ff_device_addr4 ffda;
	ff_device_versions4 ver;

	/* Flexible file v2: ffv2_device_addr4, with the coupling bitmask */
	ffv2_device_addr4 ffv2da;
	ffv2_device_versions4 ver2;

	bool is_v2 = args->gdia_layout_type == LAYOUT4_FLEX_FILES_V2;

	if (args->gdia_layout_type == LAYOUT4_NFSV4_1_FILES) {
		/*
		 * File layout device address: stripe indices map 1:1
		 * to the multipath DS list (one DS per stripe index).
		 */
		memset(&flda, 0, sizeof(flda));

		mpl.multipath_list4_len = 1;
		mpl.multipath_list4_val = &na;

		flda.nflda_stripe_indices.nflda_stripe_indices_len = 1;
		flda.nflda_stripe_indices.nflda_stripe_indices_val =
			&stripe_idx;

		flda.nflda_multipath_ds_list.nflda_multipath_ds_list_len = 1;
		flda.nflda_multipath_ds_list.nflda_multipath_ds_list_val = &mpl;

	} else if (is_v2) {
		/*
		 * Flexible file v2 device address.  Same shape as v1 but
		 * the boolean ffdv_tightly_coupled is replaced by the
		 * ffv2dv_coupling bitmask, which is the only way to say
		 * which coupling model this storage device supports.
		 *
		 * draft-haynes-nfsv4-flexfiles-v2: the metadata server
		 * sets FFV2_COUPLING_TRUSTED_STATEID on a successful
		 * TRUST_STATEID capability probe and leaves it clear on
		 * NFS4ERR_NOTSUPP; with no tight-coupling bit set the
		 * client falls back to the synthetic-uid model, which is
		 * what FFV2_COUPLING_SYNTHETIC_UIDS (no bits) means.
		 *
		 * ds_tight_coupled is exactly that probe's result, so it
		 * maps onto the TRUSTED_STATEID bit and nothing else --
		 * reffs has no separate notion of TIGHTLY_COUPLED
		 * without trusted stateids.
		 */
		memset(&ffv2da, 0, sizeof(ffv2da));

		ffv2da.ffv2da_netaddrs.multipath_list4_len = 1;
		ffv2da.ffv2da_netaddrs.multipath_list4_val = &na;

		memset(&ver2, 0, sizeof(ver2));
		if (ds->ds_tight_coupled) {
			ver2.ffv2dv_version = 4;
			ver2.ffv2dv_minorversion = 2;
			ver2.ffv2dv_coupling = FFV2_COUPLING_TRUSTED_STATEID;
		} else {
			ver2.ffv2dv_version = 3;
			ver2.ffv2dv_minorversion = 0;
			ver2.ffv2dv_coupling = FFV2_COUPLING_SYNTHETIC_UIDS;
		}
		ver2.ffv2dv_rsize = 1048576;
		ver2.ffv2dv_wsize = 1048576;

		ffv2da.ffv2da_versions.ffv2da_versions_len = 1;
		ffv2da.ffv2da_versions.ffv2da_versions_val = &ver2;

	} else {
		/*
		 * Flex files device address: multipath netaddrs + version.
		 */
		memset(&ffda, 0, sizeof(ffda));

		ffda.ffda_netaddrs.multipath_list4_len = 1;
		ffda.ffda_netaddrs.multipath_list4_val = &na;

		memset(&ver, 0, sizeof(ver));
		/*
		 * When the dstore is tight-coupled
		 * (an opt-in for NFSv3 dstores known to be reffsd, or
		 * always-true for local dstores), advertise NFSv4.2 in the
		 * device-version reply.  The client's tight-coupling activator
		 * at lib/nfs4/client/mds_layout.c:389 requires
		 * `ffdv_version==4 && ffdv_minorversion==2` before it accepts
		 * `ffdv_tightly_coupled=true`.  Hardcoding v3/0 here meant the
		 * tight-coupling flag was never actionable on the client.
		 *
		 * For non-tight-coupled (generic NFSv3) dstores, keep the v3/0
		 * advertisement so legacy clients continue to use NFSv3 WRITE
		 * for v1 layouts.
		 */
		if (ds->ds_tight_coupled) {
			ver.ffdv_version = 4;
			ver.ffdv_minorversion = 2;
		} else {
			ver.ffdv_version = 3;
			ver.ffdv_minorversion = 0;
		}
		ver.ffdv_rsize = 1048576;
		ver.ffdv_wsize = 1048576;
		ver.ffdv_tightly_coupled = ds->ds_tight_coupled;

		ffda.ffda_versions.ffda_versions_len = 1;
		ffda.ffda_versions.ffda_versions_val = &ver;
	}

	/* XDR-encode into an opaque buffer. */
	u_long xdr_size;
	bool encode_ok;

	if (args->gdia_layout_type == LAYOUT4_NFSV4_1_FILES)
		xdr_size = xdr_sizeof(
			(xdrproc_t)xdr_nfsv4_1_file_layout_ds_addr4, &flda);
	else if (is_v2)
		xdr_size =
			xdr_sizeof((xdrproc_t)xdr_ffv2_device_addr4, &ffv2da);
	else
		xdr_size = xdr_sizeof((xdrproc_t)xdr_ff_device_addr4, &ffda);

	resok->gdir_device_addr.da_layout_type = args->gdia_layout_type;
	resok->gdir_device_addr.da_addr_body.da_addr_body_val =
		calloc(1, xdr_size);
	if (!resok->gdir_device_addr.da_addr_body.da_addr_body_val) {
		dstore_put(ds);
		*status = NFS4ERR_DELAY;
		return 0;
	}
	resok->gdir_device_addr.da_addr_body.da_addr_body_len = (u_int)xdr_size;

	XDR xdrs;

	xdrmem_create(&xdrs,
		      resok->gdir_device_addr.da_addr_body.da_addr_body_val,
		      xdr_size, XDR_ENCODE);
	if (args->gdia_layout_type == LAYOUT4_NFSV4_1_FILES)
		encode_ok = xdr_nfsv4_1_file_layout_ds_addr4(&xdrs, &flda);
	else if (is_v2)
		encode_ok = xdr_ffv2_device_addr4(&xdrs, &ffv2da);
	else
		encode_ok = xdr_ff_device_addr4(&xdrs, &ffda);
	if (!encode_ok) {
		xdr_destroy(&xdrs);
		free(resok->gdir_device_addr.da_addr_body.da_addr_body_val);
		resok->gdir_device_addr.da_addr_body.da_addr_body_val = NULL;
		dstore_put(ds);
		*status = NFS4ERR_SERVERFAULT;
		return 0;
	}
	xdr_destroy(&xdrs);

	/*
	 * RFC 8881 sec 18.40: grant the requested device-notification
	 * types we support, record the subscription, and echo the
	 * granted set in gdir_notification.  Last bitmap wins; an empty
	 * or unsupported bitmap turns notifications off.  Flexfiles
	 * only until the CB_NOTIFY_DEVICEID sender covers FILES
	 * layouts.  Advertising precedes the send path landing -- do
	 * not run invalidation tests against this commit alone.
	 */
	uint32_t requested = args->gdia_notify_types.bitmap4_len >= 1 ?
				     args->gdia_notify_types.bitmap4_val[0] :
				     0;
	uint32_t granted = 0;

	if (args->gdia_layout_type != LAYOUT4_NFSV4_1_FILES)
		granted = requested & ((1u << NOTIFY_DEVICEID4_CHANGE) |
				       (1u << NOTIFY_DEVICEID4_DELETE));

	if (granted) {
		uint32_t *word = calloc(1, sizeof(*word));

		if (!word)
			granted = 0; /* no echo -> no subscription */
		else {
			*word = granted;
			resok->gdir_notification.bitmap4_val = word;
			resok->gdir_notification.bitmap4_len = 1;
		}
	}

	/*
	 * GETDEVICEINFO runs post-SEQUENCE on a bound session, so
	 * compound->c_nfs4_client is always set by the SEQUENCE handler.
	 * assert rather than defensively silently skip -- silent skip
	 * means we echoed a grant to the client without recording the
	 * subscription, which breaks the contract we just claimed to
	 * honor.
	 */
	assert(compound->c_nfs4_client != NULL);
	if (nfs4_client_dev_notify_set(compound->c_nfs4_client,
				       args->gdia_layout_type, dstore_id,
				       granted) < 0) {
		/* echoing a grant we failed to record breaks the contract */
		free(resok->gdir_notification.bitmap4_val);
		resok->gdir_notification.bitmap4_val = NULL;
		resok->gdir_notification.bitmap4_len = 0;
		free(resok->gdir_device_addr.da_addr_body.da_addr_body_val);
		resok->gdir_device_addr.da_addr_body.da_addr_body_val = NULL;
		resok->gdir_device_addr.da_addr_body.da_addr_body_len = 0;
		dstore_put(ds);
		*status = NFS4ERR_DELAY;
		return 0;
	}

	TRACE("GETDEVICEINFO: dstore[%u] addr=%s type=%u notify=0x%x",
	      dstore_id, uaddr, args->gdia_layout_type, granted);
	dstore_put(ds);

	return 0;
}

/*
 * Fan a deviceID CHANGE/DELETE out to every client that subscribed
 * via GETDEVICEINFO (RFC 8881 sec 18.40).  Same walk-and-send shape
 * as migration_recall_layouts; a subscriber without a backchannel-
 * capable session is skipped.  DELETE drops the subscription after
 * notifying -- the deviceID no longer exists (sec 20.12).
 *
 * Lives here (not cb.c) so the deviceid <-> dstore bijection stays
 * private to this file.  Returns the number of callbacks queued.
 */
unsigned int nfs4_notify_deviceid_subscribers(struct server_state *ss,
					      layouttype4 layout_type,
					      notify_deviceid_type4 type,
					      uint32_t dstore_id,
					      bool immediate)
{
	struct nfs4_cb_devnotify item;
	struct cds_lfht_iter iter;
	struct cds_lfht_node *node;
	unsigned int queued = 0;

	if (!ss || !ss->ss_client_ht)
		return 0;

	memset(&item, 0, sizeof(item));
	item.cdn_layout_type = layout_type;
	item.cdn_type = type;
	item.cdn_immediate = immediate;
	deviceid_from_dstore(item.cdn_deviceid, dstore_id);

	rcu_read_lock();
	cds_lfht_first(ss->ss_client_ht, &iter);
	while ((node = cds_lfht_iter_get_node(&iter)) != NULL) {
		struct client *c =
			caa_container_of(node, struct client, c_node);
		struct nfs4_client *nc = client_to_nfs4(c);

		cds_lfht_next(ss->ss_client_ht, &iter);

		if (!(nfs4_client_dev_notify_mask(nc, layout_type, dstore_id) &
		      (1u << type)))
			continue;
		if (!client_get(c))
			continue; /* dying */

		struct nfs4_session *sess =
			nfs4_session_find_for_client(ss, nc);

		if (sess) {
			if (nfs4_cb_notify_deviceid_send(sess, &item, 1) == 0)
				queued++;
			nfs4_session_put(sess);
		}
		if (type == NOTIFY_DEVICEID4_DELETE)
			nfs4_client_dev_notify_set(nc, layout_type, dstore_id,
						   0);
		client_put(c);
	}
	rcu_read_unlock();

	TRACE("CB_NOTIFY_DEVICEID: dstore[%u] type=%u immediate=%d queued=%u",
	      dstore_id, type, immediate, queued);
	return queued;
}

/*
 * Fan one CHANGE/DELETE out for EVERY deviceID a client is
 * subscribed to, batched as multiple notify4 items in a single
 * CB_COMPOUND per client -- the multi-item decode case a
 * single-device trigger cannot produce.  Returns callbacks queued
 * (one per client reached).
 */
unsigned int nfs4_notify_deviceid_subscribers_all(struct server_state *ss,
						  layouttype4 layout_type,
						  notify_deviceid_type4 type,
						  bool immediate)
{
	struct cds_lfht_iter iter;
	struct cds_lfht_node *node;
	unsigned int queued = 0;

	if (!ss || !ss->ss_client_ht)
		return 0;

	/*
	 * Heap-allocate the per-client collect + build buffers ONCE for
	 * the walk rather than reserving REFFS_CONFIG_MAX_DSTORES-sized
	 * arrays per stack frame.  At the current 1024 cap that saves
	 * ~36 KiB of stack; more importantly, the next bump to the
	 * constant does not silently multiply stack pressure.  Bail
	 * quietly on OOM -- no notifications is safe (clients survive
	 * missed DELETEs per RFC 8881 sec 18.40.4).
	 */
	uint32_t *ids = calloc(REFFS_CONFIG_MAX_DSTORES, sizeof(*ids));
	struct nfs4_cb_devnotify *items =
		calloc(REFFS_CONFIG_MAX_DSTORES, sizeof(*items));

	if (!ids || !items) {
		free(ids);
		free(items);
		return 0;
	}

	rcu_read_lock();
	cds_lfht_first(ss->ss_client_ht, &iter);
	while ((node = cds_lfht_iter_get_node(&iter)) != NULL) {
		struct client *c =
			caa_container_of(node, struct client, c_node);
		struct nfs4_client *nc = client_to_nfs4(c);
		unsigned int n;

		cds_lfht_next(ss->ss_client_ht, &iter);

		n = nfs4_client_dev_notify_collect(nc, layout_type, 1u << type,
						   ids,
						   REFFS_CONFIG_MAX_DSTORES);
		if (!n)
			continue;
		if (!client_get(c))
			continue; /* dying */

		for (unsigned int i = 0; i < n; i++) {
			memset(&items[i], 0, sizeof(items[i]));
			items[i].cdn_layout_type = layout_type;
			items[i].cdn_type = type;
			items[i].cdn_immediate = immediate;
			deviceid_from_dstore(items[i].cdn_deviceid, ids[i]);
		}

		struct nfs4_session *sess =
			nfs4_session_find_for_client(ss, nc);

		if (sess) {
			/*
			 * Honor the client's negotiated back-channel
			 * maximum request size (RFC 8881 sec 18.36) --
			 * the Linux client's is ~1KB.  A CHANGE item
			 * costs ~40 bytes on the wire; leave 256 for
			 * the RPC and CB_SEQUENCE framing and chunk
			 * the item array across compounds.
			 */
			uint32_t maxreq =
				sess->ns_cb_maxreq ? sess->ns_cb_maxreq : 1024;
			unsigned int per_cb =
				maxreq > 296 ? (maxreq - 256) / 40 : 1;

			for (unsigned int off = 0; off < n; off += per_cb) {
				unsigned int cnt = n - off < per_cb ? n - off :
								      per_cb;

				if (nfs4_cb_notify_deviceid_send(
					    sess, items + off, cnt) == 0)
					queued++;
			}
			nfs4_session_put(sess);
		}
		if (type == NOTIFY_DEVICEID4_DELETE)
			for (unsigned int i = 0; i < n; i++)
				nfs4_client_dev_notify_set(nc, layout_type,
							   ids[i], 0);
		client_put(c);
	}
	rcu_read_unlock();

	free(ids);
	free(items);

	TRACE("CB_NOTIFY_DEVICEID: all-devices type=%u immediate=%d queued=%u",
	      type, immediate, queued);
	return queued;
}

/* ------------------------------------------------------------------ */
/* Layout queries                                                      */
/* ------------------------------------------------------------------ */

/*
 * Check if any client holds a write layout on this inode.
 */
bool inode_has_write_layout(struct inode *inode)
{
	struct cds_lfht_iter iter;
	struct cds_lfht_node *node;

	if (!inode || !inode->i_stateids)
		return false;

	rcu_read_lock();
	cds_lfht_first(inode->i_stateids, &iter);
	while ((node = cds_lfht_iter_get_node(&iter)) != NULL) {
		struct stateid *stid =
			caa_container_of(node, struct stateid, s_inode_node);
		if (stid->s_tag == Layout_Stateid) {
			struct layout_stateid *ls = stid_to_layout(stid);
			uint64_t state = __atomic_load_n(&ls->ls_state,
							 __ATOMIC_ACQUIRE);
			if (state & LAYOUT_STATEID_IOMODE_RW) {
				rcu_read_unlock();
				return true;
			}
		}
		cds_lfht_next(inode->i_stateids, &iter);
	}
	rcu_read_unlock();
	return false;
}

/* Flex files v1 on an export with a coding: the data files are shards. */
static bool layout_segment_is_coded_v1(const struct layout_segment *seg)
{
	return seg->ls_layout_type == LAYOUT4_FLEX_FILES && seg->ls_m > 0;
}

/*
 * The holders of write layouts on the inode were asked for them a
 * lease period ago and still have them.  Change the owner of every
 * data file, so that what they hold no longer opens the files (RFC
 * 8435 S2.2), and take the layouts for returned.  The stateids stay
 * until their clients let go of them or lose their leases.
 */
static int layout_fence_write_layouts(struct inode *inode,
				      struct server_state *ss,
				      struct stateid **stids, uint32_t nstids)
{
	unsigned int dropped = 0;
	int ret = 0;

	for (uint32_t f = 0;; f++) {
		struct layout_segments *lss;
		struct layout_data_file ldf;
		struct dstore *ds;
		int r = -ENOTCONN;

		/*
		 * A copy goes to the data server and the new ids come
		 * back in it: i_attr_mutex, which inband_build() reads
		 * them under, is not held across the calls.
		 */
		pthread_mutex_lock(&inode->i_attr_mutex);
		lss = inode->i_layout_segments;
		if (!layout_segments_present(lss) ||
		    f >= lss->lss_segs[0].ls_nfiles) {
			pthread_mutex_unlock(&inode->i_attr_mutex);
			break;
		}
		ldf = lss->lss_segs[0].ls_files[f];
		pthread_mutex_unlock(&inode->i_attr_mutex);

		ds = dstore_find(ldf.ldf_dstore_id);
		if (ds) {
			r = dstore_data_file_fence(ds, ldf.ldf_fh,
						   ldf.ldf_fh_len, &ldf,
						   ss->ss_fence_uid_min,
						   ss->ss_fence_uid_max, NULL);
			if (!r)
				dstore_data_file_chmod(ds, ldf.ldf_fh,
						       ldf.ldf_fh_len, NULL);
			dstore_put(ds);
		}
		if (r) {
			if (!ret)
				ret = r;
			continue;
		}

		pthread_mutex_lock(&inode->i_attr_mutex);
		lss = inode->i_layout_segments;
		if (layout_segments_present(lss) &&
		    f < lss->lss_segs[0].ls_nfiles) {
			lss->lss_segs[0].ls_files[f].ldf_uid = ldf.ldf_uid;
			lss->lss_segs[0].ls_files[f].ldf_gid = ldf.ldf_gid;
		}
		pthread_mutex_unlock(&inode->i_attr_mutex);
	}
	inode_sync_to_disk(inode);

	/* A holder that can still reach a data file keeps its layout. */
	if (ret) {
		LOG("ino=%" PRIu64 ": fencing unreturned write layouts "
		    "failed (%d); writes through the MDS return an I/O error",
		    inode->i_ino, ret);
		return ret;
	}

	for (uint32_t i = 0; i < nstids; i++) {
		if (__atomic_fetch_and(&stid_to_layout(stids[i])->ls_state,
				       ~LAYOUT_STATEID_IOMODE_RW,
				       __ATOMIC_ACQ_REL) &
		    LAYOUT_STATEID_IOMODE_RW)
			dropped++;
	}

	LOG("ino=%" PRIu64 ": %u write layout(s) not returned within a lease "
	    "period of a recall; data files fenced",
	    inode->i_ino, dropped);
	return 0;
}

/*
 * A write sent to the metadata server needs the file to itself (RFC
 * 8435 S8.3): ask every client that holds a write layout on it to
 * return it.  Not waited for; the writer was told to come back, and
 * says how long it has been coming back for.  Once that is a lease
 * period the holders are fenced instead.  See mds_inband.h for what
 * is returned.
 */
int nfs4_layout_recall_write_layouts(struct inode *inode, uint64_t waited_ns)
{
	struct server_state *ss;
	struct network_file_handle cb_nfh = { 0 };
	struct stateid **stids = NULL;
	uint32_t nstids = 0, holders = 0, sent = 0;
	int ret;

	if (!inode || !inode->i_stateids)
		return 0;
	ss = server_state_find();
	if (!ss)
		return 0;

	/* Refs taken here; nothing below runs inside an RCU read section. */
	if (stateid_inode_collect_layouts_excluding(inode, NULL, &stids,
						    &nstids)) {
		server_state_put(ss);
		return 0;
	}
	for (uint32_t i = 0; i < nstids; i++)
		if (__atomic_load_n(&stid_to_layout(stids[i])->ls_state,
				    __ATOMIC_ACQUIRE) &
		    LAYOUT_STATEID_IOMODE_RW)
			holders++;
	ret = (int)holders;
	if (!holders)
		goto out;

	if (waited_ns >= (uint64_t)server_lease_time(ss) * 1000000000ULL) {
		ret = layout_fence_write_layouts(inode, ss, stids, nstids);
		goto out;
	}

	cb_nfh.nfh_ino = inode->i_ino;
	cb_nfh.nfh_sb = inode->i_sb ? inode->i_sb->sb_id : 0;
	nfs_fh4 cb_fh4 = {
		.nfs_fh4_len = sizeof(cb_nfh),
		.nfs_fh4_val = (char *)&cb_nfh,
	};

	for (uint32_t i = 0; i < nstids; i++) {
		struct stateid *stid = stids[i];
		struct layout_stateid *ls = stid_to_layout(stid);
		struct nfs4_session *sess;
		stateid4 wire_stid;

		if (!stid->s_client ||
		    !(__atomic_load_n(&ls->ls_state, __ATOMIC_ACQUIRE) &
		      LAYOUT_STATEID_IOMODE_RW))
			continue;
		sess = nfs4_session_find_for_client(
			ss, client_to_nfs4(stid->s_client));
		if (!sess)
			continue;

		/*
		 * RFC 8881 S12.5.3: a recall carries a new seqid.  One
		 * for each layout the client was given, however often
		 * the recall is sent: a client behind by more than one
		 * puts it off.
		 */
		if (ls->ls_recall_seqid !=
		    __atomic_load_n(&stid->s_seqid, __ATOMIC_RELAXED)) {
			uint32_t seqid = __atomic_add_fetch(&stid->s_seqid, 1,
							    __ATOMIC_RELAXED);

			if (!seqid)
				seqid = __atomic_add_fetch(&stid->s_seqid, 1,
							   __ATOMIC_RELAXED);
			ls->ls_recall_seqid = seqid;
		}
		pack_stateid4(&wire_stid, stid);
		if (!nfs4_cb_layoutrecall_fnf(sess, LAYOUT4_FLEX_FILES,
					      LAYOUTIOMODE4_RW, 0, &cb_fh4, 0,
					      NFS4_UINT64_MAX, &wire_stid))
			sent++;
		nfs4_session_put(sess);
	}

	TRACE("ino=%" PRIu64
	      ": %u write layout(s) out, %u recalled for an InBand write",
	      inode->i_ino, holders, sent);
out:
	for (uint32_t i = 0; i < nstids; i++)
		stateid_put(stids[i]);
	free(stids);
	server_state_put(ss);
	return ret;
}

void nfs4_layout_inband_recall_register(bool on)
{
	mds_inband_set_recall_fn(on ? nfs4_layout_recall_write_layouts : NULL);
}

/* ------------------------------------------------------------------ */
/* Layout stateid helpers                                              */
/* ------------------------------------------------------------------ */

/*
 * Find an existing layout stateid for this client on this inode,
 * or allocate a new one.  Returns a ref-bumped pointer or NULL.
 */
static struct layout_stateid *
layout_stateid_find_or_create(struct inode *inode, struct compound *compound)
{
	struct cds_lfht_iter iter;
	struct cds_lfht_node *node;
	struct client *client =
		compound->c_nfs4_client ?
			nfs4_client_to_client(compound->c_nfs4_client) :
			NULL;

	if (!client || !inode->i_stateids)
		return NULL;

	/* Search for an existing layout stateid on this inode. */
	rcu_read_lock();
	cds_lfht_first(inode->i_stateids, &iter);
	while ((node = cds_lfht_iter_get_node(&iter)) != NULL) {
		struct stateid *stid =
			caa_container_of(node, struct stateid, s_inode_node);
		if (stid->s_tag == Layout_Stateid && stid->s_client == client) {
			struct stateid *got = stateid_get(stid);

			rcu_read_unlock();
			if (got)
				return stid_to_layout(got);
			/* Lost race -- retry. */
			rcu_read_lock();
			cds_lfht_first(inode->i_stateids, &iter);
			continue;
		}
		cds_lfht_next(inode->i_stateids, &iter);
	}
	rcu_read_unlock();

	/* None found -- allocate a new one. */
	struct layout_stateid *new_ls = layout_stateid_alloc(inode, client);

	if (new_ls) {
		/* Bump ref for the caller (hash table holds the other). */
		stateid_get(&new_ls->ls_stid);
		TRACE("LAYOUTGET: created layout stateid id=%u cookie=%u "
		      "on ino=%" PRIu64,
		      new_ls->ls_stid.s_id, new_ls->ls_stid.s_cookie,
		      inode->i_ino);
	}
	return new_ls;
}

/* ------------------------------------------------------------------ */
/* ------------------------------------------------------------------ */
/* Layout body builders -- one per layout type.                         */
/*                                                                     */
/* Each builder XDR-encodes the layout body and returns it in *body.   */
/* The caller owns the allocated buffer.  Returns NFS4_OK or an error. */
/* ------------------------------------------------------------------ */

/*
 * File layout (RFC 5661 S13): single device, stripe across DSes.
 * nfl_util encodes the stripe size and DENSE/SPARSE commit model.
 * nfl_fh_list has one FH per DS in the stripe -- the client uses
 * (offset / stripe_unit) % nfl_fh_list_len to pick the DS.
 */
static nfsstat4 layoutget_build_file(struct layout_segment *seg,
				     char **out_body, u_long *out_size)
{
	nfsv4_1_file_layout4 nfl;

	memset(&nfl, 0, sizeof(nfl));

	/* All data files share a single device (one DS). */
	deviceid_from_dstore(nfl.nfl_deviceid, seg->ls_files[0].ldf_dstore_id);

	/*
	 * nfl_util: stripe size in low 31 bits.  Bit 31 = DENSE mode.
	 * Use SPARSE (bit 31 clear) -- each DS FH maps to a separate
	 * file, offsets on the DS match the MDS file offsets within
	 * the stripe.
	 *
	 * Stripe size 0 means entire file on one DS (no striping).
	 */
	uint32_t stripe_size = seg->ls_stripe_unit;

	if (stripe_size == 0)
		stripe_size = 1048576; /* 1MB default stripe */
	nfl.nfl_util = stripe_size; /* SPARSE mode (bit 31 clear) */
	nfl.nfl_first_stripe_index = 0;
	nfl.nfl_pattern_offset = 0;

	/* One FH per data file in the stripe. */
	nfl.nfl_fh_list.nfl_fh_list_len = seg->ls_nfiles;
	nfl.nfl_fh_list.nfl_fh_list_val =
		calloc(seg->ls_nfiles, sizeof(nfs_fh4));
	if (!nfl.nfl_fh_list.nfl_fh_list_val)
		return NFS4ERR_DELAY;

	for (uint32_t i = 0; i < seg->ls_nfiles; i++) {
		struct layout_data_file *ldf = &seg->ls_files[i];
		nfs_fh4 *fh = &nfl.nfl_fh_list.nfl_fh_list_val[i];

		fh->nfs_fh4_len = ldf->ldf_fh_len;
		fh->nfs_fh4_val = calloc(1, ldf->ldf_fh_len);
		if (!fh->nfs_fh4_val) {
			for (uint32_t j = 0; j < i; j++)
				free(nfl.nfl_fh_list.nfl_fh_list_val[j]
					     .nfs_fh4_val);
			free(nfl.nfl_fh_list.nfl_fh_list_val);
			return NFS4ERR_DELAY;
		}
		memcpy(fh->nfs_fh4_val, ldf->ldf_fh, ldf->ldf_fh_len);
	}

	u_long xdr_size = xdr_sizeof((xdrproc_t)xdr_nfsv4_1_file_layout4, &nfl);
	char *body = calloc(1, xdr_size);

	if (!body) {
		for (uint32_t i = 0; i < seg->ls_nfiles; i++)
			free(nfl.nfl_fh_list.nfl_fh_list_val[i].nfs_fh4_val);
		free(nfl.nfl_fh_list.nfl_fh_list_val);
		return NFS4ERR_DELAY;
	}

	XDR xdrs;

	xdrmem_create(&xdrs, body, xdr_size, XDR_ENCODE);
	if (!xdr_nfsv4_1_file_layout4(&xdrs, &nfl)) {
		xdr_destroy(&xdrs);
		free(body);
		for (uint32_t i = 0; i < seg->ls_nfiles; i++)
			free(nfl.nfl_fh_list.nfl_fh_list_val[i].nfs_fh4_val);
		free(nfl.nfl_fh_list.nfl_fh_list_val);
		return NFS4ERR_SERVERFAULT;
	}
	xdr_destroy(&xdrs);

	*out_body = body;
	*out_size = xdr_size;

	for (uint32_t i = 0; i < seg->ls_nfiles; i++)
		free(nfl.nfl_fh_list.nfl_fh_list_val[i].nfs_fh4_val);
	free(nfl.nfl_fh_list.nfl_fh_list_val);
	return NFS4_OK;
}

static nfsstat4 layoutget_build_v1(struct layout_segment *seg,
				   uint32_t stripe_width, char **out_body,
				   u_long *out_size)
{
	ff_layout4 ffl;

	/*
	 * Lay the segment's data files out as an M x W grid: M mirrors
	 * (replicas), each striped across W = stripe_width data
	 * servers (RFC 8435 sect. 5.1: the stripe count is the number
	 * of elements in ffm_data_servers; sect. 6 sparse mapping).
	 * stripe_width == 1 reproduces the historical mirror-only
	 * layout.  Remainder files (ls_nfiles % W) are not referenced
	 * by the layout.
	 */
	uint32_t width, nmirrors, stripe_unit;

	memset(&ffl, 0, sizeof(ffl));
	/* Shared with InBand I/O so the two cannot disagree. */
	layout_v1_grid(seg->ls_nfiles, stripe_width, seg->ls_stripe_unit,
		       &nmirrors, &width, &stripe_unit);
	ffl.ffl_stripe_unit = stripe_unit;

	if (seg->ls_nfiles % width)
		TRACE("layoutget_build_v1: stripe_width %u drops %u of %u data files",
		      width, seg->ls_nfiles % width, seg->ls_nfiles);

	ffl.ffl_flags = FF_FLAGS_NO_LAYOUTCOMMIT | FF_FLAGS_NO_IO_THRU_MDS;
	ffl.ffl_stats_collect_hint = 0;

	ffl.ffl_mirrors.ffl_mirrors_len = nmirrors;
	ffl.ffl_mirrors.ffl_mirrors_val = calloc(nmirrors, sizeof(ff_mirror4));
	if (!ffl.ffl_mirrors.ffl_mirrors_val)
		return NFS4ERR_DELAY;

	nfsstat4 ret = NFS4_OK; /* used only for error path */

	for (uint32_t m = 0; m < nmirrors; m++) {
		ff_mirror4 *mirror = &ffl.ffl_mirrors.ffl_mirrors_val[m];

		mirror->ffm_data_servers.ffm_data_servers_len = width;
		mirror->ffm_data_servers.ffm_data_servers_val =
			calloc(width, sizeof(ff_data_server4));
		if (!mirror->ffm_data_servers.ffm_data_servers_val) {
			ret = NFS4ERR_DELAY;
			goto out_v1;
		}

		for (uint32_t w = 0; w < width; w++) {
			struct layout_data_file *ldf =
				&seg->ls_files[m * width + w];
			ff_data_server4 *ffds =
				&mirror->ffm_data_servers
					 .ffm_data_servers_val[w];

			deviceid_from_dstore(ffds->ffds_deviceid,
					     ldf->ldf_dstore_id);

			struct dstore *ds = dstore_find(ldf->ldf_dstore_id);

			ffds->ffds_efficiency =
				(ds && ds->ds_ops == &dstore_ops_local) ? 255 :
									  1;
			dstore_put(ds);

			ffds->ffds_fh_vers.ffds_fh_vers_len = 1;
			ffds->ffds_fh_vers.ffds_fh_vers_val =
				calloc(1, sizeof(nfs_fh4));
			if (!ffds->ffds_fh_vers.ffds_fh_vers_val) {
				ret = NFS4ERR_DELAY;
				goto out_v1;
			}

			nfs_fh4 *fh = &ffds->ffds_fh_vers.ffds_fh_vers_val[0];

			fh->nfs_fh4_len = ldf->ldf_fh_len;
			fh->nfs_fh4_val = calloc(1, ldf->ldf_fh_len);
			if (!fh->nfs_fh4_val) {
				ret = NFS4ERR_DELAY;
				goto out_v1;
			}
			memcpy(fh->nfs_fh4_val, ldf->ldf_fh, ldf->ldf_fh_len);

			char uid_str[16], gid_str[16];

			snprintf(uid_str, sizeof(uid_str), "%u", ldf->ldf_uid);
			snprintf(gid_str, sizeof(gid_str), "%u", ldf->ldf_gid);
			ffds->ffds_user.utf8string_len = strlen(uid_str);
			ffds->ffds_user.utf8string_val = strdup(uid_str);
			ffds->ffds_group.utf8string_len = strlen(gid_str);
			ffds->ffds_group.utf8string_val = strdup(gid_str);
		}
	}

	u_long xdr_size = xdr_sizeof((xdrproc_t)xdr_ff_layout4, &ffl);
	char *body = calloc(1, xdr_size);

	if (!body) {
		ret = NFS4ERR_DELAY;
		goto out_v1;
	}

	XDR xdrs;

	xdrmem_create(&xdrs, body, xdr_size, XDR_ENCODE);
	if (!xdr_ff_layout4(&xdrs, &ffl)) {
		xdr_destroy(&xdrs);
		free(body);
		ret = NFS4ERR_SERVERFAULT;
		goto out_v1;
	}
	xdr_destroy(&xdrs);

	*out_body = body;
	*out_size = xdr_size;

out_v1:
	for (uint32_t m = 0; m < nmirrors; m++) {
		ff_mirror4 *mirror = &ffl.ffl_mirrors.ffl_mirrors_val[m];
		ff_data_server4 *dsv =
			mirror->ffm_data_servers.ffm_data_servers_val;

		if (!dsv)
			continue;
		for (uint32_t w = 0; w < width; w++) {
			ff_data_server4 *ffds = &dsv[w];

			if (ffds->ffds_fh_vers.ffds_fh_vers_val) {
				free(ffds->ffds_fh_vers.ffds_fh_vers_val[0]
					     .nfs_fh4_val);
				free(ffds->ffds_fh_vers.ffds_fh_vers_val);
			}
			free(ffds->ffds_user.utf8string_val);
			free(ffds->ffds_group.utf8string_val);
		}
		free(dsv);
	}
	free(ffl.ffl_mirrors.ffl_mirrors_val);
	return ret;
}

/*
 * REFFS_ENCODING_* values are designed to match FFV2_ENCODING_* on
 * the wire so the sb->layout translation is the identity cast.
 * Pin the alignment here -- this is the one place that includes
 * both nfsv42_xdr.h and reffs/coding_spec.h, so a future XDR
 * change to FFV2_ENCODING_* gets caught at compile time.
 * Keep these assertions next to the translation so enum drift is
 * detected at compile time.
 */
_Static_assert(
	(int)REFFS_ENCODING_PASSTHROUGH == (int)FFV2_ENCODING_PASSTHROUGH,
	"REFFS_ENCODING_PASSTHROUGH must match FFV2_ENCODING_PASSTHROUGH");
_Static_assert(
	(int)REFFS_ENCODING_MOJETTE_SYSTEMATIC ==
		(int)FFV2_ENCODING_MOJETTE_SYSTEMATIC,
	"REFFS_ENCODING_MOJETTE_SYSTEMATIC must match FFV2_ENCODING_MOJETTE_SYSTEMATIC");
_Static_assert(
	(int)REFFS_ENCODING_MOJETTE_NON_SYSTEMATIC ==
		(int)FFV2_ENCODING_MOJETTE_NON_SYSTEMATIC,
	"REFFS_ENCODING_MOJETTE_NON_SYSTEMATIC must match FFV2_ENCODING_MOJETTE_NON_SYSTEMATIC");
_Static_assert(
	(int)REFFS_ENCODING_RS_VANDERMONDE == (int)FFV2_ENCODING_RS_VANDERMONDE,
	"REFFS_ENCODING_RS_VANDERMONDE must match FFV2_ENCODING_RS_VANDERMONDE");
_Static_assert((int)REFFS_ENCODING_REPLICATED == (int)FFV2_ENCODING_REPLICATED,
	       "REFFS_ENCODING_REPLICATED must match FFV2_ENCODING_REPLICATED");
_Static_assert((int)REFFS_ENCODING_XOR_PARITY == (int)FFV2_ENCODING_XOR_PARITY,
	       "REFFS_ENCODING_XOR_PARITY must match FFV2_ENCODING_XOR_PARITY");
_Static_assert(
	(int)REFFS_ENCODING_LINUX_MD_RAID == (int)FFV2_ENCODING_LINUX_MD_RAID,
	"REFFS_ENCODING_LINUX_MD_RAID must match FFV2_ENCODING_LINUX_MD_RAID");
#ifdef REFFS_ENABLE_PRIVATE_ENCODINGS
_Static_assert(
	(int)REFFS_ENCODING_HAMMERSPACE_SNAPRAID_CAUCHY ==
		(int)FFV2_ENCODING_HAMMERSPACE_SNAPRAID_CAUCHY,
	"REFFS_ENCODING_HAMMERSPACE_SNAPRAID_CAUCHY must match FFV2_ENCODING_HAMMERSPACE_SNAPRAID_CAUCHY");
_Static_assert(
	(int)REFFS_ENCODING_HAMMERSPACE_ISA_L_RS ==
		(int)FFV2_ENCODING_HAMMERSPACE_ISA_L_RS,
	"REFFS_ENCODING_HAMMERSPACE_ISA_L_RS must match FFV2_ENCODING_HAMMERSPACE_ISA_L_RS");
#endif

/*
 * Resolve the target layout width from the sb's default_coding,
 * the layout type, the available dstore count, and the server-
 * wide layout_width fallback.
 *
 *   - File layouts: one FH per DS (no mirroring), target = nds.
 *   - Flex files with explicit default_coding: target = k + m
 *     -- the configured encoding geometry dictates how many DSes
 *     the layout needs.
 *   - Flex files with unset default_coding: legacy behaviour --
 *     target = ss_layout_width (server-wide knob), falling back
 *     to REFFS_LAYOUT_WIDTH_DEFAULT if zero.
 *
 * Pure function -- no globals, no I/O.  Unit-tested in
 * lib/nfs4/tests/default_coding_dispatch_test.c.
 */
uint32_t default_coding_resolve_target(const struct reffs_coding_spec *coding,
				       layouttype4 layout_type, uint32_t nds,
				       uint32_t ss_layout_width)
{
	if (layout_type == LAYOUT4_NFSV4_1_FILES)
		return nds;
	if (coding && !reffs_coding_spec_is_unset(coding))
		return (uint32_t)coding->cs_k + (uint32_t)coding->cs_m;
	return ss_layout_width ? ss_layout_width : REFFS_LAYOUT_WIDTH_DEFAULT;
}

/*
 * Decide the layout segment's (k, m, ffm_coding_type) from the
 * sb's default_coding and the runway-popped nfiles.
 *
 *   - Explicit default_coding: ls_k/ls_m come from the spec (NOT
 *     from nfiles.  If nfiles is short
 *     of k+m, return -EAGAIN; the caller maps to
 *     NFS4ERR_LAYOUTUNAVAILABLE rather than silently emitting a
 *     degraded geometry.
 *   - Explicit REPLICATED: ls_k comes from the spec, ls_m is 0, and
 *     the runway must hold at least ls_k files.  Handled separately
 *     because a replicated layout has no parity shards, so the
 *     "m > 0" test above cannot see it.
 *   - Unset default_coding: legacy behaviour -- ls_k = nfiles,
 *     ls_m = 0, encoding = PASSTHROUGH (driven from the ls_m == 0
 *     branch of the original layoutget_build_v2 dispatch).  Note
 *     this cannot distinguish K replicas from one plain copy spread
 *     over K data servers; only a declared encoding can.
 *
 * Pure function -- no globals, no I/O.  Unit-tested in
 * lib/nfs4/tests/default_coding_dispatch_test.c.
 */
int default_coding_resolve_segment(const struct reffs_coding_spec *coding,
				   uint32_t nfiles, uint16_t *out_k,
				   uint16_t *out_m, uint32_t *out_encoding_type)
{
	if (!out_k || !out_m || !out_encoding_type)
		return -EINVAL;

	/*
	 * The "explicit coding wants more shards than runway has"
	 * trap fires only for m > 0 specs.  PASSTHROUGH (m == 0)
	 * means "ship the bytes plain across nfiles DSes" -- the
	 * runway count IS the ls_k, exactly like the unset path.
	 * The setter invariant ties (m == 0) to (encoding ==
	 * PASSTHROUGH), so this single branch covers both the
	 * "unset" and "explicit passthrough" cases without an
	 * extra is_unset() probe.
	 */
	if (coding && coding->cs_m > 0) {
		uint32_t target =
			(uint32_t)coding->cs_k + (uint32_t)coding->cs_m;

		if (nfiles < target)
			return -EAGAIN;
		*out_k = coding->cs_k;
		*out_m = coding->cs_m;
		*out_encoding_type = (uint32_t)coding->cs_encoding_type;
		return 0;
	}

	/*
	 * REPLICATED is the one declared encoding the test above cannot
	 * reach: it is K copies and no parity, so cs_m is 0.  Without
	 * this branch a declared "mirrored:K+0" fell through to the
	 * legacy path and came back out as PASSTHROUGH -- the export
	 * said replicated, the layout said plain, and the attribute 90
	 * value derived from it said not-chunked while the client wrote
	 * chunks.  Honour what the export declared.
	 *
	 * The runway check is against cs_k alone for the same reason:
	 * there are no parity shards to account for.
	 */
	if (coding && coding->cs_encoding_type == REFFS_ENCODING_REPLICATED) {
		if (nfiles < (uint32_t)coding->cs_k)
			return -EAGAIN;
		*out_k = coding->cs_k;
		*out_m = 0;
		*out_encoding_type = (uint32_t)REFFS_ENCODING_REPLICATED;
		return 0;
	}

	/* Legacy / explicit-PASSTHROUGH path: ls_k = nfiles, ls_m = 0,
	 * encoding = PASSTHROUGH. */
	if (nfiles > UINT16_MAX)
		nfiles = UINT16_MAX;
	*out_k = (uint16_t)nfiles;
	*out_m = 0;
	*out_encoding_type = (uint32_t)REFFS_ENCODING_PASSTHROUGH;
	return 0;
}

nfsstat4 layoutget_build_v2(struct layout_segment *seg,
			    uint32_t ffv2m_coding_type, uint32_t writer_id,
			    const stateid4 *layout_stateid, char **out_body,
			    u_long *out_size)
{
	ffv2_layout4 ffl;
	struct dstore *prototype_ds = NULL;
	const struct ffv2_prototype_snapshot *prototype = NULL;
	int prototype_selected;

	prototype_selected = ffv2_prototype_snapshot_select(
		seg, writer_id, &prototype_ds, &prototype);
	if (prototype_selected < 0)
		return NFS4ERR_LAYOUTUNAVAILABLE;

	memset(&ffl, 0, sizeof(ffl));
	ffl.ffv2l_flags = FFV2_FLAGS_NO_IO_THRU_MDS;
	ffl.ffv2l_stats_collect_hint = 0;

	ffl.ffv2l_mirrors.ffv2l_mirrors_len = 1;
	ffl.ffv2l_mirrors.ffv2l_mirrors_val = calloc(1, sizeof(ffv2_mirror4));
	if (!ffl.ffv2l_mirrors.ffv2l_mirrors_val) {
		if (prototype_selected > 0) {
			ffv2_prototype_snapshot_release(prototype_ds);
			dstore_put(prototype_ds);
		}
		return NFS4ERR_DELAY;
	}

	nfsstat4 ret = NFS4_OK;
	ffv2_mirror4 *mirror = &ffl.ffv2l_mirrors.ffv2l_mirrors_val[0];

	/*
	 * ffv2m_coding_type is supplied by the caller, computed by
	 * default_coding_resolve_segment() from the sb's
	 * sb_default_coding (the per-export default-coding policy).
	 * When the export has no default_coding set, the caller
	 * passes FFV2_ENCODING_PASSTHROUGH -- preserving the old
	 * "ls_m == 0 -> PASSTHROUGH" behaviour as the legacy path.
	 *
	 * The fattr4_layout_hint SETATTR attribute
	 * (RFC 8881 attribute 63) is the per-file mechanism that
	 * supersedes the per-export default.
	 */
	mirror->ffv2m_coding_type = ffv2m_coding_type;
	mirror->ffv2m_protection.ffv2dp_data = seg->ls_k;
	mirror->ffv2m_protection.ffv2dp_parity = seg->ls_m;

	/*
	 * The ffv2m_checksum_algorithm
	 * carries the per-mirror tag the client and DSes use to checksum
	 * chunks.  Reffs picks the algorithm at LAYOUTGET-creation time
	 * and stores it on the segment; subsequent
	 * LAYOUTGETs on the same file echo the same value.  A zero stored
	 * value is migrated to CRC32 in the load path (layout_segment.h),
	 * so a literal CHECKSUM_ALG_NONE here would only appear for the
	 * one-shot in-memory case where the SB had no policy when the
	 * segment was built -- defend by mapping that back to CRC32 too.
	 *
	 * The LAYOUT_CHECKSUM_ALG_* mirror constants in layout_segment.h
	 * exist so this MDS file (which can include the XDR header) can
	 * cross-check via _Static_assert that the lightweight constants
	 * match the wire values.  Drift would silently break interop.
	 */
	_Static_assert(LAYOUT_CHECKSUM_ALG_NONE == CHECKSUM_ALG_NONE,
		       "CHECKSUM_ALG_NONE drift");
	_Static_assert(LAYOUT_CHECKSUM_ALG_CRC32 == CHECKSUM_ALG_CRC32,
		       "CHECKSUM_ALG_CRC32 drift");
	_Static_assert(LAYOUT_CHECKSUM_ALG_CRC32C == CHECKSUM_ALG_CRC32C,
		       "CHECKSUM_ALG_CRC32C drift");
	_Static_assert(LAYOUT_CHECKSUM_ALG_FLETCHER4 == CHECKSUM_ALG_FLETCHER4,
		       "CHECKSUM_ALG_FLETCHER4 drift");
	_Static_assert(LAYOUT_CHECKSUM_ALG_SHA256 == CHECKSUM_ALG_SHA256,
		       "CHECKSUM_ALG_SHA256 drift");
	_Static_assert(LAYOUT_CHECKSUM_ALG_SHA512 == CHECKSUM_ALG_SHA512,
		       "CHECKSUM_ALG_SHA512 drift");
	_Static_assert(LAYOUT_CHECKSUM_ALG_BLAKE3 == CHECKSUM_ALG_BLAKE3,
		       "CHECKSUM_ALG_BLAKE3 drift");
	mirror->ffv2m_checksum_algorithm = seg->ls_checksum_algorithm ?
						   seg->ls_checksum_algorithm :
						   CHECKSUM_ALG_CRC32;

	mirror->ffv2m_striping = FFV2_STRIPING_DENSE;
	mirror->ffv2m_striping_unit_size = 4096;
	/*
	 * The writer identity this client presents on CHUNK operations.
	 * Must equal the tsa_client_id registered with each data server
	 * for this layout's stateid; both come from ffv2_writer_id() so
	 * they cannot drift apart.
	 */
	mirror->ffv2m_client_id = writer_id;

	mirror->ffv2m_stripes.ffv2m_stripes_len = 1;
	mirror->ffv2m_stripes.ffv2m_stripes_val =
		calloc(1, sizeof(ffv2_stripes4));
	if (!mirror->ffv2m_stripes.ffv2m_stripes_val) {
		ret = NFS4ERR_DELAY;
		goto out_v2;
	}

	ffv2_stripes4 *stripe = &mirror->ffv2m_stripes.ffv2m_stripes_val[0];

	stripe->ffv2s_data_servers.ffv2s_data_servers_len = seg->ls_nfiles;
	stripe->ffv2s_data_servers.ffv2s_data_servers_val =
		calloc(seg->ls_nfiles, sizeof(ffv2_data_server4));
	if (!stripe->ffv2s_data_servers.ffv2s_data_servers_val) {
		ret = NFS4ERR_DELAY;
		goto out_v2;
	}

	for (uint32_t i = 0; i < seg->ls_nfiles; i++) {
		struct layout_data_file *ldf = &seg->ls_files[i];
		ffv2_data_server4 *ffds =
			&stripe->ffv2s_data_servers.ffv2s_data_servers_val[i];

		deviceid_from_dstore(ffds->ffv2ds_deviceid, ldf->ldf_dstore_id);

		struct dstore *ds = dstore_find(ldf->ldf_dstore_id);
		bool ds_tight = ds && ds->ds_tight_coupled;

		ffds->ffv2ds_efficiency =
			(ds && ds->ds_ops == &dstore_ops_local) ? 255 : 1;
		dstore_put(ds);

		ffds->ffv2ds_file_info.ffv2ds_file_info_len = 1;
		ffds->ffv2ds_file_info.ffv2ds_file_info_val =
			calloc(1, sizeof(ffv2_file_info4));
		if (!ffds->ffv2ds_file_info.ffv2ds_file_info_val) {
			ret = NFS4ERR_DELAY;
			goto out_v2;
		}

		ffv2_file_info4 *fi =
			&ffds->ffv2ds_file_info.ffv2ds_file_info_val[0];
		/*
		 * Per-data-server stateid.
		 *
		 * A tight-coupled data server validates CHUNK operations
		 * against its trust table, which is keyed on the layout
		 * stateid this same LAYOUTGET registers via TRUST_STATEID.
		 * Handing the client anything else -- an all-zero stateid
		 * included -- guarantees the check cannot match: a special
		 * stateid is bypassed outright, so the writer-identity
		 * comparison never runs and tight coupling buys nothing.
		 * Give the client the value the data server is holding.
		 *
		 * Loose coupling keeps the zeroed stateid.  There is no
		 * trust entry to match against, the data server authorizes
		 * on synthetic uid/gid instead, and per
		 * draft-haynes-nfsv4-flexfiles-v2 that combination is
		 * confined to PASSTHROUGH.
		 */
		if (prototype_selected > 0)
			memcpy(&fi->ffv2fi_stateid,
			       prototype->members[i].stateid,
			       sizeof(fi->ffv2fi_stateid));
		else if (ds_tight && layout_stateid)
			fi->ffv2fi_stateid = *layout_stateid;
		else
			memset(&fi->ffv2fi_stateid, 0,
			       sizeof(fi->ffv2fi_stateid));
		fi->ffv2fi_fh_vers.nfs_fh4_len =
			prototype_selected > 0 ?
				prototype->members[i].mapped_handle_len :
				ldf->ldf_fh_len;
		fi->ffv2fi_fh_vers.nfs_fh4_val =
			calloc(1, fi->ffv2fi_fh_vers.nfs_fh4_len);
		if (!fi->ffv2fi_fh_vers.nfs_fh4_val) {
			ret = NFS4ERR_DELAY;
			goto out_v2;
		}
		if (prototype_selected > 0)
			memcpy(fi->ffv2fi_fh_vers.nfs_fh4_val,
			       prototype->members[i].mapped_handle,
			       prototype->members[i].mapped_handle_len);
		else
			memcpy(fi->ffv2fi_fh_vers.nfs_fh4_val, ldf->ldf_fh,
			       ldf->ldf_fh_len);

		char uid_str[16], gid_str[16];

		snprintf(uid_str, sizeof(uid_str), "%u", ldf->ldf_uid);
		snprintf(gid_str, sizeof(gid_str), "%u", ldf->ldf_gid);
		ffds->ffv2ds_user.utf8string_len = strlen(uid_str);
		ffds->ffv2ds_user.utf8string_val = strdup(uid_str);
		ffds->ffv2ds_group.utf8string_len = strlen(gid_str);
		ffds->ffv2ds_group.utf8string_val = strdup(gid_str);
		/*
		 * ACTIVE/PARITY is positional (the mirror's index in the
		 * layout determines whether it carries data shards or
		 * parity shards).  REPAIR / SPARE are mutable per-mirror
		 * state stored in ldf_flags and OR'd in here so the client
		 * sees the current repair status on every LAYOUTGET.
		 */
		ffds->ffv2ds_flags = ((i < seg->ls_k) ? FFV2_DS_FLAGS_ACTIVE :
							FFV2_DS_FLAGS_PARITY) |
				     ldf->ldf_flags;
	}

	u_long xdr_size = xdr_sizeof((xdrproc_t)xdr_ffv2_layout4, &ffl);
	char *body = calloc(1, xdr_size);

	if (!body) {
		ret = NFS4ERR_DELAY;
		goto out_v2;
	}

	XDR xdrs;

	xdrmem_create(&xdrs, body, xdr_size, XDR_ENCODE);
	if (!xdr_ffv2_layout4(&xdrs, &ffl)) {
		xdr_destroy(&xdrs);
		free(body);
		ret = NFS4ERR_SERVERFAULT;
		goto out_v2;
	}
	xdr_destroy(&xdrs);

	*out_body = body;
	*out_size = xdr_size;

out_v2:
	if (ffl.ffv2l_mirrors.ffv2l_mirrors_val) {
		ffv2_mirror4 *m0 = &ffl.ffv2l_mirrors.ffv2l_mirrors_val[0];

		if (m0->ffv2m_stripes.ffv2m_stripes_val) {
			ffv2_stripes4 *st =
				&m0->ffv2m_stripes.ffv2m_stripes_val[0];

			for (uint32_t i = 0;
			     i < st->ffv2s_data_servers.ffv2s_data_servers_len;
			     i++) {
				ffv2_data_server4 *f2 =
					&st->ffv2s_data_servers
						 .ffv2s_data_servers_val[i];

				if (f2->ffv2ds_file_info.ffv2ds_file_info_val) {
					free(f2->ffv2ds_file_info
						     .ffv2ds_file_info_val[0]
						     .ffv2fi_fh_vers
						     .nfs_fh4_val);
					free(f2->ffv2ds_file_info
						     .ffv2ds_file_info_val);
				}
				free(f2->ffv2ds_user.utf8string_val);
				free(f2->ffv2ds_group.utf8string_val);
			}
			free(st->ffv2s_data_servers.ffv2s_data_servers_val);
			free(m0->ffv2m_stripes.ffv2m_stripes_val);
		}
		free(ffl.ffv2l_mirrors.ffv2l_mirrors_val);
	}
	if (prototype_selected > 0) {
		ffv2_prototype_snapshot_release(prototype_ds);
		dstore_put(prototype_ds);
	}
	return ret;
}

/* ------------------------------------------------------------------ */
/* LAYOUTGET trust resume                                              */
/* ------------------------------------------------------------------ */

/*
 * nfs4_op_layoutget_trust_resume - resume after TRUST_STATEID fan-out.
 *
 * Best-effort: if the fan-out failed (DS unreachable or returned an
 * error), log and proceed -- the layout response has already been built
	 * and the client will use anonymous stateids as a fallback.
 */
uint32_t nfs4_op_layoutget_trust_resume(struct rpc_trans *rt)
{
	struct dstore_fanout *df = rt->rt_async_data;

	rt->rt_async_data = NULL;

	int result = dstore_fanout_result(df);

	if (result != 0)
		TRACE("LAYOUTGET: TRUST_STATEID fan-out failed (%d) -- "
		      "client falls back to anonymous stateid",
		      result);

	dstore_fanout_free(df);
	return 0;
}

/* ------------------------------------------------------------------ */
/* LAYOUTGET conflict-recall (trust-stateid)                          */
/* ------------------------------------------------------------------ */

/*
 * nfs4_op_layoutget_revoke_resume - resume after the conflict-recall
 * REVOKE_STATEID fan-out completes.  Re-invokes nfs4_op_layoutget;
 * the second pass sees an empty conflict set and proceeds to the
 * normal grant + TRUST_STATEID flow.
 *
 * Best-effort on fan-out failure: a DS that didn't ack the revoke
 * may still honor the prior client's stateid until lease expiry;
	 * the MIXED outcome can recur
 * for the duration of one lease.  Logged; no retry.
 */
uint32_t nfs4_op_layoutget_revoke_resume(struct rpc_trans *rt)
{
	struct compound *compound = rt->rt_compound;
	struct dstore_fanout *df = rt->rt_async_data;

	rt->rt_async_data = NULL;

	int result = dstore_fanout_result(df);

	if (result != 0)
		TRACE("LAYOUTGET: conflict-recall REVOKE_STATEID fan-out "
		      "failed (%d) -- prior-client trust entries may persist",
		      result);

	dstore_fanout_free(df);
	return nfs4_op_layoutget(compound);
}

/*
 * nfs4_layoutget_check_conflicts - the trust-stateid conflict-
 * detection step.
 *
 * Walks the inode's stateid table for Layout_Stateids belonging to
 * clients OTHER than the caller.  If any are found:
 *   - Fires CB_LAYOUTRECALL_FNF to each prior client (best-effort).
 *   - Builds a REVOKE_STATEID fan-out across N priors x M DSes,
 *     packed into a single fanout so we only task_pause once.
 *   - Pauses the compound; the resume callback re-invokes
 *     nfs4_op_layoutget.
 *
 * Returns:
 *   1  -- async pause issued; caller returns NFS4_OP_FLAG_ASYNC.
 *   0  -- no conflict, or conflict detected but the recall path could
 *         not be set up (no layout segments yet, no eligible DSes,
 *         allocation failure).  Caller proceeds inline.
 *
 * Pre-condition: i_attr_mutex must NOT be held.  The recall does not
 * mutate the inode's i_layout_segments; it acts on the trust tables
 * at the DSes.
 */
int nfs4_layoutget_check_conflicts(struct compound *compound)
{
	struct inode *inode = compound->c_inode;

	if (!inode || !compound->c_nfs4_client)
		return 0;

	struct client *self = nfs4_client_to_client(compound->c_nfs4_client);
	struct layout_segments *lss = inode->i_layout_segments;

	/*
	 * No layout segments yet means no DSes to revoke against; the
	 * very first LAYOUTGET on the inode never has a conflict.  This
	 * is the common case and is checked first to keep the no-op
	 * path cheap.
	 */
	if (!lss || lss->lss_count == 0)
		return 0;

	struct stateid **priors = NULL;
	uint32_t npriors = 0;
	int rc = stateid_inode_collect_layouts_excluding(inode, self, &priors,
							 &npriors);

	if (rc != 0 || npriors == 0)
		return 0;

	/*
	 * Fire CB_LAYOUTRECALL_FNF to each prior client.  The recall is
	 * best-effort and fire-and-forget -- the MDS does not wait for
	 * the client's DELEGRETURN/LAYOUTRETURN.  Correctness comes from
	 * the synchronous REVOKE_STATEID below, not from the client
	 * honoring this recall.  Reuses the migration-recall helper
	 * which already implements exactly this iteration.
	 */
	struct server_state *ss = compound->c_server_state;

	(void)migration_recall_layouts(inode, self, ss);

	/*
	 * Build the REVOKE_STATEID fan-out: N priors x M DSes packed
	 * into one fanout so we only task_pause once.
	 */
	struct layout_segment *seg = &lss->lss_segs[0];
	uint32_t M = seg->ls_nfiles;
	uint32_t total_slots = npriors * M;

	if (total_slots == 0)
		goto cleanup_priors;

	struct dstore_fanout *df = dstore_fanout_alloc(total_slots);

	if (!df)
		goto cleanup_priors;

	df->df_op = FANOUT_REVOKE_STATEID;

	uint32_t fi = 0;
	int setup_ok = 1;

	for (uint32_t p = 0; p < npriors && setup_ok; p++) {
		stateid4 wire_stid;

		pack_stateid4(&wire_stid, priors[p]);

		for (uint32_t f = 0; f < M; f++) {
			struct layout_data_file *ldf = &seg->ls_files[f];
			struct dstore *ds = dstore_find(ldf->ldf_dstore_id);

			if (!ds) {
				setup_ok = 0;
				break;
			}

			struct fanout_slot *slot = &df->df_slots[fi++];

			slot->fs_ds = ds; /* fanout_free will dstore_put */
			slot->fs_fh_len = ldf->ldf_fh_len;
			memcpy(slot->fs_fh, ldf->ldf_fh, ldf->ldf_fh_len);
			slot->fs_ldf = ldf;
			slot->fs_revoke_seqid = wire_stid.seqid;
			memcpy(slot->fs_revoke_other, wire_stid.other,
			       sizeof(slot->fs_revoke_other));
		}
	}

	if (fi != total_slots)
		setup_ok = 0;

	if (!setup_ok) {
		dstore_fanout_free(df);
		goto cleanup_priors;
	}

	/*
	 * Drop the find-refs the scan took; the priors themselves stay
	 * in the trust tables until the REVOKE_STATEID fan-out fires.
	 * Their own MDS-side stateids will be torn down naturally on
	 * client lease expiry or LAYOUTRETURN; the slice's job is the
	 * DS-side trust entry only.
	 */
	for (uint32_t p = 0; p < npriors; p++)
		stateid_put(priors[p]);
	free(priors);

	struct rpc_trans *rt = compound->c_rt;
	struct task *t = rt->rt_task;

	/*
	 * Mark the compound as having attempted the conflict-recall
	 * BEFORE pausing.  The resume callback re-invokes
	 * nfs4_op_layoutget; without this flag the second pass would
	 * see the same prior-client MDS-side stateids in
	 * inode->i_stateids (REVOKE only clears DS-side trust
	 * entries) and infinite-loop.
	 */
	compound->c_flags |= COMPOUND_LAYOUTGET_REVOKE_DONE;

	rt->rt_next_action = nfs4_op_layoutget_revoke_resume;
	rt->rt_async_data = df;
	task_pause(t);
	dstore_fanout_launch(df, t);
	return 1;

cleanup_priors:
	for (uint32_t p = 0; p < npriors; p++)
		stateid_put(priors[p]);
	free(priors);
	return 0;
}

/* ------------------------------------------------------------------ */
/* LAYOUTGET                                                           */
/*                                                                     */
/* Returns a Flex Files layout for the current filehandle.  Clients    */
/* may request LAYOUT4_FLEX_FILES (v1) or LAYOUT4_FLEX_FILES_V2 (v2). */
/* ------------------------------------------------------------------ */

uint32_t nfs4_op_layoutget(struct compound *compound)
{
	LAYOUTGET4args *args = NFS4_OP_ARG_SETUP(compound, oplayoutget);
	LAYOUTGET4res *res = NFS4_OP_RES_SETUP(compound, oplayoutget);
	nfsstat4 *status = &res->logr_status;
	LAYOUTGET4resok *resok =
		NFS4_OP_RESOK_SETUP(res, LAYOUTGET4res_u, logr_resok4);

	if (network_file_handle_empty(&compound->c_curr_nfh)) {
		*status = NFS4ERR_NOFILEHANDLE;
		return 0;
	}

	if (args->loga_layout_type != LAYOUT4_NFSV4_1_FILES &&
	    args->loga_layout_type != LAYOUT4_FLEX_FILES &&
	    args->loga_layout_type != LAYOUT4_FLEX_FILES_V2) {
		*status = NFS4ERR_UNKNOWN_LAYOUTTYPE;
		return 0;
	}

	layouttype4 layout_type = args->loga_layout_type;
	clientid4 layout_clientid = compound->c_nfs4_client ?
					    (clientid4)nfs4_client_to_client(
						    compound->c_nfs4_client)
						    ->c_id :
					    0;
	uint32_t layout_writer = layout_clientid ?
					 ffv2_writer_id(layout_clientid) :
					 CHUNK_GUARD_CLIENT_ID_NONE;

	if (!compound->c_inode) {
		*status = NFS4ERR_NOFILEHANDLE;
		return 0;
	}

	/*
	 * Proxy-SB fast path: forward LAYOUTGET to upstream
	 * MDS, return the layout body verbatim.  ec_demo then dials the
	 * upstream DSes directly using the deviceids in the layout.
	 *
	 * Foundation stub: ps_proxy_forward_layoutget returns -ENOSYS
	 * until the deep-copy implementation lands; surface as NOTSUPP
	 * so ec_demo gets a clean diagnostic.
	 */
	if (compound->c_inode->i_sb &&
	    compound->c_inode->i_sb->sb_proxy_binding) {
		uint8_t upstream_fh[PS_MAX_FH_SIZE];
		uint32_t upstream_fh_len = 0;
		int fret = ps_inode_get_upstream_fh(compound->c_inode,
						    upstream_fh,
						    sizeof(upstream_fh),
						    &upstream_fh_len);
		if (fret < 0) {
			*status = NFS4ERR_STALE;
			return 0;
		}
		const struct ps_sb_binding *binding =
			compound->c_inode->i_sb->sb_proxy_binding;
		struct mds_session *ms =
			ps_listener_session_borrow(binding->psb_listener_id);

		if (!ms) {
			*status = NFS4ERR_DELAY;
			return 0;
		}
		struct ps_proxy_layoutget_reply lgreply;

		memset(&lgreply, 0, sizeof(lgreply));
		fret = ps_proxy_forward_layoutget(
			ms, upstream_fh, upstream_fh_len,
			args->loga_signal_layout_avail, layout_type,
			args->loga_iomode, args->loga_offset, args->loga_length,
			args->loga_minlength, args->loga_stateid.seqid,
			(const uint8_t *)args->loga_stateid.other,
			args->loga_maxcount, &compound->c_ap, &lgreply);
		ps_listener_session_release(binding->psb_listener_id);
		if (fret < 0) {
			*status = errno_to_nfs4(fret, OP_LAYOUTGET);
			ps_proxy_layoutget_reply_free(&lgreply);
			return 0;
		}
		/*
		 * Wire the deep-copied reply into the response.  The
		 * per-segment opaque body buffers are handed off to the
		 * response struct; lgreply zeroes its pointers so the
		 * trailing reply_free is a no-op.  The XDR free walks
		 * loc_body_val to release them when the compound tears
		 * down.
		 */
		resok->logr_return_on_close = lgreply.return_on_close;
		resok->logr_stateid.seqid = lgreply.stateid_seqid;
		memcpy(resok->logr_stateid.other, lgreply.stateid_other,
		       NFS4_OTHER_SIZE);
		resok->logr_layout.logr_layout_len = lgreply.nlayouts;
		if (lgreply.nlayouts > 0) {
			resok->logr_layout.logr_layout_val = calloc(
				lgreply.nlayouts,
				sizeof(*resok->logr_layout.logr_layout_val));
			if (!resok->logr_layout.logr_layout_val) {
				*status = NFS4ERR_DELAY;
				ps_proxy_layoutget_reply_free(&lgreply);
				return 0;
			}
			for (uint32_t i = 0; i < lgreply.nlayouts; i++) {
				layout4 *dst =
					&resok->logr_layout.logr_layout_val[i];
				struct ps_proxy_layout_segment *src =
					&lgreply.layouts[i];

				dst->lo_offset = src->lo_offset;
				dst->lo_length = src->lo_length;
				dst->lo_iomode = src->lo_iomode;
				dst->lo_content.loc_type = src->lo_content_type;
				dst->lo_content.loc_body.loc_body_len =
					src->lo_content_body_len;
				dst->lo_content.loc_body.loc_body_val =
					(char *)src->lo_content_body;
				src->lo_content_body = NULL;
				src->lo_content_body_len = 0;
			}
		}
		*status = NFS4_OK;
		ps_proxy_layoutget_reply_free(&lgreply);
		return 0;
	}

	/*
	 * Per-export layout policy: only grant layouts for exports
	 * that have the requested layout type enabled.  The root
	 * export (/) and per-flavor exports (/krb5, /sys, etc.)
	 * default to sb_layout_types=0 (no layouts).  Only /ffv1
	 * and /ffv2 get layouts via explicit configuration.
	 */
	{
		struct super_block *sb = compound->c_inode->i_sb;
		uint32_t want = 0;

		if (layout_type == LAYOUT4_NFSV4_1_FILES)
			want = SB_LAYOUT_FILE;
		else if (layout_type == LAYOUT4_FLEX_FILES)
			want = SB_LAYOUT_FLEX_FILES;
		else if (layout_type == LAYOUT4_FLEX_FILES_V2)
			want = SB_LAYOUT_FLEX_FILES_V2;

		if (!(sb->sb_layout_types & want)) {
			*status = NFS4ERR_LAYOUTUNAVAILABLE;
			return 0;
		}
	}

	struct layout_segments *lss;

	/*
	 * A file written through the MDS before it had a layout keeps
	 * its data in the MDS's own data block.  A layout would send
	 * clients, and InBand I/O after them, to data files that do not
	 * have it.  Refuse; the client goes on through the MDS (RFC 8435
	 * S5.1.1).
	 *
	 * NOT_NOW_BROWN_COW: such a file never moves to the data
	 * servers.  That includes one that was only preallocated or
	 * extended by SETATTR and holds no data yet.
	 */
	bool local_only = false;

	pthread_mutex_lock(&compound->c_inode->i_attr_mutex);
	/* With a segment the answer is no; do not wait out InBand writers. */
	if (!mds_inband_has_segment(compound->c_inode)) {
		pthread_rwlock_rdlock(&compound->c_inode->i_db_rwlock);
		local_only = layout_blocked_by_local_data(compound->c_inode);
		pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);
	}
	pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);
	if (local_only) {
		TRACE("LAYOUTGET: ino=%" PRIu64
		      " has MDS-local data -- LAYOUTUNAVAILABLE",
		      compound->c_inode->i_ino);
		*status = NFS4ERR_LAYOUTUNAVAILABLE;
		return 0;
	}

	/*
	 * A write through the metadata server is waiting for this file's
	 * write layouts to come back; do not hand out another.  Only a
	 * coded file's writes ask for that.
	 */
	if (args->loga_iomode == LAYOUTIOMODE4_RW &&
	    mds_inband_recall_pending(compound->c_inode)) {
		*status = NFS4ERR_RECALLCONFLICT;
		return 0;
	}

	int fixed_assignment = ffv2_fixed_layout_assign(
		compound->c_inode, layout_type, layout_writer);

	if (fixed_assignment < 0) {
		*status = NFS4ERR_LAYOUTUNAVAILABLE;
		return 0;
	}
	if (fixed_assignment == 1) {
		pthread_mutex_lock(&compound->c_inode->i_layout_sync_mutex);
		compound->c_inode->i_layout_barrier.active = true;
		if (args->loga_iomode == LAYOUTIOMODE4_RW &&
		    compound->c_inode->i_layout_barrier.uncertain) {
			pthread_mutex_unlock(
				&compound->c_inode->i_layout_sync_mutex);
			*status = NFS4ERR_DELAY;
			return 0;
		}
		pthread_mutex_unlock(&compound->c_inode->i_layout_sync_mutex);
	}

	/*
	 * On-demand layout creation: if the inode has no layout
	 * segments, pop FHs from dstore runways and build one.
	 * Hold i_attr_mutex to prevent concurrent LAYOUTGETs from
	 * racing on the same inode.
	 */
	pthread_mutex_lock(&compound->c_inode->i_attr_mutex);
	lss = compound->c_inode->i_layout_segments;

	if (!lss || lss->lss_count == 0) {
		struct dstore *dstores[LAYOUT_SEG_MAX_FILES];
		uint32_t nds;
		struct super_block *isb = compound->c_inode->i_sb;

		/*
		 * Held until the segment is on the inode: a WRITE that
		 * found no layout takes this lock for write before it
		 * touches the local block, and looks again once it has
		 * it.
		 */
		pthread_rwlock_rdlock(&compound->c_inode->i_db_rwlock);
		if (layout_blocked_by_local_data(compound->c_inode)) {
			pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);
			pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);
			*status = NFS4ERR_LAYOUTUNAVAILABLE;
			return 0;
		}

		/*
		 * Per-export dstore binding: use the export's
		 * configured dstores if set, else fall back to the
		 * global pool for backward compatibility.
		 */
		if (isb->sb_ndstores > 0) {
			/*
			 * Rotate the collection window so successive new
			 * files spread across the whole bound pool: with
			 * more dstores than a segment consumes, a fixed
			 * window would put every file on the same first
			 * layout_width entries.
			 */
			uint32_t start = __atomic_load_n(&isb->sb_dstore_rotor,
							 __ATOMIC_RELAXED);

			nds = 0;
			for (uint32_t d = 0;
			     d < isb->sb_ndstores && nds < LAYOUT_SEG_MAX_FILES;
			     d++) {
				struct dstore *ds = dstore_find(
					isb->sb_dstore_ids[(start + d) %
							   isb->sb_ndstores]);
				if (ds)
					dstores[nds++] = ds;
			}
		} else {
			nds = dstore_collect_available(dstores,
						       LAYOUT_SEG_MAX_FILES);
		}
		if (nds == 0) {
			pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);
			pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);
			*status = NFS4ERR_LAYOUTUNAVAILABLE;
			return 0;
		}

		/*
		 * Target layout_width data files, round-robin across
		 * available dstores.  When fewer dstores than the
		 * target width are available, the same dstore gets
		 * multiple data files (each with its own runway FH).
		 */
		struct server_state *ss = compound->c_server_state;
		struct super_block *layout_sb = compound->c_inode->i_sb;
		uint32_t target;

		/*
		 * Per-export default_coding:
		 * if the export has a non-PASSTHROUGH default, target
		 * = k + m from the spec.  Otherwise the legacy server-
		 * wide ss_layout_width drives target.  File layouts
		 * always get one FH per DS.
		 */
		target = default_coding_resolve_target(
			&layout_sb->sb_default_coding, layout_type, nds,
			ss->ss_layout_width);
		uint32_t fence_min = ss->ss_fence_uid_min;
		uint32_t fence_max = ss->ss_fence_uid_max;

		struct layout_data_file *files =
			calloc(target, sizeof(struct layout_data_file));
		if (!files) {
			for (uint32_t i = 0; i < nds; i++)
				dstore_put(dstores[i]);
			pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);
			pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);
			*status = NFS4ERR_DELAY;
			return 0;
		}

		uint32_t nfiles = 0;

		for (uint32_t i = 0; i < target; i++) {
			struct dstore *ds = dstores[i % nds];

			struct runway *rw = atomic_load_explicit(
				&ds->ds_runway, memory_order_acquire);

			if (!rw || runway_pop(rw, files[nfiles].ldf_fh,
					      &files[nfiles].ldf_fh_len) < 0) {
				TRACE("LAYOUTGET: dstore[%u] runway empty",
				      ds->ds_id);
				continue;
			}
			files[nfiles].ldf_dstore_id = ds->ds_id;
			files[nfiles].ldf_uid = fence_min;
			files[nfiles].ldf_gid = fence_min;
			files[nfiles].ldf_mode = 0640;

			/*
			 * Fence / chmod / attribute 90 are deliberately
			 * NOT done here.  The encoding is not resolved
			 * until default_coding_resolve_segment() below,
			 * which needs the final nfiles, and attribute 90
			 * cannot be settled before the encoding is known.
			 * Doing all three in one pass after the geometry
			 * check also means a shortfall strands unmodified
			 * pool files rather than fenced ones.
			 */
			nfiles++;
		}

		for (uint32_t i = 0; i < nds; i++)
			dstore_put(dstores[i]);

		if (isb->sb_ndstores > 0)
			__atomic_fetch_add(&isb->sb_dstore_rotor, target,
					   __ATOMIC_RELAXED);

		if (nfiles == 0) {
			free(files);
			pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);
			pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);
			*status = NFS4ERR_LAYOUTUNAVAILABLE;
			return 0;
		}

		/*
		 * Build the layout segment.  The per-SB
		 * sb_checksum_algorithm is the configured policy for new
		 * layouts on this export; a zero value means "no policy
		 * set, use the implementation default" -- CRC32 today.
		 * All values in the initial registry are implemented; changing
		 * the default remains a separate deployment-policy decision.
		 */
		uint32_t seg_alg =
			compound->c_inode->i_sb->sb_checksum_algorithm;

		if (seg_alg == LAYOUT_CHECKSUM_ALG_NONE)
			seg_alg = LAYOUT_CHECKSUM_ALG_CRC32;

		/*
		 * Resolve ls_k / ls_m / ffm_coding_type from the sb's
		 * default_coding and the runway-popped nfiles: when
		 * default_coding is set, the
		 * encoding geometry comes from config, not from nfiles;
		 * if nfiles is short of k+m, we surface
		 * NFS4ERR_LAYOUTUNAVAILABLE rather than silently
		 * shipping a degraded layout.
		 */
		uint16_t seg_k = 0;
		uint16_t seg_m = 0;
		uint32_t seg_encoding = (uint32_t)REFFS_ENCODING_PASSTHROUGH;
		int code_rc = default_coding_resolve_segment(
			&layout_sb->sb_default_coding, nfiles, &seg_k, &seg_m,
			&seg_encoding);

		if (code_rc == -EAGAIN) {
			/*
		 * If geometry resolution fails, the popped FHs are
			 * dropped on the floor here -- no in-memory
			 * layout_segment owns them, the runway has no
			 * return-to-pool API, and the data server does
			 * not know to clean them up.  Permanent fix:
			 * add runway_return(ds, fh) or a data-server
			 * REMOVE on this path.  Tracked alongside the
			 * "runway pool that pre-allocates k+m FHs per
			 * default_coding" deferral in the design.
			 *
			 * Narrowed by the S1.1 loop split: fence, chmod
			 * and attribute 90 now all happen after this
			 * geometry check, so a shortfall strands
			 * untouched pool files rather than files whose
			 * synthetic uid/gid had already been rotated.
			 */
			free(files);
			pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);
			pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);
			TRACE("LAYOUTGET: runway short (nfiles=%u < target=%u) -- LAYOUTUNAVAILABLE",
			      nfiles, target);
			*status = NFS4ERR_LAYOUTUNAVAILABLE;
			return 0;
		}

		/*
		 * Settle step (S1.1).  The encoding is now known and the
		 * files are still empty -- nothing has been written to
		 * them, the client has not yet been handed the layout.
		 * That is the only window in which attribute 90 may be
		 * set: the draft fixes its value once the file holds
		 * data (sec-fattr4_chunked_data_file).
		 *
		 * Fence and chmod moved here from the pop loop so all
		 * three per-file SETATTRs happen after the geometry
		 * check.
		 *
		 * This is three round-trips per file
		 * where two would do.  fence already sends a
		 * SETATTR(uid, gid) and attribute 90 could ride in the
		 * same attrmask.  Kept separate here so that a
		 * credential-rotation operation does not also declare a
		 * file's content format; fold them if LAYOUTGET
		 * round-trips become a measured problem.
		 */
		{
			bool seg_chunked =
				(seg_encoding !=
				 (uint32_t)REFFS_ENCODING_PASSTHROUGH);

			for (uint32_t i = 0; i < nfiles; i++) {
				struct dstore *sds =
					dstore_find(files[i].ldf_dstore_id);

				if (!sds)
					continue;

				dstore_data_file_fence(sds, files[i].ldf_fh,
						       files[i].ldf_fh_len,
						       &files[i], fence_min,
						       fence_max, NULL);
				dstore_data_file_chmod(sds, files[i].ldf_fh,
						       files[i].ldf_fh_len,
						       NULL);
				/*
				 * Declare the file chunked, or say nothing.
				 *
				 * The attribute is only ever set TRUE here.
				 * A metadata server is required to set it
				 * when it allocates a chunked-encoding data
				 * file; it is never required to assert
				 * FALSE, and asserting FALSE is a claim this
				 * server is not in a position to make.  The
				 * encoding it would rest on is itself
				 * derived -- from the export's
				 * default_coding when there is one, from
				 * geometry when there is not -- and a
				 * mistake there becomes a data server that
				 * refuses every CHUNK operation on a file
				 * the client is correctly writing chunks to.
				 *
				 * Leaving it absent is the honest answer for
				 * a file this server did not deliberately
				 * make chunked.  The draft treats absent as
				 * "cannot classify" and falls back to the
				 * client-side MUST NOT and stateid
				 * validation, which degrades instead of
				 * breaking.
				 *
				 * Best effort either way: a data server that
				 * does not support attribute 90 falls back
				 * to the other identification methods in
				 * sec-data-file-identification, so a failure
				 * here is not fatal to LAYOUTGET.
				 */
				if (seg_chunked)
					dstore_data_file_set_chunked(
						sds, files[i].ldf_fh,
						files[i].ldf_fh_len, true,
						NULL);
				dstore_put(sds);
			}
		}

		struct layout_segment seg = {
			.ls_offset = 0,
			.ls_length = 0, /* entire file */
			.ls_stripe_unit =
				compound->c_inode->i_sb->sb_stripe_unit,
			.ls_k = seg_k,
			.ls_m = seg_m,
			.ls_nfiles = nfiles,
			.ls_layout_type = layout_type,
			.ls_checksum_algorithm = seg_alg,
			.ls_files = files,
		};

		if (!lss) {
			lss = layout_segments_alloc();
			if (!lss) {
				free(files);
				pthread_rwlock_unlock(
					&compound->c_inode->i_db_rwlock);
				pthread_mutex_unlock(
					&compound->c_inode->i_attr_mutex);
				*status = NFS4ERR_DELAY;
				return 0;
			}
			compound->c_inode->i_layout_segments = lss;
		}

		if (layout_segments_add(lss, &seg) < 0) {
			free(files);
			pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);
			pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);
			*status = NFS4ERR_DELAY;
			return 0;
		}

		inode_sync_to_disk(compound->c_inode);

		TRACE("LAYOUTGET: created layout for ino=%" PRIu64
		      " with %u mirrors",
		      compound->c_inode->i_ino, nfiles);

		static _Atomic bool first_layout = true;

		if (atomic_exchange(&first_layout, false)) {
			TRACE("NFSv4.2 Flex File v2 Layout Driver: "
			      "first layout issued");
		}
		pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);
	}
	pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);

	/*
	 * Trust-stateid: detect prior-client layout stateids on
	 * this inode and revoke them at the DSes synchronously before
	 * granting the new client's layout.  If a recall + revoke is
	 * pending, the resume callback re-invokes nfs4_op_layoutget;
	 * the COMPOUND_LAYOUTGET_REVOKE_DONE flag set by the conflict
	 * helper before pause makes the second pass skip this step.
	 *
	 * Skipping is the correct behaviour: REVOKE_STATEID clears
	 * DS-side trust entries but leaves the MDS-side stateid in
	 * inode->i_stateids until lease expiry / LAYOUTRETURN, so the
	 * scan would otherwise find the same priors and loop.
	 *
	 * Skip the exclusivity check for LAYOUT4_FLEX_FILES_V2.  The
	 * chunk-store arbitrates concurrent writes at the per-block
	 * granularity (PENDING / FINALIZED / COMMITTED state machine
	 * plus per-block CRC32), so multiple clients holding layouts
	 * on the same file is by design.  Track 1b chunk-collision
	 * triage caught the exclusivity check thrashing partial-stripe
	 * RMW workloads: each writer's per-stripe LAYOUTGET evicted
	 * the others' DS trust entries via FANOUT_REVOKE_STATEID,
	 * their in-flight CHUNK ops hit BAD_STATEID, and the retry
	 * path tore down the DS session.  See
	 * chunk-collision-validation.md "real bug is MDS
	 * exclusive-layout revoke".
	 *
	 * LAYOUT4_FLEX_FILES (v1) keeps the check for now -- the v1
	 * client side does not exercise the chunk-store arbitration,
	 * so coexisting v1 layouts would race.  LAYOUT4_NFSV4_1_FILES
	 * also keeps the check (RFC 5661 sec-12.5.4 -- file layouts
	 * grant unsupervised byte-range I/O).
	 */
	if (layout_type != LAYOUT4_FLEX_FILES_V2 &&
	    !(compound->c_flags & COMPOUND_LAYOUTGET_REVOKE_DONE) &&
	    nfs4_layoutget_check_conflicts(compound))
		return NFS4_OP_FLAG_ASYNC;

	/* Find or create a layout stateid for this client + inode. */
	struct layout_stateid *ls =
		layout_stateid_find_or_create(compound->c_inode, compound);
	if (!ls) {
		*status = NFS4ERR_DELAY;
		return 0;
	}

	/* Remember the requested mode; publish it only after grant succeeds. */
	uint64_t mode_bit = (args->loga_iomode == LAYOUTIOMODE4_RW) ?
				    LAYOUT_STATEID_IOMODE_RW :
				    LAYOUT_STATEID_IOMODE_READ;

	/*
	 * For now, return the first segment as a single layout.
	 * Future: match args->loga_offset/length to find the right
	 * segment(s) and support continuations.
	 */
	struct layout_segment *seg = &lss->lss_segs[0];

	/*
	 * During-migration view.  If a migration record
	 * is hashed for this inode, apply its per-instance deltas to
	 * the base segment to compute the LAYOUTGET-visible view.
	 * `i_layout_segments` itself is never mutated; the view is a
	 * transient that lives only for the duration of this op (freed
	 * by migration_release_view at the end of the build path).
	 *
	 * The view-build uses omit-and-replace: DRAINING slots are omitted,
	 * INCOMING slots inserted.
	 * Keep-and-shadow (INTERPOSED) requires PS-as-DS plumbing not
	 * present in this slice.
	 */
	struct migration_record *mig =
		migration_record_find_by_inode(compound->c_inode->i_ino);
	struct layout_segment view = { 0 };
	struct layout_segment *build_seg = seg;

	if (mig) {
		int vret =
			migration_apply_deltas_to_segment(seg, 0, mig, &view);

		migration_record_put(mig);
		if (vret < 0) {
			*status = NFS4ERR_DELAY;
			goto out_stateid;
		}
		build_seg = &view;
	}

	/*
	 * Bump the layout stateid's seqid and pack it before the body is
	 * built, not after: a v2 body embeds this stateid for every
	 * tight-coupled data server, and the TRUST_STATEID fan-out below
	 * registers the same value.  All three have to agree, so there
	 * is only one place it can be computed.
	 *
	 * A build failure after this point consumes a seqid without publishing
	 * a grant.  For a fixed layout this may make a later recall appear to
	 * skip a sequence at the client.  The bounded retry then fences at its
	 * deadline if the client continues to answer DELAY.
	 */
	if (fixed_assignment == 1) {
		pthread_mutex_lock(&compound->c_inode->i_layout_sync_mutex);
		struct ffv2_layout_barrier *barrier =
			&compound->c_inode->i_layout_barrier;

		if (barrier->recall_in_flight) {
			*status = barrier->recall_acked ?
					  NFS4ERR_RETURNCONFLICT :
					  NFS4ERR_RECALLCONFLICT;
			pthread_mutex_unlock(
				&compound->c_inode->i_layout_sync_mutex);
			migration_release_view(&view);
			goto out_stateid;
		}
	}
	if (fixed_assignment == 1) {
		uint32_t next_seqid = fixed_layout_next_seqid(__atomic_load_n(
			&ls->ls_stid.s_seqid, __ATOMIC_RELAXED));

		__atomic_store_n(&ls->ls_stid.s_seqid, next_seqid,
				 __ATOMIC_RELAXED);
	} else {
		__atomic_add_fetch(&ls->ls_stid.s_seqid, 1, __ATOMIC_RELAXED);
	}

	stateid4 layout_stid;

	pack_stateid4(&layout_stid, &ls->ls_stid);
	if (fixed_assignment == 1)
		pthread_mutex_unlock(&compound->c_inode->i_layout_sync_mutex);

	/*
	 * Build the layout body.  Dispatch based on what the client
	 * requested: ff_layout4 (v1) or ffv2_layout4 (v2).
	 */
	char *body = NULL;
	u_long xdr_size = 0;

	if (build_seg->ls_layout_type == LAYOUT4_NFSV4_1_FILES) {
		*status = layoutget_build_file(build_seg, &body, &xdr_size);
	} else if (build_seg->ls_layout_type == LAYOUT4_FLEX_FILES_V2) {
		/*
		 * Drive ffm_coding_type from the sb's
		 * sb_default_coding when set, else fall back to the
		 * legacy ls_m==0 -> PASSTHROUGH heuristic.
		 * No persistence touch on layout_segment.
		 */
		uint32_t coding_type;
		struct super_block *build_sb = compound->c_inode->i_sb;

		if (build_sb &&
		    !reffs_coding_spec_is_unset(&build_sb->sb_default_coding)) {
			coding_type = (uint32_t)build_sb->sb_default_coding
					      .cs_encoding_type;
		} else if (build_seg->ls_m == 0) {
			coding_type = (uint32_t)FFV2_ENCODING_PASSTHROUGH;
		} else {
			coding_type = (uint32_t)FFV2_ENCODING_RS_VANDERMONDE;
		}
		*status = layoutget_build_v2(build_seg, coding_type,
					     layout_writer, &layout_stid, &body,
					     &xdr_size);
	} else {
		*status = layoutget_build_v1(
			build_seg, compound->c_server_state->ss_stripe_width,
			&body, &xdr_size);
	}

	if (*status != NFS4_OK) {
		migration_release_view(&view);
		goto out_stateid;
	}

	/*
	 * RFC 8881 S18.43.3: loga_maxcount is the maximum layout size
	 * the client can accept; a layout that exceeds it MUST draw
	 * NFS4ERR_TOOSMALL.  Count the encoded logr_layout<> array:
	 * the array count word, the fixed layout4 fields (RFC 8881
	 * S3.3.17: lo_offset + lo_length + lo_iomode + loc_type =
	 * 8+8+4+4 = 24 bytes) plus the loc_body opaque<> count word
	 * (S3.3.16: 4 bytes), plus the XDR-padded body.  N=1: reffs
	 * emits a single-element logr_layout<>, so the outer array
	 * accounting is a single fixed+body block; when multi-segment
	 * replies are added, iterate + sum LOGR_LAYOUT_FIXED + padded
	 * body across segments.
	 */
	enum {
		LOGR_LAYOUT_ARR_HDR = 4, /* logr_layout<> count word */
		LOGR_LAYOUT_FIXED = 28, /* lo_offset+length+iomode
					   * +loc_type+loc_body count */
	};
	u_long lo_enc_size = LOGR_LAYOUT_ARR_HDR + LOGR_LAYOUT_FIXED +
			     ((xdr_size + 3) & ~3UL);

	if (lo_enc_size > args->loga_maxcount) {
		TRACE("LAYOUTGET: ino=%" PRIu64 " encoded layout %lu exceeds "
		      "loga_maxcount %u -- TOOSMALL",
		      compound->c_inode->i_ino, lo_enc_size,
		      args->loga_maxcount);
		free(body);
		migration_release_view(&view);
		*status = NFS4ERR_TOOSMALL;
		goto out_stateid;
	}
	/* Build the response. */
	resok->logr_return_on_close = true;

	/* Publish the stateid packed before the body build. */
	resok->logr_stateid = layout_stid;

	resok->logr_layout.logr_layout_len = 1;
	resok->logr_layout.logr_layout_val = calloc(1, sizeof(layout4));
	if (!resok->logr_layout.logr_layout_val) {
		free(body);
		migration_release_view(&view);
		*status = NFS4ERR_DELAY;
		goto out_stateid;
	}

	layout4 *lo = &resok->logr_layout.logr_layout_val[0];

	lo->lo_offset = build_seg->ls_offset;
	lo->lo_length = build_seg->ls_length ? build_seg->ls_length :
					       NFS4_UINT64_MAX;
	lo->lo_iomode = args->loga_iomode;
	lo->lo_content.loc_type = build_seg->ls_layout_type;
	lo->lo_content.loc_body.loc_body_val = body;
	lo->lo_content.loc_body.loc_body_len = (u_int)xdr_size;
	if (fixed_assignment == 1 && args->loga_iomode == LAYOUTIOMODE4_RW) {
		sessionid4 sessionid = { 0 };
		clientid4 clientid =
			compound->c_nfs4_client ?
				compound->c_nfs4_client->nc_client.c_id :
				0;

		if (compound->c_session)
			memcpy(sessionid, compound->c_session->ns_sessionid,
			       sizeof(sessionid));
		if (nfs4_fixed_layout_barrier_begin(compound->c_inode, clientid,
						    &layout_stid, sessionid)) {
			free(body);
			free(resok->logr_layout.logr_layout_val);
			resok->logr_layout.logr_layout_val = NULL;
			resok->logr_layout.logr_layout_len = 0;
			migration_release_view(&view);
			*status = NFS4ERR_IO;
			goto out_stateid;
		}
	}

	/* The response and any fixed-layout barrier now describe a real grant. */
	if (fixed_assignment == 1 && args->loga_iomode == LAYOUTIOMODE4_READ) {
		pthread_mutex_lock(&compound->c_inode->i_layout_sync_mutex);
		struct ffv2_layout_barrier *barrier =
			&compound->c_inode->i_layout_barrier;

		if (barrier->active && barrier->uncertain &&
		    !memcmp(barrier->stateid_other, layout_stid.other,
			    sizeof(barrier->stateid_other)))
			nfs4_fixed_layout_grant_publish_locked(
				compound->c_inode, layout_stid.seqid);
		pthread_mutex_unlock(&compound->c_inode->i_layout_sync_mutex);
	}
	/*
	 * A coded write through the metadata server holds i_db_rwlock
	 * from its look for write layouts to the end of its I/O; a write
	 * layout of such a file appears either before that look or after
	 * the write.
	 */
	if (mode_bit == LAYOUT_STATEID_IOMODE_RW &&
	    layout_segment_is_coded_v1(seg)) {
		pthread_rwlock_rdlock(&compound->c_inode->i_db_rwlock);
		__atomic_or_fetch(&ls->ls_state, mode_bit, __ATOMIC_RELEASE);
		mds_inband_size_unknown(compound->c_inode);
		pthread_rwlock_unlock(&compound->c_inode->i_db_rwlock);
	} else {
		__atomic_or_fetch(&ls->ls_state, mode_bit, __ATOMIC_RELEASE);
	}

	/*
	 * View is no longer needed -- the body has been encoded.
	 * Release before the tight-coupling fan-out which keys off the
	 * BASE segment's per-DS list (the migration record's INCOMING
	 * DSes get their TRUST_STATEID via the PS-side
	 * path, not via this LAYOUTGET fan-out).  Safe to release a
	 * zero-initialized view.
	 */
	migration_release_view(&view);

	/*
	 * Tight-coupling: propagate the layout stateid to each DS that
	 * supports TRUST_STATEID (ds_tight_coupled).  This is best-effort
	 * -- the layout is granted regardless of whether propagation
	 * succeeds.  If the fan-out fails, the client falls back to using
	 * the anonymous stateid for CHUNK I/O.
	 *
	 * Expire time: wall-clock "now + lease_time" so the DS trust entry
	 * expires with the lease.
	 */
	uint32_t ntight = 0;

	for (uint32_t f = 0; f < seg->ls_nfiles; f++) {
		struct dstore *tds =
			dstore_find(seg->ls_files[f].ldf_dstore_id);
		if (tds) {
			if (tds->ds_tight_coupled)
				ntight++;
			dstore_put(tds);
		}
	}

	if (ntight > 0) {
		struct dstore_fanout *df = dstore_fanout_alloc(ntight);

		if (df) {
			struct server_state *tss = compound->c_server_state;
			uint32_t lease_sec = tss ? server_lease_time(tss) : 90;
			struct timespec wall_now;

			clock_gettime(CLOCK_REALTIME, &wall_now);

			df->df_op = FANOUT_TRUST_STATEID;
			df->df_ts_seqid = resok->logr_stateid.seqid;
			memcpy(df->df_ts_other, resok->logr_stateid.other,
			       sizeof(df->df_ts_other));
			df->df_ts_iomode = (uint32_t)args->loga_iomode;
			df->df_ts_expire_sec =
				(int64_t)wall_now.tv_sec + (int64_t)lease_sec;
			df->df_ts_expire_nsec = (uint32_t)wall_now.tv_nsec;
			/*
			 * Record the layout client's clientid4 so the local
			 * dstore vtable can associate trust entries correctly.
			 * client->c_id == clientid4 in the NFSv4 layer.
			 */
			df->df_ts_clientid =
				compound->c_nfs4_client ?
					(uint64_t)nfs4_client_to_client(
						compound->c_nfs4_client)
						->c_id :
					0;
			df->df_ts_principal[0] = '\0';

			uint32_t fi = 0;
			int setup_ok = 1;

			for (uint32_t f = 0; f < seg->ls_nfiles && fi < ntight;
			     f++) {
				struct layout_data_file *ldf =
					&seg->ls_files[f];
				struct dstore *tds =
					dstore_find(ldf->ldf_dstore_id);

				if (!tds)
					continue;
				if (!tds->ds_tight_coupled) {
					dstore_put(tds);
					continue;
				}

				struct fanout_slot *slot = &df->df_slots[fi++];

				slot->fs_ds =
					tds; /* fanout_free will dstore_put */
				memcpy(slot->fs_fh, ldf->ldf_fh,
				       ldf->ldf_fh_len);
				slot->fs_fh_len = ldf->ldf_fh_len;
				slot->fs_ldf = ldf;
			}

			/*
			 * If any tight-coupled dstore disappeared between the
			 * count loop and the setup loop, some slots are NULL.
			 * Abort the fan-out -- better to skip trust propagation
			 * than to crash in a fanout thread on a NULL dstore.
			 */
			if (fi != ntight)
				setup_ok = 0;

			if (setup_ok) {
				struct rpc_trans *rt = compound->c_rt;
				struct task *t = rt->rt_task;

				rt->rt_next_action =
					nfs4_op_layoutget_trust_resume;
				rt->rt_async_data = df;
				task_pause(t);
				dstore_fanout_launch(df, t);

				stateid_put(&ls->ls_stid);
				return NFS4_OP_FLAG_ASYNC;
			}

			dstore_fanout_free(df);
		}
		/* Fan-out alloc/setup failed -- proceed without trust. */
	}

out_stateid:
	if (*status == NFS4_OK)
		TRACE("LAYOUTGET: ino=%" PRIu64
		      " nfiles=%u stripe_unit=%u seqid=%u",
		      compound->c_inode->i_ino, seg->ls_nfiles,
		      seg->ls_stripe_unit, ls->ls_stid.s_seqid);

	stateid_put(&ls->ls_stid); /* drop find/create ref */

	return 0;
}

/* ------------------------------------------------------------------ */
/* LAYOUTCOMMIT                                                        */
/* ------------------------------------------------------------------ */

static bool fixed_layoutcommit(struct compound *compound,
			       const LAYOUTCOMMIT4args *args,
			       LAYOUTCOMMIT4res *res, LAYOUTCOMMIT4resok *resok)
{
	struct inode *inode = compound->c_inode;
	bool active = nfs4_layout_barrier_active(inode);
	bool configured;
	struct dstore *ds = fixed_dstore_for_inode(inode, &configured);
	bool handled = false;
	bool retire = false;

	if (!ds) {
		if (active)
			res->locr_status = NFS4ERR_IO;
		return active;
	}
	ffv2_fixed_inventory_lock();
	pthread_mutex_lock(&inode->i_layout_sync_mutex);
	struct ffv2_layout_barrier *barrier = &inode->i_layout_barrier;
	struct ffv2_fixed_inventory_record *record = ds->ds_fixed_inventory;

	if (!barrier->active)
		goto out;
	handled = true;
	if (!fixed_record_owner_equal(record, inode) || !barrier->uncertain ||
	    !fixed_barrier_commit_stateid_equal(barrier, &args->loca_stateid) ||
	    !compound->c_nfs4_client ||
	    barrier->clientid != compound->c_nfs4_client->nc_client.c_id) {
		res->locr_status = NFS4ERR_BAD_STATEID;
		goto out;
	}
	if (barrier->commit_seen) {
		if (record->metadata_state != FFV2_METADATA_COMMITTED ||
		    record->metadata_epoch != barrier->dirty_epoch)
			res->locr_status = NFS4ERR_IO;
		goto out;
	}
	if (record->metadata_state != FFV2_METADATA_DIRTY ||
	    record->metadata_epoch != barrier->dirty_epoch) {
		res->locr_status = NFS4ERR_IO;
		goto out;
	}
	if (args->loca_last_write_offset.no_newoffset &&
	    args->loca_last_write_offset.newoffset4_u.no_offset == UINT64_MAX) {
		res->locr_status = NFS4ERR_INVAL;
		goto out;
	}

	struct timespec now;

	clock_gettime(CLOCK_REALTIME, &now);
	pthread_mutex_lock(&inode->i_attr_mutex);
	if (args->loca_last_write_offset.no_newoffset) {
		uint64_t new_end =
			args->loca_last_write_offset.newoffset4_u.no_offset + 1;

		if (new_end > (uint64_t)INT64_MAX) {
			pthread_mutex_unlock(&inode->i_attr_mutex);
			res->locr_status = NFS4ERR_FBIG;
			goto out;
		}
		if ((int64_t)new_end > inode->i_size) {
			inode->i_size = (int64_t)new_end;
			resok->locr_newsize.ns_sizechanged = true;
			resok->locr_newsize.newsize4_u.ns_size = new_end;
		}
	}
	int64_t old_used = inode->i_used;

	inode->i_used = inode->i_size / inode->i_sb->sb_block_size +
			(inode->i_size % inode->i_sb->sb_block_size ? 1 : 0);
	int64_t byte_delta =
		(inode->i_used - old_used) * inode->i_sb->sb_block_size;

	if (byte_delta > 0)
		atomic_fetch_add_explicit(&inode->i_sb->sb_bytes_used,
					  (size_t)byte_delta,
					  memory_order_relaxed);
	else if (byte_delta < 0)
		atomic_fetch_sub_explicit(&inode->i_sb->sb_bytes_used,
					  (size_t)-byte_delta,
					  memory_order_relaxed);
	if (args->loca_time_modify.nt_timechanged) {
		inode->i_mtime.tv_sec =
			args->loca_time_modify.newtime4_u.nt_time.seconds;
		inode->i_mtime.tv_nsec =
			args->loca_time_modify.newtime4_u.nt_time.nseconds;
	} else {
		inode->i_mtime = now;
	}
	inode->i_ctime = now;
	atomic_fetch_add_explicit(&inode->i_changeid, 1, memory_order_relaxed);
	inode_sync_to_disk(inode);
	pthread_mutex_unlock(&inode->i_attr_mutex);
	if (ffv2_fixed_metadata_transition(record, FFV2_METADATA_COMMITTED) ||
	    ffv2_fixed_inventory_save(ds->ds_state_dir, record)) {
		barrier->fenced = true;
		res->locr_status = NFS4ERR_IO;
		retire = true;
		goto out;
	}
	barrier->commit_seen = true;
	barrier->commit_epoch = barrier->dirty_epoch;
out:
	pthread_mutex_unlock(&inode->i_layout_sync_mutex);
	ffv2_fixed_inventory_unlock();
	if (retire)
		fixed_layout_retire(inode);
	(void)dstore_fixed_status_write(ds);
	dstore_put(ds);
	return handled;
}

uint32_t nfs4_op_layoutcommit(struct compound *compound)
{
	LAYOUTCOMMIT4args *args = NFS4_OP_ARG_SETUP(compound, oplayoutcommit);
	LAYOUTCOMMIT4res *res = NFS4_OP_RES_SETUP(compound, oplayoutcommit);
	LAYOUTCOMMIT4resok *resok =
		NFS4_OP_RESOK_SETUP(res, LAYOUTCOMMIT4res_u, locr_resok4);

	if (network_file_handle_empty(&compound->c_curr_nfh) ||
	    !compound->c_inode) {
		res->locr_status = NFS4ERR_NOFILEHANDLE;
		return 0;
	}
	if (fixed_layoutcommit(compound, args, res, resok))
		return 0;

	/*
	 * Update inode size if the client reports a new last write offset.
	 */
	if (args->loca_last_write_offset.no_newoffset) {
		uint64_t new_end =
			args->loca_last_write_offset.newoffset4_u.no_offset + 1;

		pthread_mutex_lock(&compound->c_inode->i_attr_mutex);
		if ((int64_t)new_end > compound->c_inode->i_size) {
			compound->c_inode->i_size = (int64_t)new_end;
			resok->locr_newsize.ns_sizechanged = true;
			resok->locr_newsize.newsize4_u.ns_size = new_end;
		}
		pthread_mutex_unlock(&compound->c_inode->i_attr_mutex);
	}

	inode_sync_to_disk(compound->c_inode);

	return 0;
}

/*
 * nfs4_layout_implicit_return_rw -- implicitly return the write layout
 * for this client on compound->c_inode.
 *
 * Called from CLOSE (RFC 8881 S12.5.5.1 SHOULD) and DELEGRETURN when
 * the client did not send an explicit LAYOUTRETURN.  Finds the layout
 * stateid owned by this client, clears LAYOUT_STATEID_IOMODE_RW, frees
 * the stateid if no iomode bits remain, then launches a T2 reflected
 * GETATTR to refresh cached size and mtime.
 *
 * Returns NFS4_OP_FLAG_ASYNC if a fan-out was launched and resume_fn
 * has been set as rt_next_action.  Returns 0 if there was no write
 * layout or the fan-out could not be set up (non-fatal).
 */
uint32_t
nfs4_layout_implicit_return_rw(struct compound *compound,
			       uint32_t (*resume_fn)(struct rpc_trans *))
{
	struct inode *inode = compound->c_inode;
	struct client *client =
		compound->c_nfs4_client ?
			nfs4_client_to_client(compound->c_nfs4_client) :
			NULL;

	if (!inode || !inode->i_stateids || !client)
		return 0;

	/*
	 * Find the layout stateid for this client.  Use stateid_get()
	 * inside rcu_read_lock to take a ref before we drop the lock.
	 */
	struct stateid *ls_stid = NULL;
	struct layout_stateid *ls = NULL;

	rcu_read_lock();
	struct cds_lfht_iter iter;
	struct cds_lfht_node *node;

	cds_lfht_first(inode->i_stateids, &iter);
	while ((node = cds_lfht_iter_get_node(&iter)) != NULL) {
		struct stateid *stid =
			caa_container_of(node, struct stateid, s_inode_node);
		if (stid->s_tag == Layout_Stateid && stid->s_client == client) {
			struct layout_stateid *candidate = stid_to_layout(stid);
			uint64_t state = __atomic_load_n(&candidate->ls_state,
							 __ATOMIC_ACQUIRE);

			if (state & LAYOUT_STATEID_IOMODE_RW) {
				struct stateid *got = stateid_get(stid);

				if (got) {
					ls_stid = got;
					ls = candidate;
				}
				/* If got is NULL the stateid is dying --
				 * concurrent explicit LAYOUTRETURN beat us. */
			}
			break; /* at most one layout stateid per client/inode */
		}
		cds_lfht_next(inode->i_stateids, &iter);
	}
	rcu_read_unlock();

	if (!ls)
		return 0; /* no write layout to implicitly return */

	uint64_t remaining = __atomic_and_fetch(
		&ls->ls_state, ~LAYOUT_STATEID_IOMODE_RW, __ATOMIC_ACQ_REL);

	TRACE("implicit LAYOUTRETURN(RW): ino=%" PRIu64 " remaining=0x%lx",
	      inode->i_ino, (unsigned long)remaining);

	if (remaining == 0) {
		stateid_inode_unhash(ls_stid);
		stateid_client_unhash(ls_stid);
		stateid_put(ls_stid); /* state ref --> freed via RCU */
	}

	stateid_put(ls_stid); /* find ref from stateid_get() */

	/*
	 * T2 trigger: launch a reflected GETATTR to refresh cached
	 * size/mtime from the DSes.
	 */
	if (!(compound->c_flags & COMPOUND_DS_ATTRS_REFRESHED) &&
	    inode->i_layout_segments &&
	    inode->i_layout_segments->lss_count > 0) {
		struct layout_segment *seg =
			&inode->i_layout_segments->lss_segs[0];
		struct dstore_fanout *df = dstore_fanout_alloc(seg->ls_nfiles);

		if (df) {
			df->df_op = FANOUT_GETATTR;
			int setup_ok = 1;

			for (uint32_t fi = 0; fi < seg->ls_nfiles; fi++) {
				struct layout_data_file *ldf =
					&seg->ls_files[fi];
				struct fanout_slot *slot = &df->df_slots[fi];

				slot->fs_ds = dstore_find(ldf->ldf_dstore_id);
				if (!slot->fs_ds) {
					setup_ok = 0;
					break;
				}
				memcpy(slot->fs_fh, ldf->ldf_fh,
				       ldf->ldf_fh_len);
				slot->fs_fh_len = ldf->ldf_fh_len;
				slot->fs_ldf = ldf;
			}

			if (setup_ok) {
				struct rpc_trans *rt = compound->c_rt;
				struct task *t = rt->rt_task;

				compound->c_flags |=
					COMPOUND_DS_ATTRS_REFRESHED;
				rt->rt_next_action = resume_fn;
				rt->rt_async_data = df;
				task_pause(t);
				dstore_fanout_launch(df, t);
				return NFS4_OP_FLAG_ASYNC;
			}

			dstore_fanout_free(df);
		}
		/* Fan-out alloc/setup failed -- non-fatal, continue. */
	}

	return 0;
}

/*
 * layout_shard_to_file_size -- turn the largest DS-reported shard
 * length into the file's length.
 *
 * A mirrored layout puts the whole file on every data server, so the
 * largest shard IS the file length.  An erasure-coded layout spreads
 * each ls_k * ls_stripe_unit stripe across ls_k data shards, so every
 * shard holds one striping unit per stripe and the file is ls_k times
 * as long as any one of them.  Reading the shard length straight out
 * of an erasure-coded layout under-reports the file by a factor of k.
 *
 * The erasure-coded answer is an upper bound.  A trailing partial
 * stripe is padded before encoding and nothing on the wire records how
 * much of it was real, so this can overshoot by up to
 * ls_k * ls_stripe_unit - 1 bytes.  LAYOUTCOMMIT carries the exact
 * value and wins wherever a client sends one.  This legacy helper remains
 * for layouts that permit reflected GETATTR; fixed prototype layouts use
 * the persisted LAYOUTCOMMIT metadata barrier instead.
 *
 * ls_m == 0 covers both a replicated layout, where every shard is a
 * whole copy, and the legacy PASSTHROUGH geometry, which records
 * ls_k = nfiles without recording whether those files are copies or a
 * plain spread (see default_coding_resolve_segment).  Both keep the
 * shard length: exact for replication, and for the ambiguous case it
 * declines to invent a multiplier the geometry cannot justify.
 *
 * Pure function -- no globals, no I/O.  Unit-tested in
 * lib/nfs4/tests/layout_shard_size_test.c.
 */
int64_t layout_shard_to_file_size(const struct layout_segment *seg,
				  int64_t max_shard)
{
	if (max_shard <= 0 || !seg || seg->ls_m == 0 || seg->ls_k <= 1)
		return max_shard;

	if (max_shard > INT64_MAX / (int64_t)seg->ls_k)
		return INT64_MAX;

	return max_shard * (int64_t)seg->ls_k;
}

/*
 * layout_adopt_ds_size -- publish a DS-derived file length on the
 * inode and rebalance the superblock's space accounting.
 *
 * Only ever grows.  A smaller value means some data server has not
 * reported yet, not that the file shrank, and LAYOUTCOMMIT is the
 * authority whenever a client sends one -- neither may be walked back
 * by a partial fan-out result.
 *
 * Caller holds inode->i_attr_mutex.
 */
static void layout_adopt_ds_size(struct inode *inode, int64_t new_size)
{
	if (new_size <= inode->i_size)
		return;

	struct timespec now;

	clock_gettime(CLOCK_REALTIME, &now);
	inode->i_size = new_size;
	inode->i_mtime = now;
	inode->i_ctime = now;

	/* Update space accounting -- MDS inode has no local data block,
	 * the data lives on the data servers. */
	struct super_block *sb = inode->i_sb;
	int64_t old_used = inode->i_used;

	inode->i_used = inode->i_size / sb->sb_block_size +
			(inode->i_size % sb->sb_block_size ? 1 : 0);

	int64_t delta = (inode->i_used - old_used) * sb->sb_block_size;

	if (delta > 0)
		atomic_fetch_add_explicit(&sb->sb_bytes_used, (size_t)delta,
					  memory_order_relaxed);
	else if (delta < 0)
		atomic_fetch_sub_explicit(&sb->sb_bytes_used, (size_t)(-delta),
					  memory_order_relaxed);
}

/*
 * nfs4_op_layoutreturn_resume - resume callback after reflected GETATTR fan-out.
 *
 * Updates the inode's cached size/mtime from the DS responses and frees
 * the fanout.  Shared by LAYOUTRETURN, CLOSE (G3 implicit LR), and
 * DELEGRETURN (G4 implicit LR).
 */
uint32_t nfs4_op_layoutreturn_resume(struct rpc_trans *rt)
{
	struct compound *compound = rt->rt_compound;
	struct dstore_fanout *df = rt->rt_async_data;
	struct inode *inode = compound->c_inode;

	rt->rt_async_data = NULL;

	/* Best-effort: if fan-out failed, we still completed the
	 * LAYOUTRETURN successfully.  Just update what we can. */
	if (dstore_fanout_result(df) == 0 && inode->i_layout_segments &&
	    inode->i_layout_segments->lss_count > 0) {
		struct layout_segment *seg =
			&inode->i_layout_segments->lss_segs[0];
		int64_t max_size = 0;

		for (uint32_t i = 0; i < seg->ls_nfiles; i++) {
			struct layout_data_file *ldf = &seg->ls_files[i];

			if (!ldf->ldf_stale && ldf->ldf_size > max_size)
				max_size = ldf->ldf_size;
		}

		pthread_mutex_lock(&inode->i_attr_mutex);
		layout_adopt_ds_size(inode,
				     layout_shard_to_file_size(seg, max_size));
		pthread_mutex_unlock(&inode->i_attr_mutex);

		inode_sync_to_disk(inode);
	}

	dstore_fanout_free(df);
	return 0;
}

uint32_t nfs4_op_layoutreturn(struct compound *compound)
{
	LAYOUTRETURN4args *args = NFS4_OP_ARG_SETUP(compound, oplayoutreturn);
	LAYOUTRETURN4res *res = NFS4_OP_RES_SETUP(compound, oplayoutreturn);
	nfsstat4 *status = &res->lorr_status;

	if (args->lora_layout_type != LAYOUT4_NFSV4_1_FILES &&
	    args->lora_layout_type != LAYOUT4_FLEX_FILES &&
	    args->lora_layout_type != LAYOUT4_FLEX_FILES_V2) {
		TRACE("LAYOUTRETURN: unknown layout type %d",
		      args->lora_layout_type);
		*status = NFS4ERR_UNKNOWN_LAYOUTTYPE;
		return 0;
	}

	/*
	 * Validate the layout-type-specific lrf_body BEFORE either
	 * the proxy-SB forward path or the local processing path
	 * uses it.  For LAYOUTRETURN4_FILE on a Flex Files variant,
	 * lrf_body encodes ff_layoutreturn4 (RFC 8435 5.4) or
	 * ffv2_layoutreturn4 -- both two var-length arrays.  An
	 * empty-arrays body is still 8 bytes on the wire (two
	 * 4-byte length-zero counts); anything shorter, or anything
	 * that xdr_*_layoutreturn4 cannot decode, is malformed and
	 * must be rejected.
	 *
	 * Historically reffs's own client (lib/nfs4/client/mds_layout.c)
	 * sent length-zero here and reffs's server silently tolerated
	 * it -- the asymmetry only surfaced when QA pointed ec_demo
	 * at a strict server (Hammerspace Anvil), which correctly
	 * returned NFS4ERR_BADXDR via its layoutreturn_prep validator.
	 * Enforce the spec here too so future malformed senders get
	 * the same diagnostic against reffs that they get elsewhere.
	 */
	if (args->lora_layoutreturn.lr_returntype == LAYOUTRETURN4_FILE) {
		layoutreturn_file4 *_lrf =
			&args->lora_layoutreturn.layoutreturn4_u.lr_layout;
		XDR _xdrs;
		bool _ok = true;

		xdrmem_create(&_xdrs, _lrf->lrf_body.lrf_body_val,
			      _lrf->lrf_body.lrf_body_len, XDR_DECODE);
		if (args->lora_layout_type == LAYOUT4_FLEX_FILES) {
			ff_layoutreturn4 _fflr;

			memset(&_fflr, 0, sizeof(_fflr));
			_ok = xdr_ff_layoutreturn4(&_xdrs, &_fflr);
			if (_ok)
				xdr_free((xdrproc_t)xdr_ff_layoutreturn4,
					 (caddr_t)&_fflr);
		} else if (args->lora_layout_type == LAYOUT4_FLEX_FILES_V2) {
			ffv2_layoutreturn4 _fflr;

			memset(&_fflr, 0, sizeof(_fflr));
			_ok = xdr_ffv2_layoutreturn4(&_xdrs, &_fflr);
			if (_ok)
				xdr_free((xdrproc_t)xdr_ffv2_layoutreturn4,
					 (caddr_t)&_fflr);
		}
		xdr_destroy(&_xdrs);
		if (!_ok) {
			TRACE("LAYOUTRETURN: malformed lrf_body for layout type"
			      " %d (%u bytes)",
			      args->lora_layout_type,
			      _lrf->lrf_body.lrf_body_len);
			*status = NFS4ERR_BADXDR;
			return 0;
		}
	}

	/*
			 * Proxy-SB fast path: forward LAYOUTRETURN to the
	 * upstream MDS so it can free the layout state it issued via
	 * the forwarded LAYOUTGET.  Foundation stub returns -ENOSYS ->
	 * NOTSUPP; deep-copy implementation lands in the next commit.
	 */
	if (compound->c_inode && compound->c_inode->i_sb &&
	    compound->c_inode->i_sb->sb_proxy_binding &&
	    args->lora_layoutreturn.lr_returntype == LAYOUTRETURN4_FILE) {
		uint8_t upstream_fh[PS_MAX_FH_SIZE];
		uint32_t upstream_fh_len = 0;
		int fret = ps_inode_get_upstream_fh(compound->c_inode,
						    upstream_fh,
						    sizeof(upstream_fh),
						    &upstream_fh_len);
		if (fret < 0) {
			*status = NFS4ERR_STALE;
			return 0;
		}
		const struct ps_sb_binding *binding =
			compound->c_inode->i_sb->sb_proxy_binding;
		struct mds_session *ms =
			ps_listener_session_borrow(binding->psb_listener_id);

		if (!ms) {
			*status = NFS4ERR_DELAY;
			return 0;
		}
		layoutreturn_file4 *lrf =
			&args->lora_layoutreturn.layoutreturn4_u.lr_layout;
		struct ps_proxy_layoutreturn_reply lrreply;

		memset(&lrreply, 0, sizeof(lrreply));
		fret = ps_proxy_forward_layoutreturn(
			ms, upstream_fh, upstream_fh_len, args->lora_reclaim,
			args->lora_layout_type, args->lora_iomode,
			args->lora_layoutreturn.lr_returntype, lrf->lrf_offset,
			lrf->lrf_length, lrf->lrf_stateid.seqid,
			(const uint8_t *)lrf->lrf_stateid.other,
			(const uint8_t *)lrf->lrf_body.lrf_body_val,
			lrf->lrf_body.lrf_body_len, &compound->c_ap, &lrreply);
		ps_listener_session_release(binding->psb_listener_id);
		if (fret < 0) {
			*status = errno_to_nfs4(fret, OP_LAYOUTRETURN);
			return 0;
		}
		res->LAYOUTRETURN4res_u.lorr_stateid.lrs_present =
			lrreply.stateid_present;
		if (lrreply.stateid_present) {
			res->LAYOUTRETURN4res_u.lorr_stateid
				.layoutreturn_stateid_u.lrs_stateid.seqid =
				lrreply.stateid_seqid;
			memcpy(res->LAYOUTRETURN4res_u.lorr_stateid
				       .layoutreturn_stateid_u.lrs_stateid.other,
			       lrreply.stateid_other, NFS4_OTHER_SIZE);
		}
		*status = NFS4_OK;
		return 0;
	}

	/*
	 * LAYOUTRETURN4_FSID and LAYOUTRETURN4_ALL: bulk returns.
	 * For now, just acknowledge them without stateid tracking.
	 */
	if (args->lora_layoutreturn.lr_returntype != LAYOUTRETURN4_FILE) {
		TRACE("LAYOUTRETURN: non-FILE return type %d",
		      args->lora_layoutreturn.lr_returntype);
		res->LAYOUTRETURN4res_u.lorr_stateid.lrs_present = false;
		return 0;
	}

	layoutreturn_file4 *lrf =
		&args->lora_layoutreturn.layoutreturn4_u.lr_layout;

	if (network_file_handle_empty(&compound->c_curr_nfh) ||
	    !compound->c_inode) {
		TRACE("LAYOUTRETURN: no filehandle");
		*status = NFS4ERR_NOFILEHANDLE;
		return 0;
	}

	/*
	 * Find the layout stateid.  The client sends the stateid it
	 * received from LAYOUTGET.
	 */
	uint32_t seqid, id, type, cookie;

	unpack_stateid4(&lrf->lrf_stateid, &seqid, &id, &type, &cookie);

	TRACE("LAYOUTRETURN: stateid seqid=%u id=%u type=%u cookie=%u", seqid,
	      id, type, cookie);

	if (type != Layout_Stateid) {
		TRACE("LAYOUTRETURN: bad stateid type=%u (expected %u), "
		      "seqid=%u id=%u cookie=%u",
		      type, Layout_Stateid, seqid, id, cookie);
		*status = NFS4ERR_BAD_STATEID;
		return 0;
	}

	struct stateid *stid = stateid_find(compound->c_inode, id);

	if (!stid || stid->s_tag != Layout_Stateid ||
	    stid->s_cookie != cookie) {
		TRACE("LAYOUTRETURN: stateid lookup failed: stid=%p "
		      "tag=%u cookie=%u (expected cookie=%u) "
		      "seqid=%u id=%u ino=%" PRIu64,
		      (void *)stid, stid ? stid->s_tag : 0,
		      stid ? stid->s_cookie : 0, cookie, seqid, id,
		      compound->c_inode->i_ino);
		stateid_put(stid);
		*status = NFS4ERR_BAD_STATEID;
		return 0;
	}

	/* Verify client ownership. */
	if (compound->c_nfs4_client &&
	    stid->s_client != nfs4_client_to_client(compound->c_nfs4_client)) {
		TRACE("LAYOUTRETURN: client mismatch for stateid id=%u", id);
		stateid_put(stid);
		*status = NFS4ERR_BAD_STATEID;
		return 0;
	}

	struct layout_stateid *ls = stid_to_layout(stid);

	/*
	 * Clear the iomode bits for the returned mode.
	 * If both READ and RW are cleared, free the layout stateid.
	 */
	uint64_t clear_bit =
		(args->lora_iomode == LAYOUTIOMODE4_RW) ?
			LAYOUT_STATEID_IOMODE_RW :
		(args->lora_iomode == LAYOUTIOMODE4_READ) ?
			LAYOUT_STATEID_IOMODE_READ :
			(LAYOUT_STATEID_IOMODE_READ | LAYOUT_STATEID_IOMODE_RW);
	bool fixed_write_return = false;
	struct dstore *fixed_ds = NULL;

	if ((clear_bit & LAYOUT_STATEID_IOMODE_RW) &&
	    nfs4_layout_barrier_active(compound->c_inode)) {
		bool configured;

		fixed_ds =
			fixed_dstore_for_inode(compound->c_inode, &configured);
		if (!fixed_ds) {
			stateid_put(stid);
			*status = NFS4ERR_IO;
			return 0;
		}
		ffv2_fixed_inventory_lock();
		pthread_mutex_lock(&compound->c_inode->i_layout_sync_mutex);
		struct ffv2_layout_barrier *barrier =
			&compound->c_inode->i_layout_barrier;
		struct ffv2_fixed_inventory_record *record =
			fixed_ds->ds_fixed_inventory;

		if (barrier->active) {
			fixed_write_return = true;
			if (!barrier->uncertain ||
			    !fixed_barrier_return_stateid_equal(
				    barrier, &lrf->lrf_stateid) ||
			    !fixed_record_owner_equal(record,
						      compound->c_inode)) {
				pthread_mutex_unlock(
					&compound->c_inode->i_layout_sync_mutex);
				ffv2_fixed_inventory_unlock();
				dstore_put(fixed_ds);
				stateid_put(stid);
				*status = NFS4ERR_BAD_STATEID;
				return 0;
			}
			if (!barrier->commit_seen ||
			    record->metadata_state != FFV2_METADATA_COMMITTED ||
			    record->metadata_epoch != barrier->dirty_epoch) {
				pthread_mutex_unlock(
					&compound->c_inode->i_layout_sync_mutex);
				ffv2_fixed_inventory_unlock();
				dstore_put(fixed_ds);
				stateid_put(stid);
				*status = NFS4ERR_DELAY;
				return 0;
			}
		}
		if (!fixed_write_return) {
			pthread_mutex_unlock(
				&compound->c_inode->i_layout_sync_mutex);
			ffv2_fixed_inventory_unlock();
			dstore_put(fixed_ds);
			fixed_ds = NULL;
		}
	}

	uint64_t remaining =
		__atomic_and_fetch(&ls->ls_state, ~clear_bit, __ATOMIC_ACQ_REL);
	if (fixed_write_return) {
		struct ffv2_layout_barrier *barrier =
			&compound->c_inode->i_layout_barrier;

		barrier->return_seen = true;
		barrier->return_epoch = barrier->dirty_epoch;
		if (ffv2_fixed_metadata_transition(fixed_ds->ds_fixed_inventory,
						   FFV2_METADATA_CLEAN) ||
		    ffv2_fixed_inventory_save(fixed_ds->ds_state_dir,
					      fixed_ds->ds_fixed_inventory)) {
			barrier->fenced = true;
			pthread_mutex_unlock(
				&compound->c_inode->i_layout_sync_mutex);
			ffv2_fixed_inventory_unlock();
			dstore_put(fixed_ds);
			stateid_put(stid);
			fixed_layout_retire(compound->c_inode);
			*status = NFS4ERR_IO;
			return 0;
		}
		if (barrier->commit_seen) {
			barrier->uncertain = false;
			barrier->recall_in_flight = false;
		}
		pthread_mutex_unlock(&compound->c_inode->i_layout_sync_mutex);
		ffv2_fixed_inventory_unlock();
		(void)dstore_fixed_status_write(fixed_ds);
		dstore_put(fixed_ds);
	}

	if (remaining == 0) {
		/* No layouts left -- free the stateid. */
		stateid_inode_unhash(stid);
		stateid_client_unhash(stid);
		stateid_put(stid); /* state ref --> freed */

		/* Return no stateid (layout fully returned). */
		res->LAYOUTRETURN4res_u.lorr_stateid.lrs_present = false;
	} else {
		/* Still have a layout -- bump seqid and return it. */
		__atomic_add_fetch(&stid->s_seqid, 1, __ATOMIC_RELAXED);
		res->LAYOUTRETURN4res_u.lorr_stateid.lrs_present = true;
		pack_stateid4(&res->LAYOUTRETURN4res_u.lorr_stateid
				       .layoutreturn_stateid_u.lrs_stateid,
			      stid);
	}

	TRACE("LAYOUTRETURN: ino=%" PRIu64 " iomode=%d remaining=0x%lx",
	      compound->c_inode->i_ino, args->lora_iomode,
	      (unsigned long)remaining);

	stateid_put(stid); /* find ref */

	/*
	 * If this was a write layout return, we need fresh attrs
	 * from the DSes (the client may have written without
	 * LAYOUTCOMMIT).  If there is a GETATTR later in this
	 * compound, it will handle the fan-out.  Otherwise, we
	 * trigger a reflected GETATTR now (async fan-out).
	 */
	if ((clear_bit & LAYOUT_STATEID_IOMODE_RW) && !fixed_write_return &&
	    !(compound->c_flags & COMPOUND_DS_ATTRS_REFRESHED) &&
	    compound->c_inode->i_layout_segments &&
	    compound->c_inode->i_layout_segments->lss_count > 0) {
		struct layout_segment *seg =
			&compound->c_inode->i_layout_segments->lss_segs[0];
		struct dstore_fanout *df = dstore_fanout_alloc(seg->ls_nfiles);

		if (df) {
			df->df_op = FANOUT_GETATTR;
			int setup_ok = 1;

			for (uint32_t fi = 0; fi < seg->ls_nfiles; fi++) {
				struct layout_data_file *ldf =
					&seg->ls_files[fi];
				struct fanout_slot *slot = &df->df_slots[fi];

				slot->fs_ds = dstore_find(ldf->ldf_dstore_id);
				if (!slot->fs_ds) {
					setup_ok = 0;
					break;
				}
				memcpy(slot->fs_fh, ldf->ldf_fh,
				       ldf->ldf_fh_len);
				slot->fs_fh_len = ldf->ldf_fh_len;
				slot->fs_ldf = ldf;
			}

			if (setup_ok) {
				struct rpc_trans *rt = compound->c_rt;
				struct task *t = rt->rt_task;

				compound->c_flags |=
					COMPOUND_DS_ATTRS_REFRESHED;
				rt->rt_next_action =
					nfs4_op_layoutreturn_resume;
				rt->rt_async_data = df;
				task_pause(t);
				dstore_fanout_launch(df, t);
				return NFS4_OP_FLAG_ASYNC;
			}

			dstore_fanout_free(df);
		}
		/* Fan-out alloc/setup failed -- continue without
		 * fresh attrs.  Not fatal. */
	}

	return 0;
}

uint32_t nfs4_op_getdevicelist(struct compound *compound)
{
	GETDEVICELIST4res *res = NFS4_OP_RES_SETUP(compound, opgetdevicelist);
	nfsstat4 *status = &res->gdlr_status;

	*status = NFS4ERR_NOTSUPP;

	return 0;
}

/*
 * find_layout_stateid_for_client -- walk inode's stateid table and
 * return a ref-bumped Layout_Stateid for the given client, or NULL.
 *
 * Caller must stateid_put() the returned stateid when done.
 */
static struct stateid *find_layout_stateid_for_client(struct inode *inode,
						      struct nfs4_client *nc)
{
	if (!inode->i_stateids || !nc)
		return NULL;

	struct client *cl = nfs4_client_to_client(nc);
	struct stateid *ls_stid = NULL;
	struct cds_lfht_iter it;
	struct cds_lfht_node *n;

	rcu_read_lock();
	cds_lfht_first(inode->i_stateids, &it);
	while ((n = cds_lfht_iter_get_node(&it)) != NULL) {
		struct stateid *st =
			caa_container_of(n, struct stateid, s_inode_node);
		if (st->s_tag == Layout_Stateid && st->s_client == cl) {
			ls_stid = stateid_get(st);
			break;
		}
		cds_lfht_next(inode->i_stateids, &it);
	}
	rcu_read_unlock();

	return ls_stid;
}

/*
 * layouterror_fence_and_revoke -- revoke the layout stateid on all
 * tight-coupled DSes, then fence + chmod all mirror instances.
 *
 * Called for NFS4ERR_ACCESS / NFS4ERR_PERM from LAYOUTERROR, and as
 * a fallback when BAD_STATEID trust-gap recovery fails.
 */
static void layouterror_fence_and_revoke(struct compound *compound,
					 struct server_state *ss,
					 struct layout_segments *lss)
{
	struct layout_segment *seg = &lss->lss_segs[0];
	uint32_t fence_min = ss->ss_fence_uid_min;
	uint32_t fence_max = ss->ss_fence_uid_max;

	for (uint32_t f = 0; f < seg->ls_nfiles; f++) {
		struct layout_data_file *ldf = &seg->ls_files[f];
		struct dstore *ds = dstore_find(ldf->ldf_dstore_id);

		if (!ds)
			continue;

		/*
		 * Tight-coupling: revoke the layout stateid on the DS
		 * before fencing so the DS stops accepting I/O on the
		 * old credential.  Best-effort -- fencing proceeds even
		 * if the revoke fails.
		 */
		if (ds->ds_tight_coupled) {
			struct stateid *ls_stid = find_layout_stateid_for_client(
				compound->c_inode, compound->c_nfs4_client);
			if (ls_stid) {
				stateid4 w;

				pack_stateid4(&w, ls_stid);
				dstore_revoke_stateid(ds, ldf->ldf_fh,
						      ldf->ldf_fh_len, w.seqid,
						      (const uint8_t *)w.other);
				stateid_put(ls_stid);
			}
		}

		dstore_data_file_fence(ds, ldf->ldf_fh, ldf->ldf_fh_len, ldf,
				       fence_min, fence_max, NULL);
		dstore_data_file_chmod(ds, ldf->ldf_fh, ldf->ldf_fh_len, NULL);
		dstore_put(ds);
	}

	if (compound->c_curr_sb)
		atomic_fetch_add_explicit(
			&compound->c_curr_sb->sb_chunk_stats.cs_fences_rotated,
			1, memory_order_relaxed);

	inode_sync_to_disk(compound->c_inode);
	LOG("LAYOUTERROR: fenced + chmod all instances for ino=%" PRIu64,
	    compound->c_inode->i_ino);
}

uint32_t nfs4_op_layouterror(struct compound *compound)
{
	LAYOUTERROR4args *args = NFS4_OP_ARG_SETUP(compound, oplayouterror);
	LAYOUTERROR4res *res = NFS4_OP_RES_SETUP(compound, oplayouterror);

	if (network_file_handle_empty(&compound->c_curr_nfh) ||
	    !compound->c_inode) {
		res->ler_status = NFS4ERR_NOFILEHANDLE;
		return 0;
	}

	struct layout_segments *lss = compound->c_inode->i_layout_segments;
	struct server_state *ss = compound->c_server_state;

	/*
	 * Scan reported errors.  Record stats at three scopes
	 * (global, per-dstore, per-client), then on access errors
	 * fence and chmod all mirror instances.
	 */
	for (u_int i = 0; i < args->lea_errors.lea_errors_len; i++) {
		device_error4 *de = &args->lea_errors.lea_errors_val[i];
		uint32_t ds_id = deviceid_to_dstore(de->de_deviceid);

		TRACE("LAYOUTERROR: ino=%" PRIu64 " dev=%u status=%d op=%d",
		      compound->c_inode->i_ino, ds_id, de->de_status,
		      de->de_opnum);

		/*
		 * Accumulate layout error stats: global, per-dstore,
		 * per-client, and per-sb.  Categorize by error type.
		 */
		struct reffs_layout_error_stats *scopes[4];
		int nscopes = 0;

		if (ss)
			scopes[nscopes++] = &ss->ss_layout_errors;

		struct dstore *err_ds = dstore_find(ds_id);

		if (err_ds)
			scopes[nscopes++] = &err_ds->ds_layout_errors;

		struct nfs4_client *nc = compound->c_nfs4_client;

		if (nc)
			scopes[nscopes++] = &nc->nc_layout_errors;

		if (compound->c_curr_sb)
			scopes[nscopes++] =
				&compound->c_curr_sb->sb_layout_errors;

		for (int s = 0; s < nscopes; s++) {
			atomic_fetch_add_explicit(&scopes[s]->les_total, 1,
						  memory_order_relaxed);
			if (de->de_status == NFS4ERR_ACCESS ||
			    de->de_status == NFS4ERR_PERM)
				atomic_fetch_add_explicit(
					&scopes[s]->les_access, 1,
					memory_order_relaxed);
			else if (de->de_status == NFS4ERR_IO)
				atomic_fetch_add_explicit(&scopes[s]->les_io, 1,
							  memory_order_relaxed);
			else
				atomic_fetch_add_explicit(&scopes[s]->les_other,
							  1,
							  memory_order_relaxed);
		}

		dstore_put(err_ds);
		if (nfs4_layout_barrier_active(compound->c_inode) &&
		    (de->de_status == NFS4ERR_BAD_STATEID ||
		     de->de_status == NFS4ERR_ACCESS ||
		     de->de_status == NFS4ERR_PERM ||
		     de->de_status == NFS4ERR_IO)) {
			pthread_mutex_lock(
				&compound->c_inode->i_layout_sync_mutex);
			compound->c_inode->i_layout_barrier.fenced = true;
			compound->c_inode->i_layout_barrier.recall_in_flight =
				false;
			pthread_mutex_unlock(
				&compound->c_inode->i_layout_sync_mutex);
			fixed_layout_retire(compound->c_inode);
			continue;
		}

		if (de->de_status == NFS4ERR_BAD_STATEID && lss &&
		    lss->lss_count > 0) {
			/*
			 * Trust-gap recovery: the DS rejected a CHUNK op
			 * because the layout stateid is not in its trust
			 * table (e.g., DS was restarted).  Re-issue
			 * TRUST_STATEID to all tight-coupled DSes.
			 *
			 * If ALL tight-coupled DSes accept, the gap is
			 * healed and LAYOUTERROR returns NFS4_OK.
			 * If ANY fail, fall through to fence+revoke.
			 * If there are no tight-coupled DSes, skip.
			 */
			struct layout_segment *seg = &lss->lss_segs[0];
			struct stateid *ls_stid =
				find_layout_stateid_for_client(
					compound->c_inode, nc);

			if (!ls_stid) {
				/*
				 * No layout stateid on this inode for this
				 * client; nothing to re-register.  Skip.
				 */
				continue;
			}

			stateid4 w;

			pack_stateid4(&w, ls_stid);
			stateid_put(ls_stid);

			uint64_t clientid =
				nc ? (uint64_t)nfs4_client_to_client(nc)->c_id :
				     0;

			/*
			 * Compute a fresh expiry: wall-clock now +
			 * one lease period.  The DS stores it as a
			 * CLOCK_MONOTONIC deadline internally.
			 */
			struct timespec wall_now;

			clock_gettime(CLOCK_REALTIME, &wall_now);
			int64_t expire_sec = (int64_t)wall_now.tv_sec +
					     (int64_t)server_lease_time(ss);
			uint32_t expire_nsec = (uint32_t)wall_now.tv_nsec;

			int ntight = 0;
			int nfailed = 0;

			for (uint32_t f = 0; f < seg->ls_nfiles; f++) {
				struct layout_data_file *ldf =
					&seg->ls_files[f];
				struct dstore *ds =
					dstore_find(ldf->ldf_dstore_id);

				if (!ds)
					continue;

				if (!ds->ds_tight_coupled) {
					dstore_put(ds);
					continue;
				}

				ntight++;
				int ret = dstore_trust_stateid(
					ds, ldf->ldf_fh, ldf->ldf_fh_len,
					w.seqid, (const uint8_t *)w.other,
					LAYOUTIOMODE4_RW, clientid, expire_sec,
					expire_nsec, "");
				if (ret != 0)
					nfailed++;

				dstore_put(ds);
			}

			if (ntight == 0) {
				/* No tight-coupled DSes; nothing to do. */
				continue;
			}

			if (nfailed == 0) {
				TRACE("LAYOUTERROR: trust gap healed for "
				      "ino=%" PRIu64
				      " (BAD_STATEID re-registered "
				      "on %d DS(es))",
				      compound->c_inode->i_ino, ntight);
				continue; /* NFS4_OK; gap healed */
			}

			/*
			 * At least one tight-coupled DS rejected
			 * TRUST_STATEID.  Fall through to fence+revoke
			 * to invalidate the client's access entirely.
			 */
			LOG("LAYOUTERROR: trust-gap recovery failed "
			    "(%d/%d DS(es)) for ino=%" PRIu64 "; "
			    "fencing",
			    nfailed, ntight, compound->c_inode->i_ino);
			layouterror_fence_and_revoke(compound, ss, lss);

		} else if ((de->de_status == NFS4ERR_ACCESS ||
			    de->de_status == NFS4ERR_PERM) &&
			   lss && lss->lss_count > 0) {
			/*
			 * DS rejected the client's I/O.
			 * layouterror_fence_and_revoke logs the fence action.
			 */
			layouterror_fence_and_revoke(compound, ss, lss);
		}
	}

	return 0;
}

/*
 * LAYOUT_WCC (RFC 9766 op 77): client reports WCC data from DSes back to
 * the MDS.  The MDS updates cached DS attributes and sets
 * COMPOUND_DS_ATTRS_REFRESHED so a subsequent GETATTR in the same compound
 * skips the reflected GETATTR fan-out.
 *
 * Only LAYOUT4_FLEX_FILES bodies are decoded; other layout types receive
 * NFS4_OK without updating cached attrs (flag still set).
 */
uint32_t nfs4_op_layout_wcc(struct compound *compound)
{
	LAYOUT_WCC4args *args = NFS4_OP_ARG_SETUP(compound, oplayout_wcc);
	LAYOUT_WCC4res *res = NFS4_OP_RES_SETUP(compound, oplayout_wcc);

	if (network_file_handle_empty(&compound->c_curr_nfh) ||
	    !compound->c_inode) {
		res->lowr_status = NFS4ERR_NOFILEHANDLE;
		return 0;
	}

	struct inode *inode = compound->c_inode;
	struct layout_segments *lss = inode->i_layout_segments;

	/*
	 * Always set the dedup flag: the client has provided current DS
	 * state.  A subsequent GETATTR must not re-fan-out, regardless of
	 * whether we decoded any attrs below.
	 */
	compound->c_flags |= COMPOUND_DS_ATTRS_REFRESHED;

	if (args->lowa_type != LAYOUT4_FLEX_FILES ||
	    args->lowa_body.lowa_body_len == 0 || !lss || lss->lss_count == 0)
		return 0;

	ff_layout_wcc4 wcc;
	memset(&wcc, 0, sizeof(wcc));

	XDR xdrs;

	xdrmem_create(&xdrs, args->lowa_body.lowa_body_val,
		      args->lowa_body.lowa_body_len, XDR_DECODE);
	bool_t ok = xdr_ff_layout_wcc4(&xdrs, &wcc);
	xdr_destroy(&xdrs);

	if (!ok) {
		xdr_free((xdrproc_t)xdr_ff_layout_wcc4, &wcc);
		return 0;
	}

	struct layout_segment *seg = &lss->lss_segs[0];
	int64_t max_size = 0;

	/*
	 * Walk the per-mirror, per-DS WCC entries.  Match each by deviceid
	 * to the corresponding ldf in the layout segment, then update the
	 * cached size and mtime.
	 */
	/*
	 * First pass: decode WCC attrs from each mirror's DS entries and
	 * update the corresponding ldf cached fields.
	 *
	 * All ldf field writes are under i_attr_mutex because GETATTR
	 * fan-out resumes and LAYOUTRETURN both read ldf_size/ldf_mtime
	 * concurrently.
	 *
	 * The XDR decode (nfs4_wcc_fattr4_extract) is done outside the
	 * lock -- it only reads the fattr4 blob, which is owned by the
	 * WCC args for the duration of this compound.
	 *
	 * Outer bound: fflw_mirrors_len from the WCC body.  ls_nfiles
	 * counts total shard slots across all mirrors and is unrelated.
	 */
	pthread_mutex_lock(&inode->i_attr_mutex);

	for (u_int m = 0; m < wcc.fflw_mirrors.fflw_mirrors_len; m++) {
		ff_mirror_wcc4 *mwcc = &wcc.fflw_mirrors.fflw_mirrors_val[m];

		for (u_int d = 0;
		     d < mwcc->ffmw_data_servers.ffmw_data_servers_len; d++) {
			ff_data_server_wcc4 *dswcc =
				&mwcc->ffmw_data_servers
					 .ffmw_data_servers_val[d];
			uint32_t ds_id =
				deviceid_to_dstore(dswcc->ffdsw_deviceid);

			for (uint32_t f = 0; f < seg->ls_nfiles; f++) {
				struct layout_data_file *ldf =
					&seg->ls_files[f];

				if (ldf->ldf_dstore_id != ds_id)
					continue;

				/*
				 * Extract SIZE and TIME_MODIFY from the
				 * fattr4 blob using the same attribute-table
				 * walk as SETATTR, so preceding attributes
				 * (e.g. FATTR4_CHANGE = 3) are consumed
				 * before reading SIZE (= 4).
				 */
				uint64_t reported_size = 0;
				nfstime4 reported_mtime = { 0 };
				bool has_size = false, has_mtime = false;

				nfs4_wcc_fattr4_extract(
					&dswcc->ffdsw_attributes,
					&reported_size, &has_size,
					&reported_mtime, &has_mtime);

				if (has_size)
					ldf->ldf_size = (int64_t)reported_size;
				if (has_mtime &&
				    reported_mtime.nseconds < 1000000000U) {
					ldf->ldf_mtime.tv_sec =
						reported_mtime.seconds;
					ldf->ldf_mtime.tv_nsec =
						reported_mtime.nseconds;
				}

				if (!ldf->ldf_stale && ldf->ldf_size > max_size)
					max_size = ldf->ldf_size;

				break; /* matched; next dswcc entry */
			}
		}
	}

	/*
	 * Propagate the largest reported DS size to the inode.
	 * Mirror the same logic as nfs4_op_layoutreturn_resume.
	 */
	layout_adopt_ds_size(inode, layout_shard_to_file_size(seg, max_size));

	pthread_mutex_unlock(&inode->i_attr_mutex);

	xdr_free((xdrproc_t)xdr_ff_layout_wcc4, &wcc);

	return 0;
}

uint32_t nfs4_op_layoutstats(struct compound *compound)
{
	LAYOUTSTATS4res *res = NFS4_OP_RES_SETUP(compound, oplayoutstats);
	nfsstat4 *status = &res->lsr_status;

	*status = NFS4ERR_NOTSUPP;

	return 0;
}
