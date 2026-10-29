/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef _REFFS_NFS4_CB_H
#define _REFFS_NFS4_CB_H

#include <stdatomic.h>
#include <stdbool.h>
#include <limits.h>
#include <stdint.h>

#include "nfsv42_xdr.h"

struct nfs4_client;
struct nfs4_session;
struct server_state;
struct task;
struct compound;
struct inode;
struct rpc_trans;

/* ------------------------------------------------------------------ */
/* cb_pending -- tracks a CB that is waiting for a client reply         */
/*                                                                     */
/* Ownership: allocated by the op that initiates the CB (via           */
/* cb_pending_alloc), freed by the op's resume callback (via           */
/* cb_pending_free) after reading cp_status and cp_res.                */
/* Neither cb_reply_handler nor the timeout thread frees it.           */
/* ------------------------------------------------------------------ */

/*
 * cp_status values:
 *   CB_PENDING_INFLIGHT  -- CB sent, waiting for reply or timeout
 *   0                    -- reply received successfully
 *   -ETIMEDOUT           -- timeout fired before reply arrived
 *   -EIO                 -- reply arrived but XDR decode failed
 */
#define CB_PENDING_INFLIGHT (-EINPROGRESS)
#define CB_PENDING_RETRY_READY (INT_MIN + 1)

struct cb_pending {
	_Atomic uint32_t cp_refs;
	struct task *cp_task; /* paused compound's task */
	struct compound *cp_compound; /* paused compound */
	nfs_cb_opnum4 cp_op; /* which CB (CB_GETATTR, etc.) */
	CB_COMPOUND4res cp_res; /* decoded reply from client */
	_Atomic int cp_status; /* see values above */
	uint32_t cp_xid; /* XID for timeout unregistration */

	/* Timeout list linkage (protected by cb_timeout mutex). */
	struct cb_pending *cp_next;
	struct cb_pending *cp_prev;
	uint64_t cp_deadline_ns; /* CLOCK_MONOTONIC deadline */
	uint64_t cp_hard_deadline_ns; /* optional caller's earlier deadline */
	bool cp_retry_wait;
	uint32_t cp_retry_count;
	/* A completion during submission waits until the sender releases rt. */
	_Atomic int cp_submit_state;
	/* Optional transport submission seam for deterministic callback tests. */
	int (*cp_submit)(struct rpc_trans *rt);
	uint32_t (*cp_resume_action)(struct compound *compound);
	/*
	 * Completion hook for a callback with no paused task (cp_task
	 * NULL), e.g. a probe-driven recall.  Called in place of
	 * task_resume(); must not block or take cb_timeout's mutex.
	 */
	void (*cp_complete)(struct cb_pending *cp);
	void *cp_complete_arg;
	struct inode *cp_barrier_inode;
	uint64_t cp_dirty_epoch;
	clientid4 cp_recall_clientid;
	stateid4 cp_recall_stateid;
	/*
	 * Client a file-scope CB_LAYOUTRECALL is outstanding to, counted in
	 * its nc_layout_recalls_inflight until the last cb_pending_free().
	 * Covers DELAY resends that reuse this cb_pending.
	 */
	struct nfs4_client *cp_recall_nc;
};

struct cb_pending *cb_pending_alloc(struct task *task,
				    struct compound *compound,
				    nfs_cb_opnum4 op);
void cb_pending_free(struct cb_pending *cp);
void cb_pending_get(struct cb_pending *cp);
void cb_pending_resume(struct cb_pending *cp);

/*
 * cb_pending_try_complete -- atomically transition cp_status from
 * CB_PENDING_INFLIGHT to @status.  Returns true if this caller won
 * the race and should call task_resume; false if the other path
 * (reply handler or timeout) already completed this cb_pending.
 */
static inline int cb_pending_try_complete(struct cb_pending *cp, int status)
{
	int expected = CB_PENDING_INFLIGHT;

	return atomic_compare_exchange_strong_explicit(&cp->cp_status,
						       &expected, status,
						       memory_order_acq_rel,
						       memory_order_relaxed);
}

/* ------------------------------------------------------------------ */
/* CB reply handler -- called by the RPC REPLY dispatcher               */
/* ------------------------------------------------------------------ */

int cb_reply_handler(struct rpc_trans *rt);

/* ------------------------------------------------------------------ */
/* Fire-and-forget callbacks                                           */
/* ------------------------------------------------------------------ */

/*
 * nfs4_cb_recall -- send CB_RECALL, fire-and-forget.
 * Callers must return NFS4ERR_DELAY after this call.
 */
int nfs4_cb_recall(struct nfs4_session *session, const stateid4 *stateid,
		   const nfs_fh4 *fh, int truncate);

/*
 * One device-notification item for CB_NOTIFY_DEVICEID (RFC 8881
 * sec 20.12).  cdn_immediate is consumed only when cdn_type is
 * NOTIFY_DEVICEID4_CHANGE; DELETE bodies do not carry it.
 */
struct nfs4_cb_devnotify {
	layouttype4 cdn_layout_type;
	notify_deviceid_type4 cdn_type;
	deviceid4 cdn_deviceid;
	bool cdn_immediate;
};

/*
 * nfs4_cb_notify_deviceid_send -- send one CB_COMPOUND{CB_SEQUENCE,
 * CB_NOTIFY_DEVICEID} carrying `count` notify4 items, fire-and-forget
 * (notifications are one-way; the client's status is not consulted).
 *
 * The server MUST NOT send DELETE while the client holds a layout
 * referring to the deviceID (sec 20.12); that policy belongs to the
 * caller -- the probe trigger deliberately violates it to drive
 * client race handling, so this primitive does not enforce it.
 */
int nfs4_cb_notify_deviceid_send(struct nfs4_session *session,
				 const struct nfs4_cb_devnotify *items,
				 uint32_t count);

/*
 * nfs4_notify_deviceid_subscribers -- fan one CHANGE/DELETE out to
 * every subscribed client (defined in layout.c beside the
 * deviceid <-> dstore mapping).  Returns callbacks queued.
 */
unsigned int nfs4_notify_deviceid_subscribers(struct server_state *ss,
					      layouttype4 layout_type,
					      notify_deviceid_type4 type,
					      uint32_t dstore_id,
					      bool immediate);

/*
 * nfs4_notify_deviceid_subscribers_all -- one batched CB_COMPOUND per
 * client covering every deviceID it subscribed to (multi-item
 * notify4 array).  Returns callbacks queued.
 */
unsigned int nfs4_notify_deviceid_subscribers_all(struct server_state *ss,
						  layouttype4 layout_type,
						  notify_deviceid_type4 type,
						  bool immediate);

/* ------------------------------------------------------------------ */
/* Wait-for-reply callbacks                                            */
/* ------------------------------------------------------------------ */

/*
 * nfs4_cb_getattr_send -- send CB_GETATTR and register for reply.
 *
 * The caller must have already called task_pause() on the compound.
 * When the reply arrives (or timeout fires), task_resume() is called
 * and the compound's resume callback reads cp->cp_res / cp->cp_status.
 *
 * cp must have been allocated by cb_pending_alloc().  The caller's
 * resume callback is responsible for calling cb_pending_free().
 */
int nfs4_cb_getattr_send(struct nfs4_session *session, const nfs_fh4 *fh,
			 const bitmap4 *attr_request, struct cb_pending *cp);

/*
 * nfs4_cb_layoutrecall_send -- send CB_LAYOUTRECALL and register for reply.
 *
 * Per-file recall only (LAYOUTRECALL4_FILE).  The caller must have
 * already called task_pause().  On timeout, the caller should fence
 * the data server files (rotate synthetic uid/gid) and revoke the
 * layout stateid.
 */
int nfs4_cb_layoutrecall_send(struct nfs4_session *session,
			      layouttype4 layout_type, layoutiomode4 iomode,
			      int changed, const nfs_fh4 *fh, uint64_t offset,
			      uint64_t length, const stateid4 *lo_stateid,
			      struct cb_pending *cp);

/*
 * nfs4_cb_layoutrecall_send_recall -- as nfs4_cb_layoutrecall_send,
 * but the caller supplies the whole layoutrecall4 body, so FSID and
 * ALL recalls (RFC 8881 sec 20.3) can be sent.  The body is copied
 * during XDR encode; it need not outlive the call.
 */
int nfs4_cb_layoutrecall_send_recall(struct nfs4_session *session,
				     layouttype4 layout_type,
				     layoutiomode4 iomode, int changed,
				     const layoutrecall4 *recall,
				     struct cb_pending *cp);

/*
 * nfs4_cb_layoutrecall_fnf -- fire-and-forget variant of
 * nfs4_cb_layoutrecall_send.  Same wire shape, no caller wait for
 * the ack.  Used by the migration-commit path
 * which queues recalls to every external client whose cached
 * layout includes a now-removed DRAINING DS without blocking
 * PROXY_DONE on the responses.
 */
int nfs4_cb_layoutrecall_fnf(struct nfs4_session *session,
			     layouttype4 layout_type, layoutiomode4 iomode,
			     int changed, const nfs_fh4 *fh, uint64_t offset,
			     uint64_t length, const stateid4 *lo_stateid);

/* ------------------------------------------------------------------ */
/* Timeout infrastructure                                              */
/* ------------------------------------------------------------------ */

int cb_timeout_init(void);
void cb_timeout_fini(void);
void cb_timeout_register(struct cb_pending *cp);
void cb_timeout_unregister(struct cb_pending *cp);
bool cb_timeout_expire(struct cb_pending *cp);
void cb_retry_register(struct cb_pending *cp, uint64_t delay_ns);

#endif /* _REFFS_NFS4_CB_H */
