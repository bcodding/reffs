/* SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com> */
/* SPDX-License-Identifier: AGPL-3.0-or-later */

/*
 * Data connections to an NFSv3 dstore, kept between requests.
 *
 * The dstore's own CLIENT (ds_clnt) carries control operations as
 * root under ds_clnt_mutex.  Data I/O for a client runs as the
 * layout's fenced uid/gid and must not queue behind that mutex, so it
 * has connections of its own.  A connection is owned by one caller
 * from checkout to checkin; no lock is held across an RPC.
 *
 *   (none) --connect--> OUT --checkin ok, current, room--> IDLE
 *   IDLE --checkout--> OUT
 *   OUT --checkin !ok | drained since checkout | pool full--> closed
 *   IDLE --drain--> closed
 */

#ifndef _REFFS_DSTORE_IO_POOL_H
#define _REFFS_DSTORE_IO_POOL_H

#include <stdbool.h>
#include <stdint.h>

struct ds_conn;
struct dstore;

#define DSTORE_IO_POOL_MAX 8
#define DSTORE_IO_TIMEOUT_SEC 10

/* Called from dstore_alloc() and the dstore's RCU free. */
void dstore_io_pool_init(struct dstore *ds);
void dstore_io_pool_fini(struct dstore *ds);

/*
 * A connection to ds that sends AUTH_SYS uid/gid.  The caller holds a
 * dstore ref until checkin.  fresh skips the idle list.
 *
 * Returns 0, -ENOTCONN when the dstore is known to be down, -ENOMEM,
 * or the connect's -errno.
 */
int dstore_io_checkout(struct dstore *ds, uint32_t uid, uint32_t gid,
		       bool fresh, struct ds_conn **out);

/* ok: the connection is still usable; see ds_conn.dc_xprt_failed. */
void dstore_io_checkin(struct dstore *ds, struct ds_conn *dc, bool ok);

/* Whether dc came off the idle list, where it may have died unseen. */
bool dstore_io_reused(struct ds_conn *dc);

/* Close every idle connection; those checked out close at checkin. */
void dstore_io_pool_drain(struct dstore *ds);

uint32_t dstore_io_pool_idle(struct dstore *ds);

#endif /* _REFFS_DSTORE_IO_POOL_H */
