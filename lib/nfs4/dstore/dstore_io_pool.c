/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nfsv42_xdr.h"
#include "ec_client.h"
#include "reffs/dstore.h"
#include "reffs/dstore_io_pool.h"

struct dstore_io_conn {
	struct ds_conn dic_dc; /* first: what the caller is handed */
	struct dstore_io_conn *dic_next;
	uint64_t dic_gen; /* ds_io_gen when it connected */
	uint32_t dic_uid;
	uint32_t dic_gid;
	bool dic_reused;
};

static struct dstore_io_conn *to_conn(struct ds_conn *dc)
{
	return caa_container_of(dc, struct dstore_io_conn, dic_dc);
}

static void conn_close(struct dstore_io_conn *dic)
{
	ds_disconnect(&dic->dic_dc);
	free(dic);
}

void dstore_io_pool_init(struct dstore *ds)
{
	pthread_mutex_init(&ds->ds_io_mutex, NULL);
}

void dstore_io_pool_fini(struct dstore *ds)
{
	dstore_io_pool_drain(ds);
	pthread_mutex_destroy(&ds->ds_io_mutex);
}

void dstore_io_pool_drain(struct dstore *ds)
{
	struct dstore_io_conn *list;

	pthread_mutex_lock(&ds->ds_io_mutex);
	ds->ds_io_gen++;
	list = ds->ds_io_idle;
	ds->ds_io_idle = NULL;
	ds->ds_io_nidle = 0;
	pthread_mutex_unlock(&ds->ds_io_mutex);

	while (list) {
		struct dstore_io_conn *next = list->dic_next;

		conn_close(list);
		list = next;
	}
}

uint32_t dstore_io_pool_idle(struct dstore *ds)
{
	uint32_t n;

	pthread_mutex_lock(&ds->ds_io_mutex);
	n = ds->ds_io_nidle;
	pthread_mutex_unlock(&ds->ds_io_mutex);
	return n;
}

bool dstore_io_reused(struct ds_conn *dc)
{
	return to_conn(dc)->dic_reused;
}

int dstore_io_checkout(struct dstore *ds, uint32_t uid, uint32_t gid,
		       bool fresh, struct ds_conn **out)
{
	struct dstore_io_conn *dic = NULL;
	struct ec_device dev;
	uint64_t gen;
	int ret;

	/* The renewal thread already knows; do not wait out a timeout. */
	if (!dstore_is_connected(ds))
		return -ENOTCONN;

	pthread_mutex_lock(&ds->ds_io_mutex);
	gen = ds->ds_io_gen;
	if (!fresh && ds->ds_io_idle) {
		dic = ds->ds_io_idle;
		ds->ds_io_idle = dic->dic_next;
		ds->ds_io_nidle--;
	}
	pthread_mutex_unlock(&ds->ds_io_mutex);

	if (dic) {
		dic->dic_next = NULL;
		dic->dic_reused = true;
		dic->dic_dc.dc_xprt_failed = false;
		/* A fence rotates the uid; the connection outlives it. */
		if (dic->dic_uid == uid && dic->dic_gid == gid) {
			*out = &dic->dic_dc;
			return 0;
		}
		if (!ds_conn_set_cred(&dic->dic_dc, uid, gid)) {
			dic->dic_uid = uid;
			dic->dic_gid = gid;
			*out = &dic->dic_dc;
			return 0;
		}
		conn_close(dic);
	}

	dic = calloc(1, sizeof(*dic));
	if (!dic)
		return -ENOMEM;

	memset(&dev, 0, sizeof(dev));
	snprintf(dev.ed_host, sizeof(dev.ed_host), "%s",
		 ds->ds_ip[0] ? ds->ds_ip : ds->ds_address);
	dev.ed_port = ds->ds_port;

	ret = ds_connect_timeout(&dic->dic_dc, &dev, uid, gid,
				 DSTORE_IO_TIMEOUT_SEC);
	if (ret) {
		free(dic);
		return ret;
	}
	dic->dic_dc.dc_timeout_sec = DSTORE_IO_TIMEOUT_SEC;
	dic->dic_gen = gen;
	dic->dic_uid = uid;
	dic->dic_gid = gid;
	*out = &dic->dic_dc;
	return 0;
}

void dstore_io_checkin(struct dstore *ds, struct ds_conn *dc, bool ok)
{
	struct dstore_io_conn *dic = to_conn(dc);

	pthread_mutex_lock(&ds->ds_io_mutex);
	if (ok && dic->dic_gen == ds->ds_io_gen &&
	    ds->ds_io_nidle < DSTORE_IO_POOL_MAX) {
		dic->dic_next = ds->ds_io_idle;
		ds->ds_io_idle = dic;
		ds->ds_io_nidle++;
		dic = NULL;
	}
	pthread_mutex_unlock(&ds->ds_io_mutex);

	if (dic)
		conn_close(dic);
}
