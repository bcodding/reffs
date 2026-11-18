/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <rpc/rpc.h>
#include <rpc/auth_unix.h>

#include "nfsv3_xdr.h"
#include "fake_ds3.h"

/*
 * libtirpc's dispatch callback carries no user pointer, so one
 * instance at a time.
 */
static struct fake_ds3 *g_fd;
static pthread_t g_thread;
static _Atomic bool g_stop;
static SVCXPRT *g_xprt;

static void fake_delay(const struct fake_ds3 *fd)
{
	if (fd->fd_delay_ms) {
		struct timespec ts = {
			.tv_sec = fd->fd_delay_ms / 1000,
			.tv_nsec = (long)(fd->fd_delay_ms % 1000) * 1000000L,
		};

		clock_nanosleep(CLOCK_MONOTONIC, 0, &ts, NULL);
	}
}

static void fake_write(SVCXPRT *xprt)
{
	struct fake_ds3 *fd = g_fd;
	WRITE3args args;
	WRITE3res res;

	memset(&args, 0, sizeof(args));
	memset(&res, 0, sizeof(res));

	if (!svc_getargs(xprt, (xdrproc_t)xdr_WRITE3args, (caddr_t)&args)) {
		svcerr_decode(xprt);
		return;
	}

	fd->fd_writes++;
	fd->fd_last_stable = (uint32_t)args.stable;
	fake_delay(fd);

	res.status = (nfsstat3)fd->fd_status;
	if (res.status == NFS3_OK) {
		uint32_t n = args.data.data_len;

		if (fd->fd_write_max && n > fd->fd_write_max)
			n = fd->fd_write_max;
		if (args.offset >= FAKE_DS3_SIZE)
			n = 0;
		else if (args.offset + n > FAKE_DS3_SIZE)
			n = (uint32_t)(FAKE_DS3_SIZE - args.offset);

		if (n) {
			memcpy(fd->fd_data + args.offset, args.data.data_val,
			       n);
			if (args.offset + n > fd->fd_size)
				fd->fd_size = args.offset + n;
		}

		res.WRITE3res_u.resok.count = n;
		res.WRITE3res_u.resok.committed = (stable_how)fd->fd_committed;
		memcpy(res.WRITE3res_u.resok.verf, fd->fd_write_verf,
		       NFS3_WRITEVERFSIZE);

		/* Times that move with every WRITE. */
		post_op_attr *after = &res.WRITE3res_u.resok.file_wcc.after;
		fattr3 *fa = &after->post_op_attr_u.attributes;

		after->attributes_follow = true;
		fa->type = NF3REG;
		fa->size = fd->fd_size;
		fa->mtime.seconds = fd->fd_writes;
		fa->ctime.seconds = fd->fd_writes;
	}

	svc_sendreply(xprt, (xdrproc_t)xdr_WRITE3res, (caddr_t)&res);
	svc_freeargs(xprt, (xdrproc_t)xdr_WRITE3args, (caddr_t)&args);
}

static void fake_read(SVCXPRT *xprt)
{
	struct fake_ds3 *fd = g_fd;
	READ3args args;
	READ3res res;

	memset(&args, 0, sizeof(args));
	memset(&res, 0, sizeof(res));

	if (!svc_getargs(xprt, (xdrproc_t)xdr_READ3args, (caddr_t)&args)) {
		svcerr_decode(xprt);
		return;
	}

	fd->fd_reads++;
	fake_delay(fd);

	res.status = (nfsstat3)fd->fd_status;
	if (res.status == NFS3_OK) {
		uint32_t n = args.count;

		if (args.offset >= fd->fd_size)
			n = 0;
		else if (args.offset + n > fd->fd_size)
			n = (uint32_t)(fd->fd_size - args.offset);
		if (fd->fd_read_max && n > fd->fd_read_max)
			n = fd->fd_read_max;

		res.READ3res_u.resok.count = n;
		res.READ3res_u.resok.eof = (args.offset + n >= fd->fd_size);
		res.READ3res_u.resok.data.data_len = n;
		res.READ3res_u.resok.data.data_val =
			(char *)fd->fd_data + (n ? args.offset : 0);
	}

	svc_sendreply(xprt, (xdrproc_t)xdr_READ3res, (caddr_t)&res);
	svc_freeargs(xprt, (xdrproc_t)xdr_READ3args, (caddr_t)&args);
}

static void fake_commit(SVCXPRT *xprt)
{
	struct fake_ds3 *fd = g_fd;
	COMMIT3args args;
	COMMIT3res res;

	memset(&args, 0, sizeof(args));
	memset(&res, 0, sizeof(res));

	if (!svc_getargs(xprt, (xdrproc_t)xdr_COMMIT3args, (caddr_t)&args)) {
		svcerr_decode(xprt);
		return;
	}

	fd->fd_commits++;
	fd->fd_last_commit_offset = args.offset;
	fd->fd_last_commit_count = args.count;

	res.status = (nfsstat3)fd->fd_commit_status;
	if (res.status == NFS3_OK)
		memcpy(res.COMMIT3res_u.resok.verf, fd->fd_commit_verf,
		       NFS3_WRITEVERFSIZE);

	svc_sendreply(xprt, (xdrproc_t)xdr_COMMIT3res, (caddr_t)&res);
	svc_freeargs(xprt, (xdrproc_t)xdr_COMMIT3args, (caddr_t)&args);
}

static _Atomic int g_last_sock = -1;
static uint16_t g_last_peer;

void fake_ds3_drop_conn(struct fake_ds3 *fd __attribute__((unused)))
{
	int sock = atomic_load_explicit(&g_last_sock, memory_order_acquire);

	if (sock >= 0)
		shutdown(sock, SHUT_RDWR);
}

static void fake_dispatch(struct svc_req *rqstp, SVCXPRT *xprt)
{
	struct fake_ds3 *fd = g_fd;
	struct sockaddr_in peer;
	socklen_t plen = sizeof(peer);

	/* A new source port is a new connection. */
	if (!getpeername(xprt->xp_fd, (struct sockaddr *)&peer, &plen) &&
	    peer.sin_port != g_last_peer) {
		g_last_peer = peer.sin_port;
		fd->fd_conns++;
	}
	atomic_store_explicit(&g_last_sock, xprt->xp_fd, memory_order_release);

	if (rqstp->rq_cred.oa_flavor == AUTH_SYS) {
		struct authunix_parms *aup =
			(struct authunix_parms *)rqstp->rq_clntcred;

		fd->fd_last_uid = aup->aup_uid;
		fd->fd_last_gid = aup->aup_gid;
	}

	switch (rqstp->rq_proc) {
	case NFSPROC3_NULL:
		svc_sendreply(xprt, (xdrproc_t)(void *)xdr_void, NULL);
		break;
	case NFSPROC3_READ:
		fake_read(xprt);
		break;
	case NFSPROC3_WRITE:
		fake_write(xprt);
		break;
	case NFSPROC3_COMMIT:
		fake_commit(xprt);
		break;
	default:
		svcerr_noproc(xprt);
		break;
	}
}

static void *fake_thread(void *arg __attribute__((unused)))
{
	while (!atomic_load_explicit(&g_stop, memory_order_acquire)) {
		int n = svc_max_pollfd;
		struct pollfd fds[64];

		if (n > 64)
			n = 64;
		memcpy(fds, svc_pollfd, (size_t)n * sizeof(fds[0]));

		int r = poll(fds, (nfds_t)n, 20);

		if (r > 0)
			svc_getreq_poll(fds, r);
	}
	return NULL;
}

struct fake_ds3 *fake_ds3_start(void)
{
	struct sockaddr_in sin = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	socklen_t slen = sizeof(sin);
	struct fake_ds3 *fd;
	int sock;

	if (g_fd)
		return NULL;

	fd = calloc(1, sizeof(*fd));
	if (!fd)
		return NULL;
	fd->fd_committed = FILE_SYNC;

	sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock < 0)
		goto err;
	/* svctcp_create does not listen on a socket it is handed. */
	if (bind(sock, (struct sockaddr *)&sin, sizeof(sin)) < 0 ||
	    getsockname(sock, (struct sockaddr *)&sin, &slen) < 0 ||
	    listen(sock, 16) < 0)
		goto err_sock;
	fd->fd_port = ntohs(sin.sin_port);

	g_xprt = svctcp_create(sock, 0, 0);
	if (!g_xprt)
		goto err_sock;

	g_fd = fd;
	/* Protocol 0: do not register with rpcbind. */
	if (!svc_register(g_xprt, NFS3_PROGRAM, NFS_V3, fake_dispatch, 0))
		goto err_xprt;

	atomic_store_explicit(&g_stop, false, memory_order_release);
	atomic_store_explicit(&g_last_sock, -1, memory_order_release);
	g_last_peer = 0;
	if (pthread_create(&g_thread, NULL, fake_thread, NULL))
		goto err_xprt;

	return fd;

err_xprt:
	g_fd = NULL;
	svc_destroy(g_xprt);
	g_xprt = NULL;
	free(fd);
	return NULL;
err_sock:
	close(sock);
err:
	free(fd);
	return NULL;
}

void fake_ds3_stop(struct fake_ds3 *fd)
{
	if (!fd)
		return;

	atomic_store_explicit(&g_stop, true, memory_order_release);
	pthread_join(g_thread, NULL);

	/* Reap connections the clients have already closed. */
	for (int i = 0; i < 5; i++) {
		int n = svc_max_pollfd;
		struct pollfd fds[64];

		if (n > 64)
			n = 64;
		memcpy(fds, svc_pollfd, (size_t)n * sizeof(fds[0]));

		int r = poll(fds, (nfds_t)n, 0);

		if (r <= 0)
			break;
		svc_getreq_poll(fds, r);
	}

	/*
	 * No svc_unregister: it would ask the host's rpcbind to drop
	 * NFS v3, which a real server on this machine may have set.  The
	 * dispatch entry stays; the next start registers the same one.
	 */
	svc_destroy(g_xprt);
	g_xprt = NULL;
	g_fd = NULL;
	free(fd);
}
