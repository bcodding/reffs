/* SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com> */
/* SPDX-License-Identifier: AGPL-3.0-or-later */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

/*
 * NFSv3 data server I/O for the EC demo client.
 *
 * Connects to a data server with AUTH_SYS credentials (synthetic
 * uid/gid from the Flex Files layout) and does READ/WRITE using
 * the filehandle from LAYOUTGET.
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <rpc/rpc.h>
#include <rpc/auth.h>

#include "reffs/source_bind.h"

#include "nfsv3_xdr.h"
#include "ec_client.h"
#include "ec_pipeline.h"

#define DS_RPC_TIMEOUT_SEC 30

/* ------------------------------------------------------------------ */
/* Connect / disconnect                                                */
/* ------------------------------------------------------------------ */

int ds_connect(struct ds_conn *dc, const struct ec_device *dev, uint32_t uid,
	       uint32_t gid, const char *source_ip)
{
	memset(dc, 0, sizeof(*dc));

	bool want_manual = (dev->ed_port > 0 && dev->ed_port != 2049) ||
			   (source_ip && source_ip[0] != '\0');

	/*
	 * Two paths:
	 *
	 *   1. Non-default port OR source_ip set -- own the socket so we
	 *      can either bypass portmap (non-default port; cross-host
	 *      bench setups pack multiple DSes on one host with
	 *      register_with_rpcbind=false) or bind() the local source
	 *      address before connect.  Default to port 2049 when only
	 *      source_ip is set.  This is the only way to control the
	 *      source: libtirpc's clnt_create internally creates and
	 *      connects the socket itself and offers no hook to override
	 *      the source.
	 *
	 *   2. Default port (2049) AND no source_ip -- hand the host
	 *      string to libtirpc's portmap-driven path.  Byte-identical
	 *      to the pre-source-IP behaviour.
	 */
	if (want_manual) {
		struct sockaddr_in sin;
		struct addrinfo hints = {
			.ai_family = AF_INET,
			.ai_socktype = SOCK_STREAM,
		};
		struct addrinfo *res = NULL;

		if (getaddrinfo(dev->ed_host, NULL, &hints, &res) != 0 || !res)
			return -ECONNREFUSED;

		sin = *(struct sockaddr_in *)res->ai_addr;
		freeaddrinfo(res);
		sin.sin_port = htons(dev->ed_port ? dev->ed_port : 2049);

		int fd = -1;

		if (source_ip && source_ip[0] != '\0') {
			/*
			 * Set up the socket ourselves so source_bind +
			 * connect can run before handing the connected fd
			 * to clnttcp_create.
			 */
			fd = socket(AF_INET, SOCK_STREAM, 0);
			if (fd < 0)
				return -ECONNREFUSED;
			if (source_bind(fd, source_ip, "ds_connect") < 0) {
				close(fd);
				return -ECONNREFUSED;
			}
			if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) <
			    0) {
				close(fd);
				return -ECONNREFUSED;
			}
		} else {
			fd = RPC_ANYSOCK;
		}

		dc->dc_clnt =
			clnttcp_create(&sin, NFS3_PROGRAM, NFS_V3, &fd, 0, 0);
		if (!dc->dc_clnt && fd >= 0)
			close(fd);
	} else {
		dc->dc_clnt =
			clnt_create(dev->ed_host, NFS3_PROGRAM, NFS_V3, "tcp");
	}
	if (!dc->dc_clnt)
		return -ECONNREFUSED;

	/* Set AUTH_SYS with the synthetic uid/gid from the layout. */
	AUTH *auth = authunix_create("ec_demo", uid, gid, 0, NULL);

	if (auth) {
		auth_destroy(dc->dc_clnt->cl_auth);
		dc->dc_clnt->cl_auth = auth;
	}

	return 0;
}

void ds_disconnect(struct ds_conn *dc)
{
	if (dc->dc_clnt) {
		/* clnt_destroy does not free the AUTH handle. */
		if (dc->dc_clnt->cl_auth)
			auth_destroy(dc->dc_clnt->cl_auth);
		clnt_destroy(dc->dc_clnt);
		dc->dc_clnt = NULL;
	}
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

static nfs_fh3 make_fh3(const uint8_t *fh, uint32_t len)
{
	nfs_fh3 f;

	f.data.data_val = (char *)fh;
	f.data.data_len = len;
	return f;
}

static struct timeval ds_timeout(const struct ds_conn *dc)
{
	struct timeval tv = {
		.tv_sec = dc->dc_timeout_sec ? dc->dc_timeout_sec :
					       DS_RPC_TIMEOUT_SEC,
		.tv_usec = 0,
	};

	return tv;
}

static int rpc_stat_to_errno(enum clnt_stat rpc_stat)
{
	return rpc_stat == RPC_TIMEDOUT ? -ETIMEDOUT : -EIO;
}

static int nfs3_to_errno(nfsstat3 status)
{
	switch (status) {
	case NFS3_OK:
		return 0;
	case NFS3ERR_NOSPC:
		return -ENOSPC;
	case NFS3ERR_DQUOT:
		return -EDQUOT;
	case NFS3ERR_FBIG:
		return -EFBIG;
	case NFS3ERR_ACCES:
	case NFS3ERR_PERM:
		return -EACCES;
	case NFS3ERR_STALE:
	case NFS3ERR_BADHANDLE:
		return -ESTALE;
	case NFS3ERR_ROFS:
		return -EROFS;
	default:
		return -EIO;
	}
}

int ds_conn_set_cred(struct ds_conn *dc, uint32_t uid, uint32_t gid)
{
	AUTH *auth;

	if (!dc->dc_clnt)
		return -ENOTCONN;

	auth = authunix_create("reffs", uid, gid, 0, NULL);
	if (!auth)
		return -ENOMEM;

	auth_destroy(dc->dc_clnt->cl_auth);
	dc->dc_clnt->cl_auth = auth;
	return 0;
}

/*
 * ds_connect() leaves the connect to libtirpc, which blocks for as
 * long as the kernel does.  A server thread cannot wait that out.
 */
int ds_connect_timeout(struct ds_conn *dc, const struct ec_device *dev,
		       uint32_t uid, uint32_t gid, uint32_t timeout_sec)
{
	struct addrinfo hints = {
		.ai_family = AF_INET,
		.ai_socktype = SOCK_STREAM,
	};
	struct addrinfo *res = NULL;
	struct sockaddr_in sin;
	int fd, flags, ret;

	/*
	 * NOT_NOW_BROWN_COW: port 0 means "ask the portmapper", which
	 * libtirpc does on its own socket with no bound on the connect.
	 */
	if (dev->ed_port == 0 || timeout_sec == 0)
		return ds_connect(dc, dev, uid, gid, NULL);

	memset(dc, 0, sizeof(*dc));

	if (getaddrinfo(dev->ed_host, NULL, &hints, &res) != 0 || !res)
		return -ECONNREFUSED;
	sin = *(struct sockaddr_in *)res->ai_addr;
	freeaddrinfo(res);
	sin.sin_port = htons(dev->ed_port);

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return -ECONNREFUSED;

	flags = fcntl(fd, F_GETFL, 0);
	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
		close(fd);
		return -ECONNREFUSED;
	}

	ret = 0;
	if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
		struct pollfd pfd = { .fd = fd, .events = POLLOUT };
		socklen_t slen = sizeof(ret);
		int n;

		if (errno != EINPROGRESS) {
			close(fd);
			return -ECONNREFUSED;
		}
		n = poll(&pfd, 1, (int)timeout_sec * 1000);
		if (n == 0) {
			close(fd);
			return -ETIMEDOUT;
		}
		if (n < 0 ||
		    getsockopt(fd, SOL_SOCKET, SO_ERROR, &ret, &slen) < 0 ||
		    ret != 0) {
			close(fd);
			return -ECONNREFUSED;
		}
	}

	/*
	 * libtirpc bounds the wait for a reply but sends with a plain
	 * write(), which blocks once a peer that stopped reading has
	 * filled the socket buffer.
	 */
	struct timeval snd = { .tv_sec = timeout_sec };

	if (fcntl(fd, F_SETFL, flags) < 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd, sizeof(snd)) < 0) {
		close(fd);
		return -ECONNREFUSED;
	}

	dc->dc_clnt = clnttcp_create(&sin, NFS3_PROGRAM, NFS_V3, &fd, 0, 0);
	if (!dc->dc_clnt) {
		close(fd);
		return -ECONNREFUSED;
	}
	/* A socket handed to libtirpc is not closed on destroy unless asked. */
	clnt_control(dc->dc_clnt, CLSET_FD_CLOSE, NULL);

	dc->dc_timeout_sec = timeout_sec;
	ret = ds_conn_set_cred(dc, uid, gid);
	if (ret) {
		ds_disconnect(dc);
		return ret;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* WRITE                                                               */
/* ------------------------------------------------------------------ */

int ds_write_reply(struct ds_conn *dc, const uint8_t *fh, uint32_t fh_len,
		   uint64_t offset, const uint8_t *data, uint32_t len,
		   struct ds_write_result *reply)
{
	WRITE3args args;
	WRITE3res res;
	enum clnt_stat rpc_stat;
	int ret;

	memset(&args, 0, sizeof(args));
	memset(&res, 0, sizeof(res));

	args.file = make_fh3(fh, fh_len);
	args.offset = offset;
	args.count = len;
	args.stable = FILE_SYNC;
	args.data.data_val = (char *)data;
	args.data.data_len = len;

	rpc_stat = clnt_call(dc->dc_clnt, NFSPROC3_WRITE,
			     (xdrproc_t)xdr_WRITE3args, (caddr_t)&args,
			     (xdrproc_t)xdr_WRITE3res, (caddr_t)&res,
			     ds_timeout(dc));

	if (rpc_stat != RPC_SUCCESS) {
		ec_logf(EC_LOG_ERR, "ds_write: clnt_call failed: rpc_stat=%d\n",
			rpc_stat);
		xdr_free((xdrproc_t)xdr_WRITE3res, (caddr_t)&res);
		dc->dc_xprt_failed = true;
		return rpc_stat_to_errno(rpc_stat);
	}

	if (res.status != NFS3_OK) {
		ec_logf(EC_LOG_ERR, "ds_write: NFS3 error: status=%d\n",
			res.status);
		ret = nfs3_to_errno(res.status);
		xdr_free((xdrproc_t)xdr_WRITE3res, (caddr_t)&res);
		return ret;
	}

	WRITE3resok *resok = &res.WRITE3res_u.resok;

	reply->dwr_count = resok->count > len ? len : resok->count;
	reply->dwr_committed = (uint32_t)resok->committed;
	memcpy(reply->dwr_verf, resok->verf, sizeof(reply->dwr_verf));
	reply->dwr_attrs = resok->file_wcc.after.attributes_follow;
	if (reply->dwr_attrs) {
		const fattr3 *fa =
			&resok->file_wcc.after.post_op_attr_u.attributes;

		reply->dwr_size = fa->size;
		reply->dwr_mtime.tv_sec = fa->mtime.seconds;
		reply->dwr_mtime.tv_nsec = fa->mtime.nseconds;
		reply->dwr_ctime.tv_sec = fa->ctime.seconds;
		reply->dwr_ctime.tv_nsec = fa->ctime.nseconds;
	}

	xdr_free((xdrproc_t)xdr_WRITE3res, (caddr_t)&res);
	return 0;
}

int ds_commit(struct ds_conn *dc, const uint8_t *fh, uint32_t fh_len,
	      uint64_t offset, uint32_t count, uint8_t verf[8])
{
	COMMIT3args args;
	COMMIT3res res;
	enum clnt_stat rpc_stat;
	int ret;

	memset(&args, 0, sizeof(args));
	memset(&res, 0, sizeof(res));

	args.file = make_fh3(fh, fh_len);
	args.offset = offset;
	args.count = count;

	rpc_stat = clnt_call(dc->dc_clnt, NFSPROC3_COMMIT,
			     (xdrproc_t)xdr_COMMIT3args, (caddr_t)&args,
			     (xdrproc_t)xdr_COMMIT3res, (caddr_t)&res,
			     ds_timeout(dc));

	if (rpc_stat != RPC_SUCCESS) {
		xdr_free((xdrproc_t)xdr_COMMIT3res, (caddr_t)&res);
		dc->dc_xprt_failed = true;
		return rpc_stat_to_errno(rpc_stat);
	}

	if (res.status != NFS3_OK) {
		ret = nfs3_to_errno(res.status);
		xdr_free((xdrproc_t)xdr_COMMIT3res, (caddr_t)&res);
		return ret;
	}

	if (verf)
		memcpy(verf, res.COMMIT3res_u.resok.verf, NFS3_WRITEVERFSIZE);

	xdr_free((xdrproc_t)xdr_COMMIT3res, (caddr_t)&res);
	return 0;
}

int ds_write_stable_reply(struct ds_conn *dc, const uint8_t *fh,
			  uint32_t fh_len, uint64_t offset, const uint8_t *data,
			  uint32_t len, struct ds_write_result *reply)
{
	uint8_t cverf[8];
	int ret;

	memset(reply, 0, sizeof(*reply));
	ret = ds_write_reply(dc, fh, fh_len, offset, data, len, reply);
	if (ret)
		return ret;

	if (reply->dwr_committed != FILE_SYNC && reply->dwr_count > 0) {
		ret = ds_commit(dc, fh, fh_len, offset, reply->dwr_count,
				cverf);
		if (ret)
			return ret;
		/* A changed verifier means the DS lost the uncommitted data. */
		if (memcmp(reply->dwr_verf, cverf, sizeof(cverf)))
			return -EIO;
	}

	/* A DS that takes nothing would have the caller retry forever. */
	if (len && reply->dwr_count == 0)
		return -EIO;

	return 0;
}

int ds_write_stable(struct ds_conn *dc, const uint8_t *fh, uint32_t fh_len,
		    uint64_t offset, const uint8_t *data, uint32_t len,
		    uint32_t *nwritten)
{
	struct ds_write_result reply;
	int ret;

	ret = ds_write_stable_reply(dc, fh, fh_len, offset, data, len, &reply);
	if (!ret)
		*nwritten = reply.dwr_count;
	return ret;
}

int ds_write(struct ds_conn *dc, const uint8_t *fh, uint32_t fh_len,
	     uint64_t offset, const uint8_t *data, uint32_t len)
{
	struct ds_write_result reply;

	if (ds_write_reply(dc, fh, fh_len, offset, data, len, &reply))
		return -EIO;

	return reply.dwr_count == len ? 0 : -EIO;
}

/* ------------------------------------------------------------------ */
/* READ                                                                */
/* ------------------------------------------------------------------ */

int ds_read_eof(struct ds_conn *dc, const uint8_t *fh, uint32_t fh_len,
		uint64_t offset, uint8_t *data, uint32_t len, uint32_t *nread,
		bool *eof)
{
	READ3args args;
	READ3res res;
	enum clnt_stat rpc_stat;
	int ret;

	memset(&args, 0, sizeof(args));
	memset(&res, 0, sizeof(res));

	args.file = make_fh3(fh, fh_len);
	args.offset = offset;
	args.count = len;

	rpc_stat = clnt_call(dc->dc_clnt, NFSPROC3_READ,
			     (xdrproc_t)xdr_READ3args, (caddr_t)&args,
			     (xdrproc_t)xdr_READ3res, (caddr_t)&res,
			     ds_timeout(dc));

	if (rpc_stat != RPC_SUCCESS) {
		xdr_free((xdrproc_t)xdr_READ3res, (caddr_t)&res);
		dc->dc_xprt_failed = true;
		return rpc_stat_to_errno(rpc_stat);
	}

	if (res.status != NFS3_OK) {
		ret = nfs3_to_errno(res.status);
		xdr_free((xdrproc_t)xdr_READ3res, (caddr_t)&res);
		return ret;
	}

	READ3resok *resok = &res.READ3res_u.resok;
	uint32_t got = resok->data.data_len;

	if (got > len)
		got = len;
	if (got > 0)
		memcpy(data, resok->data.data_val, got);
	*nread = got;
	if (eof)
		*eof = resok->eof;

	xdr_free((xdrproc_t)xdr_READ3res, (caddr_t)&res);
	return 0;
}

int ds_read(struct ds_conn *dc, const uint8_t *fh, uint32_t fh_len,
	    uint64_t offset, uint8_t *data, uint32_t len, uint32_t *nread)
{
	return ds_read_eof(dc, fh, fh_len, offset, data, len, nread, NULL) ?
		       -EIO :
		       0;
}
