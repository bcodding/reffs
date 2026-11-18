/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * open_upgrade_test.c -- OPEN upgrade share-mode union tests.
 *
 * RFC 8881 S9.9: a second OPEN of a file the client already has
 * open upgrades the existing open stateid; the resulting access and
 * deny are the union of the current modes and the new request.
 *
 * The Linux client does open(O_RDWR) then open(O_RDONLY) on the same
 * file and keeps writing with the upgraded stateid.  reffs replaced
 * BOTH with READ, so the WRITE failed NFS4ERR_OPENMODE while
 * TEST_STATEID said the stateid was fine, and the client retried
 * forever.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <netinet/in.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <check.h>
#include <urcu.h>

#include "nfsv42_xdr.h"
#include "reffs/filehandle.h"
#include "reffs/inode.h"
#include "reffs/rcu.h"
#include "reffs/server.h"
#include "reffs/stateid.h"
#include "reffs/super_block.h"
#include "reffs/vfs.h"
#include "nfs4/client.h"
#include "nfs4/compound.h"
#include "nfs4/ops.h"
#include "nfs4/attr.h"
#include "nfs4/stateid.h"

#include "nfs4_test_harness.h"

/* ------------------------------------------------------------------ */
/* Minimal compound mock (mirrors cm_ctx in open_trunc_test.c)         */
/* ------------------------------------------------------------------ */

#define CM_NOPS 8

struct cm_ctx {
	struct rpc_trans rt;
	struct task task;
	struct compound *compound;
	struct nfs4_client *nc;
};

static struct cm_ctx *cm_alloc(clientid4 clientid, uint8_t verf)
{
	struct cm_ctx *cm = calloc(1, sizeof(*cm));

	ck_assert_ptr_nonnull(cm);

	atomic_store_explicit(&cm->task.t_state, TASK_RUNNING,
			      memory_order_relaxed);
	cm->rt.rt_task = &cm->task;
	cm->rt.rt_fd = -1;

	struct compound *c = calloc(1, sizeof(*c));

	ck_assert_ptr_nonnull(c);
	c->c_rt = &cm->rt;
	c->c_args = calloc(1, sizeof(COMPOUND4args));
	c->c_res = calloc(1, sizeof(COMPOUND4res));
	ck_assert_ptr_nonnull(c->c_args);
	ck_assert_ptr_nonnull(c->c_res);

	c->c_args->argarray.argarray_len = CM_NOPS;
	c->c_args->argarray.argarray_val = calloc(CM_NOPS, sizeof(nfs_argop4));
	ck_assert_ptr_nonnull(c->c_args->argarray.argarray_val);
	c->c_res->resarray.resarray_len = CM_NOPS;
	c->c_res->resarray.resarray_val = calloc(CM_NOPS, sizeof(nfs_resop4));
	ck_assert_ptr_nonnull(c->c_res->resarray.resarray_val);

	c->c_server_state = server_state_find();
	ck_assert_ptr_nonnull(c->c_server_state);

	verifier4 v;
	struct sockaddr_in sin;

	memset(&v, verf, sizeof(v));
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(0x7f000002);
	sin.sin_port = htons(2049);

	cm->nc = nfs4_client_alloc(&v, &sin, 1, clientid, 0);
	ck_assert_ptr_nonnull(cm->nc);
	c->c_nfs4_client = nfs4_client_get(cm->nc);

	c->c_ap.aup_uid = 1000;
	c->c_ap.aup_gid = 1000;

	cm->rt.rt_compound = c;
	cm->compound = c;
	return cm;
}

static void cm_set_inode(struct cm_ctx *cm, struct inode *inode)
{
	struct compound *c = cm->compound;

	super_block_put(c->c_curr_sb);
	c->c_curr_sb = super_block_get(inode->i_sb);

	inode_active_put(c->c_inode);
	c->c_inode = inode;
	inode_active_get(inode);

	c->c_curr_nfh.nfh_sb = inode->i_sb->sb_id;
	c->c_curr_nfh.nfh_ino = inode->i_ino;
}

static void cm_set_op(struct cm_ctx *cm, unsigned int idx, nfs_opnum4 opnum)
{
	ck_assert_uint_lt(idx, cm->compound->c_args->argarray.argarray_len);
	cm->compound->c_args->argarray.argarray_val[idx].argop = opnum;
	cm->compound->c_res->resarray.resarray_val[idx].resop = opnum;
	cm->compound->c_curr_op = (int)idx;
}

static void cm_free(struct cm_ctx *cm)
{
	if (!cm)
		return;
	struct compound *c = cm->compound;

	server_state_put(c->c_server_state);
	inode_active_put(c->c_inode);
	super_block_put(c->c_curr_sb);
	super_block_put(c->c_saved_sb);
	stateid_put(c->c_curr_stid);
	stateid_put(c->c_saved_stid);
	nfs4_client_put(c->c_nfs4_client);
	free(c->c_args->argarray.argarray_val);
	free(c->c_args);
	free(c->c_res->resarray.resarray_val);
	free(c->c_res);
	free(c);
	nfs4_client_put(cm->nc);
	free(cm);
}

/* ------------------------------------------------------------------ */
/* Fixture                                                             */
/* ------------------------------------------------------------------ */

static struct super_block *g_sb;
static struct inode *g_dir;
static char g_name[] = "open_upgrade";

static void setup(void)
{
	struct authunix_parms ap = { .aup_uid = 1000, .aup_gid = 1000 };
	struct inode *file;

	nfs4_test_setup();

	g_sb = super_block_find(SUPER_BLOCK_ROOT_ID);
	ck_assert_ptr_nonnull(g_sb);
	g_dir = inode_find(g_sb, INODE_ROOT_ID);
	ck_assert_ptr_nonnull(g_dir);

	ck_assert_int_eq(
		vfs_create(g_dir, g_name, 0644, &ap, &file, NULL, NULL), 0);
	inode_active_put(file);
}

static void teardown(void)
{
	struct authunix_parms ap = { .aup_uid = 1000, .aup_gid = 1000 };

	vfs_remove(g_dir, g_name, &ap, NULL, NULL);
	inode_active_put(g_dir);
	g_dir = NULL;
	super_block_put(g_sb);
	g_sb = NULL;
	nfs4_test_teardown();
}

/* ------------------------------------------------------------------ */
/* Op helpers                                                          */
/* ------------------------------------------------------------------ */

/* OPEN(CLAIM_NULL, NOCREATE) of g_name from g_dir; current FH -> file. */
static nfsstat4 do_open(struct cm_ctx *cm, unsigned int idx, uint32_t access,
			uint32_t deny, stateid4 *sid_out)
{
	cm_set_inode(cm, g_dir);
	cm_set_op(cm, idx, OP_OPEN);

	OPEN4args *args = &cm->compound->c_args->argarray.argarray_val[idx]
				   .nfs_argop4_u.opopen;
	args->share_access = access;
	args->share_deny = deny;
	args->openhow.opentype = OPEN4_NOCREATE;
	args->claim.claim = CLAIM_NULL;
	args->claim.open_claim4_u.file.utf8string_val = g_name;
	args->claim.open_claim4_u.file.utf8string_len = sizeof(g_name) - 1;

	nfs4_op_open(cm->compound);

	OPEN4res *res = &cm->compound->c_res->resarray.resarray_val[idx]
				 .nfs_resop4_u.opopen;
	if (res->status == NFS4_OK) {
		*sid_out = res->OPEN4res_u.resok4.stateid;
		bitmap4_destroy(&res->OPEN4res_u.resok4.attrset);
	}
	return res->status;
}

static nfsstat4 do_downgrade(struct cm_ctx *cm, unsigned int idx, stateid4 *sid,
			     uint32_t access, uint32_t deny)
{
	cm_set_op(cm, idx, OP_OPEN_DOWNGRADE);

	OPEN_DOWNGRADE4args *args =
		&cm->compound->c_args->argarray.argarray_val[idx]
			 .nfs_argop4_u.opopen_downgrade;
	args->open_stateid = *sid;
	args->share_access = access;
	args->share_deny = deny;

	nfs4_op_open_downgrade(cm->compound);

	OPEN_DOWNGRADE4res *res =
		&cm->compound->c_res->resarray.resarray_val[idx]
			 .nfs_resop4_u.opopen_downgrade;
	if (res->status == NFS4_OK)
		*sid = res->OPEN_DOWNGRADE4res_u.resok4.open_stateid;
	return res->status;
}

static nfsstat4 do_close(struct cm_ctx *cm, unsigned int idx,
			 const stateid4 *sid)
{
	cm_set_op(cm, idx, OP_CLOSE);

	CLOSE4args *args = &cm->compound->c_args->argarray.argarray_val[idx]
				    .nfs_argop4_u.opclose;
	args->open_stateid = *sid;

	nfs4_op_close(cm->compound);

	return cm->compound->c_res->resarray.resarray_val[idx]
		.nfs_resop4_u.opclose.status;
}

/* The I/O-path stateid check READ and WRITE use. */
static nfsstat4 check_io(struct cm_ctx *cm, const stateid4 *sid,
			 bool want_write)
{
	struct stateid *stid = NULL;
	nfsstat4 st = nfs4_stateid_resolve(cm->compound, cm->compound->c_inode,
					   sid, want_write, &stid);

	stateid_put(stid);
	return st;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

/*
 * open(O_RDWR) then open(O_RDONLY): the upgraded stateid (seqid 2)
 * must still authorise WRITE.  This is the reported failure.
 */
START_TEST(test_upgrade_both_then_read_keeps_write)
{
	struct cm_ctx *cm = cm_alloc(0xDEAD0101, 0x11);
	stateid4 s1, s2;

	ck_assert_int_eq(do_open(cm, 0, OPEN4_SHARE_ACCESS_BOTH,
				 OPEN4_SHARE_DENY_NONE, &s1),
			 NFS4_OK);
	ck_assert_int_eq(do_open(cm, 1, OPEN4_SHARE_ACCESS_READ,
				 OPEN4_SHARE_DENY_NONE, &s2),
			 NFS4_OK);

	/* Same open, bumped seqid. */
	ck_assert_mem_eq(s1.other, s2.other, sizeof(s1.other));
	ck_assert_uint_eq(s2.seqid, s1.seqid + 1);

	ck_assert_int_eq(check_io(cm, &s2, true), NFS4_OK);
	ck_assert_int_eq(check_io(cm, &s2, false), NFS4_OK);

	ck_assert_int_eq(do_close(cm, 2, &s2), NFS4_OK);
	cm_free(cm);
}
END_TEST

/* READ then WRITE upgrades to BOTH. */
START_TEST(test_upgrade_read_then_write_is_both)
{
	struct cm_ctx *cm = cm_alloc(0xDEAD0102, 0x12);
	stateid4 s1, s2;

	ck_assert_int_eq(do_open(cm, 0, OPEN4_SHARE_ACCESS_READ,
				 OPEN4_SHARE_DENY_NONE, &s1),
			 NFS4_OK);
	ck_assert_int_eq(check_io(cm, &s1, true), NFS4ERR_OPENMODE);

	ck_assert_int_eq(do_open(cm, 1, OPEN4_SHARE_ACCESS_WRITE,
				 OPEN4_SHARE_DENY_NONE, &s2),
			 NFS4_OK);
	ck_assert_int_eq(check_io(cm, &s2, true), NFS4_OK);
	ck_assert_int_eq(check_io(cm, &s2, false), NFS4_OK);

	ck_assert_int_eq(do_close(cm, 2, &s2), NFS4_OK);
	cm_free(cm);
}
END_TEST

/*
 * After the upgrade, OPEN_DOWNGRADE to READ is a legal subset and
 * removes WRITE; downgrading back up to BOTH is not a subset.
 */
START_TEST(test_upgrade_then_downgrade_to_read)
{
	struct cm_ctx *cm = cm_alloc(0xDEAD0103, 0x13);
	stateid4 s1, s2;

	ck_assert_int_eq(do_open(cm, 0, OPEN4_SHARE_ACCESS_BOTH,
				 OPEN4_SHARE_DENY_NONE, &s1),
			 NFS4_OK);
	ck_assert_int_eq(do_open(cm, 1, OPEN4_SHARE_ACCESS_READ,
				 OPEN4_SHARE_DENY_NONE, &s2),
			 NFS4_OK);

	ck_assert_int_eq(do_downgrade(cm, 2, &s2, OPEN4_SHARE_ACCESS_READ,
				      OPEN4_SHARE_DENY_NONE),
			 NFS4_OK);
	ck_assert_int_eq(check_io(cm, &s2, true), NFS4ERR_OPENMODE);
	ck_assert_int_eq(check_io(cm, &s2, false), NFS4_OK);

	ck_assert_int_eq(do_downgrade(cm, 3, &s2, OPEN4_SHARE_ACCESS_BOTH,
				      OPEN4_SHARE_DENY_NONE),
			 NFS4ERR_INVAL);

	ck_assert_int_eq(do_close(cm, 4, &s2), NFS4_OK);
	cm_free(cm);
}
END_TEST

/*
 * The deny reservation is a union too: OPEN(BOTH, DENY_WRITE) then
 * OPEN(READ, DENY_NONE) must keep denying writers on another client.
 * After CLOSE the reservation is gone and the other client gets in.
 */
START_TEST(test_upgrade_keeps_deny_until_close)
{
	struct cm_ctx *a = cm_alloc(0xDEAD0104, 0x14);
	struct cm_ctx *b = cm_alloc(0xDEAD0105, 0x15);
	stateid4 s1, s2, sb;

	ck_assert_int_eq(do_open(a, 0, OPEN4_SHARE_ACCESS_BOTH,
				 OPEN4_SHARE_DENY_WRITE, &s1),
			 NFS4_OK);
	ck_assert_int_eq(do_open(a, 1, OPEN4_SHARE_ACCESS_READ,
				 OPEN4_SHARE_DENY_NONE, &s2),
			 NFS4_OK);

	ck_assert_int_eq(do_open(b, 0, OPEN4_SHARE_ACCESS_WRITE,
				 OPEN4_SHARE_DENY_NONE, &sb),
			 NFS4ERR_SHARE_DENIED);

	ck_assert_int_eq(do_close(a, 2, &s2), NFS4_OK);

	ck_assert_int_eq(do_open(b, 1, OPEN4_SHARE_ACCESS_WRITE,
				 OPEN4_SHARE_DENY_NONE, &sb),
			 NFS4_OK);
	ck_assert_int_eq(check_io(b, &sb, true), NFS4_OK);
	ck_assert_int_eq(do_close(b, 2, &sb), NFS4_OK);

	cm_free(b);
	cm_free(a);
}
END_TEST

/*
 * An upgrade whose union conflicts with another client's open is
 * SHARE_DENIED and leaves the existing open exactly as it was: same
 * seqid and modes, and no deny bit left in its share reservation.
 */
START_TEST(test_upgrade_denied_leaves_open_unchanged)
{
	struct cm_ctx *a = cm_alloc(0xDEAD0106, 0x16);
	struct cm_ctx *b = cm_alloc(0xDEAD0107, 0x17);
	stateid4 sa, sa2, sb, sb2;

	ck_assert_int_eq(do_open(a, 0, OPEN4_SHARE_ACCESS_READ,
				 OPEN4_SHARE_DENY_NONE, &sa),
			 NFS4_OK);
	ck_assert_int_eq(do_open(b, 0, OPEN4_SHARE_ACCESS_READ,
				 OPEN4_SHARE_DENY_NONE, &sb),
			 NFS4_OK);

	ck_assert_int_eq(do_open(a, 1, OPEN4_SHARE_ACCESS_READ,
				 OPEN4_SHARE_DENY_READ, &sa2),
			 NFS4ERR_SHARE_DENIED);

	/* A failed OPEN leaves the current FH on the directory. */
	cm_set_inode(a, b->compound->c_inode);
	ck_assert_int_eq(check_io(a, &sa, false), NFS4_OK);
	ck_assert_int_eq(check_io(a, &sa, true), NFS4ERR_OPENMODE);
	ck_assert_int_eq(check_io(b, &sb, false), NFS4_OK);

	/* Still seqid 1: a downgrade against it is not OLD_STATEID. */
	sa2 = sa;
	ck_assert_int_eq(do_downgrade(a, 2, &sa2, OPEN4_SHARE_ACCESS_READ,
				      OPEN4_SHARE_DENY_NONE),
			 NFS4_OK);
	ck_assert_uint_eq(sa2.seqid, sa.seqid + 1);

	/* No DENY_READ reservation leaked: B can still add WRITE. */
	ck_assert_int_eq(do_open(b, 1, OPEN4_SHARE_ACCESS_WRITE,
				 OPEN4_SHARE_DENY_NONE, &sb2),
			 NFS4_OK);

	ck_assert_int_eq(do_close(a, 3, &sa2), NFS4_OK);
	ck_assert_int_eq(do_close(b, 2, &sb2), NFS4_OK);
	cm_free(b);
	cm_free(a);
}
END_TEST

/* OPEN_DOWNGRADE values outside the valid set are INVAL (S18.18.3). */
START_TEST(test_downgrade_invalid_modes)
{
	struct cm_ctx *cm = cm_alloc(0xDEAD0108, 0x18);
	stateid4 s1, s2;

	ck_assert_int_eq(do_open(cm, 0, OPEN4_SHARE_ACCESS_BOTH,
				 OPEN4_SHARE_DENY_BOTH, &s1),
			 NFS4_OK);
	s2 = s1;
	ck_assert_int_eq(do_downgrade(cm, 1, &s2, 0, OPEN4_SHARE_DENY_NONE),
			 NFS4ERR_INVAL);
	ck_assert_int_eq(do_downgrade(cm, 2, &s2, OPEN4_SHARE_ACCESS_READ,
				      OPEN4_SHARE_DENY_BOTH + 1),
			 NFS4ERR_INVAL);
	/* Neither moved the stateid. */
	ck_assert_int_eq(do_downgrade(cm, 3, &s2, OPEN4_SHARE_ACCESS_READ,
				      OPEN4_SHARE_DENY_NONE),
			 NFS4_OK);
	ck_assert_uint_eq(s2.seqid, s1.seqid + 1);

	ck_assert_int_eq(do_close(cm, 4, &s2), NFS4_OK);
	cm_free(cm);
}
END_TEST

Suite *open_upgrade_suite(void)
{
	Suite *s = suite_create("nfs4: OPEN upgrade share-mode union");
	TCase *tc = tcase_create("Core");

	tcase_add_checked_fixture(tc, setup, teardown);
	tcase_add_test(tc, test_upgrade_both_then_read_keeps_write);
	tcase_add_test(tc, test_upgrade_read_then_write_is_both);
	tcase_add_test(tc, test_upgrade_then_downgrade_to_read);
	tcase_add_test(tc, test_upgrade_keeps_deny_until_close);
	tcase_add_test(tc, test_upgrade_denied_leaves_open_unchanged);
	tcase_add_test(tc, test_downgrade_invalid_modes);
	suite_add_tcase(s, tc);
	return s;
}

int main(void)
{
	return nfs4_test_run(open_upgrade_suite());
}
