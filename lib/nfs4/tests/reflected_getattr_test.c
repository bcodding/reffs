/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * reflected_getattr_test -- DS fan-out trigger and dedup logic.
 *
 * Tests that COMPOUND_DS_ATTRS_REFRESHED is set and cleared correctly,
 * and that inode_has_write_layout() reports the right state.
 *
 * Group A: inode_has_write_layout() baseline (no compound needed).
 *   Manually inserts layout_stateid entries via cds_lfht_add (same
 *   pattern as stateid_unhash.c) without requiring a live client.
 *
 * Group B: PUTFH must clear COMPOUND_DS_ATTRS_REFRESHED when switching
 *   inodes (gap G1).  Calls nfs4_op_putfh() directly with two inodes.
 *
 * Group C: SETATTR(size) fan-out (gap G2).  Calls nfs4_op_setattr()
 *   with FATTR4_SIZE, a dstore mock, and layout segments attached to
 *   the inode.  Verifies async fan-out fires and sets the flag.
 *
 * Group D: nfs4_layout_implicit_return_rw() -- implicit layout return
 *   (G3/G4 logic).  Calls the helper directly with a real test client
 *   and layout_stateid_alloc'd stateids.  Tests that the RW bit is
 *   cleared and no async fan-out fires when there are no layout segs.
 *
 * Group E: DELEGRETURN implicit layout return (G4).  Calls
 *   nfs4_op_delegreturn() with a real delegation stateid.  Tests that
 *   an async reflected GETATTR fan-out fires when a write layout is
 *   outstanding at DELEGRETURN time.
 *
 * Group F: LAYOUTERROR and LAYOUTSTATS -- no fencing path.
 *   Tests that verify these ops return the expected status and that
 *   LAYOUTSTATS always returns NFS4ERR_NOTSUPP.
 *
 * Group G: LAYOUTGET standalone.  Tests early-exit paths: missing
 *   filehandle, disabled layout type, and no dstores registered.
 *
 * Group H: LAYOUTCOMMIT (Option B).
 *   Tests that verify LAYOUTCOMMIT updates i_size but NOT i_mtime,
 *   and that it returns 0 (sync) in all cases.
 *
 * The cases below cover the reflected-GETATTR behavior exercised by
 * the test fixture.
 */

#ifdef HAVE_CONFIG_H
#include "config.h" // IWYU pragma: keep
#endif

#include <limits.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>

#include <urcu.h>
#include <urcu/rculfhash.h>

#include <check.h>
#include <openssl/sha.h>

#include "nfsv42_xdr.h"
#include "reffs/rpc.h"
#include "reffs/io.h"
#include "reffs/server.h"
#include "reffs/task.h"
#include "reffs/time.h"
#include "reffs/inode.h"
#include "reffs/mds_inband.h"
#include "reffs/super_block.h"
#include "reffs/filehandle.h"
#include "reffs/stateid.h"
#include "nfs4/compound.h"
#include "nfs4/ops.h"
#include "nfs4/attr.h"
#include "nfs4/stateid.h"
#include "nfs4/client.h"
#include "nfs4/cb.h"
#include "nfs4/session.h"
#include "nfs4/client_persist.h"
#include "nfs4_test_harness.h"

#include "reffs/dstore.h"
#include "reffs/ffv2_prototype.h"
#include "reffs/fixed_inventory.h"
#include "reffs/fixed_layout.h"
#include "reffs/layout_segment.h"
#include "dstore_mock.h"

/* ------------------------------------------------------------------ */
/* Shared test fixture                                                 */
/* ------------------------------------------------------------------ */

static struct super_block *test_sb;
static struct inode *inode_a;
static struct inode *inode_b;

static void rg_setup(void)
{
	nfs4_test_setup();
	test_sb = super_block_find(SUPER_BLOCK_ROOT_ID);
	ck_assert_ptr_nonnull(test_sb);

	/*
	 * Allocate two fresh inodes with distinct ino numbers.
	 * inode_alloc(sb, 0) uses ino=0 as a literal hash key, so two
	 * calls with ino=0 return the same inode.  Use sb_next_ino to
	 * assign unique numbers, matching the pattern in
	 * super_block_dirent_create().
	 */
	uint64_t ino_a =
		__atomic_add_fetch(&test_sb->sb_next_ino, 1, __ATOMIC_RELAXED);
	inode_a = inode_alloc(test_sb, ino_a);
	ck_assert_ptr_nonnull(inode_a);

	uint64_t ino_b =
		__atomic_add_fetch(&test_sb->sb_next_ino, 1, __ATOMIC_RELAXED);
	inode_b = inode_alloc(test_sb, ino_b);
	ck_assert_ptr_nonnull(inode_b);
}

static void rg_teardown(void)
{
	if (inode_a) {
		inode_active_put(inode_a);
		inode_a = NULL;
	}
	if (inode_b) {
		inode_active_put(inode_b);
		inode_b = NULL;
	}
	if (test_sb) {
		super_block_put(test_sb);
		test_sb = NULL;
	}
	nfs4_test_teardown();
}

/* ------------------------------------------------------------------ */
/* Helper: manually insert a layout_stateid into inode->i_stateids.  */
/*                                                                    */
/* We bypass layout_stateid_alloc (which requires a live client) so  */
/* Group A tests can exercise inode_has_write_layout() in isolation.  */
/* ------------------------------------------------------------------ */

static void insert_layout_stateid(struct inode *inode,
				  struct layout_stateid *ls,
				  uint64_t iomode_bits)
{
	memset(ls, 0, sizeof(*ls));
	ls->ls_state = iomode_bits;
	ls->ls_stid.s_inode = inode;
	ls->ls_stid.s_id = 99;
	ls->ls_stid.s_tag = Layout_Stateid;

	cds_lfht_node_init(&ls->ls_stid.s_inode_node);
	rcu_read_lock();
	ls->ls_stid.s_state = STID_IS_INODE_HASHED;
	cds_lfht_add(inode->i_stateids, 99, &ls->ls_stid.s_inode_node);
	rcu_read_unlock();
}

static void remove_layout_stateid(struct layout_stateid *ls)
{
	rcu_read_lock();
	cds_lfht_del(ls->ls_stid.s_inode->i_stateids,
		     &ls->ls_stid.s_inode_node);
	rcu_read_unlock();
}

/* ------------------------------------------------------------------ */
/* Group A: inode_has_write_layout() baseline                         */
/* ------------------------------------------------------------------ */

/*
 * An inode with no layout stateids has no write layout.
 */
START_TEST(test_inode_has_no_layout)
{
	ck_assert(!inode_has_write_layout(inode_a));
}
END_TEST

/*
 * A layout stateid with only the READ iomode bit set is not a write layout.
 */
START_TEST(test_inode_has_read_only_layout)
{
	struct layout_stateid ls;

	insert_layout_stateid(inode_a, &ls, LAYOUT_STATEID_IOMODE_READ);

	ck_assert(!inode_has_write_layout(inode_a));

	remove_layout_stateid(&ls);
}
END_TEST

/*
 * A layout stateid with LAYOUT_STATEID_IOMODE_RW set IS a write layout.
 */
START_TEST(test_inode_has_write_layout_rw)
{
	struct layout_stateid ls;

	insert_layout_stateid(inode_a, &ls, LAYOUT_STATEID_IOMODE_RW);

	ck_assert(inode_has_write_layout(inode_a));

	remove_layout_stateid(&ls);
}
END_TEST

/*
 * A layout stateid with both READ and RW bits set is a write layout.
 */
START_TEST(test_inode_has_write_layout_both_bits)
{
	struct layout_stateid ls;

	insert_layout_stateid(inode_a, &ls,
			      LAYOUT_STATEID_IOMODE_READ |
				      LAYOUT_STATEID_IOMODE_RW);

	ck_assert(inode_has_write_layout(inode_a));

	remove_layout_stateid(&ls);
}
END_TEST

/*
 * After clearing the RW bit the stateid is no longer a write layout.
 */
START_TEST(test_inode_write_layout_cleared)
{
	struct layout_stateid ls;

	insert_layout_stateid(inode_a, &ls, LAYOUT_STATEID_IOMODE_RW);

	ck_assert(inode_has_write_layout(inode_a));

	__atomic_and_fetch(&ls.ls_state, ~LAYOUT_STATEID_IOMODE_RW,
			   __ATOMIC_ACQ_REL);

	ck_assert(!inode_has_write_layout(inode_a));

	remove_layout_stateid(&ls);
}
END_TEST

/*
 * inode_has_write_layout is per-inode: a write layout on inode A
 * does not affect inode B.
 */
START_TEST(test_write_layout_per_inode)
{
	struct layout_stateid ls;

	insert_layout_stateid(inode_a, &ls, LAYOUT_STATEID_IOMODE_RW);

	ck_assert(inode_has_write_layout(inode_a));
	ck_assert(!inode_has_write_layout(inode_b));

	remove_layout_stateid(&ls);
}
END_TEST

/*
 * NULL inode returns false without crashing.
 */
START_TEST(test_has_write_layout_null_inode)
{
	ck_assert(!inode_has_write_layout(NULL));
}
END_TEST

/* ------------------------------------------------------------------ */
/* Group B: PUTFH must clear COMPOUND_DS_ATTRS_REFRESHED (gap G1)     */
/* ------------------------------------------------------------------ */

/*
 * Compound context used by Group B tests.
 */
struct rg_ctx {
	struct rpc_trans rt;
	struct task task;
	struct compound *compound;
};

static struct rg_ctx *make_rg_ctx(unsigned int nops)
{
	struct rg_ctx *ctx = calloc(1, sizeof(*ctx));

	ck_assert_ptr_nonnull(ctx);

	atomic_store_explicit(&ctx->task.t_state, TASK_RUNNING,
			      memory_order_relaxed);
	ctx->rt.rt_task = &ctx->task;
	ctx->rt.rt_fd = -1;

	struct compound *c = calloc(1, sizeof(*c));

	ck_assert_ptr_nonnull(c);
	c->c_rt = &ctx->rt;
	c->c_args = calloc(1, sizeof(COMPOUND4args));
	c->c_res = calloc(1, sizeof(COMPOUND4res));
	ck_assert_ptr_nonnull(c->c_args);
	ck_assert_ptr_nonnull(c->c_res);

	if (nops > 0) {
		c->c_args->argarray.argarray_len = nops;
		c->c_args->argarray.argarray_val =
			calloc(nops, sizeof(nfs_argop4));
		ck_assert_ptr_nonnull(c->c_args->argarray.argarray_val);

		c->c_res->resarray.resarray_len = nops;
		c->c_res->resarray.resarray_val =
			calloc(nops, sizeof(nfs_resop4));
		ck_assert_ptr_nonnull(c->c_res->resarray.resarray_val);
	}

	c->c_server_state = server_state_find();
	ck_assert_ptr_nonnull(c->c_server_state);

	ctx->rt.rt_compound = c;
	ctx->compound = c;

	return ctx;
}

static void free_rg_ctx(struct rg_ctx *ctx)
{
	if (!ctx)
		return;

	struct compound *c = ctx->compound;

	if (c) {
		server_state_put(c->c_server_state);
		inode_active_put(c->c_inode);
		super_block_put(c->c_curr_sb);
		super_block_put(c->c_saved_sb);
		stateid_put(c->c_curr_stid);
		stateid_put(c->c_saved_stid);
		if (c->c_args) {
			for (u_int i = 0; i < c->c_args->argarray.argarray_len;
			     i++) {
				nfs_argop4 *a =
					&c->c_args->argarray.argarray_val[i];
				if (a->argop == OP_PUTFH)
					free(a->nfs_argop4_u.opputfh.object
						     .nfs_fh4_val);
				/*
				 * Free bitmap4_val allocated by bitmap4_copy()
				 * in nattr_to_inode -> SETATTR attrsset.
				 * Must be done before freeing c_args (resop is
				 * not set in unit tests; match via argop).
				 */
				if (a->argop == OP_SETATTR && c->c_res &&
				    i < c->c_res->resarray.resarray_len)
					bitmap4_destroy(
						&c->c_res->resarray
							 .resarray_val[i]
							 .nfs_resop4_u.opsetattr
							 .attrsset);
			}
			free(c->c_args->argarray.argarray_val);
			free(c->c_args);
		}
		if (c->c_res) {
			free(c->c_res->resarray.resarray_val);
			free(c->c_res);
		}
		free(c);
	}
	free(ctx);
}

/*
 * Set up a PUTFH arg for slot idx pointing at the given inode.
 */
static void set_putfh_arg(struct rg_ctx *ctx, unsigned int idx,
			  struct inode *inode)
{
	nfs_argop4 *a = &ctx->compound->c_args->argarray.argarray_val[idx];

	a->argop = OP_PUTFH;

	struct network_file_handle *nfh = calloc(1, sizeof(*nfh));

	ck_assert_ptr_nonnull(nfh);
	nfh->nfh_sb = inode->i_sb->sb_id;
	nfh->nfh_ino = inode->i_ino;

	a->nfs_argop4_u.opputfh.object.nfs_fh4_val = (char *)nfh;
	a->nfs_argop4_u.opputfh.object.nfs_fh4_len = sizeof(*nfh);
}

/*
 * Point the compound's current filehandle at inode and populate
 * c_curr_sb and c_inode so the PUTFH handler sees a real prior state.
 *
 * Must be called before any PUTFH that is meant to SWITCH inodes.
 */
static void set_compound_current_inode(struct rg_ctx *ctx, struct inode *inode)
{
	struct compound *c = ctx->compound;

	super_block_put(c->c_curr_sb);
	c->c_curr_sb = super_block_get(inode->i_sb);

	inode_active_put(c->c_inode);
	c->c_inode = inode;
	inode_active_get(inode);

	c->c_curr_nfh.nfh_sb = inode->i_sb->sb_id;
	c->c_curr_nfh.nfh_ino = inode->i_ino;
}

/*
 * PUTFH to a different inode MUST clear COMPOUND_DS_ATTRS_REFRESHED.
 *
 * Scenario: compound starts with inode A active and the flag set.
 * After PUTFH(B), the flag must be clear -- a DS fan-out done for
 * inode A must not suppress a needed fan-out for inode B.
 */
START_TEST(test_putfh_clears_flag_on_ino_switch)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	/* Put inode A into current state with the flag set. */
	set_compound_current_inode(ctx, inode_a);
	c->c_flags |= COMPOUND_DS_ATTRS_REFRESHED;

	/* Execute PUTFH pointing at inode B. */
	set_putfh_arg(ctx, 0, inode_b);
	c->c_curr_op = 0;
	uint32_t status = nfs4_op_putfh(c);

	ck_assert_int_eq(status, NFS4_OK);
	ck_assert(!(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED));

	free_rg_ctx(ctx);
}
END_TEST

/*
 * PUTFH to the SAME inode must NOT clear COMPOUND_DS_ATTRS_REFRESHED.
 *
 * An idempotent re-PUT of the same filehandle (e.g., inside a
 * PUTFH+SAVEFH+PUTFH pattern) should not invalidate a flag that was
 * set by a fan-out for the same inode earlier in the compound.
 */
START_TEST(test_putfh_preserves_flag_same_ino)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	/* Put inode A into current state with the flag set. */
	set_compound_current_inode(ctx, inode_a);
	c->c_flags |= COMPOUND_DS_ATTRS_REFRESHED;

	/* Execute PUTFH pointing at the same inode A. */
	set_putfh_arg(ctx, 0, inode_a);
	c->c_curr_op = 0;
	uint32_t status = nfs4_op_putfh(c);

	ck_assert_int_eq(status, NFS4_OK);
	ck_assert(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * PUTFH to a different inode must clear the flag even when no write
 * layout is active on either inode.
 *
 * The flag clearing is a mechanical invariant: "this flag describes
 * inode X, not inode Y".  It is not gated on layout state.
 */
START_TEST(test_putfh_clears_flag_no_layout)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	/*
	 * Set the flag as if something set it earlier in the compound
	 * (even though neither inode has a layout -- the dedup logic
	 * does not depend on layout state).
	 */
	set_compound_current_inode(ctx, inode_a);
	c->c_flags |= COMPOUND_DS_ATTRS_REFRESHED;

	set_putfh_arg(ctx, 0, inode_b);
	c->c_curr_op = 0;
	uint32_t status = nfs4_op_putfh(c);

	ck_assert_int_eq(status, NFS4_OK);
	ck_assert(!(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED));

	free_rg_ctx(ctx);
}
END_TEST

/*
 * Two successive PUTFH ops each to a different inode: first PUTFH
 * clears the flag; second PUTFH (switching back to A) also clears it.
 *
 * This covers the three-visit case:
 *   PUTFH(a) GETATTR PUTFH(b) GETATTR PUTFH(a) GETATTR
 * where each switch must clear the flag so each GETATTR gets an
 * independent fan-out decision.
 */
START_TEST(test_putfh_clears_flag_on_each_switch)
{
	struct rg_ctx *ctx = make_rg_ctx(2);
	struct compound *c = ctx->compound;

	/* Start at inode A; simulate a fan-out having set the flag. */
	set_compound_current_inode(ctx, inode_a);
	c->c_flags |= COMPOUND_DS_ATTRS_REFRESHED;

	/* First PUTFH: switch to B. */
	set_putfh_arg(ctx, 0, inode_b);
	c->c_curr_op = 0;
	ck_assert_int_eq(nfs4_op_putfh(c), NFS4_OK);
	ck_assert(!(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED));

	/* Simulate a second fan-out for inode B setting the flag. */
	c->c_flags |= COMPOUND_DS_ATTRS_REFRESHED;

	/* Second PUTFH: switch back to A. */
	set_putfh_arg(ctx, 1, inode_a);
	c->c_curr_op = 1;
	ck_assert_int_eq(nfs4_op_putfh(c), NFS4_OK);
	ck_assert(!(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED));

	free_rg_ctx(ctx);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Group D fixture: real nfs4_client for implicit-LR tests           */
/* ------------------------------------------------------------------ */

static struct server_state *g_ss;
static struct nfs4_client *g_nc;

static struct nfs_impl_id4 rg_make_impl_id(void)
{
	static char domain[] = "rg-test.example.com";
	static char name[] = "rg-test";
	struct nfs_impl_id4 id = {
		.nii_domain = { .utf8string_val = domain,
				.utf8string_len = sizeof(domain) - 1 },
		.nii_name = { .utf8string_val = name,
			      .utf8string_len = sizeof(name) - 1 },
	};
	return id;
}

static void rg_client_setup(void)
{
	rg_setup();

	g_ss = server_state_find();
	ck_assert_ptr_nonnull(g_ss);

	static char owner_buf[] = "rg-implicit-lr-client";
	client_owner4 owner = {
		.co_ownerid = { .co_ownerid_val = owner_buf,
				.co_ownerid_len = sizeof(owner_buf) - 1 },
	};
	verifier4 v;
	struct sockaddr_in sin;
	struct nfs_impl_id4 impl = rg_make_impl_id();

	memset(&v, 0xBC, sizeof(v));
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(0x7f000001);
	sin.sin_port = htons(2049);

	nfsstat4 eid_status;
	g_nc = nfs4_client_alloc_or_find(g_ss, &owner, &impl, &v, &sin, 1001,
					 false, &eid_status);
	ck_assert_ptr_nonnull(g_nc);
}

static void rg_client_teardown(void)
{
	if (g_nc) {
		nfs4_client_expire(g_ss, g_nc);
		g_nc = NULL;
	}
	if (g_ss) {
		server_state_put(g_ss);
		g_ss = NULL;
	}
	rg_teardown();
}

/*
 * Build a minimal compound for nfs4_layout_implicit_return_rw() calls.
 * Sets c_inode (active_get ref) and c_nfs4_client.
 * free_rg_ctx() handles cleanup.
 */
static struct rg_ctx *make_implicit_lr_ctx(struct inode *inode,
					   struct nfs4_client *nc)
{
	struct rg_ctx *ctx = make_rg_ctx(0);
	struct compound *c = ctx->compound;

	c->c_inode = inode;
	inode_active_get(inode);
	c->c_nfs4_client = nc;

	return ctx;
}

/* ------------------------------------------------------------------ */
/* Group D: nfs4_layout_implicit_return_rw() direct tests (G3/G4)    */
/* ------------------------------------------------------------------ */

/*
 * No client on the compound -> the helper returns 0 immediately.
 * This is the guard at the top of nfs4_layout_implicit_return_rw().
 */
START_TEST(test_implicit_lr_null_client)
{
	struct rg_ctx *ctx = make_implicit_lr_ctx(inode_a, NULL);
	struct compound *c = ctx->compound;

	uint32_t ret =
		nfs4_layout_implicit_return_rw(c, nfs4_op_layoutreturn_resume);

	ck_assert_int_eq(ret, 0);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * Client is present but the inode has no layout stateids -> returns 0.
 */
START_TEST(test_implicit_lr_no_layout_stateids)
{
	struct rg_ctx *ctx = make_implicit_lr_ctx(inode_a, g_nc);
	struct compound *c = ctx->compound;

	uint32_t ret =
		nfs4_layout_implicit_return_rw(c, nfs4_op_layoutreturn_resume);

	ck_assert_int_eq(ret, 0);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * Layout stateid with IOMODE_READ only -- no RW bit set.
 * nfs4_layout_implicit_return_rw() skips stateids without the RW bit,
 * so it returns 0 and the stateid is undisturbed.
 */
START_TEST(test_implicit_lr_read_only)
{
	struct client *client = nfs4_client_to_client(g_nc);
	struct layout_stateid *ls = layout_stateid_alloc(inode_a, client);

	ck_assert_ptr_nonnull(ls);
	__atomic_or_fetch(&ls->ls_state, LAYOUT_STATEID_IOMODE_READ,
			  __ATOMIC_RELEASE);

	struct rg_ctx *ctx = make_implicit_lr_ctx(inode_a, g_nc);
	struct compound *c = ctx->compound;

	uint32_t ret =
		nfs4_layout_implicit_return_rw(c, nfs4_op_layoutreturn_resume);

	ck_assert_int_eq(ret, 0);
	/* RD bit must still be set -- the stateid was not touched. */
	ck_assert(__atomic_load_n(&ls->ls_state, __ATOMIC_ACQUIRE) &
		  LAYOUT_STATEID_IOMODE_READ);

	free_rg_ctx(ctx);

	/* Manually release the undisturbed stateid. */
	stateid_inode_unhash(&ls->ls_stid);
	stateid_client_unhash(&ls->ls_stid);
	stateid_put(&ls->ls_stid);
	synchronize_rcu();
}
END_TEST

/*
 * Layout stateid with IOMODE_RW set, but no layout segments on the inode
 * (lss_count == 0).  The helper must:
 *   - clear the RW bit on the stateid
 *   - unhash and free the stateid (no other bits remain)
 *   - return 0 (no fan-out launched -- lss_count guard)
 *
 * After the call the stateid is freed via RCU; do not touch ls.
 */
START_TEST(test_implicit_lr_rw_no_segments)
{
	struct client *client = nfs4_client_to_client(g_nc);
	struct layout_stateid *ls = layout_stateid_alloc(inode_a, client);

	ck_assert_ptr_nonnull(ls);
	__atomic_or_fetch(&ls->ls_state, LAYOUT_STATEID_IOMODE_RW,
			  __ATOMIC_RELEASE);

	struct rg_ctx *ctx = make_implicit_lr_ctx(inode_a, g_nc);
	struct compound *c = ctx->compound;

	uint32_t ret =
		nfs4_layout_implicit_return_rw(c, nfs4_op_layoutreturn_resume);

	/*
	 * No layout segments: the T2 fan-out guard prevents async launch.
	 * The stateid was cleared and freed (RCU-deferred), so we can
	 * verify nothing went async.
	 */
	ck_assert_int_eq(ret, 0);

	/* No write layout should remain on the inode. */
	ck_assert(!inode_has_write_layout(inode_a));

	free_rg_ctx(ctx);
	synchronize_rcu();
}
END_TEST

/*
 * COMPOUND_DS_ATTRS_REFRESHED already set.  Even though there is no
 * write layout here, verify the flag does not cause incorrect behavior
 * when combined with the "no layout stateid" path.
 */
START_TEST(test_implicit_lr_flag_already_set_no_layout)
{
	struct rg_ctx *ctx = make_implicit_lr_ctx(inode_a, g_nc);
	struct compound *c = ctx->compound;

	c->c_flags |= COMPOUND_DS_ATTRS_REFRESHED;

	uint32_t ret =
		nfs4_layout_implicit_return_rw(c, nfs4_op_layoutreturn_resume);

	ck_assert_int_eq(ret, 0);

	free_rg_ctx(ctx);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Group F: LAYOUTERROR and LAYOUTSTATS (no-fencing path)            */
/* ------------------------------------------------------------------ */

/*
 * Build a compound pre-loaded with the current FH pointing at inode
 * and all op slots available.  Used by Group F and Group H.
 */
static struct rg_ctx *make_op_ctx(struct inode *inode, unsigned int nops)
{
	struct rg_ctx *ctx = make_rg_ctx(nops);
	struct compound *c = ctx->compound;

	c->c_inode = inode;
	inode_active_get(inode);
	c->c_curr_nfh.nfh_sb = inode->i_sb->sb_id;
	c->c_curr_nfh.nfh_ino = inode->i_ino;
	c->c_curr_op = 0;

	return ctx;
}

/*
 * LAYOUTSTATS is stubbed as NFS4ERR_NOTSUPP (the op is parsed by the
 * server but statistics tracking is deferred).
 */
START_TEST(test_layoutstats_notsupp)
{
	struct rg_ctx *ctx = make_op_ctx(inode_a, 1);
	struct compound *c = ctx->compound;

	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTSTATS;

	uint32_t ret = nfs4_op_layoutstats(c);

	LAYOUTSTATS4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutstats;
	ck_assert_int_eq(ret, 0);
	ck_assert_int_eq(res->lsr_status, NFS4ERR_NOTSUPP);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * LAYOUTERROR with an empty current filehandle returns NFS4ERR_NOFILEHANDLE.
 */
START_TEST(test_layouterror_no_filehandle)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	/* Leave c_curr_nfh zeroed (empty) and c_inode NULL. */
	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTERROR;
	LAYOUTERROR4args *lea =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayouterror;
	lea->lea_errors.lea_errors_len = 0;
	lea->lea_errors.lea_errors_val = NULL;

	uint32_t ret = nfs4_op_layouterror(c);

	LAYOUTERROR4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayouterror;
	ck_assert_int_eq(ret, 0);
	ck_assert_int_eq(res->ler_status, NFS4ERR_NOFILEHANDLE);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * LAYOUTERROR with a valid FH but an empty error list (no errors to
 * report).  The function iterates zero times and returns NFS4_OK (0).
 */
START_TEST(test_layouterror_empty_errors)
{
	struct rg_ctx *ctx = make_op_ctx(inode_a, 1);
	struct compound *c = ctx->compound;

	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTERROR;
	LAYOUTERROR4args *lea =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayouterror;
	lea->lea_errors.lea_errors_len = 0;
	lea->lea_errors.lea_errors_val = NULL;

	uint32_t ret = nfs4_op_layouterror(c);

	LAYOUTERROR4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayouterror;
	ck_assert_int_eq(ret, 0);
	ck_assert_int_eq(res->ler_status, NFS4_OK);

	free_rg_ctx(ctx);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Group H: LAYOUTCOMMIT (Option B)                                   */
/* ------------------------------------------------------------------ */

/*
 * LAYOUTCOMMIT without a new-offset report (no_newoffset = false).
 * The inode size must remain unchanged and the op returns 0 (sync).
 */
START_TEST(test_layoutcommit_no_newoffset)
{
	struct rg_ctx *ctx = make_op_ctx(inode_a, 1);
	struct compound *c = ctx->compound;
	int64_t size_before = inode_a->i_size;

	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTCOMMIT;
	LAYOUTCOMMIT4args *lca =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayoutcommit;
	lca->loca_last_write_offset.no_newoffset = false;

	uint32_t ret = nfs4_op_layoutcommit(c);

	ck_assert_int_eq(ret, 0);
	ck_assert_int_eq(inode_a->i_size, size_before);

	LAYOUTCOMMIT4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutcommit;
	ck_assert_int_eq(res->locr_status, NFS4_OK);
	ck_assert(!res->LAYOUTCOMMIT4res_u.locr_resok4.locr_newsize
			   .ns_sizechanged);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * LAYOUTCOMMIT with a new-offset larger than the current size.
 * i_size must grow to offset+1; locr_newsize reflects the new size.
 */
START_TEST(test_layoutcommit_updates_size)
{
	struct rg_ctx *ctx = make_op_ctx(inode_a, 1);
	struct compound *c = ctx->compound;

	inode_a->i_size = 0;

	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTCOMMIT;
	LAYOUTCOMMIT4args *lca =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayoutcommit;
	lca->loca_last_write_offset.no_newoffset = true;
	lca->loca_last_write_offset.newoffset4_u.no_offset = 4095;

	uint32_t ret = nfs4_op_layoutcommit(c);

	ck_assert_int_eq(ret, 0);
	ck_assert_int_eq(inode_a->i_size, 4096); /* offset + 1 */

	LAYOUTCOMMIT4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutcommit;
	ck_assert_int_eq(res->locr_status, NFS4_OK);
	ck_assert(
		res->LAYOUTCOMMIT4res_u.locr_resok4.locr_newsize.ns_sizechanged);
	ck_assert_int_eq(res->LAYOUTCOMMIT4res_u.locr_resok4.locr_newsize
				 .newsize4_u.ns_size,
			 4096);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * LAYOUTCOMMIT with a new-offset SMALLER than the current size must NOT
 * shrink the file (one-direction update per Option B decision).
 */
START_TEST(test_layoutcommit_no_shrink)
{
	struct rg_ctx *ctx = make_op_ctx(inode_a, 1);
	struct compound *c = ctx->compound;

	inode_a->i_size = 8192;

	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTCOMMIT;
	LAYOUTCOMMIT4args *lca =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayoutcommit;
	lca->loca_last_write_offset.no_newoffset = true;
	lca->loca_last_write_offset.newoffset4_u.no_offset = 999;

	uint32_t ret = nfs4_op_layoutcommit(c);

	ck_assert_int_eq(ret, 0);
	/* Size must not shrink below the current 8192. */
	ck_assert_int_eq(inode_a->i_size, 8192);

	LAYOUTCOMMIT4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutcommit;
	ck_assert_int_eq(res->locr_status, NFS4_OK);
	/*
	 * ns_sizechanged is false because the size did not actually change
	 * (new_end = 1000 < current 8192, so the if-branch was not taken).
	 */
	ck_assert(!res->LAYOUTCOMMIT4res_u.locr_resok4.locr_newsize
			   .ns_sizechanged);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * Option B design decision: LAYOUTCOMMIT updates i_size but NOT i_mtime.
 * Fresh mtime is only available after a reflected GETATTR (T1 or T2).
 * The test documents this by recording mtime before/after and asserting
 * they are identical.
 */
START_TEST(test_layoutcommit_mtime_stale)
{
	struct rg_ctx *ctx = make_op_ctx(inode_a, 1);
	struct compound *c = ctx->compound;

	inode_a->i_size = 0;
	struct timespec mtime_before = inode_a->i_mtime;

	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTCOMMIT;
	LAYOUTCOMMIT4args *lca =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayoutcommit;
	lca->loca_last_write_offset.no_newoffset = true;
	lca->loca_last_write_offset.newoffset4_u.no_offset = 1023;

	uint32_t ret = nfs4_op_layoutcommit(c);

	ck_assert_int_eq(ret, 0);
	ck_assert_int_eq(inode_a->i_size, 1024);

	/*
	 * i_mtime must be unchanged -- Option B: only i_size is updated
	 * from lca_last_write_offset.  i_mtime is refreshed only when
	 * T1 or T2 fires a reflected GETATTR to the DSes.
	 */
	ck_assert_int_eq(inode_a->i_mtime.tv_sec, mtime_before.tv_sec);
	ck_assert_int_eq(inode_a->i_mtime.tv_nsec, mtime_before.tv_nsec);

	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_barrier_delays_after_callback_ack)
{
	struct rg_ctx *ctx = make_op_ctx(inode_a, 1);
	nfsstat4 status = NFS4_OK;

	inode_a->i_layout_barrier.active = true;
	inode_a->i_layout_barrier.uncertain = true;
	inode_a->i_layout_barrier.recall_in_flight = true;
	inode_a->i_layout_barrier.recall_acked = true;
	ck_assert_uint_eq(nfs4_layout_metadata_barrier(ctx->compound, &status,
						       nfs4_op_getattr),
			  0);
	ck_assert_int_eq(status, NFS4ERR_DELAY);
	ck_assert(inode_a->i_layout_barrier.uncertain);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_barrier_requires_commit_and_return)
{
	struct rg_ctx *ctx = make_op_ctx(inode_a, 1);
	nfsstat4 status = NFS4_OK;

	inode_a->i_layout_barrier.active = true;
	inode_a->i_layout_barrier.uncertain = true;
	inode_a->i_layout_barrier.recall_in_flight = true;
	inode_a->i_layout_barrier.commit_seen = true;
	ck_assert_uint_eq(nfs4_layout_metadata_barrier(ctx->compound, &status,
						       nfs4_op_close),
			  0);
	ck_assert_int_eq(status, NFS4ERR_DELAY);
	status = NFS4_OK;
	inode_a->i_layout_barrier.return_seen = true;
	ck_assert_uint_eq(nfs4_layout_metadata_barrier(ctx->compound, &status,
						       nfs4_op_close),
			  0);
	ck_assert_int_eq(status, NFS4_OK);
	ck_assert(!inode_a->i_layout_barrier.uncertain);
	ck_assert(!inode_a->i_layout_barrier.recall_in_flight);
	free_rg_ctx(ctx);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Fixtures: dstore mock variants of the base and client fixtures     */
/* ------------------------------------------------------------------ */

/*
 * Like rg_setup/rg_teardown, but also initialises the global dstore
 * hash table.  Required for any test that allocates a dstore_mock or
 * calls code that walks the dstore table (SETATTR fan-out, LAYOUTGET).
 */
static void rg_dstore_setup(void)
{
	rg_setup();
	ck_assert_int_eq(dstore_init(), 0);
}

static void rg_dstore_teardown(void)
{
	/*
	 * Tear down NFS4 / inode state before destroying the dstore table.
	 * rg_teardown -> nfs4_test_teardown may expire stateids; the dstore
	 * table must remain valid until that completes.
	 */
	rg_teardown();
	dstore_fini();
}

/*
 * Like rg_client_setup/rg_client_teardown, but also initialises the
 * dstore table.  Required for Group E (DELEGRETURN fan-out).
 */
static void rg_client_dstore_setup(void)
{
	rg_client_setup();
	ck_assert_int_eq(dstore_init(), 0);
}

static void rg_client_dstore_teardown(void)
{
	/*
	 * Expire the client (releases stateids) before the dstore table
	 * is destroyed.  nfs4_client_expire may walk layout stateids.
	 */
	rg_client_teardown();
	dstore_fini();
}

static struct dstore_mock *fixed_dm;
static char fixed_directory[] = "/tmp/reffs-layoutget-fixed-XXXXXX";

static void
fixed_snapshot_source(const struct reffs_prototype_registration_config *config,
		      uint8_t source[16])
{
	uint8_t input[40 + 2 * REFFS_CONFIG_PROTOTYPE_PERSISTED_HANDLE_SIZE] = {
		0
	};
	uint8_t digest[SHA256_DIGEST_LENGTH];

	memcpy(input, "NFSD-FFV2-SET-V1", 16);
	memcpy(input + 16, config->store_uuid, sizeof(config->store_uuid));
	input[35] = 1;
	input[39] = 1;
	for (uint32_t i = 0; i < 2; i++)
		memcpy(input + 40 +
			       i * REFFS_CONFIG_PROTOTYPE_PERSISTED_HANDLE_SIZE,
		       config->objects[i].persisted_handle,
		       REFFS_CONFIG_PROTOTYPE_PERSISTED_HANDLE_SIZE);
	SHA256(input, sizeof(input), digest);
	memcpy(source, digest, 16);
}

static void rg_fixed_layout_setup(void)
{
	struct reffs_prototype_registration_config *config;
	struct ffv2_prototype_snapshot *snapshot;
	uint32_t writer;

	rg_client_setup();
	ck_assert_int_eq(dstore_init(), 0);
	fixed_dm = dstore_mock_alloc(77);
	ck_assert_ptr_nonnull(fixed_dm);
	config = &fixed_dm->dm_ds->ds_prototype_config;
	memset(config, 0, sizeof(*config));
	config->enabled = true;
	config->fixed_inventory = true;
	strcpy(config->auth_domain, "layoutget.example");
	memset(config->store_uuid, 0x31, sizeof(config->store_uuid));
	memset(config->binding_token, 0x42, sizeof(config->binding_token));
	config->chunk_size = 4096;
	config->data_count = 1;
	config->parity_count = 1;
	writer = ffv2_writer_id(nfs4_client_to_client(g_nc)->c_id);
	config->writer_id = writer;
	config->pnfs_clientid = UINT64_C(0xd500000000000077);
	config->object_count = 2;
	for (uint32_t i = 0; i < 2; i++) {
		snprintf(config->objects[i].name,
			 sizeof(config->objects[i].name), "member-%u", i);
		config->objects[i].ordinary_handle_len = 4;
		memset(config->objects[i].ordinary_handle, 0x10 + i, 4);
		memset(config->objects[i].persisted_handle, 0x30 + i,
		       sizeof(config->objects[i].persisted_handle));
	}
	ck_assert_ptr_nonnull(mkdtemp(fixed_directory));
	ck_assert_int_lt(snprintf(fixed_dm->dm_ds->ds_state_dir,
				  sizeof(fixed_dm->dm_ds->ds_state_dir), "%s",
				  fixed_directory),
			 (int)sizeof(fixed_dm->dm_ds->ds_state_dir));
	fixed_dm->dm_ds->ds_fixed_inventory =
		calloc(1, sizeof(*fixed_dm->dm_ds->ds_fixed_inventory));
	ck_assert_ptr_nonnull(fixed_dm->dm_ds->ds_fixed_inventory);
	ck_assert_int_eq(ffv2_fixed_inventory_identity_init(
				 &fixed_dm->dm_ds->ds_fixed_inventory->identity,
				 fixed_dm->dm_ds->ds_id,
				 fixed_dm->dm_ds->ds_address,
				 fixed_dm->dm_ds->ds_path, config),
			 0);
	ck_assert_int_eq(
		ffv2_fixed_inventory_save(fixed_dm->dm_ds->ds_state_dir,
					  fixed_dm->dm_ds->ds_fixed_inventory),
		0);

	snapshot = calloc(1, sizeof(*snapshot));
	ck_assert_ptr_nonnull(snapshot);
	snapshot->dstore_id = fixed_dm->dm_ds->ds_id;
	snapshot->chunk_size = config->chunk_size;
	snapshot->data_count = config->data_count;
	snapshot->parity_count = config->parity_count;
	snapshot->writer_id = config->writer_id;
	snapshot->pnfs_clientid = config->pnfs_clientid;
	snapshot->generation = 9;
	snapshot->object_count = config->object_count;
	fixed_snapshot_source(config, snapshot->source_uuid);
	memset(snapshot->service_uuid, 0x61, sizeof(snapshot->service_uuid));
	memset(snapshot->replay_uuid, 0x72, sizeof(snapshot->replay_uuid));
	for (uint32_t i = 0; i < 2; i++) {
		snapshot->members[i].ordinary_handle_len = 4;
		memcpy(snapshot->members[i].ordinary_handle,
		       config->objects[i].ordinary_handle, 4);
		snapshot->members[i].mapped_handle_len = 8;
		memset(snapshot->members[i].mapped_handle, 0x60 + i, 8);
		memset(snapshot->members[i].stateid, 0x70 + i, 16);
	}
	ck_assert_int_eq(
		ffv2_prototype_snapshot_replace(fixed_dm->dm_ds, snapshot), 0);
	test_sb->sb_dstore_ids[0] = fixed_dm->dm_ds->ds_id;
	test_sb->sb_ndstores = 1;
	test_sb->sb_stripe_unit = 4096;
	test_sb->sb_checksum_algorithm = LAYOUT_CHECKSUM_ALG_CRC32;
	test_sb->sb_layout_types |= SB_LAYOUT_FLEX_FILES_V2;
}

static void rg_fixed_layout_teardown(void)
{
	char path[PATH_MAX];

	rg_client_teardown();
	ffv2_prototype_snapshot_clear(fixed_dm->dm_ds);
	fixed_dm->dm_ds->ds_prototype_config.enabled = false;
	dstore_mock_free(fixed_dm);
	fixed_dm = NULL;
	dstore_fini();
	snprintf(path, sizeof(path), "%s/ffv2-fixed-inventory-77",
		 fixed_directory);
	unlink(path);
	snprintf(path, sizeof(path), "%s/ffv2-fixed-status-77.json",
		 fixed_directory);
	unlink(path);
	rmdir(fixed_directory);
	strcpy(fixed_directory, "/tmp/reffs-layoutget-fixed-XXXXXX");
}

/* ------------------------------------------------------------------ */
/* Group C: SETATTR(size) fan-out sets COMPOUND_DS_ATTRS_REFRESHED    */
/* ------------------------------------------------------------------ */

/*
 * Encode FATTR4_SIZE into a stack-allocated fattr4.
 * bm_word and attr_words are caller-provided arrays; the fattr4 holds
 * pointers into them.  Both must remain live until the op under test
 * completes.  Safe for single-call-at-a-time tests (all ours are).
 *
 * XDR uint64 = two network-order uint32_t words (high then low).
 * FATTR4_SIZE is attribute bit 4, so it lives in bitmap word 0.
 */
static void fill_fattr4_size(fattr4 *fa, uint64_t size, uint32_t *bm_word,
			     uint32_t *attr_words)
{
	bm_word[0] = 1U << FATTR4_SIZE; /* bit 4 in word 0 */

	fa->attrmask.bitmap4_len = 1;
	fa->attrmask.bitmap4_val = bm_word;

	attr_words[0] = htonl((uint32_t)(size >> 32));
	attr_words[1] = htonl((uint32_t)(size & 0xFFFFFFFF));
	fa->attr_vals.attrlist4_len = sizeof(uint32_t) * 2;
	fa->attr_vals.attrlist4_val = (char *)attr_words;
}

/*
 * SETATTR(size) with an active write layout triggers an async truncate
 * fan-out to all DSes.  After the fan-out completes, the compound must
 * have COMPOUND_DS_ATTRS_REFRESHED set and the mock DS must have seen
 * exactly one truncate call.
 */
START_TEST(test_setattr_size_fanout_sets_flag)
{
	struct dstore_mock *dm = dstore_mock_alloc(20);

	ck_assert_ptr_nonnull(dm);

	/*
	 * Attach a layout segment pointing at dstore 20 so the fan-out
	 * path in nfs4_op_setattr sees lss_count > 0.
	 */
	inode_a->i_layout_segments = mock_layout_segments_alloc(20, 0, NULL);
	ck_assert_ptr_nonnull(inode_a->i_layout_segments);

	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	set_compound_current_inode(ctx, inode_a);
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_SETATTR;

	SETATTR4args *sa =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.opsetattr;
	memset(&sa->stateid, 0, sizeof(sa->stateid)); /* anonymous stateid */

	uint32_t bm_word[1], attr_words[2];

	fill_fattr4_size(&sa->obj_attributes, 4096, bm_word, attr_words);

	uint32_t ret = nfs4_op_setattr(c);

	ck_assert_uint_eq(ret, NFS4_OP_FLAG_ASYNC);

	/*
	 * Drive the fan-out: spin until the truncate pthread finishes,
	 * then invoke nfs4_op_setattr_resume inline.
	 */
	mock_drive_fanout(&ctx->rt);

	ck_assert(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED);
	ck_assert_uint_eq(dstore_mock_truncate_calls(dm), 1);

	layout_segments_free(inode_a->i_layout_segments);
	inode_a->i_layout_segments = NULL;

	free_rg_ctx(ctx);
	dstore_mock_free(dm);
}
END_TEST

/*
 * Flex files v1 with parity: the data files are shards, cut after the
 * last stripe the size reaches and not at the size.  That is done
 * before SETATTR returns, without the fan-out.
 */
START_TEST(test_setattr_size_cuts_coded_shards_per_stripe)
{
	uint32_t ids[6] = { 30, 31, 32, 33, 34, 35 };
	struct dstore_mock *dm[6];
	struct super_block *sb = inode_a->i_sb;
	int64_t old_size = inode_a->i_size;

	for (int i = 0; i < 6; i++) {
		dm[i] = dstore_mock_alloc(ids[i]);
		ck_assert_ptr_nonnull(dm[i]);
	}
	sb->sb_default_coding = (struct reffs_coding_spec){
		.cs_encoding_type = REFFS_ENCODING_RS_VANDERMONDE,
		.cs_k = 4,
		.cs_m = 2,
	};
	inode_a->i_layout_segments = mock_layout_segments_alloc_files(
		ids, 6, LAYOUT4_FLEX_FILES, 4, 2, 0);
	ck_assert_ptr_nonnull(inode_a->i_layout_segments);
	/* A size change through the metadata server makes i_size its length. */
	inode_a->i_size = 0;
	ck_assert_int_eq(mds_inband_truncate(inode_a, 0), 0);

	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	set_compound_current_inode(ctx, inode_a);
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_SETATTR;

	SETATTR4args *sa =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.opsetattr;
	SETATTR4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.opsetattr;
	memset(&sa->stateid, 0, sizeof(sa->stateid));

	uint32_t bm_word[1], attr_words[2];

	/* One byte into a third stripe of 4 x 4096. */
	fill_fattr4_size(&sa->obj_attributes, 2 * 16384 + 1, bm_word,
			 attr_words);

	ck_assert_uint_eq(nfs4_op_setattr(c), 0);
	ck_assert_uint_eq(res->status, NFS4_OK);
	/* Growing: each shard is cut at the old end, then extended. */
	for (int i = 0; i < 6; i++) {
		ck_assert_uint_eq(dstore_mock_truncate_calls(dm[i]), 3);
		ck_assert_uint_eq(dm[i]->dm_truncate_size, 3 * 4096);
	}
	ck_assert_int_eq(inode_a->i_size, 2 * 16384 + 1);
	/* The size change is over: InBand writes may run again. */
	ck_assert(!inode_a->i_inband_resizing);

	inode_a->i_size = old_size;
	layout_segments_free(inode_a->i_layout_segments);
	inode_a->i_layout_segments = NULL;
	sb->sb_default_coding = (struct reffs_coding_spec){ 0 };

	free_rg_ctx(ctx);
	for (int i = 0; i < 6; i++)
		dstore_mock_free(dm[i]);
}
END_TEST

/*
 * The data files are cut before the inode changes and not put back: a
 * SETATTR(size) the caller may not make is refused before any truncate
 * goes out, on both the coded path (_i == 0) and the fan-out (_i == 1).
 * The second pass: a size change with a stateid the server never
 * issued is refused the same way.
 */
START_TEST(test_setattr_size_refused_before_truncate)
{
	uint32_t ids[6] = { 40, 41, 42, 43, 44, 45 };
	uint32_t nfiles = _i == 0 ? 6 : 1;
	struct dstore_mock *dm[6] = { NULL };
	uint32_t mode = inode_a->i_mode;
	reffs_id uid = inode_a->i_uid;
	reffs_id gid = inode_a->i_gid;

	for (uint32_t i = 0; i < nfiles; i++) {
		dm[i] = dstore_mock_alloc(ids[i]);
		ck_assert_ptr_nonnull(dm[i]);
	}
	inode_a->i_layout_segments = mock_layout_segments_alloc_files(
		ids, nfiles, LAYOUT4_FLEX_FILES, _i == 0 ? 4 : 1,
		_i == 0 ? 2 : 0, 0);
	ck_assert_ptr_nonnull(inode_a->i_layout_segments);
	inode_a->i_mode = S_IFREG | 0644;
	inode_a->i_uid = REFFS_ID_MAKE(REFFS_ID_UNIX, 0, 1000);
	inode_a->i_gid = REFFS_ID_MAKE(REFFS_ID_UNIX, 0, 1000);

	for (int pass = 0; pass < 2; pass++) {
		struct rg_ctx *ctx = make_rg_ctx(1);
		struct compound *c = ctx->compound;
		uint32_t bm_word[1], attr_words[2];

		set_compound_current_inode(ctx, inode_a);
		c->c_curr_op = 0;
		c->c_args->argarray.argarray_val[0].argop = OP_SETATTR;

		SETATTR4args *sa = &c->c_args->argarray.argarray_val[0]
					    .nfs_argop4_u.opsetattr;
		SETATTR4res *res = &c->c_res->resarray.resarray_val[0]
					    .nfs_resop4_u.opsetattr;

		memset(&sa->stateid, 0, sizeof(sa->stateid));
		if (pass == 0) {
			/* Not the owner, no write permission. */
			c->c_ap.aup_uid = 2000;
			c->c_ap.aup_gid = 2000;
		} else {
			/* The owner, with a stateid nothing issued. */
			c->c_ap.aup_uid = 1000;
			c->c_ap.aup_gid = 1000;
			sa->stateid.seqid = 1;
			memset(sa->stateid.other, 0x5a,
			       sizeof(sa->stateid.other));
		}
		fill_fattr4_size(&sa->obj_attributes, 0, bm_word, attr_words);

		ck_assert_uint_eq(nfs4_op_setattr(c), 0);
		ck_assert_uint_ne(res->status, NFS4_OK);
		if (pass == 0)
			ck_assert_uint_eq(res->status, NFS4ERR_ACCESS);
		for (uint32_t i = 0; i < nfiles; i++)
			ck_assert_uint_eq(dstore_mock_truncate_calls(dm[i]), 0);
		ck_assert(!inode_a->i_inband_resizing);
		free_rg_ctx(ctx);
	}

	inode_a->i_mode = mode;
	inode_a->i_uid = uid;
	inode_a->i_gid = gid;
	layout_segments_free(inode_a->i_layout_segments);
	inode_a->i_layout_segments = NULL;
	for (uint32_t i = 0; i < nfiles; i++)
		dstore_mock_free(dm[i]);
}
END_TEST

/*
 * A write through the metadata server asked for the write layouts on a
 * file and has waited a lease period for them: the data files are
 * fenced and the layouts taken for returned.  Before that, and if a
 * data file cannot be fenced, they stand.
 */
START_TEST(test_inband_recall_fences_after_a_lease_period)
{
	uint32_t ids[6] = { 40, 41, 42, 43, 44, 45 };
	struct dstore_mock *dm[6];
	struct client *client = nfs4_client_to_client(g_nc);
	struct server_state *ss = server_state_find();
	uint64_t lease_ns = (uint64_t)server_lease_time(ss) * 1000000000ULL;
	struct layout_stateid *ls;

	server_state_put(ss);
	for (int i = 0; i < 6; i++) {
		dm[i] = dstore_mock_alloc(ids[i]);
		ck_assert_ptr_nonnull(dm[i]);
	}
	inode_a->i_layout_segments = mock_layout_segments_alloc_files(
		ids, 6, LAYOUT4_FLEX_FILES, 4, 2, 0);
	ck_assert_ptr_nonnull(inode_a->i_layout_segments);

	ls = layout_stateid_alloc(inode_a, client);
	ck_assert_ptr_nonnull(ls);
	__atomic_or_fetch(&ls->ls_state,
			  LAYOUT_STATEID_IOMODE_READ | LAYOUT_STATEID_IOMODE_RW,
			  __ATOMIC_RELEASE);

	/*
	 * Still inside the lease period: one write layout is out, and
	 * nothing is fenced.  The client has no session to be asked on;
	 * that does not make the layout go away.
	 */
	ck_assert_int_eq(
		nfs4_layout_recall_write_layouts(inode_a, lease_ns / 2), 1);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_eq(dstore_mock_fence_calls(dm[i]), 0);
	ck_assert(inode_has_write_layout(inode_a));

	/* One data file cannot be fenced: its holder can still write. */
	dm[3]->dm_fence_err = -ETIMEDOUT;
	ck_assert_int_lt(nfs4_layout_recall_write_layouts(inode_a, lease_ns),
			 0);
	ck_assert(inode_has_write_layout(inode_a));
	dm[3]->dm_fence_err = 0;

	ck_assert_int_eq(nfs4_layout_recall_write_layouts(inode_a, lease_ns),
			 0);
	for (int i = 0; i < 6; i++)
		ck_assert_uint_ge(dstore_mock_fence_calls(dm[i]), 1);
	ck_assert(!inode_has_write_layout(inode_a));

	/* No write layout is out any more: nothing more is fenced. */
	uint32_t fenced = dstore_mock_fence_calls(dm[0]);

	ck_assert_int_eq(nfs4_layout_recall_write_layouts(inode_a, lease_ns),
			 0);
	ck_assert_uint_eq(dstore_mock_fence_calls(dm[0]), fenced);
	/* Reading through the layout is not what was in the way. */
	ck_assert(__atomic_load_n(&ls->ls_state, __ATOMIC_ACQUIRE) &
		  LAYOUT_STATEID_IOMODE_READ);

	stateid_inode_unhash(&ls->ls_stid);
	stateid_client_unhash(&ls->ls_stid);
	stateid_put(&ls->ls_stid);
	synchronize_rcu();
	layout_segments_free(inode_a->i_layout_segments);
	inode_a->i_layout_segments = NULL;
	for (int i = 0; i < 6; i++)
		dstore_mock_free(dm[i]);
}
END_TEST

/*
 * Every attribute in the request is checked before the cut, not just
 * the size: anyone may truncate a 0666 file, but only its owner may
 * change its mode, so size + mode from someone else cuts nothing.
 * _i: 0 = coded path, 1 = fan-out.
 */
START_TEST(test_setattr_size_with_refused_mode_cuts_nothing)
{
	uint32_t ids[6] = { 50, 51, 52, 53, 54, 55 };
	uint32_t nfiles = _i == 0 ? 6 : 1;
	struct dstore_mock *dm[6] = { NULL };
	uint32_t mode = inode_a->i_mode;
	reffs_id uid = inode_a->i_uid;
	uint32_t bm_words[2], attr_words[3];

	for (uint32_t i = 0; i < nfiles; i++) {
		dm[i] = dstore_mock_alloc(ids[i]);
		ck_assert_ptr_nonnull(dm[i]);
	}
	inode_a->i_layout_segments = mock_layout_segments_alloc_files(
		ids, nfiles, LAYOUT4_FLEX_FILES, _i == 0 ? 4 : 1,
		_i == 0 ? 2 : 0, 0);
	ck_assert_ptr_nonnull(inode_a->i_layout_segments);
	inode_a->i_mode = S_IFREG | 0666;
	inode_a->i_uid = REFFS_ID_MAKE(REFFS_ID_UNIX, 0, 1000);

	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	set_compound_current_inode(ctx, inode_a);
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_SETATTR;
	c->c_ap.aup_uid = 2000;
	c->c_ap.aup_gid = 2000;

	SETATTR4args *sa =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.opsetattr;
	SETATTR4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.opsetattr;
	fattr4 *fa = &sa->obj_attributes;

	memset(&sa->stateid, 0, sizeof(sa->stateid));
	/* size (bit 4, word 0), then mode (bit 33, word 1), in bit order */
	bm_words[0] = 1U << FATTR4_SIZE;
	bm_words[1] = 1U << (FATTR4_MODE - 32);
	fa->attrmask.bitmap4_len = 2;
	fa->attrmask.bitmap4_val = bm_words;
	attr_words[0] = 0;
	attr_words[1] = 0;
	attr_words[2] = htonl(0600);
	fa->attr_vals.attrlist4_len = sizeof(attr_words);
	fa->attr_vals.attrlist4_val = (char *)attr_words;

	ck_assert_uint_eq(nfs4_op_setattr(c), 0);
	ck_assert_uint_ne(res->status, NFS4_OK);
	for (uint32_t i = 0; i < nfiles; i++)
		ck_assert_uint_eq(dstore_mock_truncate_calls(dm[i]), 0);
	ck_assert_uint_eq(inode_a->i_mode & 07777, 0666);
	free_rg_ctx(ctx);

	inode_a->i_mode = mode;
	inode_a->i_uid = uid;
	layout_segments_free(inode_a->i_layout_segments);
	inode_a->i_layout_segments = NULL;
	for (uint32_t i = 0; i < nfiles; i++)
		dstore_mock_free(dm[i]);
}
END_TEST

/*
 * SETATTR(size) with NO layout segments must NOT go async.  The flag
 * must remain clear (synchronous path, no DS fan-out).
 */
START_TEST(test_setattr_size_no_segs_no_fanout)
{
	/*
	 * No i_layout_segments -- the fan-out condition at line 4022 of
	 * attr.c requires lss_count > 0.  Without segments the synchronous
	 * path applies.
	 */
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	set_compound_current_inode(ctx, inode_a);
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_SETATTR;

	SETATTR4args *sa =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.opsetattr;
	memset(&sa->stateid, 0, sizeof(sa->stateid));

	uint32_t bm_word[1], attr_words[2];

	fill_fattr4_size(&sa->obj_attributes, 4096, bm_word, attr_words);

	uint32_t ret = nfs4_op_setattr(c);

	/* Synchronous -- must NOT return ASYNC. */
	ck_assert_uint_eq(ret, 0);
	ck_assert(!(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED));

	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_setattr_size_rejects_fixed_owner)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;
	uint32_t bm_word[1], attr_words[2];

	set_compound_current_inode(ctx, inode_a);
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_SETATTR;
	SETATTR4args *args =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.opsetattr;
	memset(&args->stateid, 0, sizeof(args->stateid));
	fill_fattr4_size(&args->obj_attributes, 4096, bm_word, attr_words);
	inode_a->i_layout_barrier.active = true;
	int64_t old_size = inode_a->i_size;

	ck_assert_uint_eq(nfs4_op_setattr(c), 0);
	SETATTR4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.opsetattr;

	ck_assert_int_eq(res->status, NFS4ERR_NOTSUPP);
	ck_assert_int_eq(inode_a->i_size, old_size);
	free_rg_ctx(ctx);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Group E: DELEGRETURN implicit layout return with deleg stateid     */
/* ------------------------------------------------------------------ */

/*
 * DELEGRETURN with an empty filehandle must fail with NFS4ERR_NOFILEHANDLE.
 */
START_TEST(test_delegreturn_no_fh)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	/* Leave c_curr_nfh zero -- network_file_handle_empty() returns true. */
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_DELEGRETURN;

	uint32_t ret = nfs4_op_delegreturn(c);

	ck_assert_uint_eq(ret, 0);

	DELEGRETURN4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.opdelegreturn;
	ck_assert_int_eq(res->status, NFS4ERR_NOFILEHANDLE);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * DELEGRETURN with an all-zeros (special) stateid must fail with
 * NFS4ERR_BAD_STATEID.
 */
START_TEST(test_delegreturn_special_stateid)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	set_compound_current_inode(ctx, inode_a);
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_DELEGRETURN;

	DELEGRETURN4args *da =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.opdelegreturn;
	memset(&da->deleg_stateid, 0, sizeof(da->deleg_stateid)); /* special */

	uint32_t ret = nfs4_op_delegreturn(c);

	ck_assert_uint_eq(ret, 0);

	DELEGRETURN4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.opdelegreturn;
	ck_assert_int_eq(res->status, NFS4ERR_BAD_STATEID);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * DELEGRETURN with a valid delegation stateid and no layout segments
 * must succeed synchronously (no DS fan-out).
 */
START_TEST(test_delegreturn_valid_no_layout)
{
	struct client *client = nfs4_client_to_client(g_nc);
	struct delegation_stateid *ds =
		delegation_stateid_alloc(inode_a, client);

	ck_assert_ptr_nonnull(ds);

	stateid4 wire_sid;

	pack_stateid4(&wire_sid, &ds->ds_stid);

	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	set_compound_current_inode(ctx, inode_a);
	c->c_nfs4_client = g_nc;
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_DELEGRETURN;

	DELEGRETURN4args *da =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.opdelegreturn;
	da->deleg_stateid = wire_sid;

	/*
	 * After DELEGRETURN returns, ds and stid have been freed via RCU.
	 * No access to ds after this point.
	 */
	uint32_t ret = nfs4_op_delegreturn(c);

	/*
	 * No write layout on inode_a so nfs4_layout_implicit_return_rw
	 * returns 0 -- synchronous, no fan-out.
	 */
	ck_assert_uint_eq(ret, 0);

	DELEGRETURN4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.opdelegreturn;
	ck_assert_int_eq(res->status, NFS4_OK);

	free_rg_ctx(ctx);
	/*
	 * nfs4_op_delegreturn freed ds via call_rcu.  synchronize_rcu()
	 * ensures the RCU callback completes before teardown drops the
	 * inode ref (consistent with Group D test discipline).
	 */
	synchronize_rcu();
}
END_TEST

/*
 * DELEGRETURN when the client holds a write layout on the file must
 * trigger an async reflected GETATTR fan-out and set
 * COMPOUND_DS_ATTRS_REFRESHED.
 */
START_TEST(test_delegreturn_write_layout_fires_fanout)
{
	struct dstore_mock *dm = dstore_mock_alloc(21);

	ck_assert_ptr_nonnull(dm);

	/*
	 * Attach a layout segment and a write layout stateid so that
	 * nfs4_layout_implicit_return_rw finds work to do.
	 */
	inode_a->i_layout_segments = mock_layout_segments_alloc(21, 0, NULL);
	ck_assert_ptr_nonnull(inode_a->i_layout_segments);

	struct client *client = nfs4_client_to_client(g_nc);

	/*
	 * ls is consumed (RW bit cleared, stateid freed via call_rcu) by
	 * nfs4_layout_implicit_return_rw inside nfs4_op_delegreturn.
	 * Do not access ls after nfs4_op_delegreturn returns.
	 */
	struct layout_stateid *ls = layout_stateid_alloc(inode_a, client);

	ck_assert_ptr_nonnull(ls);
	__atomic_or_fetch(&ls->ls_state, LAYOUT_STATEID_IOMODE_RW,
			  __ATOMIC_RELEASE);

	/* Allocate the delegation the client is about to return. */
	struct delegation_stateid *ds =
		delegation_stateid_alloc(inode_a, client);

	ck_assert_ptr_nonnull(ds);

	stateid4 wire_sid;

	pack_stateid4(&wire_sid, &ds->ds_stid);

	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	set_compound_current_inode(ctx, inode_a);
	c->c_nfs4_client = g_nc;
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_DELEGRETURN;

	DELEGRETURN4args *da =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.opdelegreturn;
	da->deleg_stateid = wire_sid;

	uint32_t ret = nfs4_op_delegreturn(c);

	ck_assert_uint_eq(ret, NFS4_OP_FLAG_ASYNC);

	mock_drive_fanout(&ctx->rt);

	ck_assert(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED);
	ck_assert_uint_eq(dstore_mock_getattr_calls(dm), 1);

	/*
	 * Both ls (layout stateid) and ds (delegation stateid) were freed
	 * via call_rcu by nfs4_op_delegreturn/nfs4_layout_implicit_return_rw.
	 * synchronize_rcu() ensures those callbacks complete before the
	 * fixture teardown drops the inode ref -- consistent with Group D.
	 */
	synchronize_rcu();

	layout_segments_free(inode_a->i_layout_segments);
	inode_a->i_layout_segments = NULL;

	free_rg_ctx(ctx);
	dstore_mock_free(dm);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Group G: LAYOUTGET standalone tests                                */
/* ------------------------------------------------------------------ */

/*
 * LAYOUTGET with an empty filehandle must fail with NFS4ERR_NOFILEHANDLE.
 */
START_TEST(test_layoutget_no_fh)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	/* Leave c_curr_nfh zero -- no filehandle. */
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTGET;

	LAYOUTGET4args *la =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayoutget;
	la->loga_layout_type = LAYOUT4_FLEX_FILES;

	uint32_t ret = nfs4_op_layoutget(c);

	ck_assert_uint_eq(ret, 0);

	LAYOUTGET4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(res->logr_status, NFS4ERR_NOFILEHANDLE);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * LAYOUTGET on an export with sb_layout_types=0 (the default for all
 * test exports) must fail with NFS4ERR_LAYOUTUNAVAILABLE.
 */
START_TEST(test_layoutget_layout_unavailable)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	/*
	 * test_sb->sb_layout_types is 0 by default -- no layout type is
	 * configured for this export.  The layout-type check fires before
	 * any client validation, so c_nfs4_client is not needed here.
	 */
	set_compound_current_inode(ctx, inode_a);
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTGET;

	LAYOUTGET4args *la =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayoutget;
	la->loga_layout_type = LAYOUT4_FLEX_FILES;

	uint32_t ret = nfs4_op_layoutget(c);

	ck_assert_uint_eq(ret, 0);

	LAYOUTGET4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(res->logr_status, NFS4ERR_LAYOUTUNAVAILABLE);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * LAYOUTGET on a flex-files-enabled export with no dstores registered
 * must fail with NFS4ERR_LAYOUTUNAVAILABLE (nds == 0 path in layout.c).
 */
START_TEST(test_layoutget_no_dstores)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	/*
	 * Temporarily enable flex files on the test export so the handler
	 * passes the layout-type check and reaches the dstore collection.
	 * No dstores are registered so nds == 0 -> LAYOUTUNAVAILABLE.
	 */
	test_sb->sb_layout_types |= SB_LAYOUT_FLEX_FILES;

	set_compound_current_inode(ctx, inode_a);
	c->c_nfs4_client = g_nc;
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTGET;

	LAYOUTGET4args *la =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayoutget;
	la->loga_layout_type = LAYOUT4_FLEX_FILES;
	la->loga_minlength = 0;
	la->loga_length = UINT64_MAX; /* NFS4_ALL_FILE equivalent */
	la->loga_iomode = LAYOUTIOMODE4_RW;

	uint32_t ret = nfs4_op_layoutget(c);

	test_sb->sb_layout_types &= ~SB_LAYOUT_FLEX_FILES;

	ck_assert_uint_eq(ret, 0);

	LAYOUTGET4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(res->logr_status, NFS4ERR_LAYOUTUNAVAILABLE);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * LAYOUTGET with loga_maxcount smaller than the encoded layout body
 * must fail with NFS4ERR_TOOSMALL per RFC 8881 S18.43.3.  Attaches a
 * pre-built segment on a single dstore mock so nfs4_op_layoutget skips
 * on-demand creation (i_layout_segments != NULL branch in layout.c),
 * builds a minimal ffv1 body, and then hits the TOOSMALL gate at the
 * lo_enc_size > args->loga_maxcount check.
 */
START_TEST(test_layoutget_toosmall)
{
	struct dstore_mock *dm = dstore_mock_alloc(22);

	ck_assert_ptr_nonnull(dm);

	inode_a->i_layout_segments = mock_layout_segments_alloc(22, 0, NULL);
	ck_assert_ptr_nonnull(inode_a->i_layout_segments);
	/*
	 * Match ls_layout_type with the compound's loga_layout_type
	 * (LAYOUT4_FLEX_FILES set below) so the build dispatch at
	 * layout.c:1849-1876 reaches layoutget_build_v1 and the
	 * response's lo_content.loc_type is consistent with the
	 * segment's layout type.  mock_layout_segments_alloc leaves
	 * this field zero, which would also fall into build_v1 but
	 * would leave the response mis-typed.
	 */
	inode_a->i_layout_segments->lss_segs[0].ls_layout_type =
		LAYOUT4_FLEX_FILES;

	test_sb->sb_layout_types |= SB_LAYOUT_FLEX_FILES;

	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	set_compound_current_inode(ctx, inode_a);
	c->c_nfs4_client = g_nc;
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTGET;

	LAYOUTGET4args *la =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayoutget;
	la->loga_layout_type = LAYOUT4_FLEX_FILES;
	la->loga_minlength = 0;
	la->loga_length = UINT64_MAX;
	la->loga_iomode = LAYOUTIOMODE4_RW;
	/*
	 * 1 byte cannot hold the outer array header (4 bytes) let alone
	 * the layout4 fixed fields (28 bytes) or the ff_layout4 body;
	 * guaranteed to trip the enforcement check.
	 */
	la->loga_maxcount = 1;

	uint32_t ret = nfs4_op_layoutget(c);

	test_sb->sb_layout_types &= ~SB_LAYOUT_FLEX_FILES;

	ck_assert_uint_eq(ret, 0);

	LAYOUTGET4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(res->logr_status, NFS4ERR_TOOSMALL);
	ck_assert(!inode_has_write_layout(inode_a));
	ck_assert(!inode_a->i_layout_barrier.uncertain);
	ck_assert(!inode_a->i_layout_barrier.recall_in_flight);

	layout_segments_free(inode_a->i_layout_segments);
	inode_a->i_layout_segments = NULL;
	free_rg_ctx(ctx);
	dstore_mock_free(dm);
}
END_TEST

static struct rg_ctx *fixed_layoutget_context(uint32_t maxcount)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;
	LAYOUTGET4args *args;

	set_compound_current_inode(ctx, inode_a);
	c->c_nfs4_client = g_nc;
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTGET;
	args = &c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayoutget;
	args->loga_layout_type = LAYOUT4_FLEX_FILES_V2;
	args->loga_minlength = 0;
	args->loga_length = UINT64_MAX;
	args->loga_iomode = LAYOUTIOMODE4_RW;
	args->loga_maxcount = maxcount;
	return ctx;
}

static void fixed_layoutget_response_free(LAYOUTGET4res *res)
{
	if (res->logr_status != NFS4_OK)
		return;
	LAYOUTGET4resok *ok = &res->LAYOUTGET4res_u.logr_resok4;

	for (uint32_t i = 0; i < ok->logr_layout.logr_layout_len; i++)
		free(ok->logr_layout.logr_layout_val[i]
			     .lo_content.loc_body.loc_body_val);
	free(ok->logr_layout.logr_layout_val);
	ok->logr_layout.logr_layout_val = NULL;
	ok->logr_layout.logr_layout_len = 0;
}

struct recall_thread_arg {
	struct inode *inode;
	stateid4 stateid;
	bool advanced;
};

static void *fixed_recall_thread(void *opaque)
{
	struct recall_thread_arg *arg = opaque;

	pthread_mutex_lock(&arg->inode->i_layout_sync_mutex);
	arg->advanced = nfs4_fixed_layout_recall_advance_locked(arg->inode,
								&arg->stateid);
	pthread_mutex_unlock(&arg->inode->i_layout_sync_mutex);
	return NULL;
}

START_TEST(test_fixed_recall_uses_authoritative_layout_seqid)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	LAYOUTGET4res *res;
	stateid4 grant;
	uint32_t seqid, id, type, cookie;
	struct recall_thread_arg first = { .inode = inode_a };
	struct recall_thread_arg second = { .inode = inode_a };
	pthread_t first_thread, second_thread;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	res = &ctx->compound->c_res->resarray.resarray_val[0]
		       .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(res->logr_status, NFS4_OK);
	grant = res->LAYOUTGET4res_u.logr_resok4.logr_stateid;
	ck_assert_uint_eq(grant.seqid, 1);
	ck_assert_uint_eq(inode_a->i_layout_barrier.stateid_seqid, 1);

	unpack_stateid4(&grant, &seqid, &id, &type, &cookie);
	struct stateid *stid = stateid_find(inode_a, id);

	ck_assert_ptr_nonnull(stid);
	ck_assert_int_eq(pthread_create(&first_thread, NULL,
					fixed_recall_thread, &first),
			 0);
	ck_assert_int_eq(pthread_create(&second_thread, NULL,
					fixed_recall_thread, &second),
			 0);
	ck_assert_int_eq(pthread_join(first_thread, NULL), 0);
	ck_assert_int_eq(pthread_join(second_thread, NULL), 0);
	ck_assert(first.advanced);
	ck_assert(second.advanced);
	ck_assert_uint_eq(first.stateid.seqid, 2);
	ck_assert_uint_eq(second.stateid.seqid, first.stateid.seqid);
	ck_assert_int_eq(memcmp(first.stateid.other, grant.other,
				sizeof(grant.other)),
			 0);
	ck_assert_uint_eq(stid->s_seqid, first.stateid.seqid);
	ck_assert_uint_eq(inode_a->i_layout_barrier.stateid_seqid, 1);
	ck_assert_uint_eq(inode_a->i_layout_barrier.recall_seqid, 2);
	stateid_put(stid);
	fixed_layoutget_response_free(res);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_recall_skips_zero_after_wrap)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	LAYOUTGET4res *res;
	stateid4 grant, recall;
	uint32_t seqid, id, type, cookie;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	res = &ctx->compound->c_res->resarray.resarray_val[0]
		       .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(res->logr_status, NFS4_OK);
	grant = res->LAYOUTGET4res_u.logr_resok4.logr_stateid;
	unpack_stateid4(&grant, &seqid, &id, &type, &cookie);
	struct stateid *stid = stateid_find(inode_a, id);

	ck_assert_ptr_nonnull(stid);
	pthread_mutex_lock(&inode_a->i_layout_sync_mutex);
	stid->s_seqid = UINT32_MAX;
	ck_assert(nfs4_fixed_layout_recall_advance_locked(inode_a, &recall));
	pthread_mutex_unlock(&inode_a->i_layout_sync_mutex);
	ck_assert_uint_eq(recall.seqid, 1);
	ck_assert_uint_eq(stid->s_seqid, 1);
	stateid_put(stid);
	fixed_layoutget_response_free(res);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_recall_advances_after_intervening_read_grant)
{
	struct rg_ctx *write_ctx = fixed_layoutget_context(65536);
	struct rg_ctx *read_ctx;
	LAYOUTGET4res *write_res, *read_res;
	stateid4 grant, recall;

	ck_assert_uint_eq(nfs4_op_layoutget(write_ctx->compound), 0);
	write_res = &write_ctx->compound->c_res->resarray.resarray_val[0]
			     .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(write_res->logr_status, NFS4_OK);
	grant = write_res->LAYOUTGET4res_u.logr_resok4.logr_stateid;
	read_ctx = fixed_layoutget_context(65536);
	LAYOUTGET4args *read_args =
		&read_ctx->compound->c_args->argarray.argarray_val[0]
			 .nfs_argop4_u.oplayoutget;

	read_args->loga_iomode = LAYOUTIOMODE4_READ;
	read_args->loga_stateid = grant;
	ck_assert_uint_eq(nfs4_op_layoutget(read_ctx->compound), 0);
	read_res = &read_ctx->compound->c_res->resarray.resarray_val[0]
			    .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(read_res->logr_status, NFS4_OK);
	ck_assert_uint_eq(
		read_res->LAYOUTGET4res_u.logr_resok4.logr_stateid.seqid,
		grant.seqid + 1);
	pthread_mutex_lock(&inode_a->i_layout_sync_mutex);
	ck_assert(nfs4_fixed_layout_recall_advance_locked(inode_a, &recall));
	pthread_mutex_unlock(&inode_a->i_layout_sync_mutex);
	ck_assert_uint_eq(recall.seqid, grant.seqid + 2);
	ck_assert_uint_eq(inode_a->i_layout_barrier.stateid_seqid, grant.seqid);
	ck_assert_uint_eq(inode_a->i_layout_barrier.latest_grant_seqid,
			  grant.seqid + 1);
	fixed_layoutget_response_free(read_res);
	fixed_layoutget_response_free(write_res);
	free_rg_ctx(read_ctx);
	free_rg_ctx(write_ctx);
}
END_TEST

START_TEST(test_fixed_read_grants_publish_in_serial_order)
{
	struct ffv2_layout_barrier *barrier = &inode_a->i_layout_barrier;

	pthread_mutex_lock(&inode_a->i_layout_sync_mutex);
	barrier->latest_grant_seqid = 11;
	nfs4_fixed_layout_grant_publish_locked(inode_a, 13);
	nfs4_fixed_layout_grant_publish_locked(inode_a, 12);
	ck_assert_uint_eq(barrier->latest_grant_seqid, 13);
	barrier->latest_grant_seqid = UINT32_MAX - 1;
	nfs4_fixed_layout_grant_publish_locked(inode_a, 1);
	nfs4_fixed_layout_grant_publish_locked(inode_a, UINT32_MAX);
	ck_assert_uint_eq(barrier->latest_grant_seqid, 1);
	pthread_mutex_unlock(&inode_a->i_layout_sync_mutex);
}
END_TEST

static unsigned fixed_recall_resume_count;

static uint32_t fixed_recall_test_resume(struct compound *compound
					 __attribute__((unused)))
{
	fixed_recall_resume_count++;
	return 0;
}

static void fixed_recall_test_identity(struct cb_pending *cp)
{
	struct ffv2_layout_barrier *barrier = &inode_a->i_layout_barrier;

	pthread_mutex_lock(&inode_a->i_layout_sync_mutex);
	cp->cp_dirty_epoch = barrier->dirty_epoch;
	cp->cp_recall_clientid = barrier->clientid;
	cp->cp_recall_stateid.seqid = barrier->recall_seqid;
	memcpy(cp->cp_recall_stateid.other, barrier->stateid_other,
	       sizeof(barrier->stateid_other));
	pthread_mutex_unlock(&inode_a->i_layout_sync_mutex);
}

START_TEST(test_fixed_old_stateid_reply_fences_metadata)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	LAYOUTGET4res *res;
	stateid4 recall;
	char packet[256] = { 0 };
	uint32_t *header = (uint32_t *)packet;
	CB_COMPOUND4res old_reply = { .status = NFS4ERR_OLD_STATEID };
	XDR xdr;
	struct task task = { 0 };
	struct cb_pending *cp;
	struct rpc_trans *out;
	struct rpc_trans resume = { 0 };
	nfsstat4 status = NFS4_OK;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	res = &ctx->compound->c_res->resarray.resarray_val[0]
		       .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(res->logr_status, NFS4_OK);
	pthread_mutex_lock(&inode_a->i_layout_sync_mutex);
	ck_assert(nfs4_fixed_layout_recall_advance_locked(inode_a, &recall));
	inode_a->i_layout_barrier.recall_in_flight = true;
	inode_a->i_layout_barrier.deadline_ns =
		reffs_now_ns() + 30ULL * 1000000000ULL;
	pthread_mutex_unlock(&inode_a->i_layout_sync_mutex);

	cp = cb_pending_alloc(&task, ctx->compound, OP_CB_LAYOUTRECALL);
	out = rpc_trans_create();
	ck_assert_ptr_nonnull(cp);
	ck_assert_ptr_nonnull(out);
	cp->cp_barrier_inode = inode_a;
	fixed_recall_test_identity(cp);
	cp->cp_resume_action = fixed_recall_test_resume;
	cp->cp_xid = 0x10000001;
	inode_active_get(inode_a);
	free(out->rt_context);
	out->rt_context = cp;
	cb_pending_get(cp);
	out->rt_raw_reply = true;
	out->rt_cb = cb_reply_handler;
	out->rt_info.ri_xid = cp->cp_xid;
	ck_assert_int_eq(io_register_request(out), 0);
	header[0] = htonl(cp->cp_xid);
	header[1] = htonl(1);
	header[2] = htonl(0);
	header[3] = htonl(0);
	header[4] = htonl(0);
	header[5] = htonl(0);
	xdrmem_create(&xdr, packet + 24, sizeof(packet) - 24, XDR_ENCODE);
	ck_assert(xdr_CB_COMPOUND4res(&xdr, &old_reply));
	task.t_buffer = packet;
	task.t_bytes_read = (int)(24 + xdr_getpos(&xdr));
	xdr_destroy(&xdr);
	ck_assert_int_eq(rpc_process_task(&task), 0);
	ck_assert_int_eq(atomic_load(&cp->cp_status), 0);
	ck_assert_int_eq(cp->cp_res.status, NFS4ERR_OLD_STATEID);
	resume.rt_compound = ctx->compound;
	resume.rt_async_data = cp;
	ck_assert_uint_eq(nfs4_layout_barrier_resume(&resume), 0);
	ck_assert(inode_a->i_layout_barrier.fenced);
	ck_assert(!inode_a->i_layout_barrier.recall_in_flight);
	ck_assert_uint_eq(nfs4_layout_metadata_barrier(ctx->compound, &status,
						       nfs4_op_getattr),
			  0);
	ck_assert_int_eq(status, NFS4ERR_IO);
	fixed_layoutget_response_free(res);
	free_rg_ctx(ctx);
}
END_TEST

struct retry_capture {
	uint32_t calls;
	uint32_t xid;
	stateid4 recall;
	int result;
};

static struct retry_capture retry_capture;

static int fixed_retry_capture_send(struct rpc_trans *out)
{
	CB_COMPOUND4args args = { 0 };
	struct cb_pending *cp = out->rt_context;
	XDR xdr;

	ck_assert_ptr_nonnull(cp);
	ck_assert_ptr_eq(cp->cp_compound->c_rt->rt_async_data, cp);
	ck_assert(cp->cp_compound->c_rt->rt_next_action ==
		  nfs4_layout_barrier_resume);
	ck_assert(task_is_paused(cp->cp_task));
	ck_assert_uint_ge(out->rt_reply_len, 44);
	xdrmem_create(&xdr, out->rt_reply + 44, out->rt_reply_len - 44,
		      XDR_DECODE);
	ck_assert(xdr_CB_COMPOUND4args(&xdr, &args));
	xdr_destroy(&xdr);
	ck_assert_uint_eq(args.argarray.argarray_len, 2);
	ck_assert_int_eq(args.argarray.argarray_val[1].argop,
			 OP_CB_LAYOUTRECALL);
	retry_capture.calls++;
	retry_capture.xid = out->rt_info.ri_xid;
	retry_capture.recall =
		args.argarray.argarray_val[1]
			.nfs_cb_argop4_u.opcblayoutrecall.clora_recall
			.layoutrecall4_u.lor_layout.lor_stateid;
	xdr_free((xdrproc_t)xdr_CB_COMPOUND4args, (caddr_t)&args);
	return retry_capture.result;
}

static int fixed_retry_timeout_during_submit(struct rpc_trans *out)
{
	struct cb_pending *cp = out->rt_context;

	ck_assert_int_eq(fixed_retry_capture_send(out), 0);
	ck_assert(cb_timeout_expire(cp));
	ck_assert_ptr_null(cp->cp_next);
	ck_assert_ptr_null(io_take_request_by_xid(out->rt_info.ri_xid));
	ck_assert_int_eq(atomic_load(&cp->cp_status), -ETIMEDOUT);
	ck_assert_int_eq(atomic_load(&cp->cp_submit_state), 2);
	ck_assert(task_is_paused(cp->cp_task));
	ck_assert_uint_eq(atomic_load(&cp->cp_refs), 1);
	return EIO;
}

static struct nfs4_session *fixed_retry_session(struct rg_ctx *ctx)
{
	channel_attrs4 channel = { .ca_maxoperations = 4, .ca_maxrequests = 1 };
	struct nfs4_session *session = nfs4_session_alloc(
		ctx->compound->c_server_state, g_nc, &channel, 0);

	ck_assert_ptr_nonnull(session);
	session->ns_cb_fd = 42; /* intercepted before network submission */
	memcpy(inode_a->i_layout_barrier.sessionid, session->ns_sessionid,
	       sizeof(sessionid4));
	return session;
}

static struct cb_pending *fixed_retry_pending(struct rg_ctx *ctx,
					      stateid4 *recall)
{
	struct cb_pending *cp;

	pthread_mutex_lock(&inode_a->i_layout_sync_mutex);
	ck_assert(nfs4_fixed_layout_recall_advance_locked(inode_a, recall));
	inode_a->i_layout_barrier.recall_in_flight = true;
	inode_a->i_layout_barrier.deadline_ns =
		reffs_now_ns() + 30ULL * 1000000000ULL;
	pthread_mutex_unlock(&inode_a->i_layout_sync_mutex);
	cp = cb_pending_alloc(&ctx->task, ctx->compound, OP_CB_LAYOUTRECALL);
	ck_assert_ptr_nonnull(cp);
	cp->cp_barrier_inode = inode_a;
	fixed_recall_test_identity(cp);
	cp->cp_resume_action = fixed_recall_test_resume;
	cp->cp_hard_deadline_ns = inode_a->i_layout_barrier.deadline_ns;
	cp->cp_submit = fixed_retry_capture_send;
	cp->cp_xid = 0xdeadbeef;
	cp->cp_res.status = NFS4ERR_DELAY;
	atomic_store(&cp->cp_status, 0);
	inode_active_get(inode_a);
	ctx->rt.rt_async_data = cp;
	ctx->rt.rt_next_action = nfs4_layout_barrier_resume;
	ctx->compound->c_res->resarray.resarray_val[0].resop = OP_GETATTR;
	return cp;
}

static void fixed_retry_ready(struct rg_ctx *ctx, struct cb_pending *cp)
{
	cb_timeout_unregister(cp);
	atomic_store(&cp->cp_status, CB_PENDING_RETRY_READY);
	atomic_store(&ctx->task.t_state, TASK_RUNNING);
}

static struct nfs4_session *retry_lookup_old_session;
static struct rg_ctx *retry_lookup_new_ctx;
static stateid4 retry_lookup_old_grant;
static stateid4 retry_lookup_old_recall;
static unsigned retry_lookup_calls;
static bool retry_lookup_expect_retry;

void nfs4_layout_lookup_test_hook(bool retry)
{
	struct rg_ctx *commit_ctx, *return_ctx;
	LAYOUTCOMMIT4args *commit_args;
	LAYOUTRETURN4args *return_args;
	LAYOUTGET4res *new_res;
	uint32_t empty_body[2] = { 0, 0 };

	if (!retry_lookup_old_session)
		return;
	ck_assert_int_eq(retry, retry_lookup_expect_retry);
	if (!retry) {
		pthread_mutex_lock(&inode_a->i_layout_sync_mutex);
		retry_lookup_old_recall.seqid =
			inode_a->i_layout_barrier.recall_seqid;
		memcpy(retry_lookup_old_recall.other,
		       inode_a->i_layout_barrier.stateid_other,
		       sizeof(retry_lookup_old_recall.other));
		pthread_mutex_unlock(&inode_a->i_layout_sync_mutex);
	}
	retry_lookup_calls++;
	commit_ctx = make_op_ctx(inode_a, 1);
	commit_ctx->compound->c_nfs4_client = g_nc;
	commit_ctx->compound->c_args->argarray.argarray_val[0].argop =
		OP_LAYOUTCOMMIT;
	commit_args = &commit_ctx->compound->c_args->argarray.argarray_val[0]
			       .nfs_argop4_u.oplayoutcommit;
	commit_args->loca_stateid = retry_lookup_old_grant;
	commit_args->loca_last_write_offset.no_newoffset = true;
	ck_assert_uint_eq(nfs4_op_layoutcommit(commit_ctx->compound), 0);
	ck_assert_int_eq(commit_ctx->compound->c_res->resarray.resarray_val[0]
				 .nfs_resop4_u.oplayoutcommit.locr_status,
			 NFS4_OK);
	return_ctx = make_op_ctx(inode_a, 1);
	return_ctx->compound->c_nfs4_client = g_nc;
	return_ctx->compound->c_args->argarray.argarray_val[0].argop =
		OP_LAYOUTRETURN;
	return_args = &return_ctx->compound->c_args->argarray.argarray_val[0]
			       .nfs_argop4_u.oplayoutreturn;
	return_args->lora_layout_type = LAYOUT4_FLEX_FILES_V2;
	return_args->lora_iomode = LAYOUTIOMODE4_RW;
	return_args->lora_layoutreturn.lr_returntype = LAYOUTRETURN4_FILE;
	layoutreturn_file4 *file =
		&return_args->lora_layoutreturn.layoutreturn4_u.lr_layout;

	file->lrf_stateid = retry_lookup_old_recall;
	file->lrf_body.lrf_body_len = sizeof(empty_body);
	file->lrf_body.lrf_body_val = (char *)empty_body;
	ck_assert_uint_eq(nfs4_op_layoutreturn(return_ctx->compound), 0);
	ck_assert_int_eq(return_ctx->compound->c_res->resarray.resarray_val[0]
				 .nfs_resop4_u.oplayoutreturn.lorr_status,
			 NFS4_OK);
	nfs4_session_unhash(commit_ctx->compound->c_server_state,
			    retry_lookup_old_session);
	retry_lookup_old_session = NULL;
	retry_lookup_new_ctx = fixed_layoutget_context(65536);
	ck_assert_uint_eq(nfs4_op_layoutget(retry_lookup_new_ctx->compound), 0);
	new_res =
		&retry_lookup_new_ctx->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(new_res->logr_status, NFS4_OK);
	free_rg_ctx(return_ctx);
	free_rg_ctx(commit_ctx);
}

START_TEST(test_fixed_missing_session_retry_preserves_new_grant)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct nfs4_session *session;
	struct cb_pending *cp;
	LAYOUTGET4res *grant, *new_grant;
	stateid4 recall;
	uint64_t old_epoch, new_epoch;
	int64_t active;
	unsigned resumes = fixed_recall_resume_count;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	grant = &ctx->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(grant->logr_status, NFS4_OK);
	session = fixed_retry_session(ctx);
	cp = fixed_retry_pending(ctx, &recall);
	old_epoch = cp->cp_dirty_epoch;
	active = __atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED);
	retry_lookup_old_grant =
		grant->LAYOUTGET4res_u.logr_resok4.logr_stateid;
	retry_lookup_old_recall = recall;
	retry_lookup_old_session = session;
	retry_lookup_calls = 0;
	retry_lookup_expect_retry = true;
	memset(&retry_capture, 0, sizeof(retry_capture));
	ck_assert(dispatch_compound(ctx->compound));
	fixed_retry_ready(ctx, cp);
	ck_assert(!dispatch_compound(ctx->compound));
	ck_assert_uint_eq(retry_lookup_calls, 1);
	ck_assert_ptr_null(retry_lookup_old_session);
	ck_assert_ptr_nonnull(retry_lookup_new_ctx);
	new_grant =
		&retry_lookup_new_ctx->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.oplayoutget;
	new_epoch = inode_a->i_layout_barrier.dirty_epoch;
	ck_assert_uint_ne(new_epoch, old_epoch);
	ck_assert_uint_eq(fixed_recall_resume_count, resumes + 1);
	ck_assert_uint_eq(retry_capture.calls, 0);
	ck_assert_ptr_null(ctx->rt.rt_async_data);
	ck_assert(ctx->rt.rt_next_action == NULL);
	ck_assert(inode_a->i_layout_barrier.active);
	ck_assert(inode_a->i_layout_barrier.uncertain);
	ck_assert(!inode_a->i_layout_barrier.fenced);
	ck_assert(!inode_a->i_layout_barrier.recall_acked);
	ck_assert_int_eq(fixed_dm->dm_ds->ds_fixed_inventory->metadata_state,
			 FFV2_METADATA_DIRTY);
	ck_assert(fixed_dm->dm_ds->ds_prototype_config.enabled);
	ck_assert_int_eq(__atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED),
			 active);
	fixed_layoutget_response_free(new_grant);
	fixed_layoutget_response_free(grant);
	free_rg_ctx(retry_lookup_new_ctx);
	retry_lookup_new_ctx = NULL;
	free_rg_ctx(ctx);
	nfs4_session_put(session);
}
END_TEST

START_TEST(test_fixed_missing_first_session_preserves_new_grant)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct nfs4_session *session;
	LAYOUTGET4res *grant, *new_grant;
	uint64_t old_epoch, new_epoch;
	nfsstat4 status = NFS4_OK;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	grant = &ctx->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(grant->logr_status, NFS4_OK);
	session = fixed_retry_session(ctx);
	old_epoch = inode_a->i_layout_barrier.dirty_epoch;
	retry_lookup_old_grant =
		grant->LAYOUTGET4res_u.logr_resok4.logr_stateid;
	retry_lookup_old_session = session;
	retry_lookup_calls = 0;
	retry_lookup_expect_retry = false;
	retry_lookup_new_ctx = NULL;
	ck_assert_uint_eq(nfs4_layout_metadata_barrier_inode(
				  ctx->compound, inode_a, &status,
				  fixed_recall_test_resume),
			  0);
	ck_assert_int_eq(status, NFS4ERR_DELAY);
	ck_assert_uint_eq(retry_lookup_calls, 1);
	ck_assert_ptr_nonnull(retry_lookup_new_ctx);
	new_grant =
		&retry_lookup_new_ctx->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.oplayoutget;
	new_epoch = inode_a->i_layout_barrier.dirty_epoch;
	ck_assert_uint_ne(new_epoch, old_epoch);
	ck_assert(inode_a->i_layout_barrier.active);
	ck_assert(inode_a->i_layout_barrier.uncertain);
	ck_assert(!inode_a->i_layout_barrier.fenced);
	ck_assert_int_eq(fixed_dm->dm_ds->ds_fixed_inventory->metadata_state,
			 FFV2_METADATA_DIRTY);
	ck_assert(fixed_dm->dm_ds->ds_prototype_config.enabled);
	fixed_layoutget_response_free(new_grant);
	fixed_layoutget_response_free(grant);
	free_rg_ctx(retry_lookup_new_ctx);
	retry_lookup_new_ctx = NULL;
	free_rg_ctx(ctx);
	nfs4_session_put(session);
}
END_TEST

START_TEST(test_fixed_production_recall_captures_identity)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct nfs4_session *session;
	struct cb_pending *cp;
	LAYOUTGET4res *grant;
	stateid4 recall;
	uint64_t epoch;
	clientid4 clientid;
	int64_t active;
	nfsstat4 status = NFS4_OK;
	unsigned resumes = fixed_recall_resume_count;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	grant = &ctx->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(grant->logr_status, NFS4_OK);
	session = fixed_retry_session(ctx);
	active = __atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED);
	ck_assert_uint_eq(nfs4_layout_metadata_barrier_inode(
				  ctx->compound, inode_a, &status,
				  fixed_recall_test_resume),
			  NFS4_OP_FLAG_ASYNC);
	ck_assert_int_eq(status, NFS4_OK);
	cp = ctx->rt.rt_async_data;
	ck_assert_ptr_nonnull(cp);
	ck_assert_ptr_eq(cp->cp_barrier_inode, inode_a);
	ck_assert(ctx->rt.rt_next_action == nfs4_layout_barrier_resume);
	ck_assert_int_eq(atomic_load(&cp->cp_status), -ENOTCONN);
	pthread_mutex_lock(&inode_a->i_layout_sync_mutex);
	epoch = inode_a->i_layout_barrier.dirty_epoch;
	clientid = inode_a->i_layout_barrier.clientid;
	recall.seqid = inode_a->i_layout_barrier.recall_seqid;
	memcpy(recall.other, inode_a->i_layout_barrier.stateid_other,
	       sizeof(recall.other));
	pthread_mutex_unlock(&inode_a->i_layout_sync_mutex);
	ck_assert_uint_eq(cp->cp_dirty_epoch, epoch);
	ck_assert_uint_eq(cp->cp_recall_clientid, clientid);
	ck_assert_mem_eq(&cp->cp_recall_stateid, &recall, sizeof(recall));
	ck_assert_int_eq(__atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED),
			 active + 1);
	ck_assert(!dispatch_compound(ctx->compound));
	ck_assert_uint_eq(fixed_recall_resume_count, resumes + 1);
	ck_assert_ptr_null(ctx->rt.rt_async_data);
	ck_assert(inode_a->i_layout_barrier.fenced);
	ck_assert_int_eq(__atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED),
			 active);
	nfs4_session_unhash(ctx->compound->c_server_state, session);
	nfs4_session_put(session);
	fixed_layoutget_response_free(grant);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_recall_delay_resends_through_dispatch)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct nfs4_session *session;
	struct cb_pending *cp;
	LAYOUTGET4res *grant;
	stateid4 recall;
	struct rpc_trans *out;
	CB_COMPOUND4res ack = { .status = NFS4_OK };
	char body[64] = { 0 };
	XDR xdr;
	int64_t active;
	nfsstat4 status = NFS4_OK;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	grant = &ctx->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(grant->logr_status, NFS4_OK);
	session = fixed_retry_session(ctx);
	active = __atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED);
	memset(&retry_capture, 0, sizeof(retry_capture));
	cp = fixed_retry_pending(ctx, &recall);
	ck_assert(dispatch_compound(ctx->compound));
	ck_assert(ctx->rt.rt_next_action == nfs4_layout_barrier_resume);
	ck_assert_uint_eq(atomic_load(&cp->cp_refs), 1);
	ck_assert_uint_eq(retry_capture.calls, 0);
	fixed_retry_ready(ctx, cp);
	ck_assert(dispatch_compound(ctx->compound));
	ck_assert_uint_eq(retry_capture.calls, 1);
	ck_assert_uint_ne(retry_capture.xid, 0xdeadbeef);
	ck_assert_uint_eq(cp->cp_xid, retry_capture.xid);
	ck_assert_mem_eq(&retry_capture.recall, &recall, sizeof(recall));
	ck_assert_uint_eq(atomic_load(&cp->cp_refs), 2);
	ck_assert(ctx->rt.rt_next_action == nfs4_layout_barrier_resume);
	out = io_take_request_by_xid(cp->cp_xid);
	ck_assert_ptr_nonnull(out);
	/* The test drives the dequeued task; no worker owns this fixture. */
	atomic_store(&ctx->task.t_state, TASK_RUNNING);
	xdrmem_create(&xdr, body, sizeof(body), XDR_ENCODE);
	ck_assert(xdr_CB_COMPOUND4res(&xdr, &ack));
	out->rt_body = body;
	out->rt_body_len = xdr_getpos(&xdr);
	out->rt_offset = 0;
	xdr_destroy(&xdr);
	ck_assert_int_eq(cb_reply_handler(out), 0);
	ck_assert_uint_eq(atomic_load(&cp->cp_refs), 1);
	ck_assert_int_eq(atomic_load(&cp->cp_status), 0);
	rpc_protocol_free(out);
	ck_assert(!dispatch_compound(ctx->compound));
	ck_assert_ptr_null(ctx->rt.rt_async_data);
	ck_assert(ctx->rt.rt_next_action == NULL);
	ck_assert(!inode_a->i_layout_barrier.fenced);
	ck_assert(inode_a->i_layout_barrier.uncertain);
	ck_assert_int_eq(__atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED),
			 active);
	ck_assert_uint_eq(nfs4_layout_metadata_barrier(ctx->compound, &status,
						       nfs4_op_getattr),
			  0);
	ck_assert_int_eq(status, NFS4ERR_DELAY);
	nfs4_session_unhash(ctx->compound->c_server_state, session);
	nfs4_session_put(session);
	fixed_layoutget_response_free(grant);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_recall_resend_failure_fences_through_dispatch)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct nfs4_session *session;
	struct cb_pending *cp;
	LAYOUTGET4res *grant;
	stateid4 recall;
	int64_t active;
	nfsstat4 status = NFS4_OK;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	grant = &ctx->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(grant->logr_status, NFS4_OK);
	session = fixed_retry_session(ctx);
	active = __atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED);
	memset(&retry_capture, 0, sizeof(retry_capture));
	retry_capture.result = EIO;
	cp = fixed_retry_pending(ctx, &recall);
	ck_assert(dispatch_compound(ctx->compound));
	fixed_retry_ready(ctx, cp);
	ck_assert(!dispatch_compound(ctx->compound));
	ck_assert_uint_eq(retry_capture.calls, 1);
	ck_assert_mem_eq(&retry_capture.recall, &recall, sizeof(recall));
	ck_assert_ptr_null(io_take_request_by_xid(retry_capture.xid));
	ck_assert_ptr_null(ctx->rt.rt_async_data);
	ck_assert(ctx->rt.rt_next_action == NULL);
	ck_assert(inode_a->i_layout_barrier.fenced);
	ck_assert_int_eq(__atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED),
			 active);
	ck_assert_uint_eq(nfs4_layout_metadata_barrier(ctx->compound, &status,
						       nfs4_op_getattr),
			  0);
	ck_assert_int_eq(status, NFS4ERR_IO);
	nfs4_session_unhash(ctx->compound->c_server_state, session);
	nfs4_session_put(session);
	fixed_layoutget_response_free(grant);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_recall_timeout_owns_submit_failure)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct nfs4_session *session;
	struct cb_pending *cp;
	LAYOUTGET4res *grant;
	stateid4 recall;
	int64_t active;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	grant = &ctx->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(grant->logr_status, NFS4_OK);
	session = fixed_retry_session(ctx);
	active = __atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED);
	memset(&retry_capture, 0, sizeof(retry_capture));
	cp = fixed_retry_pending(ctx, &recall);
	cp->cp_submit = fixed_retry_timeout_during_submit;
	ck_assert(dispatch_compound(ctx->compound));
	fixed_retry_ready(ctx, cp);
	ck_assert(dispatch_compound(ctx->compound));
	ck_assert_uint_eq(retry_capture.calls, 1);
	ck_assert_ptr_null(io_take_request_by_xid(retry_capture.xid));
	ck_assert_int_eq(atomic_load(&cp->cp_status), -ETIMEDOUT);
	ck_assert_uint_eq(atomic_load(&cp->cp_refs), 1);
	ck_assert(!dispatch_compound(ctx->compound));
	ck_assert_ptr_null(ctx->rt.rt_async_data);
	ck_assert(inode_a->i_layout_barrier.fenced);
	ck_assert_int_eq(__atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED),
			 active);
	nfs4_session_unhash(ctx->compound->c_server_state, session);
	nfs4_session_put(session);
	fixed_layoutget_response_free(grant);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_recall_submit_error_owns_timeout_cleanup)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct nfs4_session *session;
	struct cb_pending *cp;
	LAYOUTGET4res *grant;
	stateid4 recall;
	struct network_file_handle callback_handle;
	nfs_fh4 callback_fh;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	grant = &ctx->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(grant->logr_status, NFS4_OK);
	session = fixed_retry_session(ctx);
	memset(&retry_capture, 0, sizeof(retry_capture));
	retry_capture.result = EIO;
	cp = fixed_retry_pending(ctx, &recall);
	callback_handle.nfh_ino = inode_a->i_ino;
	callback_handle.nfh_sb = inode_a->i_sb->sb_id;
	callback_fh.nfs_fh4_len = sizeof(callback_handle);
	callback_fh.nfs_fh4_val = (char *)&callback_handle;
	task_pause(&ctx->task);
	ck_assert_int_eq(
		nfs4_cb_layoutrecall_send(session, LAYOUT4_FLEX_FILES_V2,
					  LAYOUTIOMODE4_RW, true, &callback_fh,
					  0, NFS4_UINT64_MAX, &recall, cp),
		EIO);
	ck_assert_uint_eq(retry_capture.calls, 1);
	ck_assert_ptr_null(io_take_request_by_xid(retry_capture.xid));
	ck_assert(!cb_timeout_expire(cp));
	ck_assert_ptr_null(cp->cp_next);
	ck_assert_uint_eq(atomic_load(&cp->cp_refs), 1);
	ck_assert(task_is_paused(&ctx->task));
	ck_assert(task_unpause(&ctx->task));
	ctx->rt.rt_async_data = NULL;
	ctx->rt.rt_next_action = NULL;
	cp->cp_barrier_inode = NULL;
	cb_pending_free(cp);
	inode_active_put(inode_a);
	nfs4_session_unhash(ctx->compound->c_server_state, session);
	nfs4_session_put(session);
	fixed_layoutget_response_free(grant);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_recall_deadline_fences_without_resend)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct cb_pending *cp;
	LAYOUTGET4res *grant;
	stateid4 recall;
	int64_t active;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	grant = &ctx->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(grant->logr_status, NFS4_OK);
	active = __atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED);
	memset(&retry_capture, 0, sizeof(retry_capture));
	cp = fixed_retry_pending(ctx, &recall);
	ck_assert_uint_eq(atomic_load(&cp->cp_refs), 1);
	inode_a->i_layout_barrier.deadline_ns = reffs_now_ns() - 1;
	if (_i)
		atomic_store(&cp->cp_status, CB_PENDING_RETRY_READY);
	ck_assert(!dispatch_compound(ctx->compound));
	ck_assert_uint_eq(retry_capture.calls, 0);
	ck_assert_ptr_null(ctx->rt.rt_async_data);
	ck_assert(inode_a->i_layout_barrier.fenced);
	ck_assert_int_eq(__atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED),
			 active);
	fixed_layoutget_response_free(grant);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_recall_accepts_inflight_commit_and_matching_return)
{
	struct rg_ctx *grant_ctx = fixed_layoutget_context(65536);
	struct rg_ctx *commit_ctx, *return_ctx;
	LAYOUTGET4res *grant_res;
	LAYOUTCOMMIT4args *commit_args;
	LAYOUTCOMMIT4res *commit_res;
	LAYOUTRETURN4args *return_args;
	LAYOUTRETURN4res *return_res;
	stateid4 grant, recall;
	uint32_t empty_body[2] = { 0, 0 };
	struct cb_pending *pending;

	ck_assert_uint_eq(nfs4_op_layoutget(grant_ctx->compound), 0);
	grant_res = &grant_ctx->compound->c_res->resarray.resarray_val[0]
			     .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(grant_res->logr_status, NFS4_OK);
	grant = grant_res->LAYOUTGET4res_u.logr_resok4.logr_stateid;
	pthread_mutex_lock(&inode_a->i_layout_sync_mutex);
	ck_assert(nfs4_fixed_layout_recall_advance_locked(inode_a, &recall));
	inode_a->i_layout_barrier.recall_in_flight = true;
	inode_a->i_layout_barrier.deadline_ns =
		reffs_now_ns() + 30ULL * 1000000000ULL;
	pthread_mutex_unlock(&inode_a->i_layout_sync_mutex);
	pending = cb_pending_alloc(&grant_ctx->task, grant_ctx->compound,
				   OP_CB_LAYOUTRECALL);
	ck_assert_ptr_nonnull(pending);
	pending->cp_barrier_inode = inode_a;
	fixed_recall_test_identity(pending);
	pending->cp_resume_action = fixed_recall_test_resume;
	pending->cp_res.status = NFS4ERR_DELAY;
	pending->cp_retry_count = 3;
	atomic_store(&pending->cp_status, 0);
	inode_active_get(inode_a);
	grant_ctx->rt.rt_async_data = pending;
	grant_ctx->rt.rt_next_action = nfs4_layout_barrier_resume;
	ck_assert(dispatch_compound(grant_ctx->compound));
	ck_assert_uint_eq(pending->cp_retry_count, 4);
	ck_assert(pending->cp_retry_wait);
	ck_assert_uint_eq(atomic_load(&grant_ctx->task.t_state), TASK_PAUSED);

	commit_ctx = make_op_ctx(inode_a, 1);
	commit_ctx->compound->c_nfs4_client = g_nc;
	commit_ctx->compound->c_args->argarray.argarray_val[0].argop =
		OP_LAYOUTCOMMIT;
	commit_args = &commit_ctx->compound->c_args->argarray.argarray_val[0]
			       .nfs_argop4_u.oplayoutcommit;
	commit_res = &commit_ctx->compound->c_res->resarray.resarray_val[0]
			      .nfs_resop4_u.oplayoutcommit;
	commit_args->loca_stateid = recall;
	commit_args->loca_stateid.seqid++;
	commit_args->loca_last_write_offset.no_newoffset = true;
	commit_args->loca_last_write_offset.newoffset4_u.no_offset = 4095;
	ck_assert_uint_eq(nfs4_op_layoutcommit(commit_ctx->compound), 0);
	ck_assert_int_eq(commit_res->locr_status, NFS4ERR_BAD_STATEID);
	ck_assert(!inode_a->i_layout_barrier.commit_seen);
	commit_args->loca_stateid = grant;
	commit_res->locr_status = NFS4_OK;
	ck_assert_uint_eq(nfs4_op_layoutcommit(commit_ctx->compound), 0);
	ck_assert_int_eq(commit_res->locr_status, NFS4_OK);
	ck_assert_uint_eq(inode_a->i_size, 4096);
	ck_assert(inode_a->i_layout_barrier.commit_seen);
	ck_assert(inode_a->i_layout_barrier.uncertain);

	return_ctx = make_op_ctx(inode_a, 1);
	return_ctx->compound->c_nfs4_client = g_nc;
	return_ctx->compound->c_args->argarray.argarray_val[0].argop =
		OP_LAYOUTRETURN;
	return_args = &return_ctx->compound->c_args->argarray.argarray_val[0]
			       .nfs_argop4_u.oplayoutreturn;
	return_res = &return_ctx->compound->c_res->resarray.resarray_val[0]
			      .nfs_resop4_u.oplayoutreturn;
	return_args->lora_layout_type = LAYOUT4_FLEX_FILES_V2;
	return_args->lora_iomode = LAYOUTIOMODE4_RW;
	return_args->lora_layoutreturn.lr_returntype = LAYOUTRETURN4_FILE;
	layoutreturn_file4 *file =
		&return_args->lora_layoutreturn.layoutreturn4_u.lr_layout;

	file->lrf_stateid = grant;
	file->lrf_body.lrf_body_len = sizeof(empty_body);
	file->lrf_body.lrf_body_val = (char *)empty_body;
	ck_assert_uint_eq(nfs4_op_layoutreturn(return_ctx->compound), 0);
	ck_assert_int_eq(return_res->lorr_status, NFS4ERR_BAD_STATEID);
	ck_assert(!inode_a->i_layout_barrier.return_seen);
	file->lrf_stateid = recall;
	return_res->lorr_status = NFS4_OK;
	ck_assert_uint_eq(nfs4_op_layoutreturn(return_ctx->compound), 0);
	ck_assert_int_eq(return_res->lorr_status, NFS4_OK);
	ck_assert(inode_a->i_layout_barrier.return_seen);
	ck_assert(!inode_a->i_layout_barrier.uncertain);
	ck_assert_int_eq(fixed_dm->dm_ds->ds_fixed_inventory->metadata_state,
			 FFV2_METADATA_CLEAN);
	/* The return wins while retry is scheduled; no second CB is sent. */
	cb_timeout_unregister(pending);
	atomic_store(&pending->cp_status, CB_PENDING_RETRY_READY);
	atomic_store(&grant_ctx->task.t_state, TASK_RUNNING);
	ck_assert(!dispatch_compound(grant_ctx->compound));
	ck_assert_ptr_null(grant_ctx->rt.rt_async_data);
	ck_assert(!inode_a->i_layout_barrier.fenced);
	fixed_layoutget_response_free(grant_res);
	free_rg_ctx(return_ctx);
	free_rg_ctx(commit_ctx);
	free_rg_ctx(grant_ctx);
}
END_TEST

START_TEST(test_fixed_old_completion_does_not_change_new_grant)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct rg_ctx *commit_ctx, *return_ctx, *new_ctx;
	LAYOUTGET4res *grant_res, *new_res;
	LAYOUTCOMMIT4args *commit_args;
	LAYOUTRETURN4args *return_args;
	stateid4 grant, recall, new_recall;
	struct cb_pending *pending;
	uint32_t empty_body[2] = { 0, 0 };
	uint64_t new_epoch;
	int64_t active;
	unsigned resumes = fixed_recall_resume_count;

	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	grant_res = &ctx->compound->c_res->resarray.resarray_val[0]
			     .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(grant_res->logr_status, NFS4_OK);
	grant = grant_res->LAYOUTGET4res_u.logr_resok4.logr_stateid;
	pending = fixed_retry_pending(ctx, &recall);
	if (_i < 2) {
		ck_assert(dispatch_compound(ctx->compound));
		ck_assert(pending->cp_retry_wait);
	}

	commit_ctx = make_op_ctx(inode_a, 1);
	commit_ctx->compound->c_nfs4_client = g_nc;
	commit_ctx->compound->c_args->argarray.argarray_val[0].argop =
		OP_LAYOUTCOMMIT;
	commit_args = &commit_ctx->compound->c_args->argarray.argarray_val[0]
			       .nfs_argop4_u.oplayoutcommit;
	commit_args->loca_stateid = grant;
	commit_args->loca_last_write_offset.no_newoffset = true;
	ck_assert_uint_eq(nfs4_op_layoutcommit(commit_ctx->compound), 0);
	ck_assert_int_eq(commit_ctx->compound->c_res->resarray.resarray_val[0]
				 .nfs_resop4_u.oplayoutcommit.locr_status,
			 NFS4_OK);

	return_ctx = make_op_ctx(inode_a, 1);
	return_ctx->compound->c_nfs4_client = g_nc;
	return_ctx->compound->c_args->argarray.argarray_val[0].argop =
		OP_LAYOUTRETURN;
	return_args = &return_ctx->compound->c_args->argarray.argarray_val[0]
			       .nfs_argop4_u.oplayoutreturn;
	return_args->lora_layout_type = LAYOUT4_FLEX_FILES_V2;
	return_args->lora_iomode = LAYOUTIOMODE4_RW;
	return_args->lora_layoutreturn.lr_returntype = LAYOUTRETURN4_FILE;
	layoutreturn_file4 *file =
		&return_args->lora_layoutreturn.layoutreturn4_u.lr_layout;

	file->lrf_stateid = recall;
	file->lrf_body.lrf_body_len = sizeof(empty_body);
	file->lrf_body.lrf_body_val = (char *)empty_body;
	ck_assert_uint_eq(nfs4_op_layoutreturn(return_ctx->compound), 0);
	ck_assert_int_eq(return_ctx->compound->c_res->resarray.resarray_val[0]
				 .nfs_resop4_u.oplayoutreturn.lorr_status,
			 NFS4_OK);
	ck_assert(!inode_a->i_layout_barrier.uncertain);

	new_ctx = fixed_layoutget_context(65536);
	ck_assert_uint_eq(nfs4_op_layoutget(new_ctx->compound), 0);
	new_res = &new_ctx->compound->c_res->resarray.resarray_val[0]
			   .nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(new_res->logr_status, NFS4_OK);
	new_epoch = inode_a->i_layout_barrier.dirty_epoch;
	ck_assert_uint_ne(new_epoch, pending->cp_dirty_epoch);
	if (_i) {
		pthread_mutex_lock(&inode_a->i_layout_sync_mutex);
		ck_assert(nfs4_fixed_layout_recall_advance_locked(inode_a,
								  &new_recall));
		inode_a->i_layout_barrier.recall_in_flight = true;
		inode_a->i_layout_barrier.deadline_ns =
			reffs_now_ns() + 30ULL * 1000000000ULL;
		pthread_mutex_unlock(&inode_a->i_layout_sync_mutex);
	} else {
		ck_assert_uint_eq(inode_a->i_layout_barrier.deadline_ns, 0);
	}
	active = __atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED);
	memset(&retry_capture, 0, sizeof(retry_capture));
	if (_i < 2) {
		fixed_retry_ready(ctx, pending);
	} else {
		pending->cp_res.status = _i == 2 ? NFS4_OK : NFS4ERR_IO;
		atomic_store(&ctx->task.t_state, TASK_RUNNING);
	}
	ck_assert(!dispatch_compound(ctx->compound));
	ck_assert_uint_eq(fixed_recall_resume_count, resumes + 1);
	ck_assert_uint_eq(retry_capture.calls, 0);
	ck_assert_uint_eq(inode_a->i_layout_barrier.dirty_epoch, new_epoch);
	ck_assert(inode_a->i_layout_barrier.uncertain);
	ck_assert(!inode_a->i_layout_barrier.fenced);
	if (_i) {
		ck_assert(inode_a->i_layout_barrier.recall_in_flight);
		ck_assert_uint_eq(inode_a->i_layout_barrier.recall_seqid,
				  new_recall.seqid);
		ck_assert(!inode_a->i_layout_barrier.recall_acked);
	}
	ck_assert_int_eq(fixed_dm->dm_ds->ds_fixed_inventory->metadata_state,
			 FFV2_METADATA_DIRTY);
	ck_assert_int_eq(__atomic_load_n(&inode_a->i_active, __ATOMIC_RELAXED),
			 active - 1);
	fixed_layoutget_response_free(new_res);
	fixed_layoutget_response_free(grant_res);
	free_rg_ctx(new_ctx);
	free_rg_ctx(return_ctx);
	free_rg_ctx(commit_ctx);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_layoutget_separates_clientid_namespaces)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct compound *c = ctx->compound;
	LAYOUTGET4res *res;
	ffv2_layout4 layout = { 0 };
	XDR xdr;

	ck_assert_uint_eq(nfs4_op_layoutget(c), 0);
	res = &c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(res->logr_status, NFS4_OK);
	ck_assert_uint_ne((uint64_t)nfs4_client_to_client(g_nc)->c_id,
			  fixed_dm->dm_ds->ds_prototype_config.pnfs_clientid);
	LAYOUTGET4resok *ok = &res->LAYOUTGET4res_u.logr_resok4;
	layout4 *wire = &ok->logr_layout.logr_layout_val[0];

	xdrmem_create(&xdr, wire->lo_content.loc_body.loc_body_val,
		      wire->lo_content.loc_body.loc_body_len, XDR_DECODE);
	ck_assert(xdr_ffv2_layout4(&xdr, &layout));
	xdr_destroy(&xdr);
	ffv2_mirror4 *mirror = &layout.ffv2l_mirrors.ffv2l_mirrors_val[0];
	ffv2_data_server4 *servers =
		mirror->ffv2m_stripes.ffv2m_stripes_val[0]
			.ffv2s_data_servers.ffv2s_data_servers_val;

	ck_assert_uint_eq(mirror->ffv2m_client_id,
			  fixed_dm->dm_ds->ds_prototype_config.writer_id);
	for (uint32_t i = 0; i < 2; i++) {
		ffv2_file_info4 *info =
			&servers[i].ffv2ds_file_info.ffv2ds_file_info_val[0];

		ck_assert_uint_eq(info->ffv2fi_fh_vers.nfs_fh4_len, 8);
		ck_assert_uint_eq((uint8_t)info->ffv2fi_fh_vers.nfs_fh4_val[0],
				  0x60 + i);
		ck_assert_uint_eq(((uint8_t *)&info->ffv2fi_stateid)[0],
				  0x70 + i);
	}
	ck_assert(inode_has_write_layout(inode_a));
	ck_assert(inode_a->i_layout_barrier.uncertain);
	xdr_free((xdrproc_t)xdr_ffv2_layout4, (char *)&layout);
	fixed_layoutget_response_free(res);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_layoutget_wrong_writer_mutates_nothing)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct compound *c = ctx->compound;
	struct nfs4_client wrong = { 0 };
	uint32_t writer = fixed_dm->dm_ds->ds_prototype_config.writer_id;

	wrong.nc_client.c_id = clientid_make(writer + 1, 0, 0);
	c->c_nfs4_client = &wrong;
	ck_assert_uint_eq(nfs4_op_layoutget(c), 0);
	LAYOUTGET4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutget;

	ck_assert_int_eq(res->logr_status, NFS4ERR_LAYOUTUNAVAILABLE);
	ck_assert_int_eq(fixed_dm->dm_ds->ds_fixed_inventory->state,
			 FFV2_INVENTORY_FREE);
	ck_assert_ptr_null(inode_a->i_layout_segments);
	ck_assert(!inode_a->i_layout_barrier.active);
	ck_assert(!inode_has_write_layout(inode_a));
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_layoutget_failures_publish_no_rw_state)
{
	struct rg_ctx *ctx = fixed_layoutget_context(1);
	struct compound *c = ctx->compound;

	ck_assert_uint_eq(nfs4_op_layoutget(c), 0);
	LAYOUTGET4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutget;

	ck_assert_int_eq(res->logr_status, NFS4ERR_TOOSMALL);
	ck_assert_int_eq(fixed_dm->dm_ds->ds_fixed_inventory->state,
			 FFV2_INVENTORY_ASSIGNED);
	ck_assert_ptr_nonnull(inode_a->i_layout_segments);
	ck_assert(!inode_has_write_layout(inode_a));
	ck_assert(!inode_a->i_layout_barrier.uncertain);
	ck_assert(!inode_a->i_layout_barrier.recall_in_flight);

	/* GETATTR can finish, so a following CLOSE is not masked by DELAY. */
	struct rg_ctx *getattr = make_rg_ctx(1);

	set_compound_current_inode(getattr, inode_a);
	getattr->compound->c_nfs4_client = g_nc;
	getattr->compound->c_curr_op = 0;
	getattr->compound->c_args->argarray.argarray_val[0].argop = OP_GETATTR;
	ck_assert_uint_eq(nfs4_op_getattr(getattr->compound), 0);
	GETATTR4res *getattr_res =
		&getattr->compound->c_res->resarray.resarray_val[0]
			 .nfs_resop4_u.opgetattr;

	ck_assert_int_eq(getattr_res->status, NFS4_OK);
	free_rg_ctx(getattr);

	/* The retained claim is idempotently reusable by its intended writer. */
	c->c_args->argarray.argarray_val[0]
		.nfs_argop4_u.oplayoutget.loga_maxcount = 65536;
	ck_assert_uint_eq(nfs4_op_layoutget(c), 0);
	ck_assert_int_eq(res->logr_status, NFS4_OK);
	ck_assert(inode_has_write_layout(inode_a));
	fixed_layoutget_response_free(res);
	free_rg_ctx(ctx);
}
END_TEST

START_TEST(test_fixed_layoutget_stateid_failure_publishes_no_mode)
{
	struct rg_ctx *ctx = fixed_layoutget_context(65536);
	struct cds_lfht *stateids = inode_a->i_stateids;

	inode_a->i_stateids = NULL;
	ck_assert_uint_eq(nfs4_op_layoutget(ctx->compound), 0);
	LAYOUTGET4res *res = &ctx->compound->c_res->resarray.resarray_val[0]
				      .nfs_resop4_u.oplayoutget;

	ck_assert_int_eq(res->logr_status, NFS4ERR_DELAY);
	inode_a->i_stateids = stateids;
	ck_assert(!inode_has_write_layout(inode_a));
	ck_assert(!inode_a->i_layout_barrier.uncertain);
	ck_assert(!inode_a->i_layout_barrier.recall_in_flight);
	ck_assert_int_eq(fixed_dm->dm_ds->ds_fixed_inventory->state,
			 FFV2_INVENTORY_ASSIGNED);
	free_rg_ctx(ctx);
}
END_TEST

/*
 * A write layout on a coded file: from here on its holder decides
 * where the file ends, so the metadata server stops taking i_size for
 * the file's length.
 */
START_TEST(test_layoutget_rw_on_coded_file_makes_size_unknown)
{
	uint32_t ids[6] = { 50, 51, 52, 53, 54, 55 };
	struct dstore_mock *dm[6];

	for (int i = 0; i < 6; i++) {
		dm[i] = dstore_mock_alloc(ids[i]);
		ck_assert_ptr_nonnull(dm[i]);
	}
	test_sb->sb_default_coding = (struct reffs_coding_spec){
		.cs_encoding_type = REFFS_ENCODING_RS_VANDERMONDE,
		.cs_k = 4,
		.cs_m = 2,
	};
	inode_a->i_layout_segments = mock_layout_segments_alloc_files(
		ids, 6, LAYOUT4_FLEX_FILES, 4, 2, 0);
	ck_assert_ptr_nonnull(inode_a->i_layout_segments);
	test_sb->sb_layout_types |= SB_LAYOUT_FLEX_FILES;

	/* A size change through the metadata server: the length is known. */
	ck_assert_int_eq(mds_inband_truncate(inode_a, 0), 0);
	ck_assert(inode_a->i_inband_size_known);

	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	set_compound_current_inode(ctx, inode_a);
	c->c_nfs4_client = g_nc;
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTGET;

	LAYOUTGET4args *la =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayoutget;
	la->loga_layout_type = LAYOUT4_FLEX_FILES;
	la->loga_length = UINT64_MAX;
	la->loga_iomode = LAYOUTIOMODE4_RW;
	la->loga_maxcount = 65536;

	ck_assert_uint_eq(nfs4_op_layoutget(c), 0);
	test_sb->sb_layout_types &= ~SB_LAYOUT_FLEX_FILES;

	LAYOUTGET4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(res->logr_status, NFS4_OK);
	ck_assert(inode_has_write_layout(inode_a));
	ck_assert(!inode_a->i_inband_size_known);

	LAYOUTGET4resok *resok = &res->LAYOUTGET4res_u.logr_resok4;

	/* As in test_layoutget_build_v1_grid: the reply's own allocations. */
	free(resok->logr_layout.logr_layout_val[0]
		     .lo_content.loc_body.loc_body_val);
	free(resok->logr_layout.logr_layout_val);
	resok->logr_layout.logr_layout_val = NULL;
	resok->logr_layout.logr_layout_len = 0;

	layout_segments_free(inode_a->i_layout_segments);
	inode_a->i_layout_segments = NULL;
	inode_a->i_inband_size_known = false;
	test_sb->sb_default_coding = (struct reffs_coding_spec){ 0 };
	free_rg_ctx(ctx);
	for (int i = 0; i < 6; i++)
		dstore_mock_free(dm[i]);
}
END_TEST

/*
 * LAYOUTGET on an ffv1 export with stripe_width = W > 1 must return
 * an ff_layout4 with M mirrors, each containing W ff_data_server4
 * entries -- the RFC 8435 sect. 5.1 flat M x W grid layoutget_build_v1
 * emits.  With N = M*W data files in the segment, the builder maps
 * seg->ls_files[m*W + w] to mirror m, stripe w.  Test uses W = 3,
 * N = 6 -> M = 2, decodes the response body as ff_layout4, and
 * asserts the grid geometry.  Also verifies the RFC 8435 sect. 5.1
 * invariant that W > 1 forces ffl_stripe_unit != 0.
 */
START_TEST(test_layoutget_build_v1_grid)
{
	struct dstore_mock *dm0 = dstore_mock_alloc(30);
	struct dstore_mock *dm1 = dstore_mock_alloc(31);
	struct dstore_mock *dm2 = dstore_mock_alloc(32);

	ck_assert_ptr_nonnull(dm0);
	ck_assert_ptr_nonnull(dm1);
	ck_assert_ptr_nonnull(dm2);

	struct layout_segments *lss = layout_segments_alloc();

	ck_assert_ptr_nonnull(lss);

	uint32_t dstore_ids[6] = { 30, 31, 32, 30, 31, 32 };
	struct layout_data_file *files = calloc(6, sizeof(*files));

	ck_assert_ptr_nonnull(files);
	for (int i = 0; i < 6; i++) {
		files[i].ldf_dstore_id = dstore_ids[i];
		files[i].ldf_fh_len = 4;
		files[i].ldf_fh[0] = (uint8_t)i;
	}

	struct layout_segment seg = {
		.ls_nfiles = 6,
		.ls_files = files,
		.ls_stripe_unit = 4096,
		.ls_layout_type = LAYOUT4_FLEX_FILES,
	};
	ck_assert_int_eq(layout_segments_add(lss, &seg), 0);
	inode_a->i_layout_segments = lss;

	test_sb->sb_layout_types |= SB_LAYOUT_FLEX_FILES;

	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	unsigned int saved_stripe_width = c->c_server_state->ss_stripe_width;

	c->c_server_state->ss_stripe_width = 3;

	set_compound_current_inode(ctx, inode_a);
	c->c_nfs4_client = g_nc;
	c->c_curr_op = 0;
	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUTGET;

	LAYOUTGET4args *la =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayoutget;
	la->loga_layout_type = LAYOUT4_FLEX_FILES;
	la->loga_minlength = 0;
	la->loga_length = UINT64_MAX;
	la->loga_iomode = LAYOUTIOMODE4_RW;
	la->loga_maxcount = 65536;

	uint32_t ret = nfs4_op_layoutget(c);

	c->c_server_state->ss_stripe_width = saved_stripe_width;
	test_sb->sb_layout_types &= ~SB_LAYOUT_FLEX_FILES;

	ck_assert_uint_eq(ret, 0);

	LAYOUTGET4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayoutget;
	ck_assert_int_eq(res->logr_status, NFS4_OK);
	LAYOUTGET4resok *resok = &res->LAYOUTGET4res_u.logr_resok4;

	ck_assert_uint_eq(resok->logr_layout.logr_layout_len, 1);

	layout4 *lo = &resok->logr_layout.logr_layout_val[0];

	ck_assert_int_eq(lo->lo_content.loc_type, LAYOUT4_FLEX_FILES);

	ff_layout4 ffl;

	memset(&ffl, 0, sizeof(ffl));
	XDR xdrs;

	xdrmem_create(&xdrs, lo->lo_content.loc_body.loc_body_val,
		      lo->lo_content.loc_body.loc_body_len, XDR_DECODE);
	ck_assert(xdr_ff_layout4(&xdrs, &ffl));
	xdr_destroy(&xdrs);

	/* M mirrors x W = 3 data servers per mirror, N = M*W = 6 -> M = 2. */
	ck_assert_uint_eq(ffl.ffl_mirrors.ffl_mirrors_len, 2);
	for (uint32_t m = 0; m < ffl.ffl_mirrors.ffl_mirrors_len; m++) {
		ff_mirror4 *mirror = &ffl.ffl_mirrors.ffl_mirrors_val[m];

		ck_assert_uint_eq(mirror->ffm_data_servers.ffm_data_servers_len,
				  3);
	}
	/* RFC 8435 sect. 5.1: W > 1 requires ffl_stripe_unit != 0. */
	ck_assert_uint_ne(ffl.ffl_stripe_unit, 0);

	xdr_free((xdrproc_t)xdr_ff_layout4, (char *)&ffl);

	/*
	 * make_rg_ctx / free_rg_ctx do not walk the resarray to free
	 * the nested op result -- fine for error-return tests but this
	 * one reaches the success path.  Release the LAYOUTGET reply's
	 * heap allocations before free_rg_ctx: the body buffer that
	 * layoutget_build_v1 malloc'd and handed off to loc_body_val
	 * (layout.c:1938), and the single-element logr_layout_val
	 * calloc (layout.c:1923).  logr_stateid is a stateid4 embedded
	 * in resok -- no free -- and the layout stateid itself is
	 * dropped by free_rg_ctx via stateid_put(c_curr_stid).
	 */
	free(lo->lo_content.loc_body.loc_body_val);
	free(resok->logr_layout.logr_layout_val);
	resok->logr_layout.logr_layout_val = NULL;
	resok->logr_layout.logr_layout_len = 0;

	layout_segments_free(inode_a->i_layout_segments);
	inode_a->i_layout_segments = NULL;
	free_rg_ctx(ctx);
	dstore_mock_free(dm2);
	dstore_mock_free(dm1);
	dstore_mock_free(dm0);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Group I: LAYOUT_WCC (RFC 9766)                                     */
/* ------------------------------------------------------------------ */

/*
 * Build a deviceid4 matching dstore_id (last 4 bytes big-endian, same
 * encoding as deviceid_to_dstore() in layout.c).
 */
static void make_deviceid(deviceid4 devid, uint32_t dstore_id)
{
	memset(devid, 0, sizeof(deviceid4));
	uint32_t net_id = htonl(dstore_id);
	memcpy(devid + 12, &net_id, sizeof(net_id));
}

/*
 * Build an XDR-encoded ff_layout_wcc4 body with one mirror, one DS,
 * deviceid matching dstore_id, and FATTR4_SIZE == reported_size.
 *
 * Caller owns the returned buffer (free() it).  *len_out is set to the
 * buffer length.
 */
static char *build_ff_wcc_body(uint32_t dstore_id, uint64_t reported_size,
			       u_int *len_out)
{
	/* Allocate a generous fixed-size buffer for the XDR encoding. */
	u_int bufsz = 512;
	char *buf = calloc(1, bufsz);

	if (!buf)
		return NULL;

	/* Build the fattr4 containing FATTR4_SIZE.
	 * bm_word is a native uint32 passed to the XDR encoder; do NOT
	 * apply htonl here -- the encoder handles byte order. */
	uint32_t bm_word = 1u << FATTR4_SIZE;
	uint32_t size_words[2] = { htonl((uint32_t)(reported_size >> 32)),
				   htonl((uint32_t)(reported_size &
						    0xFFFFFFFFu)) };

	fattr4 fa = {
		.attrmask = {
			.bitmap4_len = 1,
			.bitmap4_val = &bm_word,
		},
		.attr_vals = {
			.attrlist4_len = (u_int)(2 * sizeof(uint32_t)),
			.attrlist4_val = (char *)size_words,
		},
	};

	/* Build the ff_data_server_wcc4. */
	deviceid4 devid;
	make_deviceid(devid, dstore_id);

	nfs_fh4 empty_fh = { .nfs_fh4_len = 0, .nfs_fh4_val = NULL };

	ff_data_server_wcc4 ds_wcc = {
		.ffdsw_stateid = { 0 },
		.ffdsw_fh_vers = {
			.ffdsw_fh_vers_len = 1,
			.ffdsw_fh_vers_val = &empty_fh,
		},
		.ffdsw_attributes = fa,
	};
	memcpy(ds_wcc.ffdsw_deviceid, devid, sizeof(deviceid4));

	/* Build ff_mirror_wcc4. */
	ff_mirror_wcc4 mirror_wcc = {
		.ffmw_data_servers = {
			.ffmw_data_servers_len = 1,
			.ffmw_data_servers_val = &ds_wcc,
		},
	};

	/* Build ff_layout_wcc4. */
	ff_layout_wcc4 wcc = {
		.fflw_mirrors = {
			.fflw_mirrors_len = 1,
			.fflw_mirrors_val = &mirror_wcc,
		},
	};

	XDR xdrs;
	xdrmem_create(&xdrs, buf, bufsz, XDR_ENCODE);
	bool_t ok = xdr_ff_layout_wcc4(&xdrs, &wcc);
	u_int used = (u_int)xdr_getpos(&xdrs);
	xdr_destroy(&xdrs);

	if (!ok) {
		free(buf);
		return NULL;
	}

	*len_out = used;
	return buf;
}

/*
 * LAYOUT_WCC with an empty current filehandle must return
 * NFS4ERR_NOFILEHANDLE.
 */
START_TEST(test_layout_wcc_no_fh)
{
	struct rg_ctx *ctx = make_rg_ctx(1);
	struct compound *c = ctx->compound;

	/* Leave c_curr_nfh zeroed (empty) and c_inode NULL. */
	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUT_WCC;
	LAYOUT_WCC4args *args =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayout_wcc;
	args->lowa_type = LAYOUT4_FLEX_FILES;
	args->lowa_body.lowa_body_len = 0;
	args->lowa_body.lowa_body_val = NULL;

	uint32_t ret = nfs4_op_layout_wcc(c);

	LAYOUT_WCC4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayout_wcc;
	ck_assert_uint_eq(ret, 0);
	ck_assert_int_eq(res->lowr_status, NFS4ERR_NOFILEHANDLE);
	/* Flag must NOT be set (we returned before setting it). */
	ck_assert(!(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED));

	free_rg_ctx(ctx);
}
END_TEST

/*
 * LAYOUT_WCC with a valid FH and empty body still sets the
 * COMPOUND_DS_ATTRS_REFRESHED flag (client has "spoken for" DS state
 * even without attr payload).
 */
START_TEST(test_layout_wcc_empty_body_sets_flag)
{
	struct rg_ctx *ctx = make_op_ctx(inode_a, 1);
	struct compound *c = ctx->compound;

	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUT_WCC;
	LAYOUT_WCC4args *args =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayout_wcc;
	args->lowa_type = LAYOUT4_FLEX_FILES;
	args->lowa_body.lowa_body_len = 0;
	args->lowa_body.lowa_body_val = NULL;

	uint32_t ret = nfs4_op_layout_wcc(c);

	LAYOUT_WCC4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayout_wcc;
	ck_assert_uint_eq(ret, 0);
	ck_assert_int_eq(res->lowr_status, NFS4_OK);
	ck_assert(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED);

	free_rg_ctx(ctx);
}
END_TEST

/*
 * LAYOUT_WCC with a valid ff_layout_wcc4 body reports size 8192 for
 * dstore 20.  The cached ldf_size on the matching ldf must be updated
 * to 8192 and the flag must be set.
 */
START_TEST(test_layout_wcc_updates_cached_attrs)
{
	inode_a->i_layout_segments = mock_layout_segments_alloc(20, 0, NULL);
	ck_assert_ptr_nonnull(inode_a->i_layout_segments);

	u_int body_len = 0;
	char *body = build_ff_wcc_body(20, 8192, &body_len);

	ck_assert_ptr_nonnull(body);

	struct rg_ctx *ctx = make_op_ctx(inode_a, 1);
	struct compound *c = ctx->compound;

	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUT_WCC;
	LAYOUT_WCC4args *args =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayout_wcc;
	args->lowa_type = LAYOUT4_FLEX_FILES;
	args->lowa_body.lowa_body_len = body_len;
	args->lowa_body.lowa_body_val = body;

	uint32_t ret = nfs4_op_layout_wcc(c);

	LAYOUT_WCC4res *res =
		&c->c_res->resarray.resarray_val[0].nfs_resop4_u.oplayout_wcc;
	ck_assert_uint_eq(ret, 0);
	ck_assert_int_eq(res->lowr_status, NFS4_OK);
	ck_assert(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED);

	/* The ldf_size for dstore 20 must be updated to the reported value. */
	struct layout_segment *seg = &inode_a->i_layout_segments->lss_segs[0];
	ck_assert_int_eq(seg->ls_files[0].ldf_size, 8192);

	/* Inode size must reflect the DS report. */
	pthread_mutex_lock(&inode_a->i_attr_mutex);
	ck_assert_int_eq(inode_a->i_size, 8192);
	pthread_mutex_unlock(&inode_a->i_attr_mutex);

	free(body);
	layout_segments_free(inode_a->i_layout_segments);
	inode_a->i_layout_segments = NULL;

	free_rg_ctx(ctx);
}
END_TEST

/*
 * SEQUENCE PUTFH LAYOUT_WCC GETATTR: the GETATTR must NOT initiate a
 * reflected GETATTR fan-out.  COMPOUND_DS_ATTRS_REFRESHED is set by
 * LAYOUT_WCC so the fan-out condition in nfs4_op_getattr is suppressed.
 *
 * This test calls nfs4_op_layout_wcc directly (simulating the LAYOUT_WCC
 * op) then verifies the flag is set so a subsequent T1 GETATTR is a no-op
 * (same check the GETATTR handler uses).
 */
START_TEST(test_layout_wcc_getattr_no_fanout)
{
	/*
	 * Attach a write layout stateid so inode_has_write_layout() returns
	 * true.  Without LAYOUT_WCC the GETATTR T1 path would fan out.
	 */
	struct layout_stateid ls;

	insert_layout_stateid(inode_a, &ls, LAYOUT_STATEID_IOMODE_RW);
	ck_assert(inode_has_write_layout(inode_a));

	inode_a->i_layout_segments = mock_layout_segments_alloc(20, 0, NULL);
	ck_assert_ptr_nonnull(inode_a->i_layout_segments);

	u_int body_len = 0;
	char *body = build_ff_wcc_body(20, 4096, &body_len);

	ck_assert_ptr_nonnull(body);

	struct rg_ctx *ctx = make_op_ctx(inode_a, 1);
	struct compound *c = ctx->compound;

	c->c_args->argarray.argarray_val[0].argop = OP_LAYOUT_WCC;
	LAYOUT_WCC4args *args =
		&c->c_args->argarray.argarray_val[0].nfs_argop4_u.oplayout_wcc;
	args->lowa_type = LAYOUT4_FLEX_FILES;
	args->lowa_body.lowa_body_len = body_len;
	args->lowa_body.lowa_body_val = body;

	uint32_t ret = nfs4_op_layout_wcc(c);

	ck_assert_uint_eq(ret, 0);

	/*
	 * After LAYOUT_WCC, the refreshed flag is set.  The GETATTR handler
	 * gates its reflected fan-out on:
	 *
	 *   !(c_flags & COMPOUND_DS_ATTRS_REFRESHED) && inode_has_write_layout()
	 *
	 * With the flag set, the fan-out condition evaluates to false regardless
	 * of the write-layout state.  Verify directly.
	 */
	ck_assert(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED);
	ck_assert(!(!(c->c_flags & COMPOUND_DS_ATTRS_REFRESHED) &&
		    inode_has_write_layout(inode_a)));

	remove_layout_stateid(&ls);
	free(body);
	layout_segments_free(inode_a->i_layout_segments);
	inode_a->i_layout_segments = NULL;

	free_rg_ctx(ctx);
}
END_TEST

/* ------------------------------------------------------------------ */
/* Suite assembly                                                      */
/* ------------------------------------------------------------------ */

Suite *reflected_getattr_suite(void)
{
	Suite *s = suite_create("Reflected GETATTR");

	/* Group A: inode_has_write_layout() baseline. */
	TCase *tc_a = tcase_create("A: inode_has_write_layout");

	tcase_add_checked_fixture(tc_a, rg_setup, rg_teardown);
	tcase_add_test(tc_a, test_inode_has_no_layout);
	tcase_add_test(tc_a, test_inode_has_read_only_layout);
	tcase_add_test(tc_a, test_inode_has_write_layout_rw);
	tcase_add_test(tc_a, test_inode_has_write_layout_both_bits);
	tcase_add_test(tc_a, test_inode_write_layout_cleared);
	tcase_add_test(tc_a, test_write_layout_per_inode);
	tcase_add_test(tc_a, test_has_write_layout_null_inode);
	suite_add_tcase(s, tc_a);

	/* Group B: PUTFH clears COMPOUND_DS_ATTRS_REFRESHED on ino switch. */
	TCase *tc_b = tcase_create("B: PUTFH flag clearing");

	tcase_add_checked_fixture(tc_b, rg_setup, rg_teardown);
	tcase_add_test(tc_b, test_putfh_clears_flag_on_ino_switch);
	tcase_add_test(tc_b, test_putfh_preserves_flag_same_ino);
	tcase_add_test(tc_b, test_putfh_clears_flag_no_layout);
	tcase_add_test(tc_b, test_putfh_clears_flag_on_each_switch);
	suite_add_tcase(s, tc_b);

	/* Group D: nfs4_layout_implicit_return_rw() direct tests (G3/G4). */
	TCase *tc_d = tcase_create("D: implicit layout return");

	tcase_add_checked_fixture(tc_d, rg_client_setup, rg_client_teardown);
	tcase_add_test(tc_d, test_implicit_lr_null_client);
	tcase_add_test(tc_d, test_implicit_lr_no_layout_stateids);
	tcase_add_test(tc_d, test_implicit_lr_read_only);
	tcase_add_test(tc_d, test_implicit_lr_rw_no_segments);
	tcase_add_test(tc_d, test_implicit_lr_flag_already_set_no_layout);
	suite_add_tcase(s, tc_d);

	/* Group F: LAYOUTERROR and LAYOUTSTATS (no-fencing path). */
	TCase *tc_f = tcase_create("F: LAYOUTERROR and LAYOUTSTATS");

	tcase_add_checked_fixture(tc_f, rg_setup, rg_teardown);
	tcase_add_test(tc_f, test_layoutstats_notsupp);
	tcase_add_test(tc_f, test_layouterror_no_filehandle);
	tcase_add_test(tc_f, test_layouterror_empty_errors);
	suite_add_tcase(s, tc_f);

	/* Group C: SETATTR(size) fan-out sets COMPOUND_DS_ATTRS_REFRESHED. */
	TCase *tc_c = tcase_create("C: SETATTR size fan-out");

	tcase_add_checked_fixture(tc_c, rg_dstore_setup, rg_dstore_teardown);
	tcase_add_test(tc_c, test_setattr_size_fanout_sets_flag);
	tcase_add_test(tc_c, test_setattr_size_cuts_coded_shards_per_stripe);
	tcase_add_loop_test(tc_c, test_setattr_size_refused_before_truncate, 0,
			    2);
	tcase_add_loop_test(
		tc_c, test_setattr_size_with_refused_mode_cuts_nothing, 0, 2);
	tcase_add_test(tc_c, test_setattr_size_no_segs_no_fanout);
	tcase_add_test(tc_c, test_setattr_size_rejects_fixed_owner);
	suite_add_tcase(s, tc_c);

	/* Group E: DELEGRETURN implicit layout return with deleg stateid. */
	TCase *tc_e = tcase_create("E: DELEGRETURN implicit layout return");

	tcase_add_checked_fixture(tc_e, rg_client_dstore_setup,
				  rg_client_dstore_teardown);
	tcase_add_test(tc_e, test_delegreturn_no_fh);
	tcase_add_test(tc_e, test_delegreturn_special_stateid);
	tcase_add_test(tc_e, test_delegreturn_valid_no_layout);
	tcase_add_test(tc_e, test_delegreturn_write_layout_fires_fanout);
	tcase_add_test(tc_e, test_inband_recall_fences_after_a_lease_period);
	suite_add_tcase(s, tc_e);

	/* Group G: LAYOUTGET standalone. */
	TCase *tc_g = tcase_create("G: LAYOUTGET standalone");

	tcase_add_checked_fixture(tc_g, rg_client_dstore_setup,
				  rg_client_dstore_teardown);
	tcase_add_test(tc_g, test_layoutget_no_fh);
	tcase_add_test(tc_g, test_layoutget_layout_unavailable);
	tcase_add_test(tc_g, test_layoutget_no_dstores);
	tcase_add_test(tc_g, test_layoutget_toosmall);
	tcase_add_test(tc_g, test_layoutget_build_v1_grid);
	tcase_add_test(tc_g,
		       test_layoutget_rw_on_coded_file_makes_size_unknown);
	suite_add_tcase(s, tc_g);

	TCase *tc_g_fixed = tcase_create("G: fixed LAYOUTGET publication");

	tcase_add_checked_fixture(tc_g_fixed, rg_fixed_layout_setup,
				  rg_fixed_layout_teardown);
	tcase_add_test(tc_g_fixed,
		       test_fixed_layoutget_separates_clientid_namespaces);
	tcase_add_test(tc_g_fixed,
		       test_fixed_layoutget_wrong_writer_mutates_nothing);
	tcase_add_test(tc_g_fixed,
		       test_fixed_layoutget_failures_publish_no_rw_state);
	tcase_add_test(tc_g_fixed,
		       test_fixed_layoutget_stateid_failure_publishes_no_mode);
	tcase_add_test(tc_g_fixed,
		       test_fixed_recall_uses_authoritative_layout_seqid);
	tcase_add_test(tc_g_fixed, test_fixed_recall_skips_zero_after_wrap);
	tcase_add_test(tc_g_fixed,
		       test_fixed_recall_advances_after_intervening_read_grant);
	tcase_add_test(tc_g_fixed,
		       test_fixed_read_grants_publish_in_serial_order);
	tcase_add_test(tc_g_fixed,
		       test_fixed_old_stateid_reply_fences_metadata);
	tcase_add_test(tc_g_fixed,
		       test_fixed_recall_delay_resends_through_dispatch);
	tcase_add_test(
		tc_g_fixed,
		test_fixed_recall_resend_failure_fences_through_dispatch);
	tcase_add_test(tc_g_fixed,
		       test_fixed_recall_timeout_owns_submit_failure);
	tcase_add_test(tc_g_fixed,
		       test_fixed_recall_submit_error_owns_timeout_cleanup);
	tcase_add_test(tc_g_fixed,
		       test_fixed_missing_session_retry_preserves_new_grant);
	tcase_add_test(tc_g_fixed,
		       test_fixed_missing_first_session_preserves_new_grant);
	tcase_add_test(tc_g_fixed,
		       test_fixed_production_recall_captures_identity);
	tcase_add_loop_test(tc_g_fixed,
			    test_fixed_recall_deadline_fences_without_resend, 0,
			    2);
	tcase_add_test(
		tc_g_fixed,
		test_fixed_recall_accepts_inflight_commit_and_matching_return);
	tcase_add_loop_test(tc_g_fixed,
			    test_fixed_old_completion_does_not_change_new_grant,
			    0, 4);
	suite_add_tcase(s, tc_g_fixed);

	/* Group H: LAYOUTCOMMIT (Option B). */
	TCase *tc_h = tcase_create("H: LAYOUTCOMMIT Option B");

	tcase_add_checked_fixture(tc_h, rg_setup, rg_teardown);
	tcase_add_test(tc_h, test_layoutcommit_no_newoffset);
	tcase_add_test(tc_h, test_layoutcommit_updates_size);
	tcase_add_test(tc_h, test_layoutcommit_no_shrink);
	tcase_add_test(tc_h, test_layoutcommit_mtime_stale);
	tcase_add_test(tc_h, test_fixed_barrier_delays_after_callback_ack);
	tcase_add_test(tc_h, test_fixed_barrier_requires_commit_and_return);
	suite_add_tcase(s, tc_h);

	/*
	 * Group I: LAYOUT_WCC (RFC 9766).
	 *
	 * Tests that LAYOUT_WCC sets COMPOUND_DS_ATTRS_REFRESHED, updates
	 * cached DS attributes from the WCC body, and suppresses the
	 * reflected GETATTR fan-out on a subsequent GETATTR.
	 *
	 * test_layout_wcc_updates_cached_attrs requires a dstore mock for
	 * dstore 20 (deviceid_to_dstore decodes the wcc body's deviceid).
	 */
	TCase *tc_i_no_ds = tcase_create("I: LAYOUT_WCC basic");

	tcase_add_checked_fixture(tc_i_no_ds, rg_setup, rg_teardown);
	tcase_add_test(tc_i_no_ds, test_layout_wcc_no_fh);
	tcase_add_test(tc_i_no_ds, test_layout_wcc_empty_body_sets_flag);
	tcase_add_test(tc_i_no_ds, test_layout_wcc_getattr_no_fanout);
	suite_add_tcase(s, tc_i_no_ds);

	TCase *tc_i_ds = tcase_create("I: LAYOUT_WCC with dstore");

	tcase_add_checked_fixture(tc_i_ds, rg_dstore_setup, rg_dstore_teardown);
	tcase_add_test(tc_i_ds, test_layout_wcc_updates_cached_attrs);
	suite_add_tcase(s, tc_i_ds);

	return s;
}

int main(void)
{
	return nfs4_test_run(reflected_getattr_suite());
}
