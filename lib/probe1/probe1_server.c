/*
 * SPDX-FileCopyrightText: 2025 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdbool.h>
#include <unistd.h>
#include <time.h>
#include <rpc/xdr.h>
#include <rpc/auth.h>
#include <rpc/auth_unix.h>
#include <rpc/clnt.h>
#include <rpc/rpc_msg.h>
#include <errno.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include "probe1_xdr.h"
#include "nfsv42_xdr.h"
#include "nfsv42_names.h"

#include "reffs/test.h"

#include "reffs/log.h"
#include "reffs/rpc.h"
#include "reffs/network.h"
#include "reffs/task.h"
#include "reffs/io.h"
#include "reffs/fs.h"
#include "reffs/identity_map.h"
#include "reffs/probe1.h"
#include "nfs4/cb.h"
#include "nfs4/error_inject.h"
#include "nfs4/layout_recall.h"
#include "nfs4/trust_stateid.h"
#include "reffs/server.h"
#include "reffs/coding_spec.h"
#include "reffs/super_block.h"
#include "reffs/sb_registry.h"
#include "reffs/dstore.h"
#include "reffs/client.h"
#include "reffs/inode.h"
#include "reffs/layout_segment.h"
#include "reffs/runway.h"
#include "reffs/trace/rpc.h"

/*
 * lib/nfs4/ps/ps_state.h is private to the PS subsystem; the probe
 * pulls it in via the per-target -I$(top_srcdir)/lib/nfs4/ps in
 * lib/probe1/Makefile.am to back the PS_LISTENER_LIST handler below.
 * The library symbols (ps_state_listeners_for_each, the borrow API)
 * resolve at reffsd link time -- libreffs_probe1 itself declares no
 * direct dep on libreffs_nfs4_ps.
 */
#include "ps_state.h"
#include "ps_write_buffer.h" /* ps_write_buffer_table_count */

struct probe_time1 probe_time1_from_time_t(time_t ts)
{
	struct probe_time1 pt;
	pt.seconds = (unsigned int)ts;
	pt.nseconds = 0;
	return pt;
}

time_t probe_time1_to_time_t(struct probe_time1 pt)
{
	return (time_t)pt.seconds;
}

#define BUCKET_COUNT 5
#ifdef HAVE_HDR_HISTOGRAM
static const int64_t rpc_bucket_boundaries[BUCKET_COUNT] = {
	1000000, // 1ms
	10000000, // 10ms
	100000000, // 100ms
	1000000000, // 1s
	10000000000 // 10s
	// Last bucket is >=10s
};

void calculate_bucket_counts(struct hdr_histogram *hh, int64_t *counts)
{
	struct hdr_iter iter;

	// Initialize all counts to 0
	for (int i = 0; i <= BUCKET_COUNT; i++) {
		counts[i] = 0;
	}

	// Initialize iterator to go through all values
	hdr_iter_init(&iter, hh);

	// Iterate through all values and add them to the appropriate bucket
	while (hdr_iter_next(&iter)) {
		int64_t value = iter.value;
		int64_t count = iter.count;

		// Determine which bucket this value belongs to
		int bucket_index =
			BUCKET_COUNT; // Default to the last bucket (>=10s)

		for (int i = 0; i < BUCKET_COUNT; i++) {
			if (value < rpc_bucket_boundaries[i]) {
				bucket_index = i;
				break;
			}
		}

		// Add the count to the appropriate bucket
		counts[bucket_index] += count;
	}
}
#endif /* HAVE_HDR_HISTOGRAM */

void probe_fd1_get_addr(struct probe_fd1 *pf, struct connection_info *ci)
{
	char ip[INET6_ADDRSTRLEN];
	uint16_t port;

	// Extract server (local) port
	if (ci->ci_local.ss_family == AF_INET) {
		struct sockaddr_in *sa = (struct sockaddr_in *)&ci->ci_local;
		pf->pf_server_port = ntohs(sa->sin_port);
	} else if (ci->ci_local.ss_family == AF_INET6) {
		struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&ci->ci_local;
		pf->pf_server_port = ntohs(sa6->sin6_port);
	} else {
		pf->pf_server_port = 0;
	}

	// Extract client IP and port
	if (ci->ci_peer.ss_family == AF_INET) {
		struct sockaddr_in *peer = (struct sockaddr_in *)&ci->ci_peer;
		inet_ntop(AF_INET, &peer->sin_addr, ip, sizeof(ip));
		port = ntohs(peer->sin_port);
	} else if (ci->ci_peer.ss_family == AF_INET6) {
		struct sockaddr_in6 *peer6 =
			(struct sockaddr_in6 *)&ci->ci_peer;
		inet_ntop(AF_INET6, &peer6->sin6_addr, ip, sizeof(ip));
		port = ntohs(peer6->sin6_port);
	} else {
		snprintf(pf->pf_client, PROBE1_ADDR_LEN, "<invalid>");
		return;
	}

	// Format: IP.%hhu.%hhu (truncated port bytes)
	snprintf((char *)pf->pf_client, PROBE1_ADDR_LEN, "%s.%hhu.%hhu", ip,
		 (unsigned char)((port >> 8) & 0xFF),
		 (unsigned char)(port & 0xFF));
}

static int probe1_op_null(struct rpc_trans __attribute__((unused)) * rt)
{
	return 0;
}

static int probe1_op_stats_gather(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	STATS_GATHER1args *args = ph->ph_args;
	STATS_GATHER1res *res = ph->ph_res;
	STATS_GATHER1resok *resok = &res->STATS_GATHER1res_u.psgr_resok;
	probe_program1 *pp = &resok->psgr_program;

	int64_t counts[BUCKET_COUNT + 1]; // +1 for the >=10s bucket

	struct rpc_program_handler *rph = rpc_program_handler_find(
		args->psga_program, args->psga_version);
	if (!rph) {
		res->psgr_status = PROBE1ERR_NOENT;
		goto out;
	}

	pp->pp_ops.pp_ops_val = calloc(rph->rph_ops_len, sizeof(probe_op1));
	if (!pp->pp_ops.pp_ops_val) {
		res->psgr_status = PROBE1ERR_NOMEM;
		goto out;
	}

	pp->pp_ops.pp_ops_len = rph->rph_ops_len;
	pp->pp_program = rph->rph_program;
	pp->pp_version = rph->rph_version;
	__atomic_load(&rph->rph_calls, &pp->pp_count, __ATOMIC_RELAXED);
	__atomic_load(&rph->rph_replied_errors, &pp->pp_replied_errors,
		      __ATOMIC_RELAXED);
	__atomic_load(&rph->rph_rejected_errors, &pp->pp_rejected_errors,
		      __ATOMIC_RELAXED);
	__atomic_load(&rph->rph_accepted_errors, &pp->pp_accepted_errors,
		      __ATOMIC_RELAXED);
	__atomic_load(&rph->rph_authed_errors, &pp->pp_authed_errors,
		      __ATOMIC_RELAXED);

	for (size_t i = 0; i < rph->rph_ops_len; i++) {
		pp->pp_ops.pp_ops_val[i].po_name =
			strdup(rph->rph_ops[i].roh_name);
		__atomic_load(&rph->rph_ops[i].roh_operation,
			      &pp->pp_ops.pp_ops_val[i].po_op,
			      __ATOMIC_RELAXED);
		__atomic_load(&rph->rph_ops[i].roh_stats.rs_calls,
			      &pp->pp_ops.pp_ops_val[i].po_calls,
			      __ATOMIC_RELAXED);
		__atomic_load(&rph->rph_ops[i].roh_stats.rs_fails,
			      &pp->pp_ops.pp_ops_val[i].po_errors,
			      __ATOMIC_RELAXED);
		__atomic_load(&rph->rph_ops[i].roh_stats.rs_duration_max,
			      &pp->pp_ops.pp_ops_val[i].po_max_duration,
			      __ATOMIC_RELAXED);
		__atomic_load(&rph->rph_ops[i].roh_stats.rs_duration_total,
			      &pp->pp_ops.pp_ops_val[i].po_total_duration,
			      __ATOMIC_RELAXED);

#ifdef HAVE_HDR_HISTOGRAM
		struct hdr_histogram *hh =
			rph->rph_ops[i].roh_stats.rs_histogram;
		calculate_bucket_counts(hh, counts);

		pp->pp_ops.pp_ops_val[i].po_bucket_1ms = counts[0];
		pp->pp_ops.pp_ops_val[i].po_bucket_10ms = counts[1];
		pp->pp_ops.pp_ops_val[i].po_bucket_100ms = counts[2];
		pp->pp_ops.pp_ops_val[i].po_bucket_1s = counts[3];
		pp->pp_ops.pp_ops_val[i].po_bucket_10s = counts[4];
		pp->pp_ops.pp_ops_val[i].po_bucket_rest = counts[5];

		pp->pp_ops.pp_ops_val[i].po_median_ns =
			hdr_value_at_percentile(hh, 50.0);
		pp->pp_ops.pp_ops_val[i].po_p90_ns =
			hdr_value_at_percentile(hh, 90.0);
		pp->pp_ops.pp_ops_val[i].po_p99_ns =
			hdr_value_at_percentile(hh, 99.0);
		pp->pp_ops.pp_ops_val[i].po_p999_ns =
			hdr_value_at_percentile(hh, 99.9);

		pp->pp_ops.pp_ops_val[i].po_min_ns = hdr_min(hh);
		pp->pp_ops.pp_ops_val[i].po_max_ns = hdr_max(hh);
		pp->pp_ops.pp_ops_val[i].po_mean_ns = hdr_mean(hh);
#else
		/* No histogram library -- return zeros.  Build is still
		 * possible on platforms without HdrHistogram_c (e.g.,
		 * FreeBSD ports does not package it as of 2026-04). */
		(void)counts;
		pp->pp_ops.pp_ops_val[i].po_bucket_1ms = 0;
		pp->pp_ops.pp_ops_val[i].po_bucket_10ms = 0;
		pp->pp_ops.pp_ops_val[i].po_bucket_100ms = 0;
		pp->pp_ops.pp_ops_val[i].po_bucket_1s = 0;
		pp->pp_ops.pp_ops_val[i].po_bucket_10s = 0;
		pp->pp_ops.pp_ops_val[i].po_bucket_rest = 0;
		pp->pp_ops.pp_ops_val[i].po_median_ns = 0;
		pp->pp_ops.pp_ops_val[i].po_p90_ns = 0;
		pp->pp_ops.pp_ops_val[i].po_p99_ns = 0;
		pp->pp_ops.pp_ops_val[i].po_p999_ns = 0;
		pp->pp_ops.pp_ops_val[i].po_min_ns = 0;
		pp->pp_ops.pp_ops_val[i].po_max_ns = 0;
		pp->pp_ops.pp_ops_val[i].po_mean_ns = 0;
#endif
	}

out:
	rpc_program_handler_put(rph);
	return res->psgr_status;
}

static int probe1_op_context(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	CONTEXT1res *res = ph->ph_res;
	CONTEXT1resok *resok = &res->CONTEXT1res_u.pcr_resok;

	struct io_context_stats ics;

	io_context_stats(&ics);

	resok->pcr_created = ics.ics_created;
	resok->pcr_freed = ics.ics_freed;
	resok->pcr_active_cancelled = ics.ics_active_cancelled;
	resok->pcr_active_destroyed = ics.ics_active_destroyed;
	resok->pcr_cancelled_freed = ics.ics_cancelled_freed;
	resok->pcr_destroyed_freed = ics.ics_destroyed_freed;

	return 0;
}

static int probe1_op_rpc_dump_set(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	probe_dump1 *args = ph->ph_args;

	if (*args)
		rpc_enable_packet_logging();
	else
		rpc_disable_packet_logging();

	return 0;
}

static int probe1_op_trace_set(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	TRACE_SET1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	if (args->tsa_cat == PROBE1_TRACE_CAT_ALL) {
		for (probe_trace_category1 i = PROBE1_TRACE_CAT_GENERAL;
		     i < PROBE1_TRACE_CAT_ALL; i++) {
			if (args->tsa_set)
				reffs_trace_enable_category(
					(enum reffs_trace_category)i);
			else
				reffs_trace_disable_category(
					(enum reffs_trace_category)i);
		}
	} else if (args->tsa_cat < PROBE1_TRACE_CAT_GENERAL ||
		   args->tsa_cat > PROBE1_TRACE_CAT_ALL) {
		*res = PROBE1ERR_INVAL;
	} else {
		if (args->tsa_set)
			reffs_trace_enable_category(
				(enum reffs_trace_category)args->tsa_cat);
		else
			reffs_trace_disable_category(
				(enum reffs_trace_category)args->tsa_cat);
	}

	return 0;
}

static int probe1_op_traces_list(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	TRACES_LIST1args *args = ph->ph_args;
	TRACES_LIST1res *res = ph->ph_res;
	TRACES_LIST1resok *resok = &res->TRACES_LIST1res_u.tlr_resok;

	if (args->tla_cat < PROBE1_TRACE_CAT_GENERAL ||
	    args->tla_cat > PROBE1_TRACE_CAT_ALL) {
		res->tlr_status = PROBE1ERR_INVAL;
	} else if (args->tla_cat == PROBE1_TRACE_CAT_ALL) {
		resok->tlr_list.tlr_list_val =
			calloc(PROBE1_TRACE_CAT_ALL,
			       sizeof(*resok->tlr_list.tlr_list_val));
		if (!resok->tlr_list.tlr_list_val) {
			res->tlr_status = PROBE1ERR_NOMEM;
		} else {
			resok->tlr_list.tlr_list_len = PROBE1_TRACE_CAT_ALL;

			for (probe_trace_category1 i = PROBE1_TRACE_CAT_GENERAL;
			     i < PROBE1_TRACE_CAT_ALL; i++) {
				resok->tlr_list.tlr_list_val[i].ptl_cat = i;
				resok->tlr_list.tlr_list_val[i].ptl_set =
					reffs_trace_is_category_enabled(
						(enum reffs_trace_category)i);
			}
		}
	} else {
		resok->tlr_list.tlr_list_val =
			calloc(1, sizeof(*resok->tlr_list.tlr_list_val));
		if (!resok->tlr_list.tlr_list_val) {
			res->tlr_status = PROBE1ERR_NOMEM;
		} else {
			resok->tlr_list.tlr_list_len = 1;

			resok->tlr_list.tlr_list_val[0].ptl_cat = args->tla_cat;
			resok->tlr_list.tlr_list_val[0]
				.ptl_set = reffs_trace_is_category_enabled(
				(enum reffs_trace_category)args->tla_cat);
		}
	}

	return 0;
}

static int probe1_op_graceful_cleanup(struct rpc_trans __attribute__((unused)) *
				      rt)
{
	io_handler_stop();
	return 0;
}

static int probe1_op_heartbeat(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	HEARTBEAT1args *args = ph->ph_args;
	HEARTBEAT1res *res = ph->ph_res;
	HEARTBEAT1resok *resok = &res->HEARTBEAT1res_u.hbr_resok;

	/* Return what it was */
	resok->hbr_period = io_heartbeat_period_get();

	if (args->hba_period_set) {
		io_heartbeat_period_set(args->hba_period);
	}

	return 0;
}

static int probe1_op_io_contexts_list(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	IO_CONTEXTS_LIST1args *args = ph->ph_args;
	IO_CONTEXTS_LIST1res *res = ph->ph_res;
	IO_CONTEXTS_LIST1resok *resok = &res->IO_CONTEXTS_LIST1res_u.iclr_resok;

	struct io_context_snapshot *snap = NULL;
	int count = 0;
	probe_io_context1 *pic = NULL;
	time_t now = time(NULL);

	snap = io_context_probe_snapshot(
		args->icla_fd, (enum op_type)args->icla_op,
		IO_CONTEXT_ENTRY_STATE_ACTIVE |
			IO_CONTEXT_ENTRY_STATE_MARKED_DESTROYED |
			IO_CONTEXT_ENTRY_STATE_PENDING_FREE,
		&count);
	if (!snap) {
		res->iclr_status = PROBE1ERR_NOENT;
		return 0;
	}

	pic = calloc(count, sizeof(*pic));
	if (!pic) {
		res->iclr_status = PROBE1ERR_NOMEM;
		io_context_probe_snapshot_free(snap);
		return 0;
	}

	resok->iclr_now = probe_time1_from_time_t(now);
	resok->iclr_pic.iclr_pic_val = pic;
	resok->iclr_pic.iclr_pic_len = count;

	for (int i = 0; i < count; i++) {
		pic[i].pic_op_type = (probe_op_type1)snap[i].op_type;
		pic[i].pic_fd = snap[i].fd;
		pic[i].pic_id = snap[i].id;
		pic[i].pic_xid = snap[i].xid;
		pic[i].pic_buffer_len = snap[i].buffer_len;
		pic[i].pic_position = snap[i].position;
		pic[i].pic_expected_len = snap[i].expected_len;
		pic[i].pic_state = snap[i].state;
		pic[i].pic_count = snap[i].count;
		pic[i].pic_action_time =
			probe_time1_from_time_t(snap[i].action_time);
	}

	io_context_probe_snapshot_free(snap);
	return 0;
}

static int probe1_op_fd_infos_list(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	FD_INFOS_LIST1args *args = ph->ph_args;
	FD_INFOS_LIST1res *res = ph->ph_res;
	FD_INFOS_LIST1resok *resok = &res->FD_INFOS_LIST1res_u.filr_resok;

	struct io_context_snapshot *snap = NULL;
	int count = 0;
	probe_fd1 *pf = NULL;

	snap = io_context_probe_snapshot(args->fila_fd, OP_TYPE_READ,
					 IO_CONTEXT_ENTRY_STATE_ACTIVE, &count);
	if (!snap) {
		res->filr_status = PROBE1ERR_NOENT;
		return 0;
	}

	pf = calloc(count, sizeof(*pf));
	if (!pf) {
		res->filr_status = PROBE1ERR_NOMEM;
		io_context_probe_snapshot_free(snap);
		return 0;
	}

	resok->filr_pf.filr_pf_val = pf;
	resok->filr_pf.filr_pf_len = count;

	for (int i = 0; i < count; i++) {
		pf[i].pf_fd = snap[i].fd;
		probe_fd1_get_addr(&pf[i], &snap[i].ci);
	}

	io_context_probe_snapshot_free(snap);
	return 0;
}

static int probe1_op_fs_usage(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	FS_USAGE1res *res = ph->ph_res;
	FS_USAGE1resok *resok = &res->FS_USAGE1res_u.fur_resok;

	struct reffs_fs_usage_stats stats;

	reffs_fs_usage(&stats);

	resok->fur_total_bytes = stats.total_bytes;
	resok->fur_used_bytes = stats.used_bytes;
	resok->fur_free_bytes = stats.free_bytes;
	resok->fur_total_files = stats.total_files;
	resok->fur_used_files = stats.used_files;
	resok->fur_free_files = stats.free_files;

	/* Per-sb usage breakdown. */
	struct cds_list_head *sb_list = super_block_list_head();
	struct super_block *sb;
	uint32_t sb_count = 0;

	rcu_read_lock();
	cds_list_for_each_entry_rcu(sb, sb_list, sb_link)
		sb_count++;
	rcu_read_unlock();

	if (sb_count > 0) {
		resok->fur_per_sb.fur_per_sb_val =
			calloc(sb_count, sizeof(probe_sb_fs_usage1));
		if (resok->fur_per_sb.fur_per_sb_val) {
			uint32_t i = 0;

			rcu_read_lock();
			cds_list_for_each_entry_rcu(sb, sb_list, sb_link) {
				if (i >= sb_count)
					break;
				probe_sb_fs_usage1 *sfu =
					&resok->fur_per_sb.fur_per_sb_val[i];
				sfu->sfu_sb_id = sb->sb_id;
				sfu->sfu_sb_path =
					strdup(sb->sb_path ? sb->sb_path : "");
				sfu->sfu_total_bytes = sb->sb_bytes_max;
				sfu->sfu_used_bytes = atomic_load_explicit(
					&sb->sb_bytes_used,
					memory_order_relaxed);
				sfu->sfu_free_bytes =
					sb->sb_bytes_max - sfu->sfu_used_bytes;
				sfu->sfu_total_files = sb->sb_inodes_max;
				sfu->sfu_used_files = atomic_load_explicit(
					&sb->sb_inodes_used,
					memory_order_relaxed);
				sfu->sfu_free_files =
					sb->sb_inodes_max - sfu->sfu_used_files;
				i++;
			}
			rcu_read_unlock();
			resok->fur_per_sb.fur_per_sb_len = i;
		}
	}

	return 0;
}

static int probe1_op_nfs4_op_stats(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	NFS4_OP_STATS1res *res = ph->ph_res;
	NFS4_OP_STATS1resok *resok = &res->NFS4_OP_STATS1res_u.nosr_resok;

	struct server_state *ss = server_state_find();
	if (!ss) {
		res->nosr_status = PROBE1ERR_NOENT;
		return res->nosr_status;
	}

	resok->nosr_ops.nosr_ops_val = calloc(OP_MAX, sizeof(probe_nfs4_op1));
	if (!resok->nosr_ops.nosr_ops_val) {
		res->nosr_status = PROBE1ERR_NOMEM;
		server_state_put(ss);
		return res->nosr_status;
	}
	resok->nosr_ops.nosr_ops_len = OP_MAX;

	for (unsigned int i = 0; i < OP_MAX; i++) {
		probe_nfs4_op1 *pno = &resok->nosr_ops.nosr_ops_val[i];
		struct reffs_op_stats *s = &ss->ss_nfs4_op_stats[i];

		/*
		 * nfs4_op_name returns NULL for op codes < 3 (NFSv4 ops
		 * start at OP_ACCESS=3 per RFC 8881) and for any gap in
		 * the generated nfsv42_names.c switch.  strdup(NULL) is
		 * UB -- glibc dereferences and SIGSEGVs in __strlen.
		 * Substitute a stable placeholder so the wire response
		 * always carries a non-NULL string for every op slot.
		 */
		const char *name = nfs4_op_name((nfs_opnum4)i);

		pno->pno_op = i;
		pno->pno_name = strdup(name ? name : "OP_UNKNOWN");
		pno->pno_calls = atomic_load_explicit(&s->os_calls,
						      memory_order_relaxed);
		pno->pno_errors = atomic_load_explicit(&s->os_errors,
						       memory_order_relaxed);
		pno->pno_bytes_in = atomic_load_explicit(&s->os_bytes_in,
							 memory_order_relaxed);
		pno->pno_bytes_out = atomic_load_explicit(&s->os_bytes_out,
							  memory_order_relaxed);
		pno->pno_duration_total = atomic_load_explicit(
			&s->os_duration_total, memory_order_relaxed);
		pno->pno_duration_max = atomic_load_explicit(
			&s->os_duration_max, memory_order_relaxed);
	}

	server_state_put(ss);

	/* Per-sb NFS4 op stats breakdown. */
	struct cds_list_head *sb_list = super_block_list_head();
	struct super_block *sb;
	uint32_t sb_count = 0;

	rcu_read_lock();
	cds_list_for_each_entry_rcu(sb, sb_list, sb_link)
		sb_count++;
	rcu_read_unlock();

	if (sb_count > 0) {
		resok->nosr_per_sb.nosr_per_sb_val =
			calloc(sb_count, sizeof(probe_sb_nfs4_op_stats1));
		if (resok->nosr_per_sb.nosr_per_sb_val) {
			uint32_t si = 0;

			rcu_read_lock();
			cds_list_for_each_entry_rcu(sb, sb_list, sb_link) {
				if (si >= sb_count)
					break;
				probe_sb_nfs4_op_stats1 *sns =
					&resok->nosr_per_sb.nosr_per_sb_val[si];
				sns->sns_sb_id = sb->sb_id;
				sns->sns_sb_path =
					strdup(sb->sb_path ? sb->sb_path : "");
				sns->sns_ops.sns_ops_val =
					calloc(OP_MAX, sizeof(probe_nfs4_op1));
				if (!sns->sns_ops.sns_ops_val) {
					si++;
					continue;
				}
				sns->sns_ops.sns_ops_len = OP_MAX;
				for (unsigned int j = 0; j < OP_MAX; j++) {
					probe_nfs4_op1 *pno =
						&sns->sns_ops.sns_ops_val[j];
					struct reffs_op_stats *s =
						&sb->sb_nfs4_op_stats[j];
					/*
					 * Same NULL-from-nfs4_op_name guard as
					 * the global loop above -- this per-sb
					 * loop has the identical strdup(NULL)
					 * crash for op codes < 3.
					 */
					const char *jname =
						nfs4_op_name((nfs_opnum4)j);

					pno->pno_op = j;
					pno->pno_name = strdup(
						jname ? jname : "OP_UNKNOWN");
					pno->pno_calls = atomic_load_explicit(
						&s->os_calls,
						memory_order_relaxed);
					pno->pno_errors = atomic_load_explicit(
						&s->os_errors,
						memory_order_relaxed);
					pno->pno_bytes_in =
						atomic_load_explicit(
							&s->os_bytes_in,
							memory_order_relaxed);
					pno->pno_bytes_out =
						atomic_load_explicit(
							&s->os_bytes_out,
							memory_order_relaxed);
					pno->pno_duration_total =
						atomic_load_explicit(
							&s->os_duration_total,
							memory_order_relaxed);
					pno->pno_duration_max =
						atomic_load_explicit(
							&s->os_duration_max,
							memory_order_relaxed);
				}
				si++;
			}
			rcu_read_unlock();
			resok->nosr_per_sb.nosr_per_sb_len = si;
		}
	}

	return 0;
}

/* ------------------------------------------------------------------ */
/* Layout error stats                                                  */
/* ------------------------------------------------------------------ */

static void fill_layout_error(probe_layout_error1 *ple, uint32_t id,
			      const char *name,
			      const struct reffs_layout_error_stats *les)
{
	ple->ple_id = id;
	ple->ple_name = strdup(name ? name : "");
	ple->ple_total =
		atomic_load_explicit(&les->les_total, memory_order_relaxed);
	ple->ple_access =
		atomic_load_explicit(&les->les_access, memory_order_relaxed);
	ple->ple_io = atomic_load_explicit(&les->les_io, memory_order_relaxed);
	ple->ple_other =
		atomic_load_explicit(&les->les_other, memory_order_relaxed);
}

static int probe1_op_layout_errors(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	LAYOUT_ERRORS1res *res = ph->ph_res;
	LAYOUT_ERRORS1resok *resok = &res->LAYOUT_ERRORS1res_u.ler_resok;

	struct server_state *ss = server_state_find();

	if (!ss) {
		res->ler_status = PROBE1ERR_NOENT;
		return res->ler_status;
	}

	/* Global aggregate. */
	fill_layout_error(&resok->ler_global, 0, "global",
			  &ss->ss_layout_errors);

	/* Per-dstore. */
	struct dstore *dstores[REFFS_CONFIG_MAX_DATA_SERVERS];
	uint32_t nds = dstore_collect_available(dstores,
						REFFS_CONFIG_MAX_DATA_SERVERS);

	if (nds > 0) {
		resok->ler_dstores.ler_dstores_val =
			calloc(nds, sizeof(probe_layout_error1));
		if (resok->ler_dstores.ler_dstores_val) {
			resok->ler_dstores.ler_dstores_len = nds;
			for (uint32_t i = 0; i < nds; i++) {
				fill_layout_error(
					&resok->ler_dstores.ler_dstores_val[i],
					dstores[i]->ds_id,
					dstores[i]->ds_address,
					&dstores[i]->ds_layout_errors);
			}
		}
		for (uint32_t i = 0; i < nds; i++)
			dstore_put(dstores[i]);
	}

	/* Per-client. */
	if (ss->ss_client_ht) {
		struct cds_lfht_iter iter;
		struct cds_lfht_node *node;
		uint32_t ncli = 0;

		/* Count clients first. */
		rcu_read_lock();
		cds_lfht_first(ss->ss_client_ht, &iter);
		while ((node = cds_lfht_iter_get_node(&iter)) != NULL) {
			ncli++;
			cds_lfht_next(ss->ss_client_ht, &iter);
		}
		rcu_read_unlock();

		if (ncli > 0) {
			resok->ler_clients.ler_clients_val =
				calloc(ncli, sizeof(probe_layout_error1));
			if (resok->ler_clients.ler_clients_val) {
				uint32_t idx = 0;

				rcu_read_lock();
				cds_lfht_first(ss->ss_client_ht, &iter);
				while ((node = cds_lfht_iter_get_node(&iter)) !=
					       NULL &&
				       idx < ncli) {
					struct client *c = caa_container_of(
						node, struct client, c_node);
					char label[32];

					snprintf(label, sizeof(label),
						 "slot=%" PRIu64, c->c_id);
					fill_layout_error(
						&resok->ler_clients
							 .ler_clients_val[idx],
						(uint32_t)c->c_id, label,
						c->c_layout_errors);
					idx++;
					cds_lfht_next(ss->ss_client_ht, &iter);
				}
				resok->ler_clients.ler_clients_len = idx;
				rcu_read_unlock();
			}
		}
	}

	server_state_put(ss);

	/* Per-sb layout errors. */
	{
		struct cds_list_head *sb_list_head = super_block_list_head();
		struct super_block *sb_iter;
		uint32_t nsb = 0;

		rcu_read_lock();
		cds_list_for_each_entry_rcu(sb_iter, sb_list_head, sb_link)
			nsb++;
		rcu_read_unlock();

		if (nsb > 0) {
			struct super_block **sbs_arr =
				calloc(nsb, sizeof(*sbs_arr));
			if (sbs_arr) {
				uint32_t si = 0;

				rcu_read_lock();
				cds_list_for_each_entry_rcu(
					sb_iter, sb_list_head, sb_link) {
					if (si >= nsb)
						break;
					sbs_arr[si] = super_block_get(sb_iter);
					if (sbs_arr[si])
						si++;
				}
				rcu_read_unlock();
				nsb = si;

				resok->ler_sbs.ler_sbs_val = calloc(
					nsb, sizeof(probe_layout_error1));
				if (resok->ler_sbs.ler_sbs_val) {
					for (si = 0; si < nsb; si++) {
						char label[32];

						snprintf(
							label, sizeof(label),
							"sb_%lu",
							(unsigned long)
								sbs_arr[si]
									->sb_id);
						fill_layout_error(
							&resok->ler_sbs
								 .ler_sbs_val[si],
							(uint32_t)sbs_arr[si]
								->sb_id,
							label,
							&sbs_arr[si]
								 ->sb_layout_errors);
					}
					resok->ler_sbs.ler_sbs_len = nsb;
				}
				for (si = 0; si < nsb; si++)
					super_block_put(sbs_arr[si]);
				free(sbs_arr);
			}
		}
	}

	return 0;
}

/* ------------------------------------------------------------------ */
/* Superblock management ops                                           */
/* ------------------------------------------------------------------ */

static void fill_sb_info(probe_sb_info1 *psi, const struct super_block *sb)
{
	psi->psi_id = sb->sb_id;
	memcpy(psi->psi_uuid, sb->sb_uuid, 16);
	psi->psi_path = strdup(sb->sb_path ? sb->sb_path : "");
	psi->psi_state = (probe_sb_lifecycle1)sb->sb_lifecycle;
	psi->psi_storage_type = (probe_storage_type1)sb->sb_storage_type;
	psi->psi_bytes_max = sb->sb_bytes_max;
	psi->psi_bytes_used =
		atomic_load_explicit(&sb->sb_bytes_used, memory_order_relaxed);
	psi->psi_inodes_max = sb->sb_inodes_max;
	psi->psi_inodes_used =
		atomic_load_explicit(&sb->sb_inodes_used, memory_order_relaxed);
	/* Report the union of all per-client-rule flavors for display. */
	psi->psi_flavors.psi_flavors_len = sb->sb_nall_flavors;
	if (sb->sb_nall_flavors > 0) {
		psi->psi_flavors.psi_flavors_val =
			calloc(sb->sb_nall_flavors, sizeof(probe_auth_flavor1));
		if (psi->psi_flavors.psi_flavors_val) {
			for (unsigned int i = 0; i < sb->sb_nall_flavors; i++)
				psi->psi_flavors.psi_flavors_val[i] =
					(probe_auth_flavor1)
						sb->sb_all_flavors[i];
		}
	}

	/* pNFS configuration. */
	psi->psi_layout_types = sb->sb_layout_types;
	psi->psi_ndstores = sb->sb_ndstores;
	psi->psi_dstore_ids.psi_dstore_ids_len = sb->sb_ndstores;
	if (sb->sb_ndstores > 0) {
		psi->psi_dstore_ids.psi_dstore_ids_val =
			calloc(sb->sb_ndstores, sizeof(unsigned int));
		if (psi->psi_dstore_ids.psi_dstore_ids_val) {
			for (uint32_t d = 0; d < sb->sb_ndstores; d++)
				psi->psi_dstore_ids.psi_dstore_ids_val[d] =
					sb->sb_dstore_ids[d];
		}
	}
	psi->psi_stripe_unit = sb->sb_stripe_unit;
	psi->psi_checksum_algorithm = sb->sb_checksum_algorithm;

	/* Per-export default erasure-coding spec.  Unset (all zero)
	 * is the legacy fallback sentinel. */
	psi->psi_default_coding.pcs_encoding_type =
		(unsigned int)sb->sb_default_coding.cs_encoding_type;
	psi->psi_default_coding.pcs_k =
		(unsigned int)sb->sb_default_coding.cs_k;
	psi->psi_default_coding.pcs_m =
		(unsigned int)sb->sb_default_coding.cs_m;

	/* Chunk activity counters. */
	const struct reffs_chunk_stats *cs = &sb->sb_chunk_stats;

	psi->psi_chunk_stats.pcs_writes =
		atomic_load_explicit(&cs->cs_writes, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_pending_displaced = atomic_load_explicit(
		&cs->cs_pending_displaced, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_finalize_crc_fail = atomic_load_explicit(
		&cs->cs_finalize_crc_fail, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_commit_crc_recompute = atomic_load_explicit(
		&cs->cs_commit_crc_recompute, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_rollback_invoked = atomic_load_explicit(
		&cs->cs_rollback_invoked, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_repair_initiated = atomic_load_explicit(
		&cs->cs_repair_initiated, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_repair_completed = atomic_load_explicit(
		&cs->cs_repair_completed, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_fences_rotated = atomic_load_explicit(
		&cs->cs_fences_rotated, memory_order_relaxed);

	/*
	 * Partial-stripe write counters.  pcs_fragmentation_runs stays 0
	 * here -- chunk_store_count_runs() exists and is
	 * unit-tested, but wiring it here would require taking the inode lock
	 * for every inode in the sb and that needs a per-inode probe op.
	 * Deferred until an inode-level statistics operation is available.
	 */
	psi->psi_chunk_stats.pcs_blocks_full =
		atomic_load_explicit(&cs->cs_blocks_full, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_blocks_partial = atomic_load_explicit(
		&cs->cs_blocks_partial, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_blocks_first_write = atomic_load_explicit(
		&cs->cs_blocks_first_write, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_blocks_overwrite = atomic_load_explicit(
		&cs->cs_blocks_overwrite, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_writes_1block = atomic_load_explicit(
		&cs->cs_writes_1block, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_writes_2to7 =
		atomic_load_explicit(&cs->cs_writes_2to7, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_writes_8to31 = atomic_load_explicit(
		&cs->cs_writes_8to31, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_writes_32plus = atomic_load_explicit(
		&cs->cs_writes_32plus, memory_order_relaxed);
	psi->psi_chunk_stats.pcs_fragmentation_runs = 0;

	/* Per-client export rules. */
	unsigned int nr = sb->sb_nclient_rules;

	psi->psi_client_rules.psi_client_rules_len = 0;
	if (nr > 0) {
		psi->psi_client_rules.psi_client_rules_val =
			calloc(nr, sizeof(probe_client_rule1));
		if (psi->psi_client_rules.psi_client_rules_val) {
			psi->psi_client_rules.psi_client_rules_len = nr;
			for (unsigned int i = 0; i < nr; i++) {
				const struct sb_client_rule *r =
					&sb->sb_client_rules[i];
				probe_client_rule1 *pr =
					&psi->psi_client_rules
						 .psi_client_rules_val[i];

				pr->pcr_match = strdup(r->scr_match);
				pr->pcr_rw = r->scr_rw;
				pr->pcr_root_squash = r->scr_root_squash;
				pr->pcr_all_squash = r->scr_all_squash;
				pr->pcr_flavors.pcr_flavors_len =
					r->scr_nflavors;
				if (r->scr_nflavors > 0) {
					pr->pcr_flavors.pcr_flavors_val = calloc(
						r->scr_nflavors,
						sizeof(probe_auth_flavor1));
					if (pr->pcr_flavors.pcr_flavors_val) {
						for (unsigned int j = 0;
						     j < r->scr_nflavors; j++)
							pr->pcr_flavors
								.pcr_flavors_val
									[j] =
								(probe_auth_flavor1)
									r->scr_flavors
										[j];
					}
				}
			}
		}
	}
}

static int probe1_op_sb_list(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_LIST1res *res = ph->ph_res;
	SB_LIST1resok *resok = &res->SB_LIST1res_u.slr_resok;
	struct cds_list_head *sb_list = super_block_list_head();
	struct super_block *sb;

	/*
	 * Two-pass: count under rcu, allocate outside, then collect
	 * refs under rcu, fill info outside rcu.  No blocking
	 * (strdup/calloc) inside rcu_read_lock.
	 */
	uint32_t count = 0;

	rcu_read_lock();
	cds_list_for_each_entry_rcu(sb, sb_list, sb_link)
		count++;
	rcu_read_unlock();

	if (count == 0)
		return 0;

	struct super_block **sbs = calloc(count, sizeof(*sbs));

	if (!sbs) {
		res->slr_status = PROBE1ERR_NOMEM;
		return res->slr_status;
	}

	/* Collect refs under rcu_read_lock (no blocking). */
	uint32_t i = 0;

	rcu_read_lock();
	cds_list_for_each_entry_rcu(sb, sb_list, sb_link) {
		if (i >= count)
			break;
		sbs[i] = super_block_get(sb);
		if (sbs[i])
			i++;
	}
	rcu_read_unlock();
	count = i;

	/* Fill info outside rcu (strdup/calloc are safe here). */
	resok->slr_sbs.slr_sbs_val = calloc(count, sizeof(probe_sb_info1));
	if (!resok->slr_sbs.slr_sbs_val) {
		for (i = 0; i < count; i++)
			super_block_put(sbs[i]);
		free(sbs);
		res->slr_status = PROBE1ERR_NOMEM;
		return res->slr_status;
	}

	for (i = 0; i < count; i++) {
		fill_sb_info(&resok->slr_sbs.slr_sbs_val[i], sbs[i]);
		super_block_put(sbs[i]);
	}
	free(sbs);

	resok->slr_sbs.slr_sbs_len = count;
	return 0;
}

static int probe1_op_sb_create(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_CREATE1args *args = ph->ph_args;
	SB_CREATE1res *res = ph->ph_res;
	probe_sb_info1 *resok = &res->SB_CREATE1res_u.scr_resok;
	int ret;

	/* Check for path conflicts with existing mounts. */
	ret = super_block_check_path_conflict(0, args->sca_path);
	if (ret) {
		res->scr_status = (ret == -EEXIST) ? PROBE1ERR_EXIST :
				  (ret == -EBUSY)  ? PROBE1ERR_BUSY :
						     PROBE1ERR_INVAL;
		return res->scr_status;
	}

	struct server_state *ss = server_state_find();

	/* Allocate a unique, monotonic sb_id. */
	uint64_t new_id =
		ss ? ss->ss_persist_ops->registry_alloc_id(ss->ss_persist_ctx) :
		     0;
	if (new_id == 0) {
		server_state_put(ss);
		res->scr_status = PROBE1ERR_IO;
		return res->scr_status;
	}

	/* Ensure mount path exists (mkdir -p). */
	ret = reffs_fs_mkdir_p(args->sca_path, 0755);
	if (ret && ret != -EEXIST) {
		server_state_put(ss);
		res->scr_status = PROBE1ERR_IO;
		return res->scr_status;
	}

	/*
	 * For POSIX/RocksDB storage, use the server's configured
	 * backend path so posix_sb_alloc can create the sb_<id>/
	 * directory.  RAM storage doesn't need a path.
	 */
	const char *backend = NULL;
	enum reffs_storage_type stype =
		(enum reffs_storage_type)args->sca_storage_type;

	if (stype == REFFS_STORAGE_POSIX || stype == REFFS_STORAGE_ROCKSDB)
		backend = reffs_fs_get_backend_path();

	struct super_block *sb =
		super_block_alloc(new_id, args->sca_path, stype, backend);
	if (!sb) {
		server_state_put(ss);
		res->scr_status = PROBE1ERR_NOMEM;
		return res->scr_status;
	}
	uuid_generate(sb->sb_uuid);

	ret = super_block_dirent_create(sb, NULL, reffs_life_action_birth);
	if (ret) {
		super_block_put(sb);
		server_state_put(ss);
		res->scr_status = PROBE1ERR_IO;
		return res->scr_status;
	}

	/* Persist the registry. */

	if (ss && ss->ss_persist_ops)
		ss->ss_persist_ops->registry_save(ss->ss_persist_ctx);
	server_state_put(ss);

	fill_sb_info(resok, sb);
	super_block_put(sb);
	return 0;
}

static int probe1_op_sb_mount(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_MOUNT1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	/* Check for path conflicts before mounting. */
	int ret = super_block_check_path_conflict(0, args->sma_path);

	if (ret) {
		*res = (ret == -EEXIST) ? PROBE1ERR_EXIST :
		       (ret == -EBUSY)	? PROBE1ERR_BUSY :
					  PROBE1ERR_INVAL;
		return *res;
	}

	struct super_block *sb = super_block_find(args->sma_id);

	if (!sb) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	ret = super_block_mount(sb, args->sma_path);

	super_block_put(sb);

	if (ret) {
		switch (ret) {
		case -EBUSY:
			*res = PROBE1ERR_BUSY;
			break;
		case -ENOENT:
			*res = PROBE1ERR_NOENT;
			break;
		case -ENOTDIR:
			*res = PROBE1ERR_NOTDIR;
			break;
		default:
			*res = PROBE1ERR_INVAL;
			break;
		}
		return *res;
	}

	struct server_state *ss = server_state_find();

	if (ss && ss->ss_persist_ops)
		ss->ss_persist_ops->registry_save(ss->ss_persist_ctx);
	server_state_put(ss);

	return 0;
}

static int probe1_op_sb_unmount(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_UNMOUNT1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	struct super_block *sb = super_block_find(args->sua_id);

	if (!sb) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	int ret = super_block_unmount(sb);

	super_block_put(sb);

	if (ret) {
		*res = (ret == -EBUSY) ? PROBE1ERR_BUSY :
		       (ret == -EPERM) ? PROBE1ERR_PERM :
					 PROBE1ERR_INVAL;
		return *res;
	}

	struct server_state *ss = server_state_find();

	if (ss && ss->ss_persist_ops)
		ss->ss_persist_ops->registry_save(ss->ss_persist_ctx);
	server_state_put(ss);

	return 0;
}

static int probe1_op_sb_destroy(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_DESTROY1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	struct super_block *sb = super_block_find(args->sda_id);

	if (!sb) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	int ret = super_block_destroy(sb);

	if (ret) {
		super_block_put(sb);
		*res = (ret == -EBUSY) ? PROBE1ERR_BUSY :
		       (ret == -EPERM) ? PROBE1ERR_PERM :
					 PROBE1ERR_INVAL;
		return *res;
	}

	super_block_release_dirents(sb);
	super_block_put(sb);

	struct server_state *ss = server_state_find();

	if (ss && ss->ss_persist_ops)
		ss->ss_persist_ops->registry_save(ss->ss_persist_ctx);
	server_state_put(ss);

	return 0;
}

static int probe1_op_sb_get(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_GET1args *args = ph->ph_args;
	SB_GET1res *res = ph->ph_res;
	probe_sb_info1 *resok = &res->SB_GET1res_u.sgr_resok;

	struct super_block *sb = super_block_find(args->sga_id);

	if (!sb) {
		res->sgr_status = PROBE1ERR_NOENT;
		return res->sgr_status;
	}

	fill_sb_info(resok, sb);
	super_block_put(sb);
	return 0;
}

/*
 * INODE_LAYOUT_LIST -- read-only enumeration of an inode's mirror set.
 * The operation returns a consistent metadata snapshot.
 *
 * Resolves (sb_id, inum) -> inode, walks i_layout_segments under the
 * inode's i_attr_mutex to pick a consistent snapshot, copies each
 * layout_data_file into the wire array.  No bytes are read from any
 * dstore; this is purely metadata.
 */
static int probe1_op_inode_layout_list(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	INODE_LAYOUT_LIST1args *args = ph->ph_args;
	INODE_LAYOUT_LIST1res *res = ph->ph_res;
	INODE_LAYOUT_LIST1resok *resok =
		&res->INODE_LAYOUT_LIST1res_u.ill_resok;

	struct super_block *sb = super_block_find(args->ill_sb_id);

	if (!sb) {
		res->ill_status = PROBE1ERR_NOENT;
		return res->ill_status;
	}

	struct inode *inode = inode_find(sb, args->ill_inum);

	if (!inode) {
		super_block_put(sb);
		res->ill_status = PROBE1ERR_NOENT;
		return res->ill_status;
	}

	/*
	 * Snapshot the layout under i_attr_mutex so a concurrent
	 * LAYOUTGET / LAYOUTRETURN / LAYOUTCOMMIT does not mutate
	 * lss_count / lss_segs / ls_files mid-walk.  Copy out, then
	 * drop the mutex before the wire-encode allocations.
	 */
	pthread_mutex_lock(&inode->i_attr_mutex);

	uint32_t total_files = 0;

	if (inode->i_layout_segments) {
		for (uint32_t s = 0; s < inode->i_layout_segments->lss_count;
		     s++) {
			total_files +=
				inode->i_layout_segments->lss_segs[s].ls_nfiles;
		}
	}

	probe_layout_mirror1 *mirrors = NULL;

	if (total_files > 0) {
		mirrors = calloc(total_files, sizeof(*mirrors));
		if (!mirrors) {
			pthread_mutex_unlock(&inode->i_attr_mutex);
			inode_active_put(inode);
			super_block_put(sb);
			res->ill_status = PROBE1ERR_NOMEM;
			return res->ill_status;
		}
	}

	uint32_t mi = 0;

	if (inode->i_layout_segments) {
		for (uint32_t s = 0; s < inode->i_layout_segments->lss_count;
		     s++) {
			struct layout_segment *seg =
				&inode->i_layout_segments->lss_segs[s];
			for (uint32_t f = 0; f < seg->ls_nfiles; f++) {
				struct layout_data_file *ldf =
					&seg->ls_files[f];

				mirrors[mi].plm_dstore_id = ldf->ldf_dstore_id;
				if (ldf->ldf_fh_len > 0) {
					mirrors[mi].plm_ds_fh.plm_ds_fh_val =
						malloc(ldf->ldf_fh_len);
					if (!mirrors[mi]
						     .plm_ds_fh.plm_ds_fh_val) {
						/*
						 * Rare partial-fill path:
						 * surface NOMEM and let the
						 * res-free path reclaim what
						 * we already filled.
						 */
						pthread_mutex_unlock(
							&inode->i_attr_mutex);
						resok->ill_mirrors
							.ill_mirrors_val =
							mirrors;
						resok->ill_mirrors
							.ill_mirrors_len = mi;
						inode_active_put(inode);
						super_block_put(sb);
						res->ill_status =
							PROBE1ERR_NOMEM;
						return res->ill_status;
					}
					memcpy(mirrors[mi]
						       .plm_ds_fh.plm_ds_fh_val,
					       ldf->ldf_fh, ldf->ldf_fh_len);
					mirrors[mi].plm_ds_fh.plm_ds_fh_len =
						ldf->ldf_fh_len;
				}
				mirrors[mi].plm_size = ldf->ldf_size;
				mirrors[mi].plm_mtime_sec =
					(int64_t)ldf->ldf_mtime.tv_sec;
				mirrors[mi].plm_mtime_nsec =
					(uint32_t)ldf->ldf_mtime.tv_nsec;
				mi++;
			}
		}
	}

	/*
	 * lss_gen is a monotonic counter bumped on every
	 * mutation.  Snapshot under the same i_attr_mutex hold so the
	 * generation returned matches the mirror snapshot above.  Callers
	 * pass the value back as expected_gen for TOCTOU defence; if
	 * the layout was mutated between this LIST and the follow-up
	 * ADD/REMOVE, the gen mismatch surfaces as PROBE1ERR_STALE.
	 */
	resok->ill_lss_gen =
		inode->i_layout_segments ?
			atomic_load_explicit(&inode->i_layout_segments->lss_gen,
					     memory_order_relaxed) :
			0;

	pthread_mutex_unlock(&inode->i_attr_mutex);

	resok->ill_mirrors.ill_mirrors_val = mirrors;
	resok->ill_mirrors.ill_mirrors_len = mi;

	inode_active_put(inode);
	super_block_put(sb);
	return 0;
}

/*
 * Dstore lifecycle operations (DSTORE_LIST / DSTORE_DRAIN /
 * DSTORE_UNDRAIN).
 */

#define PROBE1_DSTORE_LIST_MAX 256

static enum probe_dstore_state1 dstore_observable_state(const struct dstore *ds)
{
	bool drained =
		atomic_load_explicit(&ds->ds_drained, memory_order_acquire);

	/*
	 * DRAINED (count == 0) and LOST are not represented by the current
	 * dstore state cache, so collapse those to DRAINING/ALIVE.
	 */
	return drained ? PROBE1_DSTORE_DRAINING : PROBE1_DSTORE_ALIVE;
}

/*
 * PS_LISTENER_LIST handler -- snapshot every registered PS upstream
 * listener's reconnect state.
 *
 * Per-listener fields surfaced to the wire:
 *   - listener id, upstream host:port (from cached config; the
 *     upstream string is empty when no upstream is configured for
 *     the listener -- ps_state_register accepts that case)
 *   - whether pls_session is currently non-NULL (snapshot via the
 *     borrow API, which holds the per-listener rdlock for the
 *     duration of the read)
 *   - current reconnect backoff counter and the CLOCK_MONOTONIC
 *     deadline of the next scheduled attempt (0 = no wait scheduled)
 *
 * Locking shape: ps_state_listeners_for_each holds NO lock during
 * the callback (it acquire-loads pls_nlisteners and walks the static
 * registry array), so calling ps_listener_session_borrow inside the
 * collect callback only ever takes the target listener's rdlock for
 * the brief snapshot.  No nested-lock or fan-out hazard against the
 * renewal thread's writer path (ps_listener_session_replace), which
 * waits on the same rdlock as a wrlock requester.
 */
_Static_assert(REFFS_CONFIG_MAX_HOST <= PROBE1_PS_UPSTREAM_MAX,
	       "REFFS_CONFIG_MAX_HOST must fit in PROBE1_PS_UPSTREAM_MAX -- "
	       "bump the wire cap if the on-host buffer grows");

struct probe1_ps_collect_ctx {
	struct probe_ps_listener_info1 *out;
	uint32_t cap;
	uint32_t n;
	int err;
};

static int probe1_ps_collect_one(const struct ps_listener_state *pls, void *arg)
{
	struct probe1_ps_collect_ctx *ctx = arg;

	if (ctx->n >= ctx->cap)
		return 0; /* truncate; the cap is the registry max */

	struct probe_ps_listener_info1 *info = &ctx->out[ctx->n];

	info->ppli_listener_id = pls->pls_listener_id;
	info->ppli_upstream =
		strdup(pls->pls_upstream[0] ? pls->pls_upstream : "");
	if (!info->ppli_upstream) {
		ctx->err = -ENOMEM;
		return -ENOMEM;
	}
	info->ppli_upstream_port = pls->pls_upstream_port;

	/*
	 * Snapshot session presence via the borrow API: returns NULL
	 * (without holding the lock) if pls_session is NULL, otherwise
	 * returns the pointer with the rdlock held -- we drop the lock
	 * immediately after observing non-NULL.
	 */
	struct mds_session *ms =
		ps_listener_session_borrow(pls->pls_listener_id);

	if (ms) {
		info->ppli_session_present = true;
		ps_listener_session_release(pls->pls_listener_id);
	} else {
		info->ppli_session_present = false;
	}

	info->ppli_reconnect_backoff_sec = atomic_load_explicit(
		&pls->pls_reconnect_backoff_sec, memory_order_acquire);
	info->ppli_reconnect_next_attempt_ns = atomic_load_explicit(
		&pls->pls_reconnect_next_attempt_ns, memory_order_acquire);

	/*
	 * Observability fields.  All four
	 * are reads of existing per-listener state; the source-field
	 * contracts are tested in
	 * lib/nfs4/ps/tests/ps_listener_list_observability_test.c.
	 *
	 * pls_sc_write_fn: plain read.  Install-once at register time
	 * (ps_state.h:340-345); the release-store on pls_nlisteners
	 * inside ps_state_register fences the assignment, and the
	 * borrow API the surrounding handler already uses pairs an
	 * acquire-load on pls_nlisteners on entry.  No further fence
	 * needed.
	 *
	 * pls_mds_root_fh_len: plain read.  Discovery mutates it from
	 * a worker thread; the bool collapse hides any tearing (a
	 * partial write either renders as zero or non-zero, both of
	 * which match exactly one of the two observable states the
	 * field encodes -- "discovered" vs "not yet").
	 *
	 * pls_nexports: _Atomic uint32_t.  Acquire-load pairs with the
	 * release-store in ps_state_add_export (ps_state.h:142-145).
	 *
	 * pls_nlocal_addrs: plain read.  Seeded once at register time
	 * by ps_local_addr_seed (ps_state.h:316-324) and immutable
	 * thereafter -- the release-store on pls_nlisteners is the
	 * publish edge.
	 */
	info->ppli_sc_installed = (pls->pls_sc_write_fn != NULL);
	info->ppli_root_fh_resolved = (pls->pls_mds_root_fh_len != 0);
	info->ppli_nexports =
		atomic_load_explicit(&pls->pls_nexports, memory_order_acquire);
	info->ppli_nlocal_addrs = pls->pls_nlocal_addrs;

	ctx->n++;
	return 0;
}

static int probe1_op_ps_listener_list(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	PS_LISTENER_LIST1res *res = ph->ph_res;
	PS_LISTENER_LIST1resok *resok = &res->PS_LISTENER_LIST1res_u.pllr_resok;

	/*
	 * Allocate up-front for the registry's static cap.  The for_each
	 * iteration walks at most that many entries, and a tight cap
	 * means a single malloc rather than a grow loop.
	 */
	uint32_t cap = REFFS_CONFIG_MAX_PROXY_MDS;
	struct probe_ps_listener_info1 *out = calloc(cap, sizeof(*out));

	if (!out) {
		res->pllr_status = PROBE1ERR_NOMEM;
		return res->pllr_status;
	}

	struct probe1_ps_collect_ctx ctx = {
		.out = out,
		.cap = cap,
		.n = 0,
		.err = 0,
	};

	ps_state_listeners_for_each(probe1_ps_collect_one, &ctx);

	if (ctx.err) {
		for (uint32_t i = 0; i < ctx.n; i++)
			free(out[i].ppli_upstream);
		free(out);
		res->pllr_status = (ctx.err == -ENOMEM) ? PROBE1ERR_NOMEM :
							  PROBE1ERR_INVAL;
		return res->pllr_status;
	}

	resok->pllr_listeners.pllr_listeners_val = out;
	resok->pllr_listeners.pllr_listeners_len = ctx.n;
	return 0;
}

/* ------------------------------------------------------------------ */
/* PS_WRITE_BUFFER_STATS (op 37) -- Phase 4a observability             */
/* ------------------------------------------------------------------ */

struct probe1_pwbs_collect_ctx {
	struct probe_ps_write_buffer_stats1 *out;
	uint32_t cap;
	uint32_t n;
};

static int probe1_pwbs_collect_one(const struct ps_listener_state *pls,
				   void *arg)
{
	struct probe1_pwbs_collect_ctx *ctx = arg;

	if (ctx->n >= ctx->cap)
		return 0;

	struct probe_ps_write_buffer_stats1 *info = &ctx->out[ctx->n];

	info->ppwbs_listener_id = pls->pls_listener_id;
	/*
	 * ps_write_buffer_table_count takes non-const pls and walks
	 * under rcu_read_lock.  Safe to cast: we treat it read-only.
	 */
	info->ppwbs_active_buffers =
		ps_write_buffer_table_count((struct ps_listener_state *)pls);

	/*
	 * total_bytes_buffered + peak_bytes_buffered: reserved for
	 * Phase 4b which adds the delta-tracking under pwb_mutex.
	 */
	info->ppwbs_total_bytes_buffered = 0;
	info->ppwbs_peak_bytes_buffered = 0;

	info->ppwbs_cap_rejections_total = atomic_load_explicit(
		&pls->pls_cap_rejections_total, memory_order_relaxed);
	info->ppwbs_close_flush_timeouts_total = atomic_load_explicit(
		&pls->pls_close_flush_timeouts_total, memory_order_relaxed);
	info->ppwbs_fbig_rejections_total = atomic_load_explicit(
		&pls->pls_fbig_rejections_total, memory_order_relaxed);

	/*
	 * dirty_stripes_total is computed lazily
	 * across the listener's buffer table (cheap; tables are small).
	 * rmw_reads_total / rmw_read_failures_total are maintained
	 * relaxed-atomics bumped inside pwb_flush_range_locked.
	 */
	info->ppwbs_dirty_stripes_total =
		ps_write_buffer_dirty_total((struct ps_listener_state *)pls);
	info->ppwbs_rmw_reads_total = atomic_load_explicit(
		&pls->pls_rmw_reads_total, memory_order_relaxed);
	info->ppwbs_rmw_read_failures_total = atomic_load_explicit(
		&pls->pls_rmw_read_failures_total, memory_order_relaxed);

	/*
	 * Short-circuit hit count.  Surfaced so benchmarks
	 * can prove the per-mirror dispatch routed through the local-
	 * VFS fast path instead of falling back to the RPC fanout.
	 * Stays zero on hosts that never hit the em_local guard, so a
	 * misconfigured combined DS+PS surfaces here as a regression
	 * rather than as a silent slow workload.
	 */
	info->ppwbs_shortcircuit_total = atomic_load_explicit(
		&pls->pls_shortcircuit_total, memory_order_relaxed);

	ctx->n++;
	return 0;
}

static int probe1_op_ps_write_buffer_stats(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	PS_WRITE_BUFFER_STATS1res *res = ph->ph_res;
	PS_WRITE_BUFFER_STATS1resok *resok =
		&res->PS_WRITE_BUFFER_STATS1res_u.pwbsr_resok;
	uint32_t cap = REFFS_CONFIG_MAX_PROXY_MDS;
	struct probe_ps_write_buffer_stats1 *out = calloc(cap, sizeof(*out));

	if (!out) {
		res->pwbsr_status = PROBE1ERR_NOMEM;
		return res->pwbsr_status;
	}

	struct probe1_pwbs_collect_ctx ctx = {
		.out = out,
		.cap = cap,
		.n = 0,
	};

	ps_state_listeners_for_each(probe1_pwbs_collect_one, &ctx);

	resok->pwbsr_listeners.pwbsr_listeners_val = out;
	resok->pwbsr_listeners.pwbsr_listeners_len = ctx.n;
	return 0;
}

/*
 * TRUST_STATEID_STATS (op 40) -- tight-coupling trust-table counters.
 *
 * A snapshot, not a consistent cross-section: the counters are read
 * with relaxed ordering and the entry count is a lazy walk.  Making
 * it consistent would mean locking the table against the CHUNK path
 * these counters exist to measure.
 */
static int probe1_op_trust_stateid_stats(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	TRUST_STATEID_STATS1res *res = ph->ph_res;
	TRUST_STATEID_STATS1resok *resok =
		&res->TRUST_STATEID_STATS1res_u.ptssr_resok;
	struct trust_stateid_stats st;

	trust_stateid_get_stats(&st);

	resok->ptss_registers = st.ts_registers;
	resok->ptss_renewals = st.ts_renewals;
	resok->ptss_revokes = st.ts_revokes;
	resok->ptss_bulk_revokes = st.ts_bulk_revokes;
	resok->ptss_expired = st.ts_expired;
	resok->ptss_lookups = st.ts_lookups;
	resok->ptss_lookup_misses = st.ts_lookup_misses;
	resok->ptss_validate_special = st.ts_validate[TRUST_VALIDATE_SPECIAL];
	resok->ptss_validate_ok = st.ts_validate[TRUST_VALIDATE_OK];
	resok->ptss_validate_no_entry = st.ts_validate[TRUST_VALIDATE_NO_ENTRY];
	resok->ptss_validate_expired = st.ts_validate[TRUST_VALIDATE_EXPIRED];
	resok->ptss_validate_pending = st.ts_validate[TRUST_VALIDATE_PENDING];
	resok->ptss_validate_iomode = st.ts_validate[TRUST_VALIDATE_IOMODE];
	resok->ptss_validate_identity = st.ts_validate[TRUST_VALIDATE_IDENTITY];
	resok->ptss_entries = st.ts_entries;

	return 0;
}

static int probe1_op_dstore_list(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	DSTORE_LIST1res *res = ph->ph_res;
	DSTORE_LIST1resok *resok = &res->DSTORE_LIST1res_u.dlr_resok;

	struct dstore **dss = calloc(PROBE1_DSTORE_LIST_MAX, sizeof(*dss));

	if (!dss) {
		res->dlr_status = PROBE1ERR_NOMEM;
		return res->dlr_status;
	}

	uint32_t n = dstore_collect_all(dss, PROBE1_DSTORE_LIST_MAX);

	if (n == 0) {
		free(dss);
		return 0;
	}

	probe_dstore_info1 *out = calloc(n, sizeof(*out));

	if (!out) {
		for (uint32_t i = 0; i < n; i++)
			dstore_put(dss[i]);
		free(dss);
		res->dlr_status = PROBE1ERR_NOMEM;
		return res->dlr_status;
	}

	for (uint32_t i = 0; i < n; i++) {
		struct dstore *ds = dss[i];

		out[i].pdi_id = ds->ds_id;
		out[i].pdi_address = strdup(ds->ds_address);
		out[i].pdi_path = strdup(ds->ds_path);
		out[i].pdi_state = dstore_observable_state(ds);
		out[i].pdi_drained = atomic_load_explicit(&ds->ds_drained,
							  memory_order_acquire);
		/* pdi_lost is not represented in the current cache. */
		out[i].pdi_lost = false;
		/* The reverse-index count is not cached here. */
		out[i].pdi_instance_count = 0;
		out[i].pdi_runway_capacity =
			ds->ds_runway ? ds->ds_runway->rw_capacity : 0;
		dstore_put(ds);
	}
	free(dss);

	resok->dlr_dstores.dlr_dstores_val = out;
	resok->dlr_dstores.dlr_dstores_len = n;
	return 0;
}

static int probe1_op_dstore_drain(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	DSTORE_DRAIN1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	struct dstore *ds = dstore_find(args->dda_id);

	if (!ds) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	/*
	 * Idempotent per state-machine "DSTORE_DRAIN on DRAINING" rule:
	 * setting an already-set bit is a no-op and returns OK.
	 */
	atomic_store_explicit(&ds->ds_drained, true, memory_order_release);
	dstore_put(ds);
	*res = PROBE1_OK;
	return 0;
}

static int probe1_op_dstore_undrain(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	DSTORE_UNDRAIN1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	struct dstore *ds = dstore_find(args->dua_id);

	if (!ds) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	atomic_store_explicit(&ds->ds_drained, false, memory_order_release);
	dstore_put(ds);
	*res = PROBE1_OK;
	return 0;
}

/*
 * DSTORE_INSTANCE_COUNT (op 36) -- read
 * the cached count of (sb, inum) entries indexed against this dstore.
 * O(1) -- consults the ds_instance_count atomic on the dstore.  The
 * authoritative source is the per-SB reverse index; the cache is
 * rebuilt at server startup by walking SBs and summing counts.
 */
static int probe1_op_dstore_instance_count(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	DSTORE_INSTANCE_COUNT1args *args = ph->ph_args;
	DSTORE_INSTANCE_COUNT1res *res = ph->ph_res;

	struct dstore *ds = dstore_find(args->dica_id);

	if (!ds) {
		res->dicr_status = PROBE1ERR_NOENT;
		return res->dicr_status;
	}

	res->dicr_status = PROBE1_OK;
	res->DSTORE_INSTANCE_COUNT1res_u.dicr_resok.dicr_count =
		atomic_load_explicit(&ds->ds_instance_count,
				     memory_order_relaxed);
	dstore_put(ds);
	return 0;
}

static int probe1_op_sb_set_flavors(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_SET_FLAVORS1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	struct super_block *sb = super_block_find(args->sfa_id);

	if (!sb) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	enum reffs_auth_flavor flavors[REFFS_CONFIG_MAX_FLAVORS];
	unsigned int n = args->sfa_flavors.sfa_flavors_len;

	if (n > REFFS_CONFIG_MAX_FLAVORS)
		n = REFFS_CONFIG_MAX_FLAVORS;

	for (unsigned int i = 0; i < n; i++)
		flavors[i] = (enum reffs_auth_flavor)
				     args->sfa_flavors.sfa_flavors_val[i];

	super_block_set_flavors(sb, flavors, n);

	struct server_state *ss = server_state_find();

	if (ss && ss->ss_persist_ops)
		ss->ss_persist_ops->registry_save(ss->ss_persist_ctx);
	server_state_put(ss);

	super_block_put(sb);
	return 0;
}

static int probe1_op_sb_set_layout_types(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_SET_LAYOUT_TYPES1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	struct super_block *sb = super_block_find(args->sla_id);

	if (!sb) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	sb->sb_layout_types = args->sla_layout_types;

	struct server_state *ss = server_state_find();

	if (ss && ss->ss_persist_ops)
		ss->ss_persist_ops->registry_save(ss->ss_persist_ctx);
	server_state_put(ss);

	super_block_put(sb);
	return 0;
}

static int probe1_op_sb_set_dstores(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_SET_DSTORES1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	struct super_block *sb = super_block_find(args->sda_id);

	if (!sb) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	uint32_t n = args->sda_dstore_ids.sda_dstore_ids_len;

	if (n > SB_MAX_DSTORES)
		n = SB_MAX_DSTORES;

	/* Validate all dstore IDs exist. */
	for (uint32_t i = 0; i < n; i++) {
		struct dstore *ds =
			dstore_find(args->sda_dstore_ids.sda_dstore_ids_val[i]);
		if (!ds) {
			LOG("sb-set-dstores: dstore %u not found",
			    args->sda_dstore_ids.sda_dstore_ids_val[i]);
			super_block_put(sb);
			*res = PROBE1ERR_NOENT;
			return *res;
		}
		dstore_put(ds);
	}

	/* File layout constraint: single DS per export. */
	if ((sb->sb_layout_types & SB_LAYOUT_FILE) && n > 1) {
		LOG("sb-set-dstores: file layout export requires exactly 1 dstore");
		super_block_put(sb);
		*res = PROBE1ERR_INVAL;
		return *res;
	}

	sb->sb_ndstores = n;
	for (uint32_t i = 0; i < n; i++)
		sb->sb_dstore_ids[i] =
			args->sda_dstore_ids.sda_dstore_ids_val[i];

	struct server_state *ss = server_state_find();

	if (ss && ss->ss_persist_ops)
		ss->ss_persist_ops->registry_save(ss->ss_persist_ctx);
	server_state_put(ss);

	super_block_put(sb);
	return 0;
}

static int probe1_op_sb_lint_flavors(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_LINT_FLAVORS1res *res = ph->ph_res;
	SB_LINT_FLAVORS1resok *resok = &res->SB_LINT_FLAVORS1res_u.lfr_resok;

	resok->lfr_warnings = super_block_lint_flavors();
	/* Keep the string non-NULL: xdr_string calls strlen on it. */
	resok->lfr_messages = strdup("");
	return 0;
}

static int probe1_op_sb_set_client_rules(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_SET_CLIENT_RULES1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	struct super_block *sb = super_block_find(args->scra_id);

	if (!sb) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	unsigned int n = args->scra_rules.scra_rules_len;

	if (n > SB_MAX_CLIENT_RULES)
		n = SB_MAX_CLIENT_RULES;

	struct sb_client_rule rules[SB_MAX_CLIENT_RULES];

	memset(rules, 0, sizeof(rules));

	for (unsigned int i = 0; i < n; i++) {
		const probe_client_rule1 *pr =
			&args->scra_rules.scra_rules_val[i];
		struct sb_client_rule *r = &rules[i];

		if (pr->pcr_match)
			strncpy(r->scr_match, pr->pcr_match,
				sizeof(r->scr_match) - 1);
		r->scr_rw = pr->pcr_rw;
		r->scr_root_squash = pr->pcr_root_squash;
		r->scr_all_squash = pr->pcr_all_squash;

		unsigned int nf = pr->pcr_flavors.pcr_flavors_len;

		if (nf > REFFS_CONFIG_MAX_FLAVORS)
			nf = REFFS_CONFIG_MAX_FLAVORS;
		r->scr_nflavors = nf;
		for (unsigned int j = 0; j < nf; j++)
			r->scr_flavors[j] =
				(enum reffs_auth_flavor)
					pr->pcr_flavors.pcr_flavors_val[j];
	}

	super_block_set_client_rules(sb, rules, n);

	/*
	 * Persist immediately: the client rules file is separate from
	 * the main registry, so registry_save alone does not capture it
	 * unless triggered by a lifecycle op.
	 */
	struct server_state *ss = server_state_find();

	if (ss) {
		int cr = sb_client_rules_save(ss->ss_state_dir, sb->sb_id, sb);

		if (cr)
			TRACE("probe: client rules save failed for sb %lu: %d",
			      (unsigned long)sb->sb_id, cr);
		server_state_put(ss);
	}

	super_block_put(sb);
	return 0;
}

/*
 * Read-side counterpart of SB_SET_CLIENT_RULES.  Looks up the sb,
 * copies sb->sb_client_rules out into the wire-form rule list.
 *
	 * This operation should eventually be gated on the [[allowed_ps]] allowlist
 * (mTLS fingerprint or GSS principal).  Today the probe transport
 * does not surface either to handlers, so the gate is deferred.
	 * once the probe transport exposes the authenticated identity.
 */
static int probe1_op_sb_get_client_rules(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_GET_CLIENT_RULES1args *args = ph->ph_args;
	SB_GET_CLIENT_RULES1res *res = ph->ph_res;

	struct super_block *sb = super_block_find(args->sgcra_id);

	if (!sb) {
		res->sgcrr_status = PROBE1ERR_NOENT;
		return 0;
	}

	unsigned int n = sb->sb_nclient_rules;

	if (n > PROBE1_MAX_CLIENT_RULES)
		n = PROBE1_MAX_CLIENT_RULES;

	probe_client_rule1 *out = NULL;

	if (n > 0) {
		out = calloc(n, sizeof(*out));
		if (!out) {
			super_block_put(sb);
			res->sgcrr_status = PROBE1ERR_NOMEM;
			return 0;
		}
	}

	for (unsigned int i = 0; i < n; i++) {
		const struct sb_client_rule *r = &sb->sb_client_rules[i];
		probe_client_rule1 *pr = &out[i];

		pr->pcr_match = strdup(r->scr_match);
		if (!pr->pcr_match) {
			for (unsigned int k = 0; k < i; k++)
				free(out[k].pcr_match);
			free(out);
			super_block_put(sb);
			res->sgcrr_status = PROBE1ERR_NOMEM;
			return 0;
		}
		pr->pcr_rw = r->scr_rw;
		pr->pcr_root_squash = r->scr_root_squash;
		pr->pcr_all_squash = r->scr_all_squash;

		unsigned int nf = r->scr_nflavors;

		if (nf > PROBE1_MAX_FLAVORS)
			nf = PROBE1_MAX_FLAVORS;
		pr->pcr_flavors.pcr_flavors_len = nf;
		if (nf > 0) {
			pr->pcr_flavors.pcr_flavors_val =
				calloc(nf, sizeof(probe_auth_flavor1));
			if (!pr->pcr_flavors.pcr_flavors_val) {
				for (unsigned int k = 0; k <= i; k++) {
					free(out[k].pcr_match);
					free(out[k].pcr_flavors.pcr_flavors_val);
				}
				free(out);
				super_block_put(sb);
				res->sgcrr_status = PROBE1ERR_NOMEM;
				return 0;
			}
			for (unsigned int j = 0; j < nf; j++)
				pr->pcr_flavors.pcr_flavors_val[j] =
					(probe_auth_flavor1)r->scr_flavors[j];
		} else {
			pr->pcr_flavors.pcr_flavors_val = NULL;
		}
	}

	res->sgcrr_status = PROBE1_OK;
	res->SB_GET_CLIENT_RULES1res_u.sgcrr_resok.sgcrr_rules.sgcrr_rules_len =
		n;
	res->SB_GET_CLIENT_RULES1res_u.sgcrr_resok.sgcrr_rules.sgcrr_rules_val =
		out;

	super_block_put(sb);
	return 0;
}

static int probe1_op_sb_set_stripe_unit(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_SET_STRIPE_UNIT1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	struct super_block *sb = super_block_find(args->ssu_id);

	if (!sb) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	/* Stripe unit must be a power of two (or zero to disable). */
	uint32_t su = args->ssu_stripe_unit;

	if (su != 0 && (su & (su - 1)) != 0) {
		TRACE("sb-set-stripe-unit: stripe unit %u is not a power of two",
		      su);
		super_block_put(sb);
		*res = PROBE1ERR_INVAL;
		return *res;
	}

	sb->sb_stripe_unit = su;

	struct server_state *ss = server_state_find();

	if (ss && ss->ss_persist_ops)
		ss->ss_persist_ops->registry_save(ss->ss_persist_ctx);
	server_state_put(ss);

	super_block_put(sb);
	return 0;
}

/*
 * SB_SET_CHECKSUM_ALGORITHM.
 *
 * Stores a per-SB CHECKSUM_ALG_* policy value used by the MDS when
 * it stamps ffm_checksum_algorithm onto new layout_segments at
 * LAYOUTGET-creation time.  Zero ("no policy set") is accepted to
 * clear the field; the LAYOUTGET path then falls back to the
 * implementation default (CRC32 today).  Algorithm values outside
 * the registered CHECKSUM_ALG_* range are rejected with INVAL.
 */
static int probe1_op_sb_set_checksum_algorithm(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_SET_CHECKSUM_ALGORITHM1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	uint32_t alg = args->sca_checksum_algorithm;

	if (alg > LAYOUT_CHECKSUM_ALG_BLAKE3) {
		TRACE("sb-set-checksum-algorithm: unknown algorithm %u", alg);
		*res = PROBE1ERR_INVAL;
		return *res;
	}

	struct super_block *sb = super_block_find(args->sca_id);

	if (!sb) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	sb->sb_checksum_algorithm = alg;

	struct server_state *ss = server_state_find();

	if (ss && ss->ss_persist_ops)
		ss->ss_persist_ops->registry_save(ss->ss_persist_ctx);
	server_state_put(ss);

	super_block_put(sb);
	return 0;
}

/*
 * SB_SET_DEFAULT_CODING (op 31) -- per-export erasure-coding
 * policy used by LAYOUTGET dispatch (lib/nfs4/server/layout.c
 * default_coding_resolve_*).  See
 * The setter validates the policy before storing it.
 *
 * Stamps the spec on super_block::sb_default_coding via the
 * existing setter, which validates: encoding_type known, k in
 * [1, LAYOUT_SEG_MAX_FILES], k+m <= LAYOUT_SEG_MAX_FILES,
 * PASSTHROUGH iff m == 0.  The "all-zero spec clears policy"
 * shortcut is also handled by the setter.
 *
 * Adds one cross-validation the setter cannot do without
 * knowing the sb's layout-types: if the sb advertises file
	 * layouts (SB_LAYOUT_FILE), only PASSTHROUGH with m == 0 is
	 * accepted -- file layouts are single-DS per export, and an EC
	 * spec on a file-layout sb would silently break LAYOUTGET.  This
	 * mirrors the existing pattern in
 * probe1_op_sb_set_dstores (lines around 1897).
 */
static int probe1_op_sb_set_default_coding(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_SET_DEFAULT_CODING1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	struct super_block *sb = super_block_find(args->scda_id);

	if (!sb) {
		*res = PROBE1ERR_NOENT;
		return *res;
	}

	struct reffs_coding_spec spec = {
		.cs_encoding_type = (enum reffs_encoding_type)
					    args->scda_coding.pcs_encoding_type,
		.cs_k = (uint16_t)args->scda_coding.pcs_k,
		.cs_m = (uint16_t)args->scda_coding.pcs_m,
	};

	/*
	 * File layouts require a single DS per layout; an EC spec
	 * (m > 0) on a file-layout sb is a
	 * silent breakage waiting to happen at LAYOUTGET time, so
	 * refuse here at the admin boundary.  PASSTHROUGH + the unset
	 * sentinel (all-zero) are both fine since both fall through
	 * to the legacy nfiles-driven path.
	 */
	if ((sb->sb_layout_types & SB_LAYOUT_FILE) &&
	    !reffs_coding_spec_is_unset(&spec) &&
	    (spec.cs_encoding_type != REFFS_ENCODING_PASSTHROUGH ||
	     spec.cs_m != 0)) {
		TRACE("sb-set-default-coding: sb %lu advertises file "
		      "layouts; EC coding rejected (single-DS rule)",
		      (unsigned long)sb->sb_id);
		super_block_put(sb);
		*res = PROBE1ERR_INVAL;
		return *res;
	}

	int rc = super_block_set_default_coding(sb, &spec);

	if (rc < 0) {
		TRACE("sb-set-default-coding: sb %lu rejected spec "
		      "(encoding=%u k=%u m=%u): %d",
		      (unsigned long)sb->sb_id, spec.cs_encoding_type,
		      spec.cs_k, spec.cs_m, rc);
		super_block_put(sb);
		*res = PROBE1ERR_INVAL;
		return *res;
	}

	struct server_state *ss = server_state_find();

	if (ss && ss->ss_persist_ops)
		ss->ss_persist_ops->registry_save(ss->ss_persist_ctx);
	server_state_put(ss);

	super_block_put(sb);
	return 0;
}

/*
 * SB_GET_DEFAULT_CODING (op 32) -- read-side counterpart of
 * SB_SET_DEFAULT_CODING.  Returns the matched sb's
 * sb_default_coding verbatim.  SB_GET (op 18) returns the same
 * spec embedded in probe_sb_info1 via psi_default_coding; this
 * dedicated op lets the integration test in step 9 round-trip
 * the value without paying for the full sb-info encode.
 */
static int probe1_op_sb_get_default_coding(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	SB_GET_DEFAULT_CODING1args *args = ph->ph_args;
	SB_GET_DEFAULT_CODING1res *res = ph->ph_res;

	struct super_block *sb = super_block_find(args->sgda_id);

	if (!sb) {
		res->sgda_status = PROBE1ERR_NOENT;
		return 0;
	}

	SB_GET_DEFAULT_CODING1resok *resok =
		&res->SB_GET_DEFAULT_CODING1res_u.sgda_resok;

	resok->sgda_coding.pcs_encoding_type =
		(unsigned int)sb->sb_default_coding.cs_encoding_type;
	resok->sgda_coding.pcs_k = (unsigned int)sb->sb_default_coding.cs_k;
	resok->sgda_coding.pcs_m = (unsigned int)sb->sb_default_coding.cs_m;

	res->sgda_status = PROBE1_OK;
	super_block_put(sb);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Identity management ops                                            */
/* ------------------------------------------------------------------ */

static int probe1_op_identity_domain_list(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	IDENTITY_DOMAIN_LIST1res *res = ph->ph_res;
	IDENTITY_DOMAIN_LIST1resok *resok =
		&res->IDENTITY_DOMAIN_LIST1res_u.idl_resok;
	uint32_t count = 0;

	/* Count active domains. */
	for (uint32_t i = 0; i < IDENTITY_DOMAIN_MAX; i++) {
		const struct identity_domain *d = identity_domain_get(i);
		if (d)
			count++;
	}

	if (count == 0)
		return 0;

	resok->idl_domains.idl_domains_val =
		calloc(count, sizeof(*resok->idl_domains.idl_domains_val));
	if (!resok->idl_domains.idl_domains_val) {
		res->idl_status = PROBE1ERR_NOMEM;
		return 0;
	}

	uint32_t n = 0;
	for (uint32_t i = 0; i < IDENTITY_DOMAIN_MAX && n < count; i++) {
		const struct identity_domain *d = identity_domain_get(i);
		if (!d)
			continue;
		resok->idl_domains.idl_domains_val[n].pid_index = d->id_index;
		resok->idl_domains.idl_domains_val[n].pid_name =
			strdup(d->id_name);
		resok->idl_domains.idl_domains_val[n].pid_type =
			(uint32_t)d->id_type;
		n++;
	}
	resok->idl_domains.idl_domains_len = n;
	return 0;
}

struct map_list_ctx {
	probe_id_mapping1 *entries;
	uint32_t count;
	uint32_t max;
};

static int map_list_cb(reffs_id key, reffs_id value, void *arg)
{
	struct map_list_ctx *ctx = arg;

	if (ctx->count >= ctx->max)
		return 0; /* silently cap */

	ctx->entries[ctx->count].pim_from = key;
	ctx->entries[ctx->count].pim_to = value;
	ctx->entries[ctx->count].pim_name = NULL;
	ctx->count++;
	return 0;
}

static int probe1_op_identity_map_list(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	IDENTITY_MAP_LIST1res *res = ph->ph_res;
	IDENTITY_MAP_LIST1resok *resok =
		&res->IDENTITY_MAP_LIST1res_u.iml_resok;

	struct map_list_ctx ctx = {
		.entries = calloc(1024, sizeof(probe_id_mapping1)),
		.count = 0,
		.max = 1024,
	};

	if (!ctx.entries) {
		res->iml_status = PROBE1ERR_NOMEM;
		return 0;
	}

	identity_map_iterate(map_list_cb, &ctx);

	resok->iml_mappings.iml_mappings_val = ctx.entries;
	resok->iml_mappings.iml_mappings_len = ctx.count;
	return 0;
}

static int probe1_op_identity_map_remove(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	IDENTITY_MAP_REMOVE1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	int ret = identity_map_remove((reffs_id)args->imr_from);

	if (ret == -ENOENT) {
		*res = PROBE1ERR_NOENT;
	} else if (ret) {
		*res = PROBE1ERR_INVAL;
	} else {
		struct server_state *ss = server_state_find();

		if (ss && ss->ss_state_dir)
			identity_map_persist(ss->ss_state_dir);
		server_state_put(ss);
	}

	return 0;
}

/*
 * NOTIFY_DEVICEID -- deterministic CB_NOTIFY_DEVICEID test trigger.
 * Fans the requested CHANGE/DELETE out to every subscribed client
 * via nfs4_notify_deviceid_subscribers().  Deliberately does not
 * check for held layouts (RFC 8881 sec 20.12) -- driving that
 * non-conformant DELETE is the point of the op.
 */
static int probe1_op_notify_deviceid(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	NOTIFY_DEVICEID1args *args = ph->ph_args;
	NOTIFY_DEVICEID1res *res = ph->ph_res;

	if (args->nd_notify_type != PROBE1_NOTIFY_DEVICEID_CHANGE &&
	    args->nd_notify_type != PROBE1_NOTIFY_DEVICEID_DELETE) {
		res->ndr_status = PROBE1ERR_INVAL;
		return res->ndr_status;
	}

	/* UINT32_MAX: all subscribed devices, batched per client */
	if (args->nd_dstore_id != UINT32_MAX) {
		struct dstore *ds = dstore_find(args->nd_dstore_id);

		if (!ds) {
			res->ndr_status = PROBE1ERR_NOENT;
			return res->ndr_status;
		}
		dstore_put(ds);
	}

	struct server_state *ss = server_state_find();

	if (!ss) {
		res->ndr_status = PROBE1ERR_NOENT;
		return res->ndr_status;
	}

	layouttype4 lt = args->nd_layout_type ? args->nd_layout_type :
						LAYOUT4_FLEX_FILES;
	unsigned int queued;

	if (args->nd_dstore_id == UINT32_MAX)
		queued = nfs4_notify_deviceid_subscribers_all(
			ss, lt, (notify_deviceid_type4)args->nd_notify_type,
			args->nd_immediate);
	else
		queued = nfs4_notify_deviceid_subscribers(
			ss, lt, (notify_deviceid_type4)args->nd_notify_type,
			args->nd_dstore_id, args->nd_immediate);
	server_state_put(ss);

	res->ndr_status = PROBE1_OK;
	res->NOTIFY_DEVICEID1res_u.ndr_resok.ndr_queued = queued;
	return 0;
}

static probe_stat1 layoutrecall_errno_to_probe(int err)
{
	switch (err) {
	case 0:
		return PROBE1_OK;
	case -ENOENT:
		return PROBE1ERR_NOENT;
	case -EBUSY:
		return PROBE1ERR_BUSY;
	case -ENOSPC:
		return PROBE1ERR_NOSPC;
	case -ENOTUNIQ:
		return PROBE1ERR_EXIST; /* several clients match */
	case -EINVAL:
		return PROBE1ERR_INVAL;
	case -EAGAIN:
		return PROBE1ERR_AGAIN; /* driver thread did not start */
	default:
		return PROBE1ERR_SERVERFAULT;
	}
}

/*
 * LAYOUTRECALL -- on-demand CB_LAYOUTRECALL test trigger.  Starts a
 * recall in the layout_recall engine and returns its id; the engine's
 * driver thread does the sends and DELAY resends.
 */
static int probe1_op_layoutrecall(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	LAYOUTRECALL1args *args = ph->ph_args;
	LAYOUTRECALL1res *res = ph->ph_res;
	struct layout_recall_params p = {
		.lrp_clientid = (clientid4)args->lra_clientid,
		.lrp_type = (layoutrecall_type4)args->lra_type,
		.lrp_layout_type = (layouttype4)args->lra_layout_type,
		.lrp_iomode = (layoutiomode4)args->lra_iomode,
		.lrp_changed = args->lra_changed,
		.lrp_sb_id = args->lra_sb_id,
		.lrp_ino = args->lra_ino,
		.lrp_offset = args->lra_offset,
		.lrp_length = args->lra_length,
		.lrp_interval_ms = args->lra_interval_ms,
		.lrp_limit_ms = args->lra_limit_ms,
		.lrp_limit_count = args->lra_limit_count,
	};
	struct layout_recall_info *info;
	uint32_t id = 0;
	int ret;

	if (!p.lrp_clientid && args->lra_client_addr &&
	    args->lra_client_addr[0]) {
		struct in_addr in;

		if (inet_pton(AF_INET, args->lra_client_addr, &in) != 1) {
			res->lrr_status = PROBE1ERR_INVAL;
			return res->lrr_status;
		}
		p.lrp_addr = in.s_addr;
	}

	ret = layout_recall_start(&p, &id);
	res->lrr_status = layoutrecall_errno_to_probe(ret);
	if (ret)
		return res->lrr_status;

	res->LAYOUTRECALL1res_u.lrr_resok.lrr_id = id;
	info = calloc(1, sizeof(*info));
	if (info && !layout_recall_status(id, info))
		res->LAYOUTRECALL1res_u.lrr_resok.lrr_clientid =
			info->lri_params.lrp_clientid;
	free(info);
	return 0;
}

static int probe1_op_layoutrecall_status(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	LAYOUTRECALL_STATUS1args *args = ph->ph_args;
	LAYOUTRECALL_STATUS1res *res = ph->ph_res;
	LAYOUTRECALL_STATUS1resok *ok =
		&res->LAYOUTRECALL_STATUS1res_u.lrsr_resok;
	struct layout_recall_info *info = calloc(1, sizeof(*info));
	int ret;

	if (!info) {
		res->lrsr_status = PROBE1ERR_NOMEM;
		return res->lrsr_status;
	}
	ret = layout_recall_status(args->lrsa_id, info);
	if (ret) {
		free(info);
		res->lrsr_status = layoutrecall_errno_to_probe(ret);
		return res->lrsr_status;
	}

	ok->lrs_id = info->lri_id;
	ok->lrs_state = (probe_layoutrecall_state1)info->lri_state;
	ok->lrs_clientid = info->lri_params.lrp_clientid;
	ok->lrs_type = (probe_layoutrecall_type1)info->lri_params.lrp_type;
	ok->lrs_layout_type = info->lri_params.lrp_layout_type;
	ok->lrs_iomode = info->lri_params.lrp_iomode;
	ok->lrs_changed = info->lri_params.lrp_changed;
	ok->lrs_sb_id = info->lri_params.lrp_sb_id;
	ok->lrs_ino = info->lri_params.lrp_ino;
	ok->lrs_interval_ms = info->lri_params.lrp_interval_ms;
	ok->lrs_limit_ms = info->lri_params.lrp_limit_ms;
	ok->lrs_limit_count = info->lri_params.lrp_limit_count;
	ok->lrs_sends = info->lri_sends;
	ok->lrs_events_lost = info->lri_events_lost;
	if (info->lri_nevents) {
		ok->lrs_events.lrs_events_val =
			calloc(info->lri_nevents,
			       sizeof(*ok->lrs_events.lrs_events_val));
		if (!ok->lrs_events.lrs_events_val) {
			free(info);
			res->lrsr_status = PROBE1ERR_NOMEM;
			return res->lrsr_status;
		}
		ok->lrs_events.lrs_events_len = info->lri_nevents;
	}
	for (uint32_t i = 0; i < info->lri_nevents; i++) {
		const struct layout_recall_event *e = &info->lri_events[i];
		probe_layoutrecall_ev1 *w = &ok->lrs_events.lrs_events_val[i];

		w->plre_time_ns = e->lre_time_ns;
		w->plre_kind = (probe_layoutrecall_event1)e->lre_kind;
		w->plre_send = e->lre_send;
		w->plre_cb_status = e->lre_cb_status;
		w->plre_op_status = e->lre_op_status;
		w->plre_dropped = e->lre_dropped;
	}
	free(info);
	res->lrsr_status = PROBE1_OK;
	return 0;
}

static int probe1_op_layoutrecall_cancel(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	LAYOUTRECALL_CANCEL1args *args = ph->ph_args;
	probe_stat1 *res = ph->ph_res;

	*res = layoutrecall_errno_to_probe(layout_recall_cancel(args->lrca_id));
	return *res;
}

/*
 * ERRINJECT -- arm a one-shot NFSv4 error on one file; the next
 * matching op in dispatch_compound() fails and disarms it.
 */
static int probe1_op_errinject(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	ERRINJECT1args *args = ph->ph_args;
	ERRINJECT1res *res = ph->ph_res;
	struct error_inject_params p = {
		.eip_clientid = (clientid4)args->eia_clientid,
		.eip_sb_id = args->eia_sb_id,
		.eip_ino = args->eia_ino,
		.eip_status = (nfsstat4)args->eia_status,
		.eip_nops = args->eia_ops.eia_ops_len,
		.eip_count = args->eia_count,
		.eip_duration_ms = args->eia_duration_ms,
	};
	uint32_t id = 0;
	int ret;

	if (p.eip_nops > ERROR_INJECT_MAX_OPS) {
		res->eir_status = PROBE1ERR_INVAL;
		return res->eir_status;
	}
	for (uint32_t i = 0; i < p.eip_nops; i++)
		p.eip_ops[i] = args->eia_ops.eia_ops_val[i];
	if (!p.eip_clientid && args->eia_client_addr &&
	    args->eia_client_addr[0]) {
		struct in_addr in;

		if (inet_pton(AF_INET, args->eia_client_addr, &in) != 1) {
			res->eir_status = PROBE1ERR_INVAL;
			return res->eir_status;
		}
		p.eip_addr = in.s_addr;
	}

	ret = error_inject_arm(&p, &id);
	if (ret) {
		res->eir_status = ret == -EINVAL ? PROBE1ERR_INVAL :
						   PROBE1ERR_SERVERFAULT;
		return res->eir_status;
	}
	res->ERRINJECT1res_u.eir_resok.eir_id = id;
	res->eir_status = PROBE1_OK;
	return 0;
}

static int probe1_op_errinject_status(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	ERRINJECT_STATUS1res *res = ph->ph_res;
	ERRINJECT_STATUS1resok *ok = &res->ERRINJECT_STATUS1res_u.eisr_resok;
	struct error_inject_info info;
	const struct error_inject_params *p = &info.eii_params;

	if (error_inject_status(&info)) {
		res->eisr_status = PROBE1ERR_NOENT;
		return res->eisr_status;
	}
	ok->eis_id = info.eii_id;
	ok->eis_state = (probe_errinject_state1)info.eii_state;
	ok->eis_clientid = p->eip_clientid;
	ok->eis_client_addr = p->eip_addr;
	ok->eis_sb_id = p->eip_sb_id;
	ok->eis_ino = p->eip_ino;
	ok->eis_status = p->eip_status;
	if (p->eip_nops) {
		ok->eis_ops.eis_ops_val =
			calloc(p->eip_nops, sizeof(*ok->eis_ops.eis_ops_val));
		if (!ok->eis_ops.eis_ops_val) {
			res->eisr_status = PROBE1ERR_NOMEM;
			return res->eisr_status;
		}
		ok->eis_ops.eis_ops_len = p->eip_nops;
		for (uint32_t i = 0; i < p->eip_nops; i++)
			ok->eis_ops.eis_ops_val[i] = p->eip_ops[i];
	}
	ok->eis_armed_ns = info.eii_armed_ns;
	ok->eis_fired_ns = info.eii_fired_ns;
	ok->eis_fired_op = info.eii_fired_op;
	ok->eis_fired_opidx = info.eii_fired_opidx;
	ok->eis_fired_xid = info.eii_fired_xid;
	ok->eis_fired_clientid = info.eii_fired_clientid;
	ok->eis_skipped = info.eii_skipped;
	ok->eis_count = p->eip_count;
	ok->eis_duration_ms = p->eip_duration_ms;
	ok->eis_fired_count = info.eii_fired_count;
	res->eisr_status = PROBE1_OK;
	return 0;
}

static int probe1_op_errinject_disarm(struct rpc_trans *rt)
{
	struct protocol_handler *ph = (struct protocol_handler *)rt->rt_context;
	probe_stat1 *res = ph->ph_res;

	*res = error_inject_disarm() ? PROBE1ERR_NOENT : PROBE1_OK;
	return *res;
}

struct rpc_operations_handler probe1_operations_handler[] = {
	RPC_OPERATION_INIT(PROBEPROC1, NULL, NULL, NULL, NULL, NULL,
			   probe1_op_null),
	RPC_OPERATION_INIT(PROBEPROC1, STATS_GATHER, xdr_STATS_GATHER1args,
			   STATS_GATHER1args, xdr_STATS_GATHER1res,
			   STATS_GATHER1res, probe1_op_stats_gather),
	RPC_OPERATION_INIT(PROBEPROC1, CONTEXT, NULL, NULL, xdr_CONTEXT1res,
			   CONTEXT1res, probe1_op_context),
	RPC_OPERATION_INIT(PROBEPROC1, RPC_DUMP_SET, xdr_probe_dump1,
			   probe_dump1, xdr_probe_stat1, probe_stat1,
			   probe1_op_rpc_dump_set),
	RPC_OPERATION_INIT(PROBEPROC1, TRACE_SET, xdr_TRACE_SET1args,
			   TRACE_SET1args, xdr_probe_stat1, probe_stat1,
			   probe1_op_trace_set),
	RPC_OPERATION_INIT(PROBEPROC1, TRACES_LIST, xdr_TRACES_LIST1args,
			   TRACES_LIST1args, xdr_TRACES_LIST1res,
			   TRACES_LIST1res, probe1_op_traces_list),
	RPC_OPERATION_INIT(PROBEPROC1, GRACEFUL_CLEANUP, NULL, NULL,
			   xdr_probe_stat1, probe_stat1,
			   probe1_op_graceful_cleanup),
	RPC_OPERATION_INIT(PROBEPROC1, HEARTBEAT, xdr_HEARTBEAT1args,
			   HEARTBEAT1args, xdr_HEARTBEAT1res, HEARTBEAT1res,
			   probe1_op_heartbeat),
	RPC_OPERATION_INIT(PROBEPROC1, IO_CONTEXTS_LIST,
			   xdr_IO_CONTEXTS_LIST1args, IO_CONTEXTS_LIST1args,
			   xdr_IO_CONTEXTS_LIST1res, IO_CONTEXTS_LIST1res,
			   probe1_op_io_contexts_list),
	RPC_OPERATION_INIT(PROBEPROC1, FD_INFOS_LIST, xdr_FD_INFOS_LIST1args,
			   FD_INFOS_LIST1args, xdr_FD_INFOS_LIST1res,
			   FD_INFOS_LIST1res, probe1_op_fd_infos_list),
	RPC_OPERATION_INIT(PROBEPROC1, FS_USAGE, NULL, NULL, xdr_FS_USAGE1res,
			   FS_USAGE1res, probe1_op_fs_usage),
	RPC_OPERATION_INIT(PROBEPROC1, NFS4_OP_STATS, NULL, NULL,
			   xdr_NFS4_OP_STATS1res, NFS4_OP_STATS1res,
			   probe1_op_nfs4_op_stats),
	RPC_OPERATION_INIT(PROBEPROC1, LAYOUT_ERRORS, NULL, NULL,
			   xdr_LAYOUT_ERRORS1res, LAYOUT_ERRORS1res,
			   probe1_op_layout_errors),
	RPC_OPERATION_INIT(PROBEPROC1, SB_LIST, NULL, NULL, xdr_SB_LIST1res,
			   SB_LIST1res, probe1_op_sb_list),
	RPC_OPERATION_INIT(PROBEPROC1, SB_CREATE, xdr_SB_CREATE1args,
			   SB_CREATE1args, xdr_SB_CREATE1res, SB_CREATE1res,
			   probe1_op_sb_create),
	RPC_OPERATION_INIT(PROBEPROC1, SB_MOUNT, xdr_SB_MOUNT1args,
			   SB_MOUNT1args, xdr_probe_stat1, probe_stat1,
			   probe1_op_sb_mount),
	RPC_OPERATION_INIT(PROBEPROC1, SB_UNMOUNT, xdr_SB_UNMOUNT1args,
			   SB_UNMOUNT1args, xdr_probe_stat1, probe_stat1,
			   probe1_op_sb_unmount),
	RPC_OPERATION_INIT(PROBEPROC1, SB_DESTROY, xdr_SB_DESTROY1args,
			   SB_DESTROY1args, xdr_probe_stat1, probe_stat1,
			   probe1_op_sb_destroy),
	RPC_OPERATION_INIT(PROBEPROC1, SB_GET, xdr_SB_GET1args, SB_GET1args,
			   xdr_SB_GET1res, SB_GET1res, probe1_op_sb_get),
	RPC_OPERATION_INIT(PROBEPROC1, SB_SET_FLAVORS, xdr_SB_SET_FLAVORS1args,
			   SB_SET_FLAVORS1args, xdr_probe_stat1, probe_stat1,
			   probe1_op_sb_set_flavors),
	RPC_OPERATION_INIT(PROBEPROC1, SB_LINT_FLAVORS, NULL, NULL,
			   xdr_SB_LINT_FLAVORS1res, SB_LINT_FLAVORS1res,
			   probe1_op_sb_lint_flavors),
	RPC_OPERATION_INIT(PROBEPROC1, IDENTITY_DOMAIN_LIST, NULL, NULL,
			   xdr_IDENTITY_DOMAIN_LIST1res,
			   IDENTITY_DOMAIN_LIST1res,
			   probe1_op_identity_domain_list),
	RPC_OPERATION_INIT(PROBEPROC1, IDENTITY_MAP_LIST, NULL, NULL,
			   xdr_IDENTITY_MAP_LIST1res, IDENTITY_MAP_LIST1res,
			   probe1_op_identity_map_list),
	RPC_OPERATION_INIT(PROBEPROC1, IDENTITY_MAP_REMOVE,
			   xdr_IDENTITY_MAP_REMOVE1args,
			   IDENTITY_MAP_REMOVE1args, xdr_probe_stat1,
			   probe_stat1, probe1_op_identity_map_remove),
	RPC_OPERATION_INIT(PROBEPROC1, SB_SET_LAYOUT_TYPES,
			   xdr_SB_SET_LAYOUT_TYPES1args,
			   SB_SET_LAYOUT_TYPES1args, xdr_probe_stat1,
			   probe_stat1, probe1_op_sb_set_layout_types),
	RPC_OPERATION_INIT(PROBEPROC1, SB_SET_DSTORES, xdr_SB_SET_DSTORES1args,
			   SB_SET_DSTORES1args, xdr_probe_stat1, probe_stat1,
			   probe1_op_sb_set_dstores),
	RPC_OPERATION_INIT(PROBEPROC1, SB_SET_CLIENT_RULES,
			   xdr_SB_SET_CLIENT_RULES1args,
			   SB_SET_CLIENT_RULES1args, xdr_probe_stat1,
			   probe_stat1, probe1_op_sb_set_client_rules),
	RPC_OPERATION_INIT(
		PROBEPROC1, SB_GET_CLIENT_RULES, xdr_SB_GET_CLIENT_RULES1args,
		SB_GET_CLIENT_RULES1args, xdr_SB_GET_CLIENT_RULES1res,
		SB_GET_CLIENT_RULES1res, probe1_op_sb_get_client_rules),
	RPC_OPERATION_INIT(PROBEPROC1, SB_SET_STRIPE_UNIT,
			   xdr_SB_SET_STRIPE_UNIT1args, SB_SET_STRIPE_UNIT1args,
			   xdr_probe_stat1, probe_stat1,
			   probe1_op_sb_set_stripe_unit),
	RPC_OPERATION_INIT(PROBEPROC1, INODE_LAYOUT_LIST,
			   xdr_INODE_LAYOUT_LIST1args, INODE_LAYOUT_LIST1args,
			   xdr_INODE_LAYOUT_LIST1res, INODE_LAYOUT_LIST1res,
			   probe1_op_inode_layout_list),
	RPC_OPERATION_INIT(PROBEPROC1, PS_LISTENER_LIST, NULL, NULL,
			   xdr_PS_LISTENER_LIST1res, PS_LISTENER_LIST1res,
			   probe1_op_ps_listener_list),
	RPC_OPERATION_INIT(PROBEPROC1, DSTORE_LIST, NULL, NULL,
			   xdr_DSTORE_LIST1res, DSTORE_LIST1res,
			   probe1_op_dstore_list),
	RPC_OPERATION_INIT(PROBEPROC1, DSTORE_DRAIN, xdr_DSTORE_DRAIN1args,
			   DSTORE_DRAIN1args, xdr_probe_stat1, probe_stat1,
			   probe1_op_dstore_drain),
	RPC_OPERATION_INIT(PROBEPROC1, DSTORE_UNDRAIN, xdr_DSTORE_UNDRAIN1args,
			   DSTORE_UNDRAIN1args, xdr_probe_stat1, probe_stat1,
			   probe1_op_dstore_undrain),
	RPC_OPERATION_INIT(
		PROBEPROC1, DSTORE_INSTANCE_COUNT,
		xdr_DSTORE_INSTANCE_COUNT1args, DSTORE_INSTANCE_COUNT1args,
		xdr_DSTORE_INSTANCE_COUNT1res, DSTORE_INSTANCE_COUNT1res,
		probe1_op_dstore_instance_count),
	RPC_OPERATION_INIT(PROBEPROC1, PS_WRITE_BUFFER_STATS, NULL, NULL,
			   xdr_PS_WRITE_BUFFER_STATS1res,
			   PS_WRITE_BUFFER_STATS1res,
			   probe1_op_ps_write_buffer_stats),
	RPC_OPERATION_INIT(PROBEPROC1, TRUST_STATEID_STATS, NULL, NULL,
			   xdr_TRUST_STATEID_STATS1res, TRUST_STATEID_STATS1res,
			   probe1_op_trust_stateid_stats),
	RPC_OPERATION_INIT(PROBEPROC1, SB_SET_CHECKSUM_ALGORITHM,
			   xdr_SB_SET_CHECKSUM_ALGORITHM1args,
			   SB_SET_CHECKSUM_ALGORITHM1args, xdr_probe_stat1,
			   probe_stat1, probe1_op_sb_set_checksum_algorithm),
	RPC_OPERATION_INIT(PROBEPROC1, SB_SET_DEFAULT_CODING,
			   xdr_SB_SET_DEFAULT_CODING1args,
			   SB_SET_DEFAULT_CODING1args, xdr_probe_stat1,
			   probe_stat1, probe1_op_sb_set_default_coding),
	RPC_OPERATION_INIT(
		PROBEPROC1, SB_GET_DEFAULT_CODING,
		xdr_SB_GET_DEFAULT_CODING1args, SB_GET_DEFAULT_CODING1args,
		xdr_SB_GET_DEFAULT_CODING1res, SB_GET_DEFAULT_CODING1res,
		probe1_op_sb_get_default_coding),
	RPC_OPERATION_INIT(PROBEPROC1, NOTIFY_DEVICEID,
			   xdr_NOTIFY_DEVICEID1args, NOTIFY_DEVICEID1args,
			   xdr_NOTIFY_DEVICEID1res, NOTIFY_DEVICEID1res,
			   probe1_op_notify_deviceid),
	RPC_OPERATION_INIT(PROBEPROC1, LAYOUTRECALL, xdr_LAYOUTRECALL1args,
			   LAYOUTRECALL1args, xdr_LAYOUTRECALL1res,
			   LAYOUTRECALL1res, probe1_op_layoutrecall),
	RPC_OPERATION_INIT(
		PROBEPROC1, LAYOUTRECALL_STATUS, xdr_LAYOUTRECALL_STATUS1args,
		LAYOUTRECALL_STATUS1args, xdr_LAYOUTRECALL_STATUS1res,
		LAYOUTRECALL_STATUS1res, probe1_op_layoutrecall_status),
	RPC_OPERATION_INIT(PROBEPROC1, LAYOUTRECALL_CANCEL,
			   xdr_LAYOUTRECALL_CANCEL1args,
			   LAYOUTRECALL_CANCEL1args, xdr_probe_stat1,
			   probe_stat1, probe1_op_layoutrecall_cancel),
	RPC_OPERATION_INIT(PROBEPROC1, ERRINJECT, xdr_ERRINJECT1args,
			   ERRINJECT1args, xdr_ERRINJECT1res, ERRINJECT1res,
			   probe1_op_errinject),
	RPC_OPERATION_INIT(PROBEPROC1, ERRINJECT_STATUS, NULL, NULL,
			   xdr_ERRINJECT_STATUS1res, ERRINJECT_STATUS1res,
			   probe1_op_errinject_status),
	RPC_OPERATION_INIT(PROBEPROC1, ERRINJECT_DISARM, NULL, NULL,
			   xdr_probe_stat1, probe_stat1,
			   probe1_op_errinject_disarm),
};

static struct rpc_program_handler *probe1_handler;

volatile sig_atomic_t probev1_registered = 0;

int probe1_protocol_register(void)
{
	if (probev1_registered)
		return 0;

	/* Verify that the generated enum matches the manually defined one */
	static_assert((int)PROBE1_TRACE_CAT_GENERAL ==
			      (int)REFFS_TRACE_CAT_GENERAL,
		      "REFFS_TRACE_CAT_GENERAL out of sync");
	static_assert((int)PROBE1_TRACE_CAT_IO == (int)REFFS_TRACE_CAT_IO,
		      "REFFS_TRACE_CAT_IO out of sync");
	static_assert((int)PROBE1_TRACE_CAT_RPC == (int)REFFS_TRACE_CAT_RPC,
		      "REFFS_TRACE_CAT_RPC out of sync");
	static_assert((int)PROBE1_TRACE_CAT_NFS == (int)REFFS_TRACE_CAT_NFS,
		      "REFFS_TRACE_CAT_NFS out of sync");
	static_assert((int)PROBE1_TRACE_CAT_NLM == (int)REFFS_TRACE_CAT_NLM,
		      "REFFS_TRACE_CAT_NLM out of sync");
	static_assert((int)PROBE1_TRACE_CAT_FS == (int)REFFS_TRACE_CAT_FS,
		      "REFFS_TRACE_CAT_FS out of sync");
	static_assert((int)PROBE1_TRACE_CAT_LOG == (int)REFFS_TRACE_CAT_LOG,
		      "REFFS_TRACE_CAT_LOG out of sync");
	static_assert((int)PROBE1_TRACE_CAT_SECURITY ==
			      (int)REFFS_TRACE_CAT_SECURITY,
		      "REFFS_TRACE_CAT_SECURITY out of sync");
	static_assert((int)PROBE1_TRACE_CAT_ALL == (int)REFFS_TRACE_CAT_ALL,
		      "REFFS_TRACE_CAT_ALL out of sync");

	static_assert((enum op_type)PROBE1_OP_TYPE_ALL == OP_TYPE_ALL,
		      "Enum values are out of sync between header and XDR");

	/* SB management enum sync checks. */
	static_assert((int)PROBE1_STORAGE_RAM == (int)REFFS_STORAGE_RAM,
		      "REFFS_STORAGE_RAM out of sync");
	static_assert((int)PROBE1_STORAGE_POSIX == (int)REFFS_STORAGE_POSIX,
		      "REFFS_STORAGE_POSIX out of sync");
	static_assert((int)PROBE1_SB_CREATED == (int)SB_CREATED,
		      "SB_CREATED out of sync");
	static_assert((int)PROBE1_SB_DESTROYED == (int)SB_DESTROYED,
		      "SB_DESTROYED out of sync");
	static_assert((int)PROBE1_AUTH_SYS == (int)REFFS_AUTH_SYS,
		      "REFFS_AUTH_SYS out of sync");
	static_assert((int)PROBE1_AUTH_KRB5 == (int)REFFS_AUTH_KRB5,
		      "REFFS_AUTH_KRB5 out of sync");

	static_assert(PROBE1_IO_CONTEXT_ENTRY_STATE_ACTIVE ==
			      (uint64_t)IO_CONTEXT_ENTRY_STATE_ACTIVE,
		      "IO_CONTEXT flags out of sync");
	static_assert(PROBE1_IO_CONTEXT_ENTRY_STATE_MARKED_DESTROYED ==
			      (uint64_t)IO_CONTEXT_ENTRY_STATE_MARKED_DESTROYED,
		      "IO_CONTEXT flags out of sync");
	static_assert(PROBE1_IO_CONTEXT_ENTRY_STATE_PENDING_FREE ==
			      (uint64_t)IO_CONTEXT_ENTRY_STATE_PENDING_FREE,
		      "IO_CONTEXT flags out of sync");
	static_assert(PROBE1_IO_CONTEXT_DIRECT_TLS_DATA ==
			      (uint64_t)IO_CONTEXT_DIRECT_TLS_DATA,
		      "IO_CONTEXT flags out of sync");
	static_assert(PROBE1_IO_CONTEXT_TLS_BIO_PROCESSED ==
			      (uint64_t)IO_CONTEXT_TLS_BIO_PROCESSED,
		      "IO_CONTEXT flags out of sync");

	static_assert((int)PROBE1_NOTIFY_DEVICEID_CHANGE ==
			      (int)NOTIFY_DEVICEID4_CHANGE,
		      "notify_deviceid type out of sync");
	static_assert((int)PROBE1_NOTIFY_DEVICEID_DELETE ==
			      (int)NOTIFY_DEVICEID4_DELETE,
		      "notify_deviceid type out of sync");
	static_assert(
		(int)PROBE1_LAYOUTRECALL_FILE == (int)LAYOUTRECALL4_FILE &&
			(int)PROBE1_LAYOUTRECALL_FSID ==
				(int)LAYOUTRECALL4_FSID &&
			(int)PROBE1_LAYOUTRECALL_ALL == (int)LAYOUTRECALL4_ALL,
		"layoutrecall type out of sync");
	static_assert((int)PROBE1_LAYOUTRECALL_SENDING ==
				      (int)LAYOUT_RECALL_SENDING &&
			      (int)PROBE1_LAYOUTRECALL_CANCELLED ==
				      (int)LAYOUT_RECALL_CANCELLED,
		      "layoutrecall state out of sync");
	static_assert((int)PROBE1_LRE_SEND == (int)LAYOUT_RECALL_EV_SEND &&
			      (int)PROBE1_LRE_CANCELLED ==
				      (int)LAYOUT_RECALL_EV_CANCELLED,
		      "layoutrecall event out of sync");
	static_assert((int)PROBE1_ERRINJECT_ARMED == (int)ERROR_INJECT_ARMED &&
			      (int)PROBE1_ERRINJECT_FIRED ==
				      (int)ERROR_INJECT_FIRED &&
			      (int)PROBE1_ERRINJECT_DISARMED ==
				      (int)ERROR_INJECT_DISARMED,
		      "errinject state out of sync");
	static_assert(PROBE1_ERRINJECT_MAX_OPS == ERROR_INJECT_MAX_OPS,
		      "errinject op count out of sync");

	probev1_registered = 1;

	probe1_handler = rpc_program_handler_alloc(
		PROBE_PROGRAM, PROBE_V1, probe1_operations_handler,
		sizeof(probe1_operations_handler) /
			sizeof(*probe1_operations_handler));
	if (!probe1_handler) {
		probev1_registered = 0;
		return ENOMEM;
	}

	return 0;
}

int probe1_protocol_deregister(void)
{
	if (!probev1_registered)
		return 0;

	rpc_program_handler_put(probe1_handler);
	probe1_handler = NULL;
	probev1_registered = 0;

	return 0;
}
