/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef _REFFS_NFS4_STATEID_H
#define _REFFS_NFS4_STATEID_H

#include <stdint.h>

#include "nfsv42_xdr.h"
#include "reffs/stateid.h" /* struct stateid, stateid_get/put/find */
#include "reffs/client.h"
#include "reffs/lock.h" /* struct reffs_lock_owner */

/* ------------------------------------------------------------------ */
/* NFS4 stateid type tag -- stored in s_tag                            */

enum stateid_type {
	Open_Stateid = 0,
	Delegation_Stateid = 1,
	Lock_Stateid = 2,
	Layout_Stateid = 3,
	Max_Stateid = 4
};

/* ------------------------------------------------------------------ */
/* Concrete stateid subtypes                                           */
/*
 * The embedded struct stateid carries s_free_rcu and s_release,
 * set at alloc time -- no extern vtable needed.
 */

/* Bits stored in open_stateid.os_state for I/O access-mode checks. */
#define OPEN_STATEID_ACCESS_READ (1ULL << 0)
#define OPEN_STATEID_ACCESS_WRITE (1ULL << 1)
#define OPEN_STATEID_DENY_READ (1ULL << 2)
#define OPEN_STATEID_DENY_WRITE (1ULL << 3)

/* Bits stored in delegation_stateid.ds_state for I/O access-mode checks. */
#define DELEG_STATEID_ACCESS_WRITE (1ULL << 1)

struct nfs4_lock_owner {
	struct reffs_lock_owner lo_base;
	clientid4 lo_clientid;
	netobj lo_owner;
};

struct open_stateid {
	uint64_t os_state;
	struct reffs_lock_owner os_owner; /* share reservation owner */
	struct stateid os_stid;
};

struct delegation_stateid {
	uint64_t ds_state;
	/*
	 * RFC 9754: OPEN_DELEGATE_READ/WRITE_ATTRS_DELEG was granted;
	 * timestamp management is delegated to the client.
	 */
	bool ds_timestamps;
	/*
	 * RFC 9754 OPEN XOR delegation: the client received only the
	 * delegation stateid (OPEN4_RESULT_NO_OPEN_STATEID).  We
	 * allocated an open_stateid internally for share tracking; it
	 * is cleaned up in DELEGRETURN instead of CLOSE.
	 * Pointer only -- no extra ref held; the state ref is the one
	 * dropped during XOR cleanup.
	 */
	struct open_stateid *ds_open;
	struct stateid ds_stid;
};

struct lock_stateid {
	uint64_t ls_state;
	struct nfs4_lock_owner *ls_owner;
	struct open_stateid *ls_open;
	struct stateid ls_stid;
};

/*
 * layout_stateid.ls_state holds a READ and an RW bit per layout type:
 * one stateid covers the client's layouts on a file, and a return of
 * one type must leave another type's layout in place (RFC 8881
 * sec 18.44.3).  The two masks below cover every type.
 */
#define LAYOUT_STATEID_TYPE_FILES 0 /* LAYOUT4_NFSV4_1_FILES */
#define LAYOUT_STATEID_TYPE_FLEX_FILES 1 /* LAYOUT4_FLEX_FILES */
#define LAYOUT_STATEID_TYPE_FLEX_FILES_V2 2 /* LAYOUT4_FLEX_FILES_V2 */
#define LAYOUT_STATEID_TYPE_MASK(t) (3ULL << (2 * (t)))

#define LAYOUT_STATEID_IOMODE_READ 0x15ULL /* READ, any layout type */
#define LAYOUT_STATEID_IOMODE_RW 0x2AULL /* RW, any layout type */

/* ls_state bits for (type, iomode); ANY is both modes, 0 if type unknown. */
static inline uint64_t layout_stateid_bits(layouttype4 type,
					   layoutiomode4 iomode)
{
	uint64_t modes =
		iomode == LAYOUTIOMODE4_READ ? LAYOUT_STATEID_IOMODE_READ :
		iomode == LAYOUTIOMODE4_RW   ? LAYOUT_STATEID_IOMODE_RW :
					       LAYOUT_STATEID_IOMODE_READ |
						     LAYOUT_STATEID_IOMODE_RW;

	switch (type) {
	case LAYOUT4_NFSV4_1_FILES:
		return modes &
		       LAYOUT_STATEID_TYPE_MASK(LAYOUT_STATEID_TYPE_FILES);
	case LAYOUT4_FLEX_FILES:
		return modes &
		       LAYOUT_STATEID_TYPE_MASK(LAYOUT_STATEID_TYPE_FLEX_FILES);
	case LAYOUT4_FLEX_FILES_V2:
		return modes & LAYOUT_STATEID_TYPE_MASK(
				       LAYOUT_STATEID_TYPE_FLEX_FILES_V2);
	default:
		return 0;
	}
}

struct layout_stateid {
	uint64_t ls_state;
	struct stateid ls_stid;
};

/* ------------------------------------------------------------------ */
/* Special stateids                                                   */
static inline bool stateid4_other_is_zero(const stateid4 *st)
{
	static const char zeros[NFS4_OTHER_SIZE] = { 0 };
	return memcmp(st->other, zeros, NFS4_OTHER_SIZE) == 0;
}

static inline bool stateid4_other_is_ones(const stateid4 *st)
{
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wgnu-designator"
	static const char ones[NFS4_OTHER_SIZE] = { [0 ... NFS4_OTHER_SIZE -
						     1] = 0xff };
#pragma clang diagnostic pop
	return memcmp(st->other, ones, NFS4_OTHER_SIZE) == 0;
}

/* nfs4_stateid_const.h */

extern const stateid4 stateid4_anonymous;
extern const stateid4 stateid4_read_bypass;
extern const stateid4 stateid4_current;
extern const stateid4 stateid4_invalid;

static inline bool stateid4_is_anonymous(const stateid4 *st)
{
	return st->seqid == 0 && stateid4_other_is_zero(st);
}

static inline bool stateid4_is_read_bypass(const stateid4 *st)
{
	return st->seqid == UINT32_MAX && stateid4_other_is_ones(st);
}

static inline bool stateid4_is_current(const stateid4 *st)
{
	return st->seqid == 1 && stateid4_other_is_zero(st);
}

static inline bool stateid4_is_invalid(const stateid4 *st)
{
	return st->seqid == UINT32_MAX && stateid4_other_is_zero(st);
}

static inline bool stateid4_is_special(const stateid4 *st)
{
	return stateid4_other_is_zero(st) || stateid4_other_is_ones(st);
}

static inline bool stateid4_equal(const stateid4 *a, const stateid4 *b)
{
	return a->seqid == b->seqid &&
	       memcmp(a->other, b->other, NFS4_OTHER_SIZE) == 0;
}

/* ------------------------------------------------------------------ */
/* Wire pack / unpack                                                 */
/*
 * other layout (host byte order; client treats as opaque):
 *   other[0..3]  = s_id
 *   other[4..7]  = s_tag  (stateid_type)
 *   other[8..11] = s_thumb
 */

void pack_stateid4(stateid4 *st, struct stateid *stid);
void unpack_stateid4(const stateid4 *st, uint32_t *seqid, uint32_t *id,
		     uint32_t *type, uint32_t *thumb);

/* ------------------------------------------------------------------ */
/* Per-type allocators                                                 */

struct open_stateid *open_stateid_alloc(struct inode *inode,
					struct client *client);
struct delegation_stateid *delegation_stateid_alloc(struct inode *inode,
						    struct client *client);

/*
 * stateid_inode_find_open - find an open stateid on inode owned by client.
 *
 * Returns a ref-bumped struct open_stateid or NULL.  Caller must
 * stateid_put() the embedded os_stid when done.
 */
struct open_stateid *stateid_inode_find_open(struct inode *inode,
					     struct client *client);

/*
 * stateid_inode_find_delegation - find a delegation stateid on inode held
 * by any client other than exclude_client.
 *
 * Returns a ref-bumped struct stateid or NULL.  Caller must stateid_put().
 */
struct stateid *stateid_inode_find_delegation(struct inode *inode,
					      struct client *exclude_client);

/*
 * stateid_inode_collect_layouts_excluding - collect ALL Layout_Stateids
 * on `inode` belonging to clients OTHER than `exclude_client`.
 *
 * On success returns 0; *out is a heap-allocated array of ref-bumped
 * struct stateid pointers and *count is the number of entries.  Caller
 * frees the array with free() AND drops each entry's ref via
 * stateid_put().  When *count == 0, *out is NULL (no allocation).
 *
 * Returns -ENOMEM if allocation fails (no refs taken).
 *
 * This is the conflict-detection step for trust-stateid: at
 * LAYOUTGET grant time, the MDS scans for sibling layout stateids on
 * the same inode held by OTHER clients (the prior-client set that
 * needs CB_LAYOUTRECALL + REVOKE_STATEID before the new layout is
 * granted).
 */
int stateid_inode_collect_layouts_excluding(struct inode *inode,
					    struct client *exclude_client,
					    struct stateid ***out,
					    uint32_t *count);
struct lock_stateid *lock_stateid_alloc(struct inode *inode,
					struct client *client);
struct layout_stateid *layout_stateid_alloc(struct inode *inode,
					    struct client *client);

/* ------------------------------------------------------------------ */
/* Subtype accessors                                                   */

static inline struct stateid *open_stateid_to_stid(struct open_stateid *os)
{
	return &os->os_stid;
}

static inline struct stateid *
delegation_stateid_to_stid(struct delegation_stateid *ds)
{
	return &ds->ds_stid;
}

static inline struct stateid *lock_stateid_to_stid(struct lock_stateid *ls)
{
	return &ls->ls_stid;
}

static inline struct stateid *layout_stateid_to_stid(struct layout_stateid *ls)
{
	return &ls->ls_stid;
}

static inline struct open_stateid *stid_to_open(struct stateid *stid)
{
	return caa_container_of(stid, struct open_stateid, os_stid);
}

static inline struct delegation_stateid *
stid_to_delegation(struct stateid *stid)
{
	return caa_container_of(stid, struct delegation_stateid, ds_stid);
}

static inline struct lock_stateid *stid_to_lock(struct stateid *stid)
{
	return caa_container_of(stid, struct lock_stateid, ls_stid);
}

static inline struct layout_stateid *stid_to_layout(struct stateid *stid)
{
	return caa_container_of(stid, struct layout_stateid, ls_stid);
}

#endif /* _REFFS_NFS4_STATEID_H */
