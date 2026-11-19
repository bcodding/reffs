/* SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com> */
/* SPDX-License-Identifier: AGPL-3.0-or-later */

/*
 * InBand I/O: READ and WRITE sent to the metadata server for a file
 * whose data is on data servers (RFC 8435 S5.1.1).  The I/O goes to
 * the data files the inode's layout segment names, laid out the way
 * LAYOUTGET describes them to a client.
 */

#ifndef _REFFS_MDS_INBAND_H
#define _REFFS_MDS_INBAND_H

#include <stdbool.h>
#include <stdint.h>

struct inode;

/* Called from dstore_init() / dstore_fini(). */
void mds_inband_init(void);
void mds_inband_fini(void);

/*
 * How LAYOUTGET lays a flex files v1 segment's data files out:
 * *nmirrors copies, each striped over *width data servers, file index
 * mirror * width + stripe.  *stripe_unit is 0 when *width is 1 (RFC
 * 8435 S5.1).  Files past *nmirrors * *width are not in the layout.
 */
void layout_v1_grid(uint32_t nfiles, uint32_t stripe_width,
		    uint32_t seg_stripe_unit, uint32_t *nmirrors,
		    uint32_t *width, uint32_t *stripe_unit);

/*
 * A file under migration is laid out for clients from a view of its
 * segment, not the segment itself.  Whoever owns migrations supplies
 * a predicate; InBand I/O on an inode it reports is refused.  NULL
 * clears it.
 */
typedef bool (*mds_inband_migrating_fn)(uint64_t sb_id, uint64_t ino);
void mds_inband_set_migrating_fn(mds_inband_migrating_fn fn);

/*
 * Layout state belongs to the NFSv4 server; it supplies the answer to
 * "does a client hold a write layout on this inode" for callers that
 * cannot ask it directly.  False when no predicate is set.
 */
typedef bool (*mds_inband_write_layout_fn)(struct inode *inode);
void mds_inband_set_write_layout_fn(mds_inband_write_layout_fn fn);
bool mds_inband_has_write_layout(struct inode *inode);

/*
 * A coded write reads a stripe and writes it back, so it needs the
 * file to itself: while a client holds a write layout it is answered
 * -EJUKEBOX and the layouts are recalled (RFC 8435 S8.3).  The NFSv4
 * server supplies what does that.  It is called at most once in a few
 * seconds per inode, with how long the write has been waiting, and
 * answers:
 *   > 0   that many write layouts are still out; their holders have
 *         been asked for them where they could be asked
 *   0     none is out any more
 *   < 0   the holders had to be shut out of the data files and could
 *         not be
 * With none set, and on the last, such a write is -EIO; otherwise it
 * is to be sent again.
 *
 * mds_inband_recall_pending(): such a write is waiting for the inode's
 * write layouts and was last here a short while ago.  LAYOUTGET does
 * not hand out another write layout meanwhile.
 */
typedef int (*mds_inband_recall_fn)(struct inode *inode, uint64_t waited_ns);
void mds_inband_set_recall_fn(mds_inband_recall_fn fn);
bool mds_inband_recall_pending(struct inode *inode);

/*
 * A client was given a write layout on a coded file.  What it writes
 * the metadata server learns late or not at all, so from here on
 * i_size is not taken for the file's length (which stripes hold data,
 * where the shards end) until the metadata server has set the length
 * itself.
 */
void mds_inband_size_unknown(struct inode *inode);

/*
 * Whether the inode has a layout segment.  LAYOUTGET adds the first
 * segment under i_attr_mutex with i_db_rwlock held for read, so the
 * answer holds for a caller with i_attr_mutex, or with i_db_rwlock
 * for write.
 */
bool mds_inband_has_segment(struct inode *inode);

/*
 * Both return:
 *   0          done
 *   -ENOENT    the inode has no layout segment; its data is local
 *   -ENOSPC, -EDQUOT, -EFBIG   write only, as the data server reported
 *   -EJUKEBOX  out of memory here; the caller may ask the client to
 *              retry
 *   -EIO       anything else, including a data server that cannot be
 *              reached and a layout this path cannot serve yet
 *
 * On any return other than -ENOENT the caller must not touch the
 * inode's local data block: it is not the file's data.
 *
 * The caller must hold neither the inode's i_attr_mutex nor its
 * i_db_rwlock; both are taken here, and i_db_rwlock is held for write
 * across the data server I/O of a write to more than one data file.
 *
 * stripe_width is the server's ffv1 stripe width (ss_stripe_width),
 * the value LAYOUTGET uses.
 */

/*
 * size_is_exact: i_size is the file's length.  False while a client
 * holds a write layout, since it may have extended the data files
 * without telling the metadata server.
 */
int mds_inband_read(struct inode *inode, uint32_t stripe_width, uint64_t off,
		    void *buf, uint32_t len, bool size_is_exact,
		    uint32_t *nread, bool *eof);

/*
 * Every data file took all len bytes, FILE_SYNC where the dstore's
 * protocol can ask for it, or it fails.  On success i_size and i_used
 * have grown to cover the write; the caller updates the times.
 * -EJUKEBOX also while the file's size is being changed, or while the
 * write layouts of a coded file are being recalled.
 */
int mds_inband_write(struct inode *inode, uint32_t stripe_width, uint64_t off,
		     const void *buf, uint32_t len);

/*
 * Set the length of every data file of the inode's layout segment, for
 * a size change that arrives at the metadata server.  Each data file
 * is cut at the file's size, as SETATTR(size) does, except the shards
 * of flex files v1 with parity: those are cut after the last stripe
 * the size reaches, and when the size shrinks to inside a stripe the
 * rest of that stripe is zeroed first (-EJUKEBOX while a client holds
 * a write layout, as for a coded WRITE).  Every data file
 * is asked; the first failure is returned.
 *
 * Returns 0, -ENOENT (no layout segment), -ENOTSUP (a fixed layout's
 * barrier is up; SETATTR(size) refuses then too), -EJUKEBOX (out of
 * memory here), -ENOSPC / -EDQUOT / -EFBIG as a data server reported
 * when growing, else -EIO, which is also the answer for more than one
 * segment and for an inode under migration.  On a data server's error
 * the data files may differ in length; on any failure the caller must
 * not change the inode's size.
 *
 * The caller holds neither i_attr_mutex nor i_db_rwlock.  The data
 * files are not put back, so anything else that could refuse the
 * request is to be checked first.
 */
int mds_inband_truncate(struct inode *inode, uint64_t size);

/*
 * A size change of a layout-backed inode is two steps, the data files
 * and then i_size, and so is an InBand write.  Between a begin that
 * returned 0 and its end no InBand write is in flight on the inode,
 * so the two cannot interleave and leave i_size at odds with the data
 * files.
 *
 * begin waits for the InBand writes in flight.  It returns -EJUKEBOX,
 * without waiting, if another size change is in progress, and so does
 * mds_inband_write() during one: the client is to try again.  end may
 * run on another thread.  The caller holds neither i_attr_mutex nor
 * i_db_rwlock at begin.
 */
int mds_inband_resize_begin(struct inode *inode);
void mds_inband_resize_end(struct inode *inode);

#endif /* _REFFS_MDS_INBAND_H */
