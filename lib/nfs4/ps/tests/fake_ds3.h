/*
 * SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/*
 * In-process NFSv3 data server for unit tests.  Serves NULL, READ,
 * WRITE and COMMIT for one file held in memory, on a loopback port
 * picked by the kernel, from a thread of the test process.  The file
 * handle is ignored.
 */

#ifndef _REFFS_FAKE_DS3_H
#define _REFFS_FAKE_DS3_H

#include <stdbool.h>
#include <stdint.h>

#define FAKE_DS3_SIZE (256 * 1024)

struct fake_ds3 {
	/* Reply knobs; set between calls, read by the server thread. */
	uint32_t fd_status; /* nfsstat3 for every READ/WRITE; 0 = OK */
	uint32_t fd_commit_status; /* nfsstat3 for every COMMIT */
	uint32_t fd_write_max; /* accept at most this many bytes; 0 = all */
	uint32_t fd_read_max; /* return at most this many bytes; 0 = all */
	uint32_t fd_committed; /* stable_how in WRITE replies */
	uint8_t fd_write_verf[8];
	uint8_t fd_commit_verf[8];
	uint32_t fd_delay_ms; /* sleep before replying */

	/* What the server saw. */
	uint32_t fd_writes;
	uint32_t fd_reads;
	uint32_t fd_commits;
	uint32_t fd_conns; /* connections that carried a call */
	uint32_t fd_last_uid;
	uint32_t fd_last_gid;
	uint32_t fd_last_stable;
	uint64_t fd_last_commit_offset;
	uint32_t fd_last_commit_count;

	uint8_t fd_data[FAKE_DS3_SIZE];
	uint64_t fd_size;

	uint16_t fd_port;
};

/* Start the server.  Returns NULL on failure. */
struct fake_ds3 *fake_ds3_start(void);

/* Stop the server thread and free the instance. */
void fake_ds3_stop(struct fake_ds3 *fd);

/*
 * Shut the connection the last call came in on, as a restart would.
 * It goes by descriptor number: call it while that connection is
 * still open (idle in a pool), before anything else can reuse the
 * number.
 */
void fake_ds3_drop_conn(struct fake_ds3 *fd);

#endif /* _REFFS_FAKE_DS3_H */
