#!/bin/bash
# SPDX-FileCopyrightText: 2026 Tom Haynes <loghyr@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# test_inband_local.sh -- end-to-end check of InBand I/O: READ and
# WRITE sent to the metadata server for a file whose data is on data
# servers (RFC 8435 S5.1.1).
#
# Each case starts its own servers on loopback ports, gives a file a
# layout (a one-byte `ec_demo put` through the layout), writes it
# through the metadata server with `ec_demo mds-write`, and checks the
# data servers' backing files and what `ec_demo mds-read` returns.
#
#   single     one NFSv3 data server, one data file
#   mirrors    one NFSv3 data server, three mirrors
#   grid       two mirrors, each striped over three data files
#   combined   metadata and data server in one process, local dstore
#   coded      Reed-Solomon 4+2 shards on one data server, checked
#              against ec_demo's own coded I/O through the layout
#   coded-lost the same, with two shard files lost while the data
#              server was down: the read rebuilds them
#   ds-down    data server stopped: the write fails, nothing is kept
#              on the metadata server
#
# Wired as the `inband` target in Makefile.ci.
#
# Usage: test_inband_local.sh [REFFSD_BIN] [CASE...]
#   REFFSD_BIN  Path to reffsd (default: /build/src/reffsd).
#   EC_DEMO     ec_demo path (default: <build>/tools/ec_demo).
#   SIZE        Input bytes (default: 262144).
#   MDS_PORT, DS_PORT, MDS_PROBE_PORT, DS_PROBE_PORT
#               Loopback ports (defaults: 22049, 23049, 22490, 23491).
#   KEEP=1      Keep the run directory.

set -euo pipefail

REFFSD=${1:-/build/src/reffsd}
shift || true
CASES=${*:-single mirrors grid combined coded coded-lost ds-down}

BUILD_DIR=$(dirname "$(dirname "$REFFSD")")
EC_DEMO=${EC_DEMO:-$BUILD_DIR/tools/ec_demo}
SIZE=${SIZE:-262144}
MDS_PORT=${MDS_PORT:-22049}
DS_PORT=${DS_PORT:-23049}
MDS_PROBE_PORT=${MDS_PROBE_PORT:-22490}
DS_PROBE_PORT=${DS_PROBE_PORT:-23491}
UNIT=4096

die() {
	echo "FATAL: $*" >&2
	exit 1
}

[ -x "$REFFSD" ] || die "reffsd not executable: $REFFSD"
[ -x "$EC_DEMO" ] || die "ec_demo not executable: $EC_DEMO"

# Make libtool's in-tree .libs/ visible to the inner ELF; see
# krb5_ffv1_stress.sh for the full rationale.
_build_root=$(cd "$(dirname "$EC_DEMO")/.." 2>/dev/null && pwd)
if [ -n "$_build_root" ] && [ -d "$_build_root/lib" ]; then
	_extra=$(find "$_build_root" -type d -name '.libs' 2>/dev/null | paste -sd:)
	[ -n "$_extra" ] && export LD_LIBRARY_PATH="$_extra${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0}

run_dir=$(mktemp -d /tmp/test_inband.XXXXXX)
keep_dir=${KEEP:-0}
mds_pid=0
ds_pid=0
dir=""

stop_servers() {
	# Only the servers this script started.
	[ "$mds_pid" -gt 0 ] && kill "$mds_pid" 2>/dev/null
	[ "$ds_pid" -gt 0 ] && kill "$ds_pid" 2>/dev/null
	wait 2>/dev/null || true
	mds_pid=0
	ds_pid=0
}

cleanup() {
	stop_servers
	if [ "$keep_dir" -eq 0 ]; then
		rm -rf "$run_dir"
	else
		echo "test_inband: run dir kept: $run_dir" >&2
	fi
	return 0
}
trap cleanup EXIT

fail() {
	keep_dir=1
	echo "FAIL: $*" >&2
	for f in "$dir"/*.log; do
		[ -f "$f" ] || continue
		echo "----- $f -----" >&2
		tail -20 "$f" >&2
	done
	exit 1
}

wait_port() {
	for _ in $(seq 1 300); do
		(echo >"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
		sleep 0.1
	done
	return 1
}

clients_block() {
	cat <<-EOF

		    [[export.clients]]
		    match       = "*"
		    access      = "rw"
		    root_squash = false
		    flavors     = ["sys"]
	EOF
}

start_ds() {
	mkdir -p "$dir/ds/data" "$dir/ds/state"
	{
		cat <<-EOF
			[server]
			port                  = $DS_PORT
			probe_port            = $DS_PROBE_PORT
			bind                  = "*"
			role                  = "ds"
			register_with_rpcbind = false
			minor_versions        = [1, 2]
			grace_period          = 1
			workers               = 4
			log_level             = "info"

			[backend]
			type       = "posix"
			path       = "$dir/ds/data"
			state_file = "$dir/ds/state"

			[[export]]
			path = "/"
		EOF
		clients_block
	} >"$dir/ds.toml"
	"$REFFSD" --config="$dir/ds.toml" --file="$dir/ds.trc" \
		>"$dir/ds.log" 2>&1 &
	ds_pid=$!
	wait_port "$DS_PORT" || fail "data server did not listen on $DS_PORT"
}

# start_mds ROLE LAYOUT_WIDTH STRIPE_WIDTH [DEFAULT_CODING]
start_mds() {
	local role=$1 width=$2 stripes=$3 coding=${4:-}

	mkdir -p "$dir/mds/data" "$dir/mds/state" "$dir/mds/ds"
	{
		cat <<-EOF
			[server]
			port                  = $MDS_PORT
			probe_port            = $MDS_PROBE_PORT
			bind                  = "*"
			role                  = "$role"
			register_with_rpcbind = false
			minor_versions        = [1, 2]
			grace_period          = 1
			workers               = 4
			layout_width          = $width
			stripe_width          = $stripes
			log_level             = "info"

			[backend]
			type       = "posix"
			path       = "$dir/mds/data"
			state_file = "$dir/mds/state"
		EOF
		[ "$role" = "combined" ] && echo "ds_path    = \"$dir/mds/ds\""
		cat <<-EOF

			[[export]]
			path         = "/"
			layout_types = ["ffv1"]
			dstores      = [1]
		EOF
		[ -z "$coding" ] || echo "default_coding = \"$coding\""
		clients_block
		cat <<-EOF

			[[data_server]]
			id      = 1
			address = "127.0.0.1"
			path    = "/"
		EOF
		# A port puts the dstore on NFSv3; without one it is local.
		[ "$role" = "combined" ] || echo "port    = $DS_PORT"
	} >"$dir/mds.toml"
	"$REFFSD" --config="$dir/mds.toml" --file="$dir/mds.trc" \
		>"$dir/mds.log" 2>&1 &
	mds_pid=$!
	wait_port "$MDS_PORT" || fail "metadata server did not listen on $MDS_PORT"
}

demo() {
	"$EC_DEMO" "$@" --mds "127.0.0.1:$MDS_PORT" --id test_inband \
		>>"$dir/ec_demo.log" 2>&1
}

# A file gets its layout from the first LAYOUTGET; until the dstore's
# runway is built that answers NFS4ERR_LAYOUTUNAVAILABLE.
give_layout() {
	printf 's' >"$dir/seed.bin"
	for _ in $(seq 1 120); do
		demo put --file "$1" --input "$dir/seed.bin" --layout v1 &&
			return 0
		sleep 0.5
	done
	fail "no layout for $1"
}

# Data files a server holds that are as long as the input.
data_files() {
	find "$1" -name '*.dat' -size "${SIZE}c" | sort
}

mds_local_data() {
	find "$dir/mds/data" -name '*.dat' -size +0c | wc -l
}

# check_copies STORE_DIR COUNT: that many data files equal the input.
check_copies() {
	local n=0 f

	for f in $(data_files "$1"); do
		cmp -s "$dir/input.bin" "$f" && n=$((n + 1))
	done
	[ "$n" -eq "$2" ] || fail "$2 copies expected under $1, found $n"
}

roundtrip() {
	demo mds-write --file "$1" --input "$dir/input.bin" ||
		fail "mds-write $1"
	rm -f "$dir/out.bin"
	demo mds-read --file "$1" --output "$dir/out.bin" ||
		fail "mds-read $1"
	cmp -s "$dir/input.bin" "$dir/out.bin" ||
		fail "mds-read of $1 differs from what was written"
	[ "$(mds_local_data)" -eq 0 ] ||
		fail "the metadata server kept data of its own for $1"
}

begin() {
	dir="$run_dir/$1"
	mkdir -p "$dir"
	head -c "$SIZE" /dev/urandom >"$dir/input.bin"
	echo "=== inband: $1 ==="
}

case_single() {
	begin single
	start_ds
	start_mds mds 1 1
	give_layout /f
	roundtrip /f
	check_copies "$dir/ds/data" 1

	# Written through the metadata server, read through the layout.
	demo get --file /f --output "$dir/get.bin" --layout v1 ||
		fail "get through the layout"
	cmp -s "$dir/input.bin" "$dir/get.bin" ||
		fail "layout read differs from the InBand write"

	# And the other way round.
	demo put --file /g --input "$dir/input.bin" --layout v1 ||
		fail "put through the layout"
	demo mds-read --file /g --output "$dir/g.bin" || fail "mds-read /g"
	cmp -s "$dir/input.bin" "$dir/g.bin" ||
		fail "InBand read differs from the layout write"
}

case_mirrors() {
	begin mirrors
	start_ds
	start_mds mds 3 1
	give_layout /f
	roundtrip /f
	check_copies "$dir/ds/data" 3
}

# Sparse stripes (RFC 8435 S6): a stripe unit sits at the file's own
# offset in one data file of each mirror.
case_grid() {
	begin grid
	start_ds
	start_mds mds 6 3
	give_layout /f
	roundtrip /f
	# A striped data file ends at the last unit it holds, so pick
	# them by "holds data", not by length.  The runway's own counter
	# file is smaller than a unit.
	python3 - "$dir/input.bin" "$UNIT" 2 \
		$(find "$dir/ds/data" -name '*.dat' -size "+${UNIT}c" | sort) <<-'EOF' ||
		import sys
		src = open(sys.argv[1], 'rb').read()
		unit, mirrors = int(sys.argv[2]), int(sys.argv[3])
		files = [open(p, 'rb').read() for p in sys.argv[4:]]
		if len(files) != 6:
		    sys.exit('6 data files expected, found %d' % len(files))
		for off in range(0, len(src), unit):
		    want = src[off:off + unit]
		    have = sum(f[off:off + unit] == want for f in files)
		    if have != mirrors:
		        sys.exit('unit at %d is in %d data files' % (off, have))
	EOF
		fail "stripe units are not where a sparse layout puts them"
}

case_combined() {
	begin combined
	start_mds combined 1 1
	give_layout /f
	roundtrip /f
	check_copies "$dir/mds/ds" 1
}

# The export declares an erasure coding, so a file's data files are
# shards.  ec_demo's coded write and read go through the layout with
# the upstream engine; what one side writes the other must read.
case_coded() {
	local rs="--k 4 --m 2 --encoding rs --layout v1"

	begin coded
	start_ds
	start_mds mds 6 1 "rs:4+2"

	for _ in $(seq 1 120); do
		# shellcheck disable=SC2086
		demo write --file /e --input "$dir/input.bin" $rs && break
		sleep 0.5
	done
	demo mds-read --file /e --output "$dir/e.bin" || fail "mds-read /e"
	cmp -s "$dir/input.bin" "$dir/e.bin" ||
		fail "InBand read differs from the coded layout write"

	printf 's' >"$dir/seed.bin"
	# shellcheck disable=SC2086
	demo write --file /f --input "$dir/seed.bin" $rs ||
		fail "no layout for /f"
	demo mds-write --file /f --input "$dir/input.bin" ||
		fail "mds-write /f"
	# shellcheck disable=SC2086
	demo read --file /f --output "$dir/f.bin" --size "$SIZE" $rs ||
		fail "coded read through the layout"
	cmp -s "$dir/input.bin" "$dir/f.bin" ||
		fail "coded layout read differs from the InBand write"

	rm -f "$dir/out.bin"
	demo mds-read --file /f --output "$dir/out.bin" || fail "mds-read /f"
	cmp -s "$dir/input.bin" "$dir/out.bin" ||
		fail "InBand read differs from the InBand write"
	[ "$(mds_local_data)" -eq 0 ] ||
		fail "the metadata server kept data of its own"
}

# m shards gone: an InBand read rebuilds the stripes from the other k.
case_coded_lost() {
	local shards

	begin coded-lost
	start_ds
	start_mds mds 6 1 "rs:4+2"
	printf 's' >"$dir/seed.bin"
	for _ in $(seq 1 120); do
		demo write --file /f --input "$dir/seed.bin" \
			--k 4 --m 2 --encoding rs --layout v1 && break
		sleep 0.5
	done
	demo mds-write --file /f --input "$dir/input.bin" ||
		fail "mds-write /f"

	kill "$ds_pid"
	wait "$ds_pid" 2>/dev/null || true
	ds_pid=0
	shards=$(find "$dir/ds/data" -name '*.dat' -size "$((SIZE / 4))c" |
		sort)
	[ "$(echo "$shards" | wc -l)" -eq 6 ] ||
		fail "6 shard files expected, found: $shards"
	# shellcheck disable=SC2086
	rm -f $(echo "$shards" | head -2)
	start_ds

	rm -f "$dir/out.bin"
	for _ in $(seq 1 60); do
		demo mds-read --file /f --output "$dir/out.bin" && break
		sleep 0.5
	done
	cmp -s "$dir/input.bin" "$dir/out.bin" ||
		fail "InBand read did not rebuild the lost shards"
}

case_ds_down() {
	begin ds-down
	start_ds
	start_mds mds 1 1
	give_layout /f
	kill "$ds_pid"
	wait "$ds_pid" 2>/dev/null || true
	ds_pid=0

	local t0=$SECONDS
	local mark

	mark=$(wc -c <"$dir/ec_demo.log")
	if demo mds-write --file /f --input "$dir/input.bin"; then
		fail "mds-write succeeded with the data server down"
	fi
	[ $((SECONDS - t0)) -le 30 ] ||
		fail "mds-write took $((SECONDS - t0))s to fail"
	tail -c "+$((mark + 1))" "$dir/ec_demo.log" |
		grep -q -e '-5$' -e 'NFS4ERR_IO' ||
		fail "mds-write did not fail with an I/O error"
	[ "$(mds_local_data)" -eq 0 ] ||
		fail "the metadata server kept the data it could not write"
}

for c in $CASES; do
	case "$c" in
	single) case_single ;;
	mirrors) case_mirrors ;;
	grid) case_grid ;;
	combined) case_combined ;;
	coded) case_coded ;;
	coded-lost) case_coded_lost ;;
	ds-down) case_ds_down ;;
	*) die "unknown case: $c" ;;
	esac
	stop_servers
done

echo "PASS: inband ($CASES)"
