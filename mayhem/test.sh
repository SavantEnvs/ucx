#!/usr/bin/env bash
#
# mayhem/test.sh — functional oracle for UCX, run against the normal-flags build that
# mayhem/build.sh left in mayhem/out-test: upstream's gtest suite (test/gtest, the suite
# contrib/test_jenkins.sh runs as `make -C test/gtest test GTEST_FILTER=...`), plus upstream's own
# tools (ucx_info, ucx_perftest) and
# examples (ucp_client_server, ucp_hello_world) talking over TCP loopback, each checked for a
# known output (data that crossed the wire, parsed config values, perftest results).
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}


T="$SRC/mayhem/out-test"
BIN="$T/inst/bin"
GT="$T/test/gtest/gtest"
for f in "$GT" "$BIN/ucx_info" "$BIN/ucx_perftest" "$T/ucp_client_server" "$T/ucp_hello_world"; do
  [ -x "$f" ] || { echo "missing $f — mayhem/build.sh did not build the test programs" >&2; emit_ctrf ucx-functional 0 1; exit 1; }
done
export UCX_TLS=tcp UCX_NET_DEVICES=lo UCX_WARN_UNUSED_ENV_VARS=n
WORK=$(mktemp -d "${TMPDIR:-/tmp}/ucx-test.XXXXXX")
PASS=0; FAIL=0
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }
port=$(( 20000 + RANDOM % 20000 ))
# client <timeout> <cmd...>: run a client, retrying while the server started just before it may not be
# listening yet (a fixed `sleep 1` races on a loaded host; every server below serves one client and exits).
client() {
  local t=$1 i rc; shift
  for i in 1 2 3 4 5; do
    timeout "$t" "$@"; rc=$?
    [ "$rc" -eq 0 ] && return 0
    sleep 2
  done
  return "$rc"
}

# --- upstream gtest suite -------------------------------------------------------------------------
# Two runs, each with an explicit filter (the full 16.7k-case list includes IB/GPU transports and runs
# for hours):
#  1. every non-parameterized case (ucs data structures/config/async/memory, ucm, ucp/uct unit
#     tests), i.e. names without a transport prefix. Excluded:
#       test_algorithm.qsort_r      runs for more than 14 minutes on its own (a large qsort_r benchmark).
#       malloc_hook*                ucm mmap/malloc hooks; upstream CI runs them in their own job
#                                   (run_malloc_hook_gtest), and new_delete fails in a container
#                                   (m_unmapped_size 131072 < 8000000) because it depends on host memory state.
#       test_datatype.hlist_for_each_extract_if  fails in this clang 19 -O2 build: the
#                                   ucs_hlist_for_each_extract_if end sentinel compares against
#                                   `NULL - offsetof` (UB pointer arithmetic), which the compiler folds away.
#  2. the transports this image has (tcp on lo, self), over the suites behind the fuzzed code:
#     UCT/TCP + sockaddr CM, AM, address pack/unpack, rkey/mmap, tag/stream/RMA, wireup, peer failure.
export UCX_HANDLE_ERRORS=bt UCX_LOG_LEVEL=warn UCX_LOG_PRINT_ENABLE=y
GT_UNIT='*-*/*:test_algorithm.qsort_r:malloc_hook*:test_datatype.hlist_for_each_extract_if'
GT_TL='tcp/test_uct_tcp.*:tcp/test_uct_tcp_conn_nb.*:tcp/uct_p2p_am_test.*:tcp/test_uct_sockaddr.*'
GT_TL="$GT_TL:tcp/test_ucp_address_v2.*:self/test_ucp_address_v2.*:tcp/test_ucp_rkey_compare.*:tcp/test_ucp_mmap.*"
GT_TL="$GT_TL:tcp/test_ucp_am.*:self/test_ucp_am_nbx.*:tcp/test_ucp_tag_match.*:self/test_ucp_tag_match.*"
GT_TL="$GT_TL:tcp/test_ucp_stream.*:tcp/test_ucp_rma.*:tcp/test_ucp_ep.*:tcp/test_ucp_wireup_1sided.*"
GT_TL="$GT_TL:tcp/test_ucp_sockaddr.*:tcp/test_ucp_peer_failure.*"
GT_PASS=0; GT_FAIL=0; GT_SKIP=0
for run in unit:"$GT_UNIT" tl:"$GT_TL"; do
  name=${run%%:*}; filter=${run#*:}
  xml="$WORK/gtest-$name.xml"
  ( cd "$T/test/gtest" && "$GT" --gtest_filter="$filter" --gtest_output="xml:$xml" ) >"$WORK/gtest-$name.log" 2>&1
  rc=$?
  hdr=$(grep -m1 -o '<testsuites [^>]*>' "$xml" 2>/dev/null)
  attr() { sed -nE "s/.* $1=\"([0-9]+)\".*/\1/p" <<<"$hdr"; }
  n=$(attr tests); f=$(attr failures); e=$(attr errors); d=$(attr disabled)
  if [ -z "$n" ] || [ "${n:-0}" -lt 100 ]; then
    echo "FAIL: gtest $name produced no usable report (rc=$rc, tests=${n:-none})"; tail -20 "$WORK/gtest-$name.log"
    GT_FAIL=$((GT_FAIL+1)); continue
  fi
  sk=$(grep -c '<skipped' "$xml"); fl=$(( f + e ))
  echo "gtest $name: $n tests, $fl failed, $sk skipped, $d disabled (rc=$rc)"
  grep '^\[  FAILED  \]' "$WORK/gtest-$name.log" | sort -u
  # a non-zero exit with no failure in the report (crash at teardown) is a failure too
  [ "$rc" -ne 0 ] && [ "$fl" -eq 0 ] && fl=1
  GT_PASS=$(( GT_PASS + n - fl - sk )); GT_FAIL=$(( GT_FAIL + fl )); GT_SKIP=$(( GT_SKIP + sk ))
done

# config parser known answers (ucx_info -c prints the parsed, normalized configuration)
out=$(UCX_RNDV_THRESH=16k "$BIN/ucx_info" -c 2>&1)
grep -qx 'UCX_RNDV_THRESH=intra:16K,inter:16K' <<<"$out" && ok "config memunits" || bad "config memunits"
out=$(UCX_TLS=tcp,self "$BIN/ucx_info" -c 2>&1)
grep -qx 'UCX_TLS=tcp,self' <<<"$out" && ok "config string list" || bad "config string list"
out=$(UCX_KEEPALIVE_INTERVAL=3s "$BIN/ucx_info" -c 2>&1)
grep -qx 'UCX_KEEPALIVE_INTERVAL=3000000.00us' <<<"$out" && ok "config time" || bad "config time ($(grep KEEPALIVE_INTERVAL <<<"$out"))"

# transports/devices discovered: tcp on loopback
out=$("$BIN/ucx_info" -d 2>&1)
grep -q 'Transport: tcp' <<<"$out" && grep -q 'Device: lo' <<<"$out" && ok "ucx_info tcp/lo" || bad "ucx_info tcp/lo"

# ucp_client_server: the client must receive the generated test string over TCP
expect='ABCDEFGHIJKLMNOPQRSTUVWXYZABCDE.'
for mode in stream tag am; do
  port=$((port+1))
  "$T/ucp_client_server" -c "$mode" -p "$port" -s 32 >"$WORK/srv-$mode.log" 2>&1 &
  spid=$!
  sleep 1
  client 60 "$T/ucp_client_server" -c "$mode" -a 127.0.0.1 -p "$port" -s 32 >"$WORK/cli-$mode.log" 2>&1
  rc=$?
  kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
  if [ "$rc" -eq 0 ] && grep -qx "$expect" "$WORK/cli-$mode.log"; then ok "client_server $mode"; else bad "client_server $mode"; cat "$WORK/cli-$mode.log"; fi
done

# ucp_hello_world (worker-address exchange + tag send): both sides report the message
port=$((port+1))
"$T/ucp_hello_world" -p "$port" -s 24 >"$WORK/hw-srv.log" 2>&1 &
spid=$!
sleep 1
client 60 "$T/ucp_hello_world" -n 127.0.0.1 -p "$port" -s 24 >"$WORK/hw-cli.log" 2>&1
rc=$?
wait "$spid"; src=$?
if [ "$rc" -eq 0 ] && [ "$src" -eq 0 ] && grep -q 'UCP TEST SUCCESS' "$WORK/hw-cli.log" "$WORK/hw-srv.log" \
   && grep -qx 'ABCDEFGHIJKLMNOPQRSTUVW' "$WORK/hw-cli.log" "$WORK/hw-srv.log"; then ok "hello_world"; else bad "hello_world"; cat "$WORK"/hw-*.log; fi

# ucx_perftest: tag bandwidth over loopback reports a final result line
for t in tag_lat stream_bw; do
  port=$((port+1))
  "$BIN/ucx_perftest" -p "$port" >"$WORK/pt-srv-$t.log" 2>&1 &
  spid=$!
  sleep 1
  client 60 "$BIN/ucx_perftest" 127.0.0.1 -p "$port" -t "$t" -s 64 -n 2000 >"$WORK/pt-cli-$t.log" 2>&1
  rc=$?
  wait "$spid" 2>/dev/null
  if [ "$rc" -eq 0 ] && grep -qE '^Final: +2000 ' "$WORK/pt-cli-$t.log"; then ok "perftest $t"; else bad "perftest $t"; tail -5 "$WORK/pt-cli-$t.log"; fi
done

rm -rf "$WORK"
emit_ctrf ucx-gtest+functional "$(( PASS + GT_PASS ))" "$(( FAIL + GT_FAIL ))" "$GT_SKIP"
