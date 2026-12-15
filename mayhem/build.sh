#!/usr/bin/env bash
# mayhem/build.sh — build UCX (sanitized, static) + the libFuzzer harnesses, and a separate
# normal-flags UCX build (shared) + the upstream examples that mayhem/test.sh runs.
# Re-runnable and offline: needs only the in-image toolchain (autotools, clang).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
M="$SRC/mayhem"
# autogen output (configure, Makefile.in, ...) is gitignored upstream: regenerate when absent.
[ -x configure ] || ./autogen.sh

COMMON_CONF=(--disable-doxygen-doc --without-java --without-go --without-cuda --without-rocm
  --without-verbs --without-rdmacm --without-knem --without-xpmem --without-fuse3 --without-ugni
  --without-ze --without-mlx5 --without-efa --without-gdrcopy)

# 1) Sanitized static UCX for the fuzzers. Assertions and params-check stay at upstream's default
#    (on): a ucs_assert firing on peer/packed data is a finding, like an ASan report.
#    UBSan pointer-overflow is relaxed for the library: ucs/config/parser.c computes
#    `(char*)opts + field->offset` with wrapping offsets on every ucp_init/config read, which would
#    abort every input before it reaches the fuzzed code. UBSan `null` and `object-size` (which reports
#    through the same null-pointer handler) are relaxed for the same reason:
#    ucs_offsetof()/ucs_container_of() (ucs/sys/compiler_def.h) use the `&((type*)0)->member` idiom in
#    every ucs_list walk (first hit: ucm/event/event.c at init); a real NULL dereference still faults
#    and is reported by ASan as SEGV, and ASan covers out-of-bounds accesses. ASan and the rest of UBSan stay halting.
LIB_SAN="$SANITIZER_FLAGS"
#    UBSan `function` is relaxed too: UCX stores ucs_empty_function()/ucs_empty_function_return_*()
#    in every ops table under mismatched function-pointer types (first hit: uct/base/uct_md_vfs.c).
#    UBSan `alignment` is relaxed as well: UCX's packed wire/address/rkey formats and its mpool
#    chunks are read and written through unaligned uint64_t pointers by design (first hits:
#    ucp/wireup/address.c, ucs/datastruct/mpool.c at worker creation).
case "$LIB_SAN" in *undefined*) LIB_SAN="$LIB_SAN -fno-sanitize=pointer-overflow,null,object-size,function,alignment" ;; esac
# SanitizerCoverage on the library and harnesses (the fuzz engine links the runtime).
COV_FLAGS=""
case "$LIB_FUZZING_ENGINE" in *fuzzer*) COV_FLAGS="-fsanitize=fuzzer-no-link" ;; esac
LIB_SAN="$LIB_SAN $COV_FLAGS"
mkdir -p "$M/out-fuzz" "$M/out"
(
  cd "$M/out-fuzz"
  [ -f Makefile ] || "$SRC/configure" --prefix="$M/out-fuzz/inst" --disable-shared --enable-static \
      "${COMMON_CONF[@]}" --disable-logging --disable-debug \
      CC="$CC" CXX="$CXX" CFLAGS="$LIB_SAN $DEBUG_FLAGS -O1" CXXFLAGS="$LIB_SAN $DEBUG_FLAGS -O1" \
      LDFLAGS="$SANITIZER_FLAGS"
  for d in src/ucm src/ucs src/uct src/ucp; do make -C "$d" -j"$MAYHEM_JOBS" V=0; done
)
F="$M/out-fuzz"
INC=(-I"$SRC/src" -I"$F/src" -I"$F" -I"$SRC")
LIBS=("$F/src/ucp/.libs/libucp.a" -Wl,--undefined=ucp_global_init
      "$F/src/uct/.libs/libuct.a" -Wl,--undefined=uct_init
      "$F/src/ucs/.libs/libucs.a" -Wl,--undefined=ucs_init
      "$F/src/ucm/.libs/libucm.a" "$F/src/ucs/.libs/libucs.a" -ldl -lrt -lm -pthread)

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$M/lsan_off.c" -o "$M/out/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$M/out/standalone_main.o"
for h in fuzz_tcp_peer fuzz_listener fuzz_ops fuzz_address fuzz_rkey fuzz_memh_import fuzz_config; do
  $CC $LIB_SAN $DEBUG_FLAGS -O1 "${INC[@]}" -c "$M/harnesses/$h.c" -o "$M/out/$h.o"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$M/out/$h.o" "$M/out/lsan_off.o" "${LIBS[@]}" -o "$M/out/$h"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS "$M/out/$h.o" "$M/out/standalone_main.o" "$M/out/lsan_off.o" "${LIBS[@]}" -o "$M/out/$h-standalone"
done
# fuzz_read_profile: upstream's ucx_read_profile tool (src/tools/profile, built unconditionally
# upstream; it needs only libucs) compiled unchanged with its main() renamed, plus the harness.
# Seeds: python3 mayhem/seedgen/gen_read_profile.py mayhem/fuzz_read_profile/testsuite
$CC $LIB_SAN $DEBUG_FLAGS -O1 -DHAVE_CONFIG_H "${INC[@]}" -Dmain=ucx_read_profile_main \
    -c "$SRC/src/tools/profile/read_profile.c" -o "$M/out/read_profile.o"
$CC $LIB_SAN $DEBUG_FLAGS -O1 -c "$M/harnesses/fuzz_read_profile.c" -o "$M/out/fuzz_read_profile.o"
RP=("$M/out/fuzz_read_profile.o" "$M/out/read_profile.o" "$M/out/lsan_off.o")
$CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${RP[@]}" "${LIBS[@]}" -o "$M/out/fuzz_read_profile"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS "${RP[@]}" "$M/out/standalone_main.o" "${LIBS[@]}" -o "$M/out/fuzz_read_profile-standalone"
# Seed generator for fuzz_tcp_peer (built so it keeps compiling; not run here). To regenerate
# mayhem/fuzz_tcp_peer/testsuite: for m in tag am all big; do mayhem/out/gen_tcp_peer $m peer_$m; done
$CC $LIB_SAN $DEBUG_FLAGS -O1 "${INC[@]}" -I"$M/harnesses" "$M/seedgen/gen_tcp_peer.c" "$M/out/lsan_off.o" \
    "${LIBS[@]}" -Wl,--wrap=send,--wrap=sendmsg -o "$M/out/gen_tcp_peer"

# 2) Normal-flags shared UCX + tools + upstream examples + upstream's gtest suite (test/gtest,
#    googletest vendored in test/gtest/common/googletest), for mayhem/test.sh. UCX adds -Werror and
#    upstream CI builds the C++ gtest sources with gcc; clang 19 raises new C++ warnings in them
#    (-Wvla-cxx-extension in UCS_TEST_GET_BUFFER_IOV, -Wunused-private-field in test_ucp_flush.cc),
#    so C++ warnings stay warnings (-Wno-error, C++ only). The C library keeps -Werror.
T="$M/out-test"
mkdir -p "$T"
(
  cd "$T"
  [ -f Makefile ] || "$SRC/configure" --prefix="$T/inst" "${COMMON_CONF[@]}" --enable-gtest \
      CFLAGS="-O2 $COVERAGE_FLAGS" CXXFLAGS="-O2 -Wno-error $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS"
  make -j"$MAYHEM_JOBS" V=0
  make install V=0 >/dev/null
)
for ex in ucp_hello_world ucp_client_server; do
  $CC -O2 $COVERAGE_FLAGS -I"$T/inst/include" "$SRC/examples/$ex.c" -o "$T/$ex" \
      -L"$T/inst/lib" -Wl,-rpath,"$T/inst/lib" -lucp -luct -lucs -lucm $COVERAGE_FLAGS
done
