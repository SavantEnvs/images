#!/usr/bin/env bash
# mayhem/build.sh — build libweserv and nginx+module (sanitized) + the five libFuzzer harnesses, and
# (normal flags) upstream's Catch2 unit tests and an nginx+module for its test/nginx suite.
# Re-runnable and air-gapped: apt packages plus sources pinned under /opt/toolchains/deps.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export CC CXX

cd "$SRC"
# Build dirs live under mayhem/ and are gitignored by mayhem/.gitignore (build-*/).
FUZZ_BUILD="$SRC/mayhem/build-fuzz"
TEST_BUILD="$SRC/mayhem/build-tests"

# 1) libweserv, static, instrumented with the sanitizers + fuzzer coverage. buildtype=plain so
#    meson adds no -g (DWARF 5) / NDEBUG of its own; asserts stay on.
if [ ! -f "$FUZZ_BUILD/build.ninja" ]; then
  CXXFLAGS="-O1 $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS" \
    meson setup "$FUZZ_BUILD" "$SRC" --wrap-mode=nodownload \
      -Ddefault_library=static -Dbuildtype=plain -Db_ndebug=false
fi
ninja -C "$FUZZ_BUILD" -j"$MAYHEM_JOBS" src/api/libweserv.a

VIPS_FLAGS="$(pkg-config --cflags vips-cpp)"
VIPS_LIBS="$(pkg-config --libs vips-cpp)"
COMMON=(-std=c++17 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -I"$SRC/include" $VIPS_FLAGS)

$CXX "${COMMON[@]}" -c "$SRC/mayhem/lsan_off.cc" -o "$FUZZ_BUILD/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FUZZ_BUILD/standalone_main.o"

for h in fuzz_process fuzz_query fuzz_stream; do
  $CXX "${COMMON[@]}" $LIB_FUZZING_ENGINE "$SRC/mayhem/harnesses/$h.cpp" \
    "$FUZZ_BUILD/lsan_off.o" "$FUZZ_BUILD/src/api/libweserv.a" $VIPS_LIBS -o "$SRC/$h"
  $CXX "${COMMON[@]}" "$SRC/mayhem/harnesses/$h.cpp" "$FUZZ_BUILD/standalone_main.o" \
    "$FUZZ_BUILD/lsan_off.o" "$FUZZ_BUILD/src/api/libweserv.a" $VIPS_LIBS -o "$SRC/$h-standalone"
done

# 2) nginx with the weserv module (--add-module=$SRC, upstream's own `config`), nginx and the module
#    both sanitized + SanCov. The source is copied out of the read-only deps prefix because nginx's
#    configure writes its Makefile into the source dir. The pkg-config weserv.pc it requires is the
#    meson build's uninstalled one, pointing at the sanitized static libweserv.a above.
NGINX_SRC=/opt/toolchains/deps/nginx-1.31.10/src
NGX_BUILD="$SRC/mayhem/build-nginx"
if [ ! -f "$NGX_BUILD/objs/Makefile" ]; then
  rm -rf "$NGX_BUILD" && mkdir -p "$NGX_BUILD" && cp -R "$NGINX_SRC/." "$NGX_BUILD/"
  (cd "$NGX_BUILD" && PKG_CONFIG_PATH="$FUZZ_BUILD/meson-uninstalled" ./configure \
      --with-cc="$CC" --with-cc-opt="-O1 $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS" \
      --with-ld-opt="$SANITIZER_FLAGS" \
      --without-http_rewrite_module --without-http_gzip_module --without-pcre \
      --add-module="$SRC")
fi
# Link with the C++ driver: the module is C++, and UBSan's vptr check needs its C++ runtime.
make -C "$NGX_BUILD" -j"$MAYHEM_JOBS" build LINK="$CXX"
NGX_INCS=(-I"$NGX_BUILD/objs" -I"$NGX_BUILD/src/core" -I"$NGX_BUILD/src/event"
  -I"$NGX_BUILD/src/event/modules" -I"$NGX_BUILD/src/event/quic" -I"$NGX_BUILD/src/os/unix"
  -I"$NGX_BUILD/src/http" -I"$NGX_BUILD/src/http/modules" -I"$NGX_BUILD/src/http/v2"
  -I"$SRC/src/nginx")
# Every nginx object, with nginx.o's main() renamed so the fuzzing engine's main() is the entry (its
# other definitions, ngx_core_module etc., are still needed). fuzz_upstream_response compiles the
# module's http.cpp into itself (its handlers are file-local), so it leaves out the addon http.o.
objcopy --redefine-sym main=ngx_nginx_main "$NGX_BUILD/objs/src/core/nginx.o" "$NGX_BUILD/nginx_nomain.o"
mapfile -t NGX_OBJS < <(find "$NGX_BUILD/objs" -name '*.o' ! -path '*/src/core/nginx.o' | sort)
NGX_OBJS+=("$NGX_BUILD/nginx_nomain.o")
for h in fuzz_uri fuzz_upstream_response; do
  objs=("${NGX_OBJS[@]}")
  [ "$h" = fuzz_upstream_response ] && objs=($(printf '%s\n' "${NGX_OBJS[@]}" | grep -v '/addon/nginx/http\.o$'))
  # -fsanitize=fuzzer-no-link: fuzz_upstream_response compiles the module's http.cpp into this
  # object, so it needs the same SanCov instrumentation configure gives the nginx objects.
  $CXX "${COMMON[@]}" -fsanitize=fuzzer-no-link "${NGX_INCS[@]}" -c "$SRC/mayhem/harnesses/$h.cpp" -o "$NGX_BUILD/$h.o"
  $CXX $SANITIZER_FLAGS $LIB_FUZZING_ENGINE "$NGX_BUILD/$h.o" "${objs[@]}" "$FUZZ_BUILD/lsan_off.o" \
    "$FUZZ_BUILD/src/api/libweserv.a" $VIPS_LIBS -lcrypt -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS "$NGX_BUILD/$h.o" "$FUZZ_BUILD/standalone_main.o" "${objs[@]}" \
    "$FUZZ_BUILD/lsan_off.o" "$FUZZ_BUILD/src/api/libweserv.a" $VIPS_LIBS -lcrypt -o "$SRC/$h-standalone"
done

# 3) Upstream unit tests (test/api, Catch2 v3 from apt) with the project's normal flags.
if [ ! -f "$TEST_BUILD/build.ninja" ]; then
  env -u CXXFLAGS -u CFLAGS -u LDFLAGS CXXFLAGS="$COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" \
    meson setup "$TEST_BUILD" "$SRC" --wrap-mode=nodownload -Dtests=true
fi
ninja -C "$TEST_BUILD" -j"$MAYHEM_JOBS"

# 4) nginx with the weserv module for upstream's integration suite (test/nginx, run by test.sh with
#    Test::Nginx), configured as upstream's ci.yml does (--add-module, --with-http_ssl_module) with
#    normal flags, against the normal-flags shared libweserv from step 3 (found through an rpath).
NGX_TEST_BUILD="$SRC/mayhem/build-nginx-test"
if [ ! -f "$NGX_TEST_BUILD/objs/Makefile" ]; then
  rm -rf "$NGX_TEST_BUILD" && mkdir -p "$NGX_TEST_BUILD" && cp -R "$NGINX_SRC/." "$NGX_TEST_BUILD/"
  (cd "$NGX_TEST_BUILD" && env -u CFLAGS -u CXXFLAGS -u LDFLAGS \
      PKG_CONFIG_PATH="$TEST_BUILD/meson-uninstalled" ./configure --with-cc="$CC" \
      --with-cc-opt="$COVERAGE_FLAGS" --with-ld-opt="-Wl,-rpath,$TEST_BUILD/src/api $COVERAGE_FLAGS" \
      --add-module="$SRC" --with-http_ssl_module)
fi
env -u CFLAGS -u CXXFLAGS -u LDFLAGS make -C "$NGX_TEST_BUILD" -j"$MAYHEM_JOBS" build
