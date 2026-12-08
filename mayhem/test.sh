#!/usr/bin/env bash
# mayhem/test.sh — RUN upstream's Catch2 unit tests (test/api) and its nginx integration suite
# (test/nginx), both built by mayhem/build.sh, and report CTRF counts. Each Catch2 binary writes a
# JUnit report; its test-case counts are summed. A binary that produces no report (e.g. it was
# neutered) counts as a failure.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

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

TEST_DIR="$SRC/mayhem/build-tests/test/api"
FIXTURES="$SRC/test/api/fixtures"
if ! ls "$TEST_DIR"/unit-* >/dev/null 2>&1; then
  echo "test binaries missing under $TEST_DIR — run mayhem/build.sh first" >&2
  emit_ctrf catch2 0 1 0; exit 1
fi

out="$(mktemp -d "${TMPDIR:-/tmp}/weserv-tests.XXXXXX")"
passed=0; failed=0; skipped=0
for t in "$TEST_DIR"/unit-*; do
  [ -x "$t" ] && [ -f "$t" ] || continue
  name="$(basename "$t")"
  xml="$out/$name.xml"
  "$t" -F "$FIXTURES" -r junit -o "$xml" >/dev/null 2>"$out/$name.err"
  rc=$?
  tests=$(grep -o '<testsuite [^>]*' "$xml" 2>/dev/null | grep -o ' tests="[0-9]*"' | grep -o '[0-9]*' | head -1)
  if [ -z "$tests" ] || [ "$tests" -eq 0 ]; then
    echo "FAIL $name: no test report (rc=$rc)"; failed=$((failed + 1)); continue
  fi
  fails=$(grep -c '<failure' "$xml"); errs=$(grep -c '<error' "$xml"); skips=$(grep -c '<skipped' "$xml")
  bad=$(grep -c '<testcase' "$xml"); total=$bad
  # Count test cases whose <testcase> element holds a <failure>/<error>.
  badcases=$(awk '/<testcase/{c=0} /<failure|<error/{c=1} /<\/testcase>/{if(c)n++; c=0} END{print n+0}' "$xml")
  okcases=$(( total - badcases - skips )); [ "$okcases" -lt 0 ] && okcases=0
  passed=$((passed + okcases)); failed=$((failed + badcases)); skipped=$((skipped + skips))
  if [ "$rc" -ne 0 ] && [ "$badcases" -eq 0 ]; then failed=$((failed + 1)); fi
  echo "$name: $total cases, $badcases failed, rc=$rc"
  [ "$badcases" -eq 0 ] || awk '/<testcase/{n=$0} /<failure|<error/{print "  FAILED:", n; print "   ", $0}' "$xml"
done

# Upstream's nginx integration suite (test/nginx, Test::Nginx), as upstream's ci.yml runs it with
# `prove -r test/nginx`, against the normal-flags nginx+module mayhem/build.sh built. Each .t file's
# TAP is counted: `ok` passes, `ok … # skip` skips, `not ok` fails, and any planned test that never
# reported (the nginx binary was neutered, the file died) fails too.
NGX_BIN="$SRC/mayhem/build-nginx-test/objs/nginx"
TEST_NGINX_LIB="$(ls -d /opt/toolchains/deps/test-nginx-*/src/lib 2>/dev/null | head -1)"
if [ ! -x "$NGX_BIN" ] || [ -z "$TEST_NGINX_LIB" ]; then
  echo "FAIL test/nginx: nginx ($NGX_BIN) or Test::Nginx missing — run mayhem/build.sh first" >&2
  failed=$((failed + 1))
else
  export PERL5LIB="$TEST_NGINX_LIB${PERL5LIB:+:$PERL5LIB}" TEST_NGINX_BINARY="$NGX_BIN"
  export TEST_NGINX_SERVROOT="$out/servroot"
  # One block depends on the host's network, so it is left out (and counted skipped) everywhere:
  # timeout.t "connect timeout" expects a connect to the unroutable 10.255.255.1 to TIME OUT; with no
  # network (the offline grader, `--network none`) the connect fails at once with ENETUNREACH and
  # the module reports a different error. Every file plans 5 assertions per block.
  SKIP_BLOCKS=("timeout.t:connect timeout")
  mkdir -p "$out/t"
  for t in "$SRC"/test/nginx/*.t; do
    base="$(basename "$t")"; name="test/nginx/$base"
    tap="$out/$base.tap"
    drop=(); for b in "${SKIP_BLOCKS[@]}"; do [ "${b%%:*}" = "$base" ] && drop+=("${b#*:}"); done
    blockskip=0
    if [ "${#drop[@]}" -gt 0 ]; then
      # A copy of the file without those blocks (the upstream file stays untouched).
      run="$out/t/$base"
      DROP="$(printf '%s\n' "${drop[@]}")" perl -e '
        my %d = map { $_ => 1 } split /\n/, $ENV{DROP}; my $keep = 1;
        while (<>) { $keep = !$d{$1} if /^=== TEST \d+: (.*?)\s*$/; print if $keep }' "$t" >"$run"
      n=$(( $(grep -c '^=== TEST' "$t") - $(grep -c '^=== TEST' "$run") ))
      [ "$n" -eq "${#drop[@]}" ] || { echo "FAIL $name: expected to drop ${#drop[@]} block(s), dropped $n"; failed=$((failed + 1)); }
      blockskip=$(( n * 5 ))
    else
      run="$t"
    fi
    perl "$run" >"$tap" 2>"$tap.err"; rc=$?
    plan=$(sed -n 's/^1\.\.\([0-9][0-9]*\).*/\1/p' "$tap" | head -1)
    ok=$(grep -Ec '^ok [0-9]+' "$tap"); skip=$(grep -Eic '^ok [0-9]+[^#]*# *skip' "$tap")
    notok=$(grep -Ec '^not ok [0-9]+' "$tap")
    missing=0
    if [ -z "$plan" ]; then missing=1
    elif [ $((ok + notok)) -lt "$plan" ]; then missing=$((plan - ok - notok)); fi
    passed=$((passed + ok - skip)); skipped=$((skipped + skip + blockskip)); failed=$((failed + notok + missing))
    echo "$name: plan=${plan:-none} ok=$ok skip=$((skip + blockskip)) not_ok=$notok missing=$missing rc=$rc"
    if [ "$notok" -gt 0 ] || [ "$missing" -gt 0 ]; then
      grep -E '^not ok' "$tap" | sed 's/^/  /'; tail -20 "$tap.err" | sed 's/^/   /'
    fi
  done
fi
rm -rf "$out"
emit_ctrf catch2+test-nginx "$passed" "$failed" "$skipped"
