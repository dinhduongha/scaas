#!/bin/sh
# P6f Tasks 1-3: the test suite inside the pinned SDK image (Ubuntu 26.04, OpenSSL 3.5 like the node's base image:
# the host's OpenSSL 3.0 has no ML-DSA, so MLDsa.IsSupported is false there). Run under scripts/capped:
#   scripts/capped pqz-core/nethermind/run-tests.sh      -> runs/<date>-test.txt
# Needs ref/ (ref.sh), bin/corpus.jsonl (corpus.py), pqz-core/ffi/target/release/libpqz_ffi.so and
# bin/test-hooks/libpqz_ffi.so (README §Build). Another set than n2304-kmax4096 (plan 5h Task 8d part 1b): PQZ_SET=<set>
# with PQZ_FFI_DIR (that set's library), PQZ_CORPUS (its corpus), PQZ_POOL_CORPUS (its pool corpus, corpus.py --pool; a
# set without a pool has none) and PQZ_HOOKS_DIR (its test-hooks library); the plugin builds with -p:PqzSet=$PQZ_SET. PQZ_TEST_FILTER: a dotnet test --filter expression (review 3w-delta U3h-1: the
# provisional schedule's id check at every set, e.g. PQZ_TEST_FILTER=Name~Provisional_schedule; needs no corpus).
# PQZ_EXPECT_PINNED=1 (the pins runs, review S2-4): the library must be the set's SelfTest.ExpectedLibrarySha256; the
# summary keeps the suite's `sha256 loaded` line either way.
# Exit status (pqz-pool Merkle hash plan Task 0, owner 2026-12-08): dotnet test's own, a build failure included; 1 when
# the run executed no test (a filter that matches none); the failed tests' lines of this run's own log are printed.
set -eu
cd "$(dirname "$0")"
HERE=$(pwd)
ROOT=$(cd ../.. && pwd)
SDK=mcr.microsoft.com/dotnet/sdk:10.0.404-resolute@sha256:2d64f50ba64d62b05c0154d81a219f18f0dc5e71cb6c852199d4022edf4daec9
OUT=runs/$(date +%F)-test${PQZ_SET:+-$PQZ_SET}${PQZ_TEST_FILTER:+-filtered}.txt
docker run --rm --memory 4g --cpus 4 -u "$(id -u):$(id -g)" -e HOME=/tmp -e DOTNET_CLI_HOME=/tmp -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
    -e PQZ_SET="${PQZ_SET:-n2304-kmax4096}" ${PQZ_FFI_DIR:+-e PQZ_FFI_DIR="$PQZ_FFI_DIR"} ${PQZ_CORPUS:+-e PQZ_CORPUS="$PQZ_CORPUS"} \
    ${PQZ_POOL_CORPUS:+-e PQZ_POOL_CORPUS="$PQZ_POOL_CORPUS"} ${PQZ_HOOKS_DIR:+-e PQZ_HOOKS_DIR="$PQZ_HOOKS_DIR"} -e PQZ_TEST_FILTER="${PQZ_TEST_FILTER:-}" -e PQZ_EXPECT_PINNED="${PQZ_EXPECT_PINNED:-}" \
    -e NUGET_PACKAGES="$HOME/.nuget/packages" -v "$HOME/.nuget/packages:$HOME/.nuget/packages" \
    -v "$ROOT:$ROOT" -w "$HERE" "$SDK" sh -c '
    echo "# P6f tests in $(. /etc/os-release; echo $PRETTY_NAME), $(openssl version), SDK $(dotnet --version), $(date -u +%FT%TZ)"
    dotnet test Nethermind.Pqz.Test/Nethermind.Pqz.Test.csproj -c Release -m:2 -p:UseSharedCompilation=false -p:PqzSet="$PQZ_SET" ${PQZ_TEST_FILTER:+--filter "$PQZ_TEST_FILTER"} --logger "console;verbosity=normal"
    rc=$?
    echo "rc=$rc"
    exit $rc' >"$OUT" 2>&1 && rc=0 || rc=$?
grep -E "^# P6f|sha256 loaded|Passed!|Failed!|Total tests|Passed:|Failed:|rc=" "$OUT" || :
grep -E "^  Failed |error [A-Z]+[0-9]+:" "$OUT" || :
# a run that executed no test proves nothing: dotnet test exits 0 when the filter matches none
n=$(sed -n 's/^Total tests: *\([0-9][0-9]*\).*/\1/p' "$OUT" | tail -n 1)
if [ "$rc" = 0 ] && [ "${n:-0}" = 0 ]; then
    echo "run-tests.sh: no test executed: FAILED"
    rc=1
fi
echo "run-tests.sh: exit $rc ($OUT)"
exit "$rc"
