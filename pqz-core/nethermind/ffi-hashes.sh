#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The reviewed libraries' hashes (review S-1): libpqz_ffi.so of each parameter set, built by this Dockerfile's
# ffi-export target (build-image.sh's command) from a commit's tree, never from a work tree, and its sha256 printed
# beside the set's ExpectedLibrarySha256 of that commit's SelfTest.cs. A reviewer of a library change runs it on the
# commit under review and compares; the pins file of a round records its lines.
#   pqz-core/nethermind/ffi-hashes.sh [commit] [set...]   commit default HEAD, sets default all four
#   NC=1 ...                                               the rust and ffi stages without the build cache
#   OUT=<dir> ...                                          keep each set's library in <dir>/<set>/ (default: removed)
# The rustc and toolchain-digest columns come from the rust stage's build log: a run served from the build cache says so
# instead (NC=1 rebuilds it).
# Docker bypasses scripts/capped: BuildKit is capped at 3 GiB (scripts/capped's cap) and the cargo build at 2 jobs (the
# Dockerfile).
set -eu
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
REV=$(git -C "$ROOT" rev-parse "${1:-HEAD}^{commit}")
[ $# -gt 0 ] && shift
SETS=${*:-n2048-kmax1024 n2304-kmax4096 n2560-kmax16384 n2816-kmax65536}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
git -C "$ROOT" archive "$REV" LICENSE pqz-core smartcontracts/vectors/pqz | tar -x -C "$T"
SELF=$T/pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs
echo "# ffi-hashes commit $REV$([ -n "${NC:-}" ] && echo ', no build cache for rust,ffi'), $(date -u +%FT%TZ)"
echo "set | built sha256 | SelfTest.cs at the commit | equal"
bad=0
for s in $SETS; do
    exp=$(sed -n 's/.*Set = "'"$s"'",.*ExpectedLibrarySha256 = "\([0-9a-f]\{64\}\)";.*/\1/p' "$SELF")
    o=${OUT:-$T/out}/$s
    if DOCKER_BUILDKIT=1 docker build -f "$T/pqz-core/nethermind/Dockerfile" --progress plain --resource memory=3g \
        --build-arg PQZ_SET="$s" ${NC:+--no-cache-filter rust,ffi} --target ffi-export -o "$o" "$T" >"$T/build-$s.log" 2>&1; then
        got=$(sha256sum "$o/libpqz_ffi.so" | cut -d' ' -f1)
        rustc=$(sed -n 's/.*\(rustc 1\.[0-9.]* ([0-9a-f]* [0-9-]*)\).*/\1/p' "$T/build-$s.log" | head -n 1)
        tc=$(sed -n 's/.*rust toolchain [0-9.]* sha256 \([0-9a-f]\{64\}\).*/\1/p' "$T/build-$s.log" | head -n 1)
        [ -n "$tc" ] || rustc='rust stage from the build cache (no rustc / toolchain line)'
    else
        got=BUILD-FAILED rustc='' tc=''
        tail -n 20 "$T/build-$s.log"
    fi
    if [ "$got" = "$exp" ]; then eq=yes; else
        eq=NO
        bad=1
    fi
    echo "$s | $got | $exp | $eq${rustc:+ | $rustc}${tc:+ | toolchain $tc}"
done
exit $bad
