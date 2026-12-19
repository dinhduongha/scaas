#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The reviewed libraries' hashes (review S-1): libpqz_ffi.so of each parameter set, built by this Dockerfile's
# ffi-export target (build-image.sh's command) from a commit's tree, never from a work tree, and its sha256 printed
# beside the set's ExpectedLibrarySha256 of that commit's SelfTest.cs. A reviewer of a library change runs it on the
# commit under review and compares; the pins file of a round records its lines.
#   pqz-core/nethermind/ffi-hashes.sh [commit] [set...]   commit default HEAD, sets default all four
#   NC=1 ...                                               the rust and ffi stages without the build cache
#   OUT=<dir> ...                                          keep each set's library in <dir>/<set>/ (default: removed)
# The rustc column comes from the rust stage's build log: a run served from the build cache says so instead (NC=1
# rebuilds it). The toolchain is the rust image's, pinned by the Dockerfile's digest (until 2026-12-13 a rustup install
# pinned by its sysroot digest, printed as a toolchain column).
# Docker bypasses scripts/capped: BuildKit is capped at 3 GiB (scripts/capped's cap) and the cargo build at 2 jobs (the
# Dockerfile). The vendored crates (fndsa-precompile FP-15): scripts/vendor.sh install core (falcon-rs from the cargo cache,
# else static.crates.io; the forge libraries from GitHub, by commit), then check core, into the archive before docker.
set -eu
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
REV=$(git -C "$ROOT" rev-parse "${1:-HEAD}^{commit}")
[ $# -gt 0 ] && shift
SETS=${*:-n2048-kmax1024 n2304-kmax4096 n2560-kmax16384 n2816-kmax65536}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
# op 15's pairs (ffi/build.rs, PQP-0051): each pool set's selftest.json and its RAGEQUIT-PUB proofs, none at a commit
# before the pool (L0 review V-1)
POOL_ST=$(git -C "$ROOT" ls-tree -r --name-only "$REV" -- smartcontracts/vectors/pqz-pool |
    grep -E '/(selftest\.json|proofs/RAGEQUIT-PUB-A0C0L0U0-[a-z0-9]+\.bin\.json)$' || true)
# falcon-rs (fndsa-precompile FP-15): the archive holds no vendor/ tree, so scripts/vendor.sh (and vendor/'s tracked
# notes) come with it and install the core group into it, checked, before any build; the Dockerfile's rust stage checks
# the copy it is given again before cargo. A commit without scripts/vendor.sh in its tree builds without falcon-rs.
# shellcheck disable=SC2086 # one path per word: the repository paths hold no space
git -C "$ROOT" archive "$REV" LICENSE pqz-core smartcontracts/vectors/pqz $POOL_ST \
    $(git -C "$ROOT" ls-tree -r --name-only "$REV" -- scripts/vendor.sh vendor smartcontracts/vectors/fndsa/verify.json \
        smartcontracts/vectors/fndsa-multi/vectors.json) |
    tar -x -C "$T"
if [ -f "$T/scripts/vendor.sh" ]; then
    { sh "$T/scripts/vendor.sh" install core && sh "$T/scripts/vendor.sh" check core; } >"$T/vendor.log" 2>&1 || {
        tail -n 20 "$T/vendor.log"
        echo "# ffi-hashes: VENDOR-FAILED (scripts/vendor.sh install core, check core)"
        exit 1
    }
    echo "# vendor core installed and checked: $(grep -o 'falcon-rs-[0-9.]* OK (tree [0-9a-f]*)' "$T/vendor.log" | sort -u | tr '\n' ' ')"
fi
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
        [ -n "$rustc" ] || rustc='rust stage from the build cache (no rustc line)'
    else
        got=BUILD-FAILED rustc=''
        tail -n 20 "$T/build-$s.log"
    fi
    if [ "$got" = "$exp" ]; then eq=yes; else
        eq=NO
        bad=1
    fi
    echo "$s | $got | $exp | $eq${rustc:+ | $rustc}"
done
exit $bad
