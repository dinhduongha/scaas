#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The release build (controller call 21, owner ruling 2026-12-13; PQZ pool L2 plan, Task 1): foundry.toml's
# [profile.release], the faces of kinds 5 and 13 (WrappedPqzToken, WrappedPqzRegulatedToken) on via-IR and every other
# contract on legacy codegen. Runs CMD with FOUNDRY_PROFILE=release and the build's own directories, FOUNDRY_OUT (default
# out/release) and FOUNDRY_CACHE_PATH (default cache/release), never the default build's out/ and cache/ (refused by
# name). A directory pair last built by another profile, or under another [profile.release] block, is removed before CMD
# runs (its stamp, <cache>/release.stamp, differs or is missing): forge nests a second profile's artefact beside a stale
# one and `File.sol:Name` then reads the stale one (Task 1's run file), so a switch always starts clean. After CMD, each
# of the two faces' artefacts that exists must be a via-IR build at its flat path, else rc 1 by name.
# Every deploy and verify path runs under it (deploy.sh evm, verify-blockscout.sh, script/onchain/verify.sh, matrix.sh's
# PQ groups, the CI job contract-evm-release); the forge suites stay on the default build.
#   script/release.sh CMD [ARG...]        from smartcontracts/evm, e.g. script/release.sh forge build src --sizes --json
#   script/release.sh --self-test         the stamp and the artefact check on a temporary project
set -eu
EVM=$(cd "$(dirname "$0")/.." && pwd)
FACES="pqz/WrappedPqzToken regulated/WrappedPqzRegulatedToken"

# stamp <foundry.toml>: the [profile.release] block's digest (the block up to the next section)
stamp() { sed -n '/^\[profile\.release\]/,/^\[/{/^\[profile\.release\]/p;/^\[/!p}' "$1" | sha256sum | cut -c1-64; }

# prepare <root>: the release directories under <root>, cleaned on a stamp mismatch; prints nothing
prepare() {
    case "$FOUNDRY_OUT" in out | out/ | ./out | ./out/) echo "[release] FOUNDRY_OUT=$FOUNDRY_OUT is the default build's: refused" >&2 && return 2 ;; esac
    case "$FOUNDRY_CACHE_PATH" in cache | cache/ | ./cache | ./cache/) echo "[release] FOUNDRY_CACHE_PATH=$FOUNDRY_CACHE_PATH is the default build's: refused" >&2 && return 2 ;; esac
    o=$FOUNDRY_OUT c=$FOUNDRY_CACHE_PATH
    case "$o" in /*) ;; *) o=$1/$o ;; esac
    case "$c" in /*) ;; *) c=$1/$c ;; esac
    want="release $(stamp "$1/foundry.toml")"
    if [ "$(cat "$c/release.stamp" 2>/dev/null || true)" != "$want" ]; then
        [ ! -e "$o" ] && [ ! -e "$c" ] || echo "[release] $FOUNDRY_OUT and $FOUNDRY_CACHE_PATH: another build's (stamp), removed" >&2
        rm -rf "$o" "$c"
        mkdir -p "$c"
        printf '%s\n' "$want" >"$c/release.stamp"
    fi
}

# faces <root>: each face artefact present is a via-IR build at its flat path, no profile twin nested beside it
faces() {
    o=$FOUNDRY_OUT
    case "$o" in /*) ;; *) o=$1/$o ;; esac
    for f in $FACES; do
        n=${f#*/}
        if [ -d "$o/$f.sol" ]; then
            echo "[release] FAIL $n: a nested artefact $FOUNDRY_OUT/$f.sol (two profiles in one build)" >&2
            return 1
        fi
        a=$o/$n.sol/$n.json
        [ -f "$a" ] || continue
        python3 -I -c 'import json, sys; sys.exit(0 if json.load(open(sys.argv[1]))["metadata"]["settings"].get("viaIR") is True else 1)' "$a" ||
            {
                echo "[release] FAIL $n: $FOUNDRY_OUT/$n.sol/$n.json is not a via-IR build" >&2
                return 1
            }
    done
}

if [ "${1:-}" = --self-test ]; then
    T=$(mktemp -d)
    trap 'rm -rf "$T"' EXIT
    printf '[profile.default]\nsrc = "src"\n\n[profile.release]\nvia_ir = false\n\n[fmt]\nx = 1\n' >"$T/foundry.toml"
    export FOUNDRY_OUT=out/release FOUNDRY_CACHE_PATH=cache/release
    prepare "$T"
    s1=$(cat "$T/cache/release/release.stamp")
    mkdir -p "$T/out/release/WrappedPqzToken.sol"
    prepare "$T"
    [ -d "$T/out/release/WrappedPqzToken.sol" ] || { echo "self-test: a matching stamp cleaned" && exit 1; }
    sed -i 's/via_ir = false/via_ir = true/' "$T/foundry.toml"
    prepare "$T" 2>/dev/null
    [ ! -d "$T/out/release/WrappedPqzToken.sol" ] && [ "$(cat "$T/cache/release/release.stamp")" != "$s1" ] ||
        { echo "self-test: a changed block did not clean" && exit 1; }
    sed -i 's/x = 1/x = 2/' "$T/foundry.toml"
    s2=$(cat "$T/cache/release/release.stamp")
    [ "release $(stamp "$T/foundry.toml")" = "$s2" ] || { echo "self-test: another section moved the stamp" && exit 1; }
    mkdir -p "$T/out/release/WrappedPqzToken.sol"
    echo '{"metadata":{"settings":{"viaIR":true}}}' >"$T/out/release/WrappedPqzToken.sol/WrappedPqzToken.json"
    faces "$T"
    echo '{"metadata":{"settings":{}}}' >"$T/out/release/WrappedPqzToken.sol/WrappedPqzToken.json"
    ! faces "$T" 2>/dev/null || { echo "self-test: a legacy face passed" && exit 1; }
    echo '{"metadata":{"settings":{"viaIR":true}}}' >"$T/out/release/WrappedPqzToken.sol/WrappedPqzToken.json"
    mkdir -p "$T/out/release/pqz/WrappedPqzToken.sol"
    ! faces "$T" 2>/dev/null || { echo "self-test: a nested twin passed" && exit 1; }
    FOUNDRY_OUT=out
    ! prepare "$T" 2>/dev/null || { echo "self-test: the default out/ was accepted" && exit 1; }
    echo "release.sh self-test ok"
    exit 0
fi

[ $# -ge 1 ] || {
    echo "usage: script/release.sh CMD [ARG...] | --self-test" >&2
    exit 2
}
export FOUNDRY_PROFILE=release
export FOUNDRY_OUT="${FOUNDRY_OUT:-out/release}" FOUNDRY_CACHE_PATH="${FOUNDRY_CACHE_PATH:-cache/release}"
prepare "$EVM"
rc=0
"$@" || rc=$?
faces "$EVM" || [ "$rc" != 0 ] || rc=1
exit "$rc"
