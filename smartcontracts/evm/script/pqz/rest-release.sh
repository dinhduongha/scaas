#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# REST over the release build's via-IR faces (CTR-PQZ-0028, its Change of verifier-rest-figures). The forge suites run the
# legacy build, so the faces of kinds 5, 12 and 13 are measured here: per set, in its lane (lanes.sh), the three faces built by
# script/release.sh, then test/pqz/pool/PqzPoolRest.t.sol test_offchainRest_releaseFaces on them. It holds the measured
# figure equal to the pinned one (test/vectors/pqz-pool-gas/<set>.json pqz_pool_release_rest_standard) and at most REST.
# The build writes and the test reads one directory, out/release, whatever FOUNDRY_OUT the caller has; the lane's lock is
# held from the copy to the end of the measurement; a set passes only where that one test ran and passed (a skip, or no
# test, is a failure). Its own check: script/pqz/test_rest_release.py.
#   script/pqz/rest-release.sh <set> [<set> ...]                         from smartcontracts/evm
#   POOL_GAS_WRITE=true script/pqz/rest-release.sh <set>                 writes the pin in the lane and copies it back; the old
#                                    figure is taken out first, so a set that failed has no figure, not an old one
#   script/pqz/rest-release.sh --in-lane                                 the two steps, inside a lane that lanes.sh holds
# forge runs through scripts/capped (directly inside one, as lanes.sh). UNAUDITED tooling.
set -eu
cd "$(dirname "$0")/../.."
EVM=$PWD ROOT=$(cd ../.. && pwd)
LANES=${LANES_DIR:-$ROOT/scratchpad/lanes}
REL=out/release
TEST=test_offchainRest_releaseFaces
[ $# -ge 1 ] || {
    awk 'NR > 2 && /^set -eu/ { exit } NR > 2' script/pqz/rest-release.sh
    exit 2
}
export FOUNDRY_TEST=test/pqz FOUNDRY_SCRIPT=test/pqz
if [ "$1" = --in-lane ]; then
    cap() { if [ -n "${CAPPED_SCOPE:-}" ]; then "$@"; else "${CAPPED:-$ROOT/scripts/capped}" "$@"; fi; }
    log=cache/rest-release.log
    mkdir -p cache
    FOUNDRY_OUT=$REL FOUNDRY_CACHE_PATH=cache/release cap script/release.sh \
        forge build src/pqz/WrappedPqzToken.sol src/regulated/NormalPqzRegulatedToken.sol \
        src/regulated/WrappedPqzRegulatedToken.sol >"$log" 2>&1 || {
        tail -n 20 "$log" >&2
        echo "[rest-release] FAIL the release build" >&2
        exit 1
    }
    for n in WrappedPqzToken NormalPqzRegulatedToken WrappedPqzRegulatedToken; do
        [ -f "$REL/$n.sol/$n.json" ] || {
            echo "[rest-release] FAIL the release build left no $REL/$n.sol/$n.json" >&2
            exit 1
        }
    done
    rc=0
    # four cases' rows pass foundry.toml's 2^33 of test gas; a row does not depend on what is left of it
    FOUNDRY_GAS_LIMIT=34359738368 POOL_REST_RELEASE=$REL FOUNDRY_OUT=out/t-pqz FOUNDRY_CACHE_PATH=cache/t-pqz cap forge test \
        --match-path test/pqz/pool/PqzPoolRest.t.sol --match-test "$TEST" -vv >"$log" 2>&1 </dev/null || rc=$?
    cat "$log"
    [ "$rc" = 0 ] || exit 1
    [ "$(grep -c "^\[PASS\] $TEST()" "$log")" = 1 ] &&
        grep -q '1 tests passed, 0 failed, 0 skipped (1 total tests)' "$log" || {
        echo "[rest-release] FAIL $TEST did not run and pass exactly once: nothing was measured" >&2
        exit 1
    }
    exit 0
fi
rc=0
for s in "$@"; do
    P=test/vectors/pqz-pool-gas/$s.json
    [ "${POOL_GAS_WRITE:-}" != true ] || python3 -I - "$EVM/$P" <<'EOF'
import json, sys

pins = json.load(open(sys.argv[1]))
pins.pop("pqz_pool_release_rest_standard", None)
open(sys.argv[1], "w").write(json.dumps(pins, indent=2))
EOF
    CAPPED=$ROOT/scripts/capped script/pqz/lanes.sh "$s" run sh script/pqz/rest-release.sh --in-lane || {
        rc=1
        echo "[rest-release] FAIL $s" >&2
        continue
    }
    [ "${POOL_GAS_WRITE:-}" != true ] || cp "$LANES/$s/smartcontracts/evm/$P" "$EVM/$P"
done
exit $rc
