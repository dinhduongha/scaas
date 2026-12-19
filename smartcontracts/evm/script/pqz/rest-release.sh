#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# REST over the release build's via-IR faces (CTR-PQZ-0028, its Change of verifier-rest-figures). The forge suites run the
# legacy build, so the faces of kinds 5 and 13 are measured here: per set, in its lane (lanes.sh), the two faces built by
# script/release.sh, then test/pqz/pool/PqzPoolRest.t.sol test_offchainRest_releaseFaces on them. It holds the measured
# figure equal to the pinned one (test/vectors/pqz-pool-gas/<set>.json pqz_pool_release_rest_standard) and at most REST.
#   script/pqz/rest-release.sh <set> [<set> ...]                         from smartcontracts/evm
#   POOL_GAS_WRITE=true script/pqz/rest-release.sh <set>                 writes the pin in the lane and copies it back
# forge runs through scripts/capped (directly inside one, as lanes.sh). UNAUDITED tooling.
set -eu
cd "$(dirname "$0")/../.."
EVM=$PWD ROOT=$(cd ../.. && pwd)
LANES=${LANES_DIR:-$ROOT/scratchpad/lanes}
[ $# -ge 1 ] || {
    awk 'NR > 2 && /^set -eu/ { exit } NR > 2' script/pqz/rest-release.sh
    exit 2
}
export FOUNDRY_TEST=test/pqz FOUNDRY_SCRIPT=test/pqz
rc=0
for s in "$@"; do
    script/pqz/lanes.sh "$s" config >/dev/null # the lane's copy of this tree, at the set
    L=$LANES/$s/smartcontracts/evm
    set -- script/release.sh forge build src/pqz/WrappedPqzToken.sol src/regulated/WrappedPqzRegulatedToken.sol
    [ -n "${CAPPED_SCOPE:-}" ] || set -- "$ROOT/scripts/capped" "$@"
    (cd "$L" && "$@" >/dev/null)
    POOL_REST_RELEASE=out/release FOUNDRY_OUT=out/t-pqz FOUNDRY_CACHE_PATH=cache/t-pqz script/pqz/lanes.sh "$s" test \
        --match-path test/pqz/pool/PqzPoolRest.t.sol --match-test test_offchainRest_releaseFaces -vv || rc=1
    P=test/vectors/pqz-pool-gas/$s.json
    [ "${POOL_GAS_WRITE:-}" != true ] || cp "$L/$P" "$EVM/$P"
done
exit $rc
