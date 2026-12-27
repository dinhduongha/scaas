#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# PQZ pool L4 Task 36: the SDK's pool operations landing on a local Nethermind copy (tests/pqz_pool_landing.rs). UNAUDITED.
#   clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh build            the release contracts and the provers
#   clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh run [config ...]  soft and precompile, the default both
# The copies, their limits and their end are smartcontracts/evm/script/onchain/ragequitfit.sh's (Docker with memory limits, the
# pool image at the set, never the live SCaaS testnet); this only names what runs over them. One heavy job: nothing beside it.
# Env: CAPPED_MEM (4G here), CAPPED_SLOT, and that script's own. Progress lines on stdout, the full output in FIT_DIR.
set -eu
W=$(cd "$(dirname "$0")/../../.." && pwd)
CMD=${1:?build or run}
shift
SET=$(sed -n 's/.*string internal constant NAME = "\(.*\)";/\1/p' "$W/smartcontracts/evm/src/pqz/PqzSet.sol")
export FIT_DRIVER="$W/clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.py"
export FIT_DIR="${FIT_DIR:-$W/scratchpad/pqz-pool-l4-landing}" CAPPED_MEM="${CAPPED_MEM:-4G}"
[ $# -gt 0 ] || set -- soft precompile
# offchain has no plugin and no verifier service here: Task 24's service comes with the node's round
for c in "$@"; do [ "$c" != offchain ] || { echo "LANDING_CONFIG_REFUSED offchain" >&2 && exit 2; }; done
exec sh "$W/smartcontracts/evm/script/onchain/ragequitfit.sh" "$CMD" "$SET" "$@"
