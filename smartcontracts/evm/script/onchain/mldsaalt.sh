#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Group `mldsaalt` (round 3zh, owner 2026-11-15, MD-8): script/onchain/MldsaAlt.s.sol, a throwaway gen-1 UA registry built by
# DeployBase in the OPPOSITE `MLDSA_PRECOMPILE` mode of the target's main deploy (its deploy JSON's `mldsa_precompile`; a book
# from before 3zh: `on`), with its own DEPLOY_SALT per run (F-10), and the same ML-DSA cases (cache parts, register, verify, the
# UAKeyNotCached refusals; on a precompile the cache's UAKeyCache refusal). For `on`, script/pq_verifiers.py (PQ_VERIFIERS=mldsa)
# sends the ML-DSA wrappers first with that salt (FP-9: those the chain profile lists as active); where it lists none (anvil)
# the `on` side is not run, by name. From smartcontracts/evm, under matrix.sh (compiled there: out/onchain-mldsaalt). Short lines on stdout; full output in
# the git-ignored logs of run.sh / this group.
set -eu
: "${NET:?}" "${RPC:?}" "${DEPLOY_JSON:?}" "${PRIVATE_KEY:?}"
OUTD=${MATRIX_OUT:-runs/$(date +%Y-%m-%d)-matrix}
mkdir -p "$OUTD"
L=$OUTD/mldsaalt-$NET.log
main=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1])).get("mldsa_precompile", "on"))' "$DEPLOY_JSON")
alt=on
[ "$main" = on ] && alt=off
# deploy sets (owner 2026-11-16: option 2, one chain, two deploy sets): on a chain with both sets the on side is the set
# mldsa-on itself, checked by real transactions (a forge script is refused against it in its simulation: no ML-DSA
# precompile in forge's EVM); the forge matrix's set mldsa-off runs the off side here
if [ "${DEPLOY_SET:-}" = mldsa-off ]; then
    alt=off
    echo "[$NET/mldsaalt] deploy set mldsa-off: the throwaway registry off; the on side is the deploy set mldsa-on (real transactions)"
fi
# reset 5: the main deploy's PqzKeyVerifier for the throwaway registry's 0x0142 (DeployBase's gen-1 gate refuses a registry
# without it where the PQZ precompile answers); none in a book without one (anvil)
PQZ_KEY_VERIFIER=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1])).get("pqz_key_verifier", ""))' "$DEPLOY_JSON")
[ -n "$PQZ_KEY_VERIFIER" ] && export PQZ_KEY_VERIFIER || unset PQZ_KEY_VERIFIER
# owner X1: the throwaway registry's txGasCap is the book's `tx_gas_cap` (MldsaAlt reads TX_GAS_CAP); a book without one keeps
# the caller's TX_GAS_CAP, and none at all is refused by name in DeployBase
cap=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1])).get("tx_gas_cap", ""))' "$DEPLOY_JSON")
[ -z "$cap" ] || export TX_GAS_CAP="$cap"
MLDSAALT_SALT=$(cast keccak "scaas.onchain.mldsaalt.$NET.$(date +%s).$$")
export MLDSAALT_SALT MLDSA_PRECOMPILE=$alt
echo "[$NET/mldsaalt] main deploy MLDSA_PRECOMPILE=$main: the throwaway registry $alt"
if [ "$alt" = on ]; then
    PV=$(FOUNDRY_OUT=out/onchain-mldsaalt DEPLOY_SALT=$MLDSAALT_SALT PQ_VERIFIERS=mldsa python3 -I script/pq_verifiers.py "$RPC" 2>>"$L") ||
        {
            echo "[$NET/mldsaalt] FAIL pq_verifiers.py: $(tail -1 "$L")"
            exit 1
        }
    printf '%s\n' "$PV" | grep '^\[deploy\]' | sed "s/^/[$NET\/mldsaalt] /" || true
    # the sender prints each ML-DSA wrapper it found or created; MldsaAlt.s.sol finds them by address (FP-9)
    n=$(printf '%s\n' "$PV" | grep -cE '^\[deploy\] pq-verifiers mldsa(44|65|87) wrapper 0x[0-9a-fA-F]{40} (created|present)$' || true)
    if [ "$n" = 0 ]; then
        echo "[$NET/mldsaalt] not run: the on side needs an ML-DSA wrapper, the chain profile lists none as active here"
        exit 0
    fi
fi
sh script/onchain/run.sh "$NET" MldsaAlt --tc MldsaAlt
