#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Group `mldsaalt` (round 3zh, owner 2026-11-15, MD-8): script/onchain/MldsaAlt.s.sol, a throwaway gen-1 UA registry built by
# DeployBase in the OPPOSITE `MLDSA_PRECOMPILE` mode of the target's main deploy (its deploy JSON's `mldsa_precompile`, on or
# off; pq-kind-path KP-20: a deploy on its profile's pqPaths, or a field missing, refused by name), with its own DEPLOY_SALT
# per run (F-10), and the same ML-DSA cases (cache parts, register, verify, the
# UAKeyNotCached refusals; on a precompile the cache's UAKeyCache refusal) and, FP-11, both flags flipped: the five PQ verify
# kinds (script/onchain/mldsaalt.py). For `on`, script/pq_verifiers.py (PQ_VERIFIERS=kinds) sends the wrappers first with that
# salt (FP-9: those the chain profile lists as active), a skip printed per kind without one; where it lists none (anvil)
# the `on` side is not run, by name. From smartcontracts/evm, under matrix.sh (compiled there: out/onchain-mldsaalt). Short lines on stdout; full output in
# the git-ignored logs of run.sh / this group.
set -eu
python3 -I script/deploybook.py both-max-payees >/dev/null # SAU-0022: the PQZ releases' payee cap, refused before any send
: "${NET:?}" "${RPC:?}" "${DEPLOY_JSON:?}" "${PRIVATE_KEY:?}"
OUTD=${MATRIX_OUT:-runs/$(date +%Y-%m-%d)-matrix}
mkdir -p "$OUTD"
L=$OUTD/mldsaalt-$NET.log
# pq-kind-path KP-20: each field on or off; a deploy on its profile's pqPaths (profile) is refused PQ_FLAG_WITH_PATHS, a
# missing field PQ_FLAG_FIELD, before anything is sent
main=$(python3 -I script/onchain/mldsaalt.py --main "$DEPLOY_JSON") || {
    echo "[$NET/mldsaalt] FAIL: the main deploy's flag fields refused (above); nothing sent"
    exit 1
}
# both flags flipped (fndsa-precompile FP-11), script/onchain/mldsaalt.py; deploy sets (owner 2026-11-16: option 2, one chain,
# two deploy sets): on a chain with both sets the on side is the set mldsa-on itself, checked by real transactions (a forge
# script is refused against it in its simulation: no PQ precompile in forge's EVM); the forge matrix's set mldsa-off runs
# the off side here
flags=$(python3 -I script/onchain/mldsaalt.py "$DEPLOY_JSON" "${DEPLOY_SET:-}")
[ "${DEPLOY_SET:-}" != mldsa-off ] ||
    echo "[$NET/mldsaalt] deploy set mldsa-off: the throwaway registry off; the on side is the deploy set mldsa-on (real transactions)"
# reset 5: the main deploy's PqzKeyVerifier for the throwaway registry's 0x0142 (DeployBase's gen-1 gate refuses a registry
# without it where the PQZ precompile answers); none in a book without one (anvil)
PQZ_KEY_VERIFIER=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1])).get("pqz_key_verifier", ""))' "$DEPLOY_JSON")
[ -n "$PQZ_KEY_VERIFIER" ] && export PQZ_KEY_VERIFIER || unset PQZ_KEY_VERIFIER
# owner X1: the throwaway registry's txGasCap is the book's `tx_gas_cap` (MldsaAlt reads TX_GAS_CAP); a book without one keeps
# the caller's TX_GAS_CAP, and none at all is refused by name in DeployBase
cap=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1])).get("tx_gas_cap", ""))' "$DEPLOY_JSON")
[ -z "$cap" ] || export TX_GAS_CAP="$cap"
MLDSAALT_SALT=$(cast keccak "scaas.onchain.mldsaalt.$NET.$(date +%s).$$")
export MLDSAALT_SALT
for kv in $flags; do export "${kv?}"; done
echo "[$NET/mldsaalt] main deploy (MLDSA_PRECOMPILE FNDSA_PRECOMPILE) $main: the throwaway registry $flags"
if [ "$MLDSA_PRECOMPILE" = on ] || [ "$FNDSA_PRECOMPILE" = on ]; then
    PV=$(FOUNDRY_OUT=out/onchain-mldsaalt DEPLOY_SALT=$MLDSAALT_SALT PQ_VERIFIERS=kinds python3 -I script/pq_verifiers.py "$RPC" 2>>"$L") ||
        {
            echo "[$NET/mldsaalt] FAIL pq_verifiers.py: $(tail -1 "$L")"
            exit 1
        }
    printf '%s\n' "$PV" | grep '^\[deploy\]' | sed "s/^/[$NET\/mldsaalt] /" || true
    # the sender prints each wrapper it found or created; MldsaAlt.s.sol finds them by address (FP-9); a skip per kind
    n=0
    for k in mldsa44 mldsa65 mldsa87 fndsa512 fndsa1024; do
        if printf '%s\n' "$PV" | grep -qE "^\[deploy\] pq-verifiers $k wrapper 0x[0-9a-fA-F]{40} (created|present)$"; then
            n=$((n + 1))
        else
            echo "[$NET/mldsaalt] skip $k precompile side: no wrapper (its flag off, or the chain profile does not list it as active here)"
        fi
    done
    if [ "$n" = 0 ]; then
        echo "[$NET/mldsaalt] not run: the on side needs a PQ wrapper, the chain profile lists none as active here"
        exit 0
    fi
fi
sh script/onchain/run.sh "$NET" MldsaAlt --tc MldsaAlt
