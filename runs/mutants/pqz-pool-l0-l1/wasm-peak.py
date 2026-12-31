# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0/L1 plan's Task 30 re-measure, part C (owner 2026-12-09; POOL_TASK=wasm-peak): run_wasm.mjs --expect, the
wasm32 prover's peak per relation against its recorded figure (PQP-0052). Killed by peak_check.sh at n2304-kmax4096 on
case 39 (op 10 WithdrawHidden P2), the wasm built by `cargo build --release --offline -j2 --target wasm32-unknown-unknown
--lib --no-default-features --features set-n2304-kmax4096` into target/n2304-kmax4096-wasm."""

RW = "pqz-core/research/prove-cost/run_wasm.mjs"

# the figure is recorded from the same wasm first: the mutants are of the comparison, and the dated record of 2026-12-09
# is of the prover of that day
CHECK = (
    "cd pqz-core/research/prove-cost && ${CAPPED:-../../../scripts/capped} sh -c '"
    "W=target/n2304-kmax4096-wasm/wasm32-unknown-unknown/release/prove_cost.wasm; T=$(mktemp -d) &&"
    ' node run_wasm.mjs "$W" --dry --cases 39 --record "$T/peaks.json" && sh peak_check.sh "$W" "$T/peaks.json" 39;'
    " rc=$?; rm -rf \"$T\"; exit $rc'"
)

MUTANTS = [
    # the comparison gone: every figure passes
    ("expect-never-compares", [(RW, "  if (expect && expect[name] !== peak) {", "  if (expect && false) {")], CHECK, "FAIL a wrong figure passed"),
    # a mismatch printed but not counted in the exit code
    ("expect-not-in-rc", [(RW, "process.exit(bad > 0 || wrong > 0 || ran === 0 ? 1 : 0);", "process.exit(bad > 0 || ran === 0 ? 1 : 0);")], CHECK, "FAIL a wrong figure passed"),
]
