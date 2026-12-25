# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the cooperative exit's handoff signature in ua-rs (PQP-0030, PQP-0116: op 12's statement rebuilt, its proof
verified before the depositor signs); record runs/2026-12-25-pqz-l3-op12-handoff-mutants.txt (full output in the git-ignored
.log beside it). runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text.
Usage: python3 -I runs/2026-12-25-pqz-l3-op12-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

UA = "clients/ua-rs"
_E = f"{UA}/src/facade/pqz_pool/exit.rs"
_VERIFY = "    verified(12, &stmt, a.proof)?;"


def _t(name):
    return (
        f"cd {UA} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors"
        f" --test pqz_pool_withdraw {name}"
    )


_CHANGED = _t("handoff_with_other_keyversion_or_openingshash_refused")
_FAULT = _t("handoff_proof_bounded_before_verify_and_a_fault_signs_nothing")

MUTANTS = [
    (
        "handoff-proof-not-verified",
        [(_E, _VERIFY, "    let _ = verified(12, &stmt, a.proof);")],
        _CHANGED,
        "keyVersion",
    ),
    (
        "handoff-mode-always-lineage",
        [(_E, "u64_word(d.chain_id), a.creator, op, body)?;", "u64_word(d.chain_id), false, op, body)?;")],
        _CHANGED,
        "the other ragequitMode",
    ),
    ("handoff-reads-unstated", [(_E, "    agreed(a.reads_agreed)?;\n", "")], _CHANGED, "reads not agreed"),
    (
        "handoff-proof-unbounded",
        [(_E, "if a.proof.is_empty() || Some(a.proof.len()) > most {", "if a.proof.is_empty() || most.is_none() {")],
        _FAULT,
        "over it",
    ),
    ("handoff-any-payout", [(_E, ' || number(op, "payout")? != 1 {', " {")], _FAULT, "payout 2"),
    (
        "handoff-fault-as-refusal",
        [(_E, _VERIFY, "    verified(12, &stmt, a.proof).map_err(|_| Error::Argument)?;")],
        _FAULT,
        "NotReady",
    ),
]

if __name__ == "__main__":
    main("handoff", MUTANTS, prefix="2026-12-25-pqz-l3-op12")
