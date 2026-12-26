# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the SDK items Zether L4 left open: OPENING (MOK-0003: an `msig`'s shield to its own UA on a token with the opening),
DECIDED (CLI-SDK-0030, Change of 2026-12-27: what a row the chain decided is kept with), TABLE (CTR-ZTH-0034, Change of
2026-12-27: the prover's gas rows and their edges).
One list per task, chosen by SMI_TASK=<id>; record runs/2026-12-27-sdk-missing-items-<id>-mutants.txt (full output in the
git-ignored .log beside it). runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test and that test's
failure text. Usage: SMI_TASK=<id> python3 runs/2026-12-27-sdk-missing-items-mutants.py check | run [name ...]. UNAUDITED
tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

FEATURES = (
    "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,"
    "pqchat-records,near,algorand,cosmos,aptos,solana,soroban,sui,ton"
)
STATE = "clients/scaas-sdk/src/op/state.rs"
MSIG = "clients/scaas-sdk/src/account/msig.rs"
ZETHER = "clients/zether-prover/src/zether.rs"


def sdk(target, name):
    """One test of the SDK, by its name in one target."""
    run = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"
    return f"cd clients/scaas-sdk && {run} --features {FEATURES} {target} -- --exact {name}"


OPENING = sdk("--lib", "account::msig::tests::tax_msig_uses_checked_call")
DECIDED = sdk("--lib", "op::state::tests::a_decided_row_keeps_no_proof")
TABLE = (
    "cd clients/zether-prover && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features hazmat "
    "--test zether_proofs -- --exact gas_table_edges_bls12_381"
)
_ENDED = "self.ops.iter_mut().filter(|r| r.end().is_some())"

TASKS = {}
TASKS["OPENING"] = [
    ("the-flag-not-read", [(MSIG, "if token_slot0[31 - 25] != 0 {", "if false {")], OPENING, '"Argument"'),
    ("another-byte-of-the-slot", [(MSIG, "token_slot0[31 - 25]", "token_slot0[31 - 24]")], OPENING, '"Argument"'),
]
TASKS["DECIDED"] = [
    (
        "only-a-taxed-payments",
        [(STATE, _ENDED, _ENDED.replace("r.end()", "r.payment.is_some() && r.end()"))],
        DECIDED,
        "landed",
    ),
    ("a-reverted-one-too", [(STATE, _ENDED, _ENDED.replace("r.end().is_some()", "r.terminal()"))], DECIDED, "reverted"),
    ("one-under-way-too", [(STATE, _ENDED, "self.ops.iter_mut()")], DECIDED, "signed"),
    (
        "the-verdict-kept",
        [
            (
                STATE,
                "(r.raw, r.op_json, r.verdict) = (None, Value::Null, None);",
                "(r.raw, r.op_json) = (None, Value::Null);",
            )
        ],
        DECIDED,
        "landed",
    ),
    ("the-arguments-kept", [(STATE, "            words_only(&mut r.extra);\n", "")], DECIDED, "landed"),
    ("the-message-kept", [(STATE, "            words_only(&mut r.message);\n", "")], DECIDED, "landed"),
    ("the-calldata-kept", [(STATE, "            r.calldata = String::new();\n", "")], DECIDED, "landed"),
]
_FITS = "transfer_gas::<C>(mode, auditor, relayed, m) <= TX_GAS_CAP - GAS_MARGIN)"
TASKS["TABLE"] = [
    ("no-margin", [(ZETHER, _FITS, _FITS.replace(" - GAS_MARGIN", ""))], TABLE, "Bundle auditor true relayed true"),
    (
        "the-direct-column-only",
        [(ZETHER, _FITS, _FITS.replace("relayed", "false"))],
        TABLE,
        "Bundle auditor true relayed true",
    ),
    (
        "a-row-one-short",
        [(ZETHER, "14_570_507, 15_586_946, 16_610_100,", "14_570_507, 16_610_100,")],
        TABLE,
        "relayed true",
    ),
]

if __name__ == "__main__":
    task = os.environ.get("SMI_TASK", "")
    if task not in TASKS:
        sys.exit(f"SMI_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-27-sdk-missing-items")
