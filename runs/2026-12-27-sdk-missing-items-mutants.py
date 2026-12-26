# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the SDK items Zether L4 left open: OPENING (MOK-0003: an `msig`'s shield to its own UA on a token with the opening),
DECIDED (CLI-SDK-0030, Change of 2026-12-27: what a row the chain decided is kept with).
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


def sdk(target, name):
    """One test of the SDK, by its name in one target."""
    run = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"
    return f"cd clients/scaas-sdk && {run} --features {FEATURES} {target} -- --exact {name}"


OPENING = sdk("--lib", "account::msig::tests::tax_msig_uses_checked_call")
DECIDED = sdk("--lib", "op::state::tests::a_decided_row_keeps_no_proof")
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
        [(STATE, "(r.raw, r.op_json, r.verdict) = (None, Value::Null, None);", "(r.raw, r.op_json) = (None, Value::Null);")],
        DECIDED,
        "landed",
    ),
    ("the-arguments-kept", [(STATE, "            words_only(&mut r.extra);\n", "")], DECIDED, "landed"),
    ("the-message-kept", [(STATE, "            words_only(&mut r.message);\n", "")], DECIDED, "landed"),
    ("the-calldata-kept", [(STATE, "            r.calldata = String::new();\n", "")], DECIDED, "landed"),
]

if __name__ == "__main__":
    task = os.environ.get("SMI_TASK", "")
    if task not in TASKS:
        sys.exit(f"SMI_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-27-sdk-missing-items")
