# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the small round after Zether L4: AL2 (OPL-0010, 8: a paid reference is named, handed back and compared at the submit).
One list per task, chosen by AL4_TASK=<id>; record runs/2026-12-26-after-l4-small-<id>-mutants.txt (full output in the git-ignored
.log beside it). runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text.
Usage: AL4_TASK=<id> python3 runs/2026-12-26-after-l4-small-mutants.py check | run [name ...]. UNAUDITED tooling."""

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
ZTAX = "clients/scaas-sdk/src/confidential/zether_tax.rs"
PTAX = "clients/scaas-sdk/src/confidential/pqz_tax.rs"


def sdk(target, name):
    """One test of the SDK, by its name in one target."""
    run = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"
    return f"cd clients/scaas-sdk && {run} --features {FEATURES} {target} -- --exact {name}"


WRITE = sdk("--lib", "op::tests::taxpay_reference_compared_in_the_write")
ZETHER = sdk("--lib", "confidential::zether_tax::tests::taxpay_reference_compared_at_submit")
WARNS = sdk("--lib", "confidential::zether_tax::tests::ztax_warns_paid_pay_id_and_changed_account")
HIDDEN = sdk("--lib", "confidential::pool_tax::tests::pay::taxpay_reference_of_a_hidden_set")
PAID = sdk("--test confidential_tax", "tax_warns_paid_pay_id")
_LOOK = "let all = ops.iter().filter(|r| r.hidden == row.hidden).chain(main);"
_ALL = "others.iter().all(|o| p.told.iter().any(|t| t.0 == o.0))"

TASKS = {}
TASKS["AL2"] = [
    ("own-name-alone", [(STATE, " || !paying.is_none_or(told) {", " {\n            let _ = told;")], WRITE, "signed"),
    (
        "looked-up-before-the-write",
        [
            (STATE, "    let mut stale = false;\n", "    let mut stale = false;\n    let early = rows(sdk).await?;\n"),
            (STATE, _LOOK, "let all = early.iter().chain(main);"),
        ],
        WRITE,
        'left: "Ok"',
    ),
    (
        "the-payment-is-another-of-itself",
        [(STATE, "        .filter(|(of, _)| of != name)\n", "")],
        WRITE,
        "of the same payment",
    ),
    ("the-same-set-or-stale", [(STATE, _ALL, f"others.len() == p.told.len() && {_ALL}")], WRITE, "told, expired"),
    (
        "a-spent-nonce-warns-of-nothing",
        [
            (
                STATE,
                "r.end() != Some(End::Expired) && r.term",
                "!matches!(r.end(), Some(End::Expired | End::Consumed)) && r.term",
            )
        ],
        WRITE,
        "spent",
    ),
    (
        "one-that-waits-for-its-verdict-is-not-counted",
        [(STATE, "r.end() != Some(End::Expired) && r.term", "r.end() != Some(End::Expired) && !r.pending() && r.term")],
        WRITE,
        "waits",
    ),
    (
        "no-reference-is-one",
        [(STATE, "    if id.bytes().all(|b| b == b'0') {", "    if id.is_empty() {")],
        WRITE,
        'left: "PreparedStale"',
    ),
    (
        "a-hidden-set-looks-at-its-own",
        [(STATE, _LOOK, _LOOK.replace("chain(main)", "chain(main.iter().take(0))"))],
        HIDDEN,
        "the hidden set's",
    ),
    (
        "the-warning-names-nothing",
        [
            (
                ZTAX,
                'let v = format!("a payment of this wallet already carries this reference: {ops}");',
                'let v = format!("a payment of this wallet already carries this reference{}", &ops[..0]);',
            )
        ],
        ZETHER,
        "taxpay_reference_compared_at_submit",
    ),
    (
        "a-pruned-spent-nonce-warns-of-nothing",
        [(STATE, "filter(|p| p.1 != End::Expired)", "filter(|p| p.1 == End::Landed)")],
        WARNS,
        "consumed",
    ),
    (
        "any-word-confirms-all",
        [(PTAX, "match paid.iter().all(|op| shown.contains(op)) {", "match paid.is_empty() || !shown.is_empty() {")],
        PAID,
        "warning.paid",
    ),
]

if __name__ == "__main__":
    task = os.environ.get("AL4_TASK", "")
    if task not in TASKS:
        sys.exit(f"AL4_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-26-after-l4-small")
