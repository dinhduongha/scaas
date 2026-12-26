# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the small round after Zether L4: AL2 (OPL-0010, 8: a paid reference is named, handed back and compared at the submit), S13 (§4: a pool row names
every own account that sent it).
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
SUBMIT = "clients/scaas-sdk/src/op/submit.rs"
FOLLOW = "clients/scaas-sdk/src/op/follow.rs"
POOL = "clients/scaas-sdk/src/confidential/pool_withdraw.rs"


def sdk(target, name):
    """One test of the SDK, by its name in one target."""
    run = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"
    return f"cd clients/scaas-sdk && {run} --features {FEATURES} {target} -- --exact {name}"


WRITE = sdk("--lib", "op::tests::taxpay_reference_compared_in_the_write")
ZETHER = sdk("--lib", "confidential::zether_tax::tests::taxpay_reference_compared_at_submit")
WARNS = sdk("--lib", "confidential::zether_tax::tests::ztax_warns_paid_pay_id_and_changed_account")
HIDDEN = sdk("--lib", "confidential::pool_tax::tests::pay::taxpay_reference_of_a_hidden_set")
PAID = sdk("--test confidential_tax", "tax_warns_paid_pay_id")
_POOL = "confidential::pool_withdraw::tests::"
HELD = sdk("--lib", f"{_POOL}pool_relayer_held_by_first_account")
BEFORE = sdk("--lib", f"{_POOL}pool_relayer_nonces_read_before_the_row")
SELF = sdk("--lib", f"{_POOL}self_relay_holds_its_gateway_while_it_may_land")
_READ = """        // before the rows' states, never after them
        let nonces = follow::nonces(sdk, &all).await;
"""
_OVER = "at.is_some_and(|at| at >= *block) && "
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

TASKS["S13"] = [
    (
        "the-last-own-account-alone",
        [
            (
                STATE,
                "        let held = self.tried.get_or_insert_default()",
                "        self.tried = None;\n        let held = self.tried.get_or_insert_default()",
            )
        ],
        HELD,
        "each account, its nonce",
    ),
    (
        "an-account-without-its-nonce",
        [(SUBMIT, "            noted.sent_by(who, nonce);", "            noted.sent_by(who, nonce * 0);")],
        HELD,
        "one record an account",
    ),
    (
        "the-last-nonce-not-the-higher",
        [(STATE, "        *held = nonce.max(*held);", "        *held = nonce;")],
        HELD,
        "what either copy holds",
    ),
    (
        "a-copy-drops-a-record",
        [(STATE, "in old.tried.into_iter().flatten() {", "in old.tried.into_iter().flatten().take(0) {")],
        HELD,
        "what either copy holds",
    ),
    (
        "recorded-before-the-simulation",
        [
            (
                SUBMIT,
                "                Ok(g) => {\n",
                "                Ok(g) => {\n                    row.sent_by(String::new(), 0);\n",
            )
        ],
        HELD,
        "nothing went out",
    ),
    (
        "freed-on-the-rows-own-word",
        [
            (
                POOL,
                "self.settled.contains(&r.op) &&",
                'let word = ["SimRefused", "TxFinalFailed", "TxReplaced"].contains(&r.detail.as_str());\n'
                "                (word || self.settled.contains(&r.op)) &&",
            )
        ],
        HELD,
        "the first one's stands",
    ),
    (
        "freed-on-no-answer",
        [(STATE, "tried.is_empty() || read.is_some_and(past)", "tried.is_empty() || read.is_none_or(past)")],
        HELD,
        "no answer",
    ),
    (
        "never-freed-by-a-nonce",
        [(STATE, "tried.is_empty() || read.is_some_and(past)", "tried.is_empty() || read.is_some_and(past) && false")],
        HELD,
        "both are past",
    ),
    (
        "an-older-builds-row-is-free",
        [(STATE, "            return self.raw.is_none();\n", "            return true;\n")],
        HELD,
        "an older build's row",
    ),
    (
        "an-older-builds-row-is-held-without-a-transaction",
        [(STATE, "            return self.raw.is_none();\n", "            return false;\n")],
        HELD,
        "no own account's transaction",
    ),
    (
        "the-nonces-read-after-the-row",
        [
            (POOL, _READ, ""),
            (
                POOL,
                "        let (mut rows, mut settled) = (vec![], vec![]);\n",
                "        let nonces = follow::nonces(sdk, &all).await;\n        let (mut rows, mut settled) = (vec![], vec![]);\n",
            ),
            (STATE, _OVER, "at.is_some() && *block > 0 && "),
        ],
        BEFORE,
        "lands as asked",
    ),
    (
        "the-rows-block-is-not-compared",
        [(STATE, _OVER, "at.is_some() && *block > 0 && ")],
        BEFORE,
        "behind",
    ),
    (
        "a-relayer-with-the-job-is-free",
        [(POOL, 'let moved = r.path == "self" && without;', 'let moved = r.path == "self" && (without || true);')],
        SELF,
        "its gateway holds it",
    ),
]

if __name__ == "__main__":
    task = os.environ.get("AL4_TASK", "")
    if task not in TASKS:
        sys.exit(f"AL4_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-26-after-l4-small")
