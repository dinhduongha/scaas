# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the SDK's gas figures by the state of the account and of the payment (CLI-SDK-0009's Change of 2026-12-31): DEBIT (a
PQZ debit's waiting entries, its last blob, its state words, its auditor's record) and AUDITED (a Zether transfer that names an
auditor, and the compact entry named where the inline one does not fit). One list per task, chosen by SGS_TASK=<id>; record
runs/2026-12-31-sdk-gas-states-<id>-mutants.txt (full output in the git-ignored .log beside it). runs/mutants_lib.py on
scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text.
Usage: SGS_TASK=<id> python3 runs/2026-12-31-sdk-gas-states-mutants.py check | run [name ...]. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

FEATURES = (
    "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,"
    "pqchat-records,near,algorand,cosmos,aptos,solana,soroban,sui,ton"
)
SRC = "clients/scaas-sdk/src/"
GAS, QUOTE, PREPARED = SRC + "op/gas.rs", SRC + "op/quote.rs", SRC + "op/prepared.rs"
READ, DEBIT, ZETHER = (SRC + f"confidential/{x}.rs" for x in ("pqz", "pqz_debit", "zether"))
RUN = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"


def sdk(target, name):
    """One test of the SDK, by its name in one target."""
    return f"cd clients/scaas-sdk && {RUN} --features {FEATURES} {target} -- --exact {name}"


_COUNTS = sdk("--test confidential_pqz", "pqz_debit_quote_counts_its_waiting_entries")
_STATES = sdk("--lib", "op::gas::tests::a_pqz_debit_is_quoted_by_the_state_of_its_account")
_PARTS = sdk("--lib", "confidential::pqz::tests::a_debits_parts_are_its_accounts_words")
_OFFER = sdk("--test confidential", "zether_audited_payees_above_the_block_are_offered_the_compact_entry")
_NAMED = sdk("--lib", "op::gas::tests::a_transfer_is_audited_by_the_auditor_it_names")

TASKS = {
    "DEBIT": [
        (
            "the-count-dropped",
            [
                (
                    GAS,
                    "was.saturating_add(g.saturating_mul(*n))",
                    "was.saturating_add(g.saturating_mul(u64::from(*n > 0)))",
                )
            ],
            _STATES,
            "n16: None",
        ),
        (
            "the-window-not-counted",
            [(READ, 'len("pending") + u64::from(words == 0 && blob)', "u64::from(words == 0 && blob)")],
            _COUNTS,
            "op 1:",
        ),
        (
            "the-last-blob-free",
            [(READ, 'len("pending") + u64::from(words == 0 && blob)', 'len("pending")')],
            _PARTS,
            "left",
        ),
        (
            "state-words-free",
            [(READ, '("pqz.materialised", words)', '("pqz.materialised", 0)')],
            _PARTS,
            "left",
        ),
        (
            "a-list-without-a-copy",
            [(READ, "u64::from(audited && auditor_list(&self.slot0))", "u64::from(auditor_list(&self.slot0))")],
            _PARTS,
            "left",
        ),
        (
            "a-missing-part-at-the-rows-own-price",
            [
                (
                    PREPARED,
                    "Err(SdkError::GasUnquoted) => Ok(vec![super::gas::UNMEASURED.to_owned()]),",
                    "Err(SdkError::GasUnquoted) => Ok(vec![]),",
                )
            ],
            _COUNTS,
            "GasUnquoted",
        ),
    ],
    "AUDITED": [
        (
            "the-plain-row-on-an-audited-token",
            [
                (
                    QUOTE,
                    "        true => &own,\n        false => variants,",
                    "        true => variants,\n        false => variants,",
                )
            ],
            _OFFER,
            "14 payees",
        ),
        (
            "the-shape-names-no-auditor",
            [
                (
                    ZETHER,
                    'set(&mut shape, "auditorUA", json!(auditor_ua))?;',
                    'set(&mut shape, "auditorUA", json!(hex(&[0; 32])))?;',
                )
            ],
            _OFFER,
            "14 payees",
        ),
        (
            "audited-without-an-auditor",
            [
                (
                    GAS,
                    "        && ua.is_some_and(|a| a.trim_start_matches(\"0x\").bytes().any(|b| b != b'0'))",
                    "        && ua.is_some()",
                )
            ],
            _NAMED,
            "panicked",
        ),
        (
            "the-compact-entry-named-where-it-does-not-fit",
            [
                (
                    PREPARED,
                    "        if self.fits(sdk, chain, COMPACT, signer, shape, &[]).is_err() {",
                    "        if false {",
                )
            ],
            _OFFER,
            "GasAboveTxCap",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("SGS_TASK", "")
    if task not in TASKS:
        sys.exit(f"SGS_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-31-sdk-gas-states")
