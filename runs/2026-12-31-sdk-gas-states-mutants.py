# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the SDK's gas figures by the state of the account and of the payment (CLI-SDK-0009's Change of 2026-12-31): DEBIT (a
PQZ debit's waiting entries, its last blob, its state words, its auditor's record, the proof a token logs, a first debit's second
word, the compact row on a compact token, the legs a decoy fee pays, a hidden deposit's parts) and AUDITED (a Zether transfer that names an
auditor, the compact entry named where the inline one does not fit, and a second auditor's own form). One list per task, chosen by SGS_TASK=<id>; record
runs/2026-12-31-sdk-gas-states-<id>-mutants.txt (full output in the git-ignored .log beside it). runs/mutants_lib.py on
scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text.
Usage: SGS_TASK=<id> python3 runs/2026-12-31-sdk-gas-states-mutants.py check | run [name ...]. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

# SGS_FEATURES: fewer of them, for rows of one module where every one is more than the build's 3 GB
FEATURES = os.environ.get(
    "SGS_FEATURES",
    "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,"
    "pqchat-records,near,algorand,cosmos,aptos,solana,soroban,sui,ton",
)
SRC = "clients/scaas-sdk/src/"
FIT = SRC + "confidential/zether_tax_fit.rs"
GAS, QUOTE, PREPARED = SRC + "op/gas.rs", SRC + "op/quote.rs", SRC + "op/prepared.rs"
READ, HIDDEN, ZETHER = (SRC + f"confidential/{x}.rs" for x in ("pqz", "pqz_pool/hidden", "zether"))
RUN = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"


def sdk(target, name):
    """One test of the SDK, by its name in one target."""
    return f"cd clients/scaas-sdk && {RUN} --features {FEATURES} {target} -- --exact {name}"


_COUNTS = sdk("--test confidential_pqz", "pqz_debit_quote_counts_its_waiting_entries")
_STATES = sdk("--lib", "op::gas::tests::a_pqz_debit_is_quoted_by_the_state_of_its_account")
_PARTS = sdk("--lib", "confidential::pqz::tests::a_debits_parts_are_its_accounts_words")
_PATH = sdk("--test confidential_pqz", "an_offchain_debit_is_its_paths_row_and_its_accounts_state")
_SETTINGS = sdk("--test confidential_pqz", "a_quote_reads_the_tokens_settings")
_PAID = sdk("--lib", "op::gas::tests::a_fee_paid_to_every_leg_is_counted")
_DEPOSIT = sdk("--test confidential_pqz_pool", "a_step_one_counts_its_waiting_entries")
_OFFER = sdk("--test confidential", "zether_audited_payees_above_the_block_are_offered_the_compact_entry")
_SECOND = sdk("--lib", "confidential::zether_tax::tests::second::second_transfer_quoted_by_its_own_form")
_INLINE = sdk("--test confidential", "zether_multi_above_a_cap_refused_before_the_proof")
_NAMED = sdk("--lib", "op::gas::tests::a_transfer_is_audited_by_the_auditor_it_names")

_OWN = "    let variants = match variants.is_empty() && super::gas::audited((key.0, key.1), message) {"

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
            [(READ, "self.credits + u64::from(words == 0 && blob)", "u64::from(words == 0 && blob)")],
            _COUNTS,
            "op 1:",
        ),
        (
            "the-last-blob-free",
            [(READ, "self.credits + u64::from(words == 0 && blob)", "self.credits")],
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
        (
            "the-proof-log-free",
            [(READ, '("pqz.log", u64::from(field(&self.slot0, "proofStore") == 1))', '("pqz.log", 0)')],
            _SETTINGS,
            "panicked",
        ),
        (
            "a-first-debits-second-word-free",
            [(READ, '("pqz.version", u64::from(self.first_at_version()))', '("pqz.version", 0)')],
            _PARTS,
            "left",
        ),
        (
            "every-debit-at-a-later-version",
            [(READ, 'num("keyVersion") != Some(0) && first', 'num("keyVersion") != Some(0) || first')],
            _PARTS,
            "left",
        ),
        (
            "the-inline-row-on-a-compact-token",
            [(PREPARED, "        let row = match compact && inline {", "        let row = match compact && inline && false {")],
            _SETTINGS,
            "panicked",
        ),
        (
            "the-legs-paid-for-nothing",
            [(GAS, 'true => len(args.get("legs"))?.checked_add(1)?,', "true => 0,")],
            _PAID,
            "panicked",
        ),
        (
            "the-ledgers-pool-not-paid",
            [(GAS, 'true => len(args.get("legs"))?.checked_add(1)?,', 'true => len(args.get("legs"))?,')],
            _PAID,
            "panicked",
        ),
        (
            "a-row-without-the-paid-legs-answers",
            [(GAS, "is_some_and(|n| n > 0) && !named(&b.per_item_also)", "is_some_and(|n| n > 0) && false && !named(&b.per_item_also)")],
            _PAID,
            "panicked",
        ),
        (
            "a-hidden-deposits-check-without-its-entries",
            [(HIDDEN, "(0, &by), own_step, &parts, &later)?;", "(0, &by), own_step, &[], &later)?;")],
            _DEPOSIT,
            "50000000",
        ),
        (
            "a-hidden-deposits-quote-without-its-entries",
            [(HIDDEN, "    reads.debits(sdk, &r.chain, of, Some(&variant), &shape, &parts)?;\n", "    let _ = (of, variant, shape);\n")],
            _DEPOSIT,
            "panicked",
        ),
        (
            "an-offchain-debit-at-a-precompiles-row",
            [(PREPARED, "            .or(offchain.then_some(super::gas::offchain(true, self.sealed)))\n", "            .or(None.filter(|_| offchain))\n")],
            _PATH,
            "op 1:",
        ),
        (
            "an-offchain-debits-entries-at-a-precompiles-row",
            [
                (
                    PREPARED,
                    "            .or(offchain.then_some(super::gas::offchain(true, self.sealed)))\n",
                    "            .or((offchain && parts.iter().all(|p| p.1 == 0)).then_some(super::gas::offchain(true, self.sealed)))\n",
                )
            ],
            _PATH,
            "op 1:",
        ),
        (
            "an-opening-accounts-counter-unread",
            [(READ, "            Some(n) => n == 0,\n", "            Some(_) => true,\n")],
            _PARTS,
            "left",
        ),
        (
            "an-opening-accounts-first-debit-free",
            [(READ, "            Some(n) => n == 0,\n", "            Some(_) => false,\n")],
            _PARTS,
            "left",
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
        (
            "the-direct-row-over-a-forms-own",
            [(QUOTE, _OWN, _OWN.replace("variants.is_empty() && ", ""))],
            _SECOND,
            "panicked",
        ),
        (
            "the-inline-row-where-the-compact-one-is-missing",
            [(QUOTE, _OWN, _OWN.replace("variants.is_empty() && ", ""))],
            _INLINE,
            "the inline row alone",
        ),
        (
            "a-second-auditors-paid-legs-not-counted-before-the-proof",
            [(FIT, "(item == PAID_LEGS).then_some(paid_legs)", "None.filter(|_: &u64| item.len() as u64 > paid_legs)")],
            _SECOND,
            "GasCountUnknown",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("SGS_TASK", "")
    if task not in TASKS:
        sys.exit(f"SGS_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-31-sdk-gas-states")
