# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the SDK items Zether L4 left open: OPENING (MOK-0003: an `msig`'s shield to its own UA on a token with the opening),
DECIDED (CLI-SDK-0030, Change of 2026-12-27: what a row the chain decided is kept with), TABLE (CTR-ZTH-0034, Change of
2026-12-27: the prover's gas rows and their edges), PREPARE (CLI-SDK-0042: the two caps before the decryption and the proof),
NOTHING (ZAP-0078, Change of 2026-12-27: nothing that a key decided decides a request), DECOYS (ARCH-POS-0015: the decoy list is
one read of one block), HOLD (OPL-0005, Change of 2026-12-27: what keeps an operation of a confidential account back), RESEND (an own transaction the
chain knows, and a nonce that is not final, are no refusals), QUOTE (what an `msig`'s quote counts),
ATTACHED (what an attached `msig` signature counts),
RESTORE (a registration that waits is none), EVENTS (CLI-SDK-0002: a note's event prints no position of the wallet's own line).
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
PREPARED = "clients/scaas-sdk/src/op/prepared.rs"
CONF = "clients/scaas-sdk/src/confidential/"
SUBMIT = "clients/scaas-sdk/src/op/submit.rs"


def sdk(target, name):
    """One test of the SDK, by its name in one target."""
    run = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"
    return f"cd clients/scaas-sdk && {run} --features {FEATURES} {target} -- --exact {name}"


OPENING = sdk("--lib", "account::msig::tests::tax_msig_uses_checked_call")
DECIDED = sdk("--lib", "op::state::tests::a_decided_row_keeps_no_proof")
PQZ = sdk("--test confidential_pqz", "pqz_multi_above_a_cap_refused_before_the_proof")
PLAIN = sdk("--test confidential", "zether_multi_above_a_cap_refused_before_the_proof")
NO_ROW = sdk("--test confidential_pqz", "pqz_multi_without_a_row_goes_on_to_its_quote")
POOL = sdk("--lib", "confidential::pool_withdraw::tests::entry_above_the_block_refused_before_the_scan")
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
    ("the-arguments-kept", [(STATE, "false => words_only(&mut r.extra),", "false => {}")], DECIDED, "landed"),
    ("the-message-kept", [(STATE, "            words_only(&mut r.message);\n", "")], DECIDED, "landed"),
    ("the-calldata-kept", [(STATE, "            r.calldata = String::new();\n", "")], DECIDED, "landed"),
]
_FITS = "fits_cap(transfer_gas::<C>(mode, auditor, relayed, m), tx_gas_cap)"
TASKS["TABLE"] = [
    ("no-margin", [(ZETHER, "gas <= cap - gas_margin(cap))", "gas <= cap)")], TABLE, "Bundle auditor true relayed false"),
    (
        "the-direct-column-only",
        [(ZETHER, _FITS, _FITS.replace("relayed", "false"))],
        TABLE.replace("gas_table_edges_bls12_381", "gas_cap_follows_the_chain"),
        "left: 7",
    ),
    (
        "a-row-one-short",
        [(ZETHER, "14_747_620, 15_776_567, 16_812_229,", "14_747_620, 16_812_229,")],
        TABLE,
        "relayed true",
    ),
]

_CAPS = "super::quote::above_caps(&sdk.limits, c, f.regular, f.whole, f.gas, l.block)"
_NONE = "signer, shape, variants)? else {\n            return Ok(());"
_COUNT = "            Err(SdkError::GasCountUnknown) => Ok(None),\n"
_PQZ = '                reads.fits(&sdk, &d.chain, (d.name, "pqz"), &d.signer, &shape, &variants)?;\n'
_PQZ_PROOF = "                let proved = call(&sdk, key, cmd, &req).await?;\n"
_ZETHER = (
    '                match p.name == "UAZetherTransfer" && variants.is_empty() {\n'
    "                    true => reads.fits_or_compact(&sdk, &p.chain, &signer, &shape)?,\n"
    "                    false => {\n"
    '                        reads.fits(&sdk, &p.chain, (p.name, "zether"), &signer, &shape, &variants)?\n'
    "                    }\n"
    "                }\n"
)
_ZETHER_PROOF = "                let proof = call(&sdk, key, p.cmd, prove).await?;\n"
TASKS["PREPARE"] = [
    (
        "pqz-after-the-proof",
        [(CONF + "pqz_debit.rs", _PQZ, ""), (CONF + "pqz_debit.rs", _PQZ_PROOF, _PQZ_PROOF + _PQZ)],
        PQZ,
        "regular, 258",
    ),
    (
        "zether-after-the-proof",
        [(CONF + "zether.rs", _ZETHER, ""), (CONF + "zether.rs", _ZETHER_PROOF, _ZETHER_PROOF + _ZETHER)],
        PLAIN,
        "regular, 6",
    ),
    ("a-literal-for-the-limit", [(PREPARED, _CAPS, _CAPS.replace("l.block", "30_000_000"))], PQZ, "block, 100"),
    (
        "a-self-relay-only",
        [
            (
                PREPARED,
                "        let c = &chain_profile;\n        " + _CAPS,
                "        let c = &chain_profile;\n        if !c.gateways.is_empty() {\n            return Ok(());\n        }\n        "
                + _CAPS,
            )
        ],
        PQZ,
        "regular, 100, true",
    ),
    (
        "a-missing-row-refused",
        [(PREPARED, _NONE, _NONE.replace("Ok(())", "Err(SdkError::GasAboveTxCap)"))],
        NO_ROW,
        "no row",
    ),
    ("regular-gas-alone", [(PREPARED, _CAPS, _CAPS.replace("f.whole", "f.regular"))], PQZ, "block, 100"),
    ("the-whole-gas-as-regular", [(PREPARED, _CAPS, _CAPS.replace("f.regular", "f.whole"))], PQZ, '"Ok"'),
    ("the-legs-not-counted", [(CONF + "zether.rs", "vec![(); r.ys.len()]", "vec![(); 1]")], PLAIN, "regular, 3"),
    (
        "a-count-past-the-row-refused",
        [(PREPARED, _COUNT, "")],
        NO_ROW,
        "GasCountUnknown",
    ),
    (
        "a-withdraw-not-held",
        [(CONF + "pool_withdraw.rs", "    reads.fits(sdk, at.chain, op, &signer, &Value::Null, &variants)?;\n", "")],
        POOL,
        "withdraw",
    ),
    (
        "a-ragequit-not-held",
        [(CONF + "pool_ragequit.rs", "    fits(false).or_else(|_| fits(true))?;\n", "")],
        POOL,
        "ragequit",
    ),
    (
        "a-hidden-deposit-not-held",
        [(CONF + "pool_deposit.rs", "    reads.fits(sdk, &r.chain, op, &signer, &Value::Null, &variants)?;\n", "")],
        POOL,
        "deposit",
    ),
]

NOTES = CONF + "pool_notes.rs"
RECOVER = "clients/ua-rs/src/wallet/pool/recover.rs"
_NOTES_TEST = "confidential::pool_notes::tests::"
REFUSED = sdk("--lib", _NOTES_TEST + "refused_spend_record_asks_what_any_reader_asks")
HEAD = sdk("--lib", _NOTES_TEST + "head_contradicted_by_the_read_waits")
ABOVE = sdk("--lib", "confidential::pool_read::tests::change_not_above_the_one_before_is_a_failed_read")
TAXED = sdk("--lib", "confidential::pool_tax::tests::zpool_tax_refused_record_waits")


def ua(name):
    """One test of ua-rs's pool recovery."""
    run = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors"
    return f"cd clients/ua-rs && {run} --test zether_pool_recover -- --exact {name}"


_WAITS = "Err(SdkError::Ua(scaas_ua::wallet::Error::Argument)) => st.waits(root, i),"
_LIE = "            if !matches!(kind, 1 | 3..=6) || ci <= n.at {\n                line.end = LineEnd::Waiting(ci);\n"
_LIVE = "S::Waiting => ZetherAnonAmount::Unknown,"
TASKS["NOTHING"] = [
    (
        "a-refused-tax-record-ends-the-scan",
        [(NOTES, _WAITS, _WAITS.replace("st.waits(root, i)", "return Err(SdkError::Argument)"))],
        TAXED,
        "Argument",
    ),
    (
        "a-refused-record-ends-the-scan",
        [
            (NOTES, _WAITS, _WAITS.replace("st.waits(root, i)", "return Err(SdkError::Argument)")),
            (RECOVER, _LIE, _LIE.split("{\n")[0] + "{\n                return Err(Error::Argument);\n"),
        ],
        REFUSED,
        "ours true: scan 2",
    ),
    (
        "a-refused-record-ends-the-run",
        [(RECOVER, _LIE, _LIE.split("{\n")[0] + "{\n                return Err(Error::Argument);\n")],
        ua("change_index_not_above_the_spent_one_waits"),
        "the run refused",
    ),
    (
        "an-unlisted-version-ends-the-run",
        [
            (
                RECOVER,
                "                    Err(Error::Argument) => LineRoot::Continued,\n                    Err(e) => return Err(e),\n                },\n                spends: Vec::new(),\n                end: LineEnd::Untraversed,\n                live_v: v,",
                "                    Err(e) => return Err(e),\n                },\n                spends: Vec::new(),\n                end: LineEnd::Untraversed,\n                live_v: v,",
            )
        ],
        ua("root_entry_of_an_unlisted_version_refuses_no_run"),
        "the run refused",
    ),
    (
        "any-kind-goes-to-the-walk",
        [(RECOVER, "!(1..=6).contains(&kind)\n                || ", "")],
        ua("recover_named_words_bounds"),
        "a kind the contract writes none of",
    ),
    (
        "a-false-head-shown-live",
        [(NOTES, "l.entry_name(root).filter(is_head)?;", "l.entry_name(root).filter(|_| false)?;")],
        HEAD,
        "assertion `left == right` failed: 1, spent false",
    ),
    (
        "a-false-head-shown-live-by-the-next-scan",
        [
            (
                NOTES,
                "(l.at.is_some() || l.entry.is_some_and(|(at, _)| at >= c.next))",
                "l.entry.is_some_and(|(at, _)| at >= c.next)",
            )
        ],
        HEAD,
        "assertion `left == right` failed: 2, spent false",
    ),
    (
        "a-stale-head-matched-by-a-spend-shown-stale",
        [(NOTES, "                Ok(None) if is_head(&n) => st.waits(root, i),\n", "")],
        HEAD,
        "assertion `left == right` failed: 1, spent true",
    ),
    (
        "a-waiting-line-keeps-its-live-value",
        [(NOTES, _LIVE, 'S::Waiting => amount(fld(line, "liveV")),')],
        REFUSED,
        "assertion `left == right` failed",
    ),
    (
        "a-change-below-the-one-before-taken",
        [(CONF + "pool_read.rs", "                above = Some(change_index(&rec));\n", "")],
        ABOVE,
        "record 1 at 3: taken",
    ),
    (
        "a-change-below-the-read-taken",
        [(CONF + "pool_read.rs", "let mut above = from.tree.next.checked_sub(1);", "let mut above = None;")],
        ABOVE,
        "record 0 at 2: taken",
    ),
]

LINE = "clients/scaas-sdk/src/line.rs"
TASKS["DECOYS"] = [
    (
        "the-count-of-the-pending-block",
        [
            (
                LINE,
                "view_at(pool, &at, g, uaCountCall { kind: PQZ_MLWE }).await?",
                'view(pool, g, uaCountCall { kind: PQZ_MLWE }).await.map_err(|_| malformed(&at, "count"))?',
            )
        ],
        sdk("--test account", "decoys_over_the_line"),
        "3 answers of the pool",
    ),
]

_H = CONF + "hold.rs"
_PAIR = "&& it.accounts.iter().any(|a| self.accounts.contains(a))"
_END = "    if w.len() == 32 && U256::from_be_slice(&w) > nonce {\n        return Ok(Some(a.number));"
_AGAIN = "                crate::confidential::hold::again(&sdk, &prepared).await?;\n"
_KEPT = """        if !self.committed.is_empty() {
            return Err(SdkError::LaneCommitted);
        }
"""
_PQZ_TESTS = "--test confidential_pqz"
_NO_RETRY = '            && (d.kind == "pqz" || !r.committed.iter().any(retry))\n'
_CANCEL = '&& !d.name.contains("CancelNonce")'


def hold(name, test="--test confidential"):
    return sdk(test, name)


TASKS["HOLD"] = [
    (
        "hold-by-equal-nonce",
        [(_H, "            && holds(it.class, self.class, self.pqz, ordered)", "            && false")],
        hold("a_pooled_confidential_operation_holds_its_account"),
        'left: "Argument"',
    ),
    (
        "hold-by-equal-nonce-pqz",
        [(_H, "            && holds(it.class, self.class, self.pqz, ordered)", "            && !self.pqz")],
        hold("a_pooled_confidential_operation_holds_its_account", "--test confidential_pqz"),
        'left: "Argument"',
    ),
    (
        "hold-by-lane",
        [(_H, _PAIR, _PAIR + "\n            && ordered")],
        hold("an_operation_in_another_batch_holds_the_account"),
        'left: "Ok"',
    ),
    (
        "hold-ended-at-the-head",
        [
            (
                _H,
                "    let choice = final_block(&chain_profile);",
                "    let _ = final_block(&chain_profile);\n    let choice = scaas_rpc::pool::BlockChoice::Latest;",
            ),
            (_H, _END, _END.replace("a.number", "0")),
        ],
        hold("a_mined_operation_holds_until_the_final_block"),
        'right: "LaneCommitted"',
    ),
    (
        "hold-ended-above-the-words",
        [(_H, ".filter(|(n, _)| *n > block)", ".filter(|(n, _)| *n > block && false)")],
        hold("what_landed_above_the_words_still_holds"),
        'left: "Ok"',
    ),
    (
        "hold-after-the-proof",
        [(PREPARED, _KEPT, "")],
        hold("a_pooled_confidential_operation_holds_its_account"),
        'left: "Argument"',
    ),
    (
        "hidden-deposit-outside-the-hold",
        [(_H, '        "mtxPoolDepositHidden" => Some(Class::Debit),\n', "")],
        hold("confidential::pool_deposit::tests::a_hidden_pool_deposit_holds_and_is_held", "--lib"),
        'left: "Ok"',
    ),
    (
        "pqz-hidden-deposit-outside-the-hold",
        [(CONF + "pqz_pool/hidden.rs", "        .held_by(held.over(w.block))\n", "")],
        hold("a_hidden_deposit_holds_and_is_held", "--test confidential_pqz_pool"),
        'left: ["Ok"',
    ),
    (
        "pqz-hidden-deposit-holds-nothing",
        [
            (
                _H,
                '        "mtxPoolDepositHidden" => Some(Class::Debit),',
                '        "mtxPoolDepositHidden" => None,',
            )
        ],
        hold("a_hidden_deposit_holds_and_is_held", "--test confidential_pqz_pool"),
        'left: ["Ok", "Ok"]',
    ),
    (
        "hold-refuses-its-own-retry",
        [
            (
                PREPARED,
                "            && !r.committed.iter().any(retry)\n",
                "            && (true || r.committed.iter().any(retry))\n",
            )
        ],
        hold("a_retry_a_rebuild_and_a_cancel_pass_the_hold"),
        "the same message",
    ),
    (
        "hold-over-another-account",
        [(_H, _PAIR, "")],
        hold("another_account_or_contract_is_not_held"),
        'right: "Ok"',
    ),
    (
        "hold-over-another-contract",
        [(_H, "            && it.contract.eq_ignore_ascii_case(&self.contract)\n", "")],
        hold("another_account_or_contract_is_not_held"),
        "LaneCommitted",
    ),
    (
        "shield-holds-the-account",
        [(_H, '        "mtxPoolDepositHidden" =>', '        "mtxShield" | "mtxPoolDepositHidden" =>')],
        hold("a_public_operation_is_built_beside_a_held_one"),
        "LaneCommitted",
    ),
    (
        "roll-over-holds-nothing",
        [
            (
                _H,
                "        (_, Debit) | (Roll | OwnRoll, OwnRoll) => true,",
                "        (Debit, Debit) => true,\n        (Roll | OwnRoll, Debit | OwnRoll) => false,",
            )
        ],
        hold("a_held_roll_over_holds_a_debit"),
        'left: "Ok"',
    ),
    (
        "other-lane-roll-over-built",
        [(_H, "        (Debit | OwnRoll, Roll) => !ordered,", "        (Debit | OwnRoll, Roll) => false,")],
        hold("a_roll_over_is_held_from_another_lane_only"),
        'left: "Ok"',
    ),
    (
        "roll-over-account-from-the-sender",
        [
            (
                _H,
                "        (Class::Debit, _) => vec![from.to_ascii_lowercase()],",
                "        (_, None) => vec![from.to_ascii_lowercase()],\n        (Class::Debit, _) => vec![from.to_ascii_lowercase()],",
            )
        ],
        hold("a_roll_over_holds_the_account_it_rolls"),
        'left: "Ok"',
    ),
    (
        "direct-roll-over-ended-by-another-s",
        [(_H, "Some((now, true)) if !sent =>", "Some((now, true)) =>")],
        hold("a_direct_roll_over_holds_until_its_own_end"),
        "another's moved it",
    ),
    (
        "direct-roll-over-never-ended-by-its-transaction",
        [(_H, "TxState::Final { number, .. } => return Ok(Some(number)),", "TxState::Final { .. } => {}")],
        hold("a_direct_roll_over_holds_until_its_own_end"),
        "true final",
    ),
    (
        "pqz-row-read-by-zether-s-words",
        [(_H, '    if row.kind != "zether" {\n', "    if false {\n")],
        hold("op::tests::a_row_without_a_lane_holds_until_its_last_block", "--lib"),
        "pqz mtxPoolDepositHidden: in flight",
    ),
    (
        "row-without-a-counter-refused",
        [(_H, "            _ => return Ok(None),\n", "            _ => return Err(SdkError::Internal),\n")],
        hold("op::tests::a_row_without_a_lane_holds_until_its_last_block", "--lib"),
        "Internal",
    ),
    (
        "last-block-not-asked",
        [(_H, "until.is_some_and(|last| now > last)", "until.is_some_and(|last| now > last && false)")],
        hold("op::tests::a_row_without_a_lane_holds_until_its_last_block", "--lib"),
        "after its last block",
    ),
    (
        "hold-not-asked-at-submit",
        [(SUBMIT, _AGAIN, "")],
        hold("two_prepared_before_either_is_submitted"),
        'left: "Ok"',
    ),
    (
        "hold-over-another-pqz-account",
        [(_H, _PAIR, _PAIR.replace("&& ", "&& (self.pqz || ") + ")")],
        hold("another_account_or_contract_is_not_held", _PQZ_TESTS),
        'right: "Ok"',
    ),
    (
        "hold-over-another-pqz-contract",
        [
            (_H, "&& it.contract.eq", "&& (self.pqz || it.contract.eq"),
            (_H, "(&self.contract)\n", "(&self.contract))\n"),
        ],
        hold("another_account_or_contract_is_not_held", _PQZ_TESTS),
        "LaneCommitted",
    ),
    (
        "hold-refuses-a-pqz-retry",
        [(PREPARED, "            && !r.committed.iter().any(retry)\n", _NO_RETRY)],
        hold("a_retry_a_rebuild_and_a_cancel_pass_the_hold", _PQZ_TESTS),
        "the same message",
    ),
    (
        "hold-refuses-a-pqz-cancel",
        [(PREPARED, _CANCEL, _CANCEL.replace("&& ", '&& (d.kind == "pqz" || ') + ")")],
        hold("a_retry_a_rebuild_and_a_cancel_pass_the_hold", _PQZ_TESTS),
        "a cancel",
    ),
    (
        "pqz-hold-not-asked-at-submit",
        [(_H, 'matches!(kind, "zether" | "pqz")', 'matches!(kind, "zether")')],
        hold("two_prepared_before_either_is_submitted", _PQZ_TESTS),
        'left: "Ok"',
    ),
]

_HANDOFF = "clients/scaas-sdk/src/op/handoff.rs"
_BYTES = "        let raw = unhex(raw)?;\n        // ZAP-0060"
_VALUE = [(SUBMIT, "                .await?\n                .is_some();", "                .await?\n                .value\n                .is_some();")]
TASKS["RESEND"] = [
    (
        "a-known-one-simulated",
        [(SUBMIT, '        if row.kind != "native" && !known {\n', '        if row.kind != "native" {\n')],
        sdk("--lib", "op::tests::a_known_transaction_is_not_simulated_again"),
        "SimRefused",
    ),
    (
        "an-unknown-one-not-simulated",
        [(SUBMIT, "                .is_some();\n        }\n        // a relayed", "                .is_some() || true;\n        }\n        // a relayed")],
        sdk("--lib", "op::tests::a_known_transaction_is_not_simulated_again"),
        "false",
    ),
    (
        "asked-by-a-pinned-read-only",
        [(SUBMIT, "known = crate::line::read_one(&pool, ", "known = pool.read_at_block(")] + _VALUE,
        sdk("--test public_wraps", "the_action_runs_by_the_sticky_read_where_pinned_reads_are_not_trusted"),
        "PublicWrapsUnfinished",
    ),
    (
        "a-known-one-to-no-other-endpoint",
        [(SUBMIT, _BYTES, "        if known {\n            return Ok((InFlight::Sent, None));\n        }\n" + _BYTES)],
        sdk("--lib", "op::tests::a_known_transaction_still_goes_to_every_endpoint"),
        "the one that dropped it",
    ),
    (
        "a-known-one-refused",
        [(SUBMIT, "BroadcastOutcome::Rejected { .. } if !known =>", "BroadcastOutcome::Rejected { .. } =>")],
        sdk("--lib", "op::tests::a_known_transaction_still_goes_to_every_endpoint"),
        "BroadcastRejected",
    ),
    (
        "a-waiting-one-consumed",
        [(_HANDOFF, "return Err(match spent {", "return Err(match true || spent {")],
        sdk("--test handoff", "import_refusals_in_order"),
        "ImportConsumed",
    ),
    (
        "a-spent-one-stale",
        [(_HANDOFF, "return Err(match spent {", "return Err(match false && spent {")],
        sdk("--test handoff", "import_refusals_in_order"),
        "PreparedStale",
    ),
]

_GAS = "clients/scaas-sdk/src/op/gas.rs"
_ROW = sdk("--lib", "op::gas::tests::msig_row_adds_its_slots")
_KINDS = sdk("--lib", "account::msig::tests::msig_quote_counts_its_signing_slots")
_PUSH = "        for i in named {\n            kinds.push(kind(&inner, i)?);\n        }\n"
TASKS["QUOTE"] = [
    (
        "the-structures-members",
        [
            (
                MSIG,
                "let own = slots.iter().map(|s| kind(&outer, s.index()));",
                "let own = (0u16..).take(outer.members.len()).map(|i| kind(&outer, i));",
            )
        ],
        _KINDS,
        "left",
    ),
    ("an-inner-ones-slots-forgotten", [(MSIG, _PUSH, "        let _ = (inner, named);\n")], _KINDS, "left"),
    (
        "the-row-forgets-them",
        [(SUBMIT, "                    slots,\n", "                    slots: vec![],\n")],
        _KINDS,
        "left",
    ),
    (
        "the-slots-own-rows-forgotten",
        [(_GAS, "        gas = gas.saturating_add(g);\n", "        let _ = g;\n")],
        _ROW,
        "left",
    ),
    ("an-inner-ones-row-counted-per-item", [(_GAS, "MSIG => row(0)?,", "MSIG => row(1)?,")], _ROW, "left"),
    ("the-memory-forgotten", [(_GAS, "bytes.saturating_mul(bytes) / MSIG_MEMORY_DIVISOR", "0")], _ROW, "left"),
    (
        "the-heads-forgotten",
        [(_GAS, "b.saturating_add(MSIG_MEMBER_BYTES).saturating_add(own)", "b.saturating_add(own)")],
        _ROW,
        "left",
    ),
    (
        "a-decrypting-quote-forgets-its-slots",
        [("clients/scaas-sdk/src/op/quote.rs", "Some(o) => o.slots.clone(),", "Some(_) => vec![],")],
        sdk("--lib", "confidential::pool_ragequit::tests::group::msig_leaves_by_the_cooperative_exit"),
        "GasCountUnknown",
    ),
    ("unknown-slots-quoted", [(_GAS, "if all > 0 && p.item", "if p.item")], _ROW, "not known"),
    ("above-its-measure-quoted", [(_GAS, "p.measured_max.is_none_or(|m| all <= m)", "true")], _ROW, "above it"),
    ("a-whole-figure-added-to", [(_GAS, "    if whole.get() {\n", "    if false {\n")], _ROW, "300000"),
    (
        "the-slots-bytes-not-counted",
        [(_GAS, "own.unwrap_or(0).saturating_add(of.unwrap_or(0))", "own.unwrap_or(0)")],
        sdk("--lib", "op::gas::tests::msig_quote_counts_its_slots_bytes"),
        "left",
    ),
]

_ATTACHED = sdk("--lib", "account::msig::tests::an_attached_msig_signature_counts_the_slots_it_carries")
_Q = "clients/scaas-sdk/src/op/quote.rs"
_READ = "None => attached_slots(&sdk, &prepared.chain(), extra, message).await?,"
_RESENT = "attached_slots(sdk, &row.chain, &row.extra, &row.message).await?"
_SLOTS = "op.attached_slots,\n            op.registry,\n            op.precompiled,\n            &uncounted,\n        )\n        .map(|v| v.0 .0"
TASKS["ATTACHED"] = [
    (
        "an-msig-of-unknown-kind",
        [(_GAS, "            return Some(MSIG);\n", "            return None;\n")],
        sdk("--lib", "op::gas::tests::attached_signature_kind"),
        "members",
    ),
    (
        "by-the-signers-slots",
        [(_GAS, "            op.attached_slots,\n", "            op.slots,\n")],
        _ROW,
        "GasCountUnknown",
    ),
    (
        "its-bytes-counted-twice",
        [(_GAS, _SLOTS, _SLOTS + " + 64 * v.0 .1")],
        _ROW,
        "left",
    ),
    ("not-read-at-the-quote", [(_Q, _READ, "None => vec![],")], _ATTACHED, "GasCountUnknown"),
    (
        "its-verifiers-not-asked",
        [(_Q, "&[slots.as_slice(), &attached].concat()", "&slots")],
        _ATTACHED,
        "GasUnquoted",
    ),
    ("not-read-at-the-resend", [(SUBMIT, _RESENT, "Vec::<u16>::new()")], _ATTACHED, "GasCountUnknown"),
]

TASKS["RESTORE"] = [
    (
        "restore-reads-the-pool",
        [("clients/scaas-sdk/src/account/restore.rs", "BlockNumberOrTag::Latest", "BlockNumberOrTag::Pending")],
        sdk("--test account", "restore_reads_no_waiting_registration"),
        "right: 0",
    ),
]

_EVENT = sdk("--lib", "events::tests::a_note_event_names_no_position")
_PQZ_NOTE = CONF + "pqz_pool/scan.rs"
_NAME_DEBUG = (
    "crate::text::variant_only!(Name {\n    Entry { .. },\n    Outgoing { .. },\n    Record { .. },\n    Unused { .. },\n"
    "    AspList { .. },\n    Labels { .. },\n    Pages { .. },\n});\n"
)
TASKS["EVENTS"] = [
    (
        "a-zether-note-event-prints-its-position",
        [
            (
                NOTES,
                "crate::text::variant_only!(ZetherAnonNoteRef {\n    Root { .. },\n    Label { .. },\n});\n",
                "",
            ),
            (NOTES, "an event tells of.\n#[derive(Clone,", "an event tells of.\n#[derive(Debug, Clone,"),
        ],
        _EVENT,
        "a position in a log line",
    ),
    (
        "a-pqz-note-event-prints-its-position",
        [
            (
                _PQZ_NOTE,
                "crate::text::name_only!(PqzAnonNoteId);\n",
                "",
            ),
            (
                _PQZ_NOTE,
                "#[derive(Clone, Copy, PartialEq, Eq, PartialOrd",
                "#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd",
            ),
        ],
        _EVENT,
        "a position in a log line",
    ),
    (
        "a-kept-line-prints-its-position",
        [
            (
                NOTES,
                "crate::text::name_only!(Line);\n",
                "impl std::fmt::Debug for Line {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n"
                '        write!(f, "Line {:?}", self.entry)\n    }\n}\n',
            )
        ],
        sdk("--lib", "confidential::pool_notes::tests::a_kept_line_prints_no_nullifier"),
        "Line Some((4, 1))",
    ),
    (
        "an-items-name-prints-its-position",
        [
            (CONF + "pool_store.rs", _NAME_DEBUG, ""),
            (CONF + "pool_store.rs", "index names it.\n#[derive(Clone,", "index names it.\n#[derive(Debug, Clone,"),
        ],
        sdk("--lib", "confidential::pool_notes::tests::a_log_line_holds_no_hidden_value"),
        "987654321",
    ),
]

if __name__ == "__main__":
    task = os.environ.get("SMI_TASK", "")
    if task not in TASKS:
        sys.exit(f"SMI_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-27-sdk-missing-items")
