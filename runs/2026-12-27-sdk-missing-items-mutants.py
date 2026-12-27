# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the SDK items Zether L4 left open: OPENING (MOK-0003: an `msig`'s shield to its own UA on a token with the opening),
DECIDED (CLI-SDK-0030, Change of 2026-12-27: what a row the chain decided is kept with), TABLE (CTR-ZTH-0034, Change of
2026-12-27: the prover's gas rows and their edges), PREPARE (CLI-SDK-0042: the two caps before the decryption and the proof),
NOTHING (ZAP-0078, Change of 2026-12-27: nothing that a key decided decides a request), DECOYS (ARCH-POS-0015: the decoy list is
one read of one block).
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

_CAPS = "super::quote::above_caps(&sdk.limits, &chain_profile, f.regular, f.gas, l.block)"
_NONE = "Ok(None) | Err(SdkError::GasCountUnknown) => Ok(()),"
_PQZ = '                reads.fits(&sdk, &d.chain, (d.name, "pqz"), &d.signer, &shape, &[])?;\n'
_PQZ_PROOF = "                let proved = call(&sdk, key, cmd, &req).await?;\n"
_ZETHER = '                reads.fits(&sdk, &p.chain, (p.name, "zether"), &signer, &shape, &[])?;\n'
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
                "        match f {\n            Ok(Some(f)) => {",
                "        match f {\n            Ok(Some(_)) if !chain_profile.gateways.is_empty() => Ok(()),\n            Ok(Some(f)) => {",
            )
        ],
        PQZ,
        "regular, 100, true",
    ),
    (
        "a-missing-row-refused",
        [(PREPARED, _NONE, _NONE.replace("Ok(()),", "Err(SdkError::GasAboveTxCap),"))],
        NO_ROW,
        "no row",
    ),
    ("regular-gas-alone", [(PREPARED, _CAPS, _CAPS.replace("f.gas", "f.regular"))], PQZ, "block, 100"),
    ("the-whole-gas-as-regular", [(PREPARED, _CAPS, _CAPS.replace("f.regular", "f.gas"))], PQZ, '"Ok"'),
    ("the-legs-not-counted", [(CONF + "zether.rs", "vec![(); r.ys.len()]", "vec![(); 1]")], PLAIN, "regular, 3"),
    (
        "a-count-past-the-row-refused",
        [(PREPARED, _NONE, "Ok(None) => Ok(()),")],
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
_LIE = "            if !matches!(kind, 1 | 3 | 4) || ci <= n.at {\n                line.end = LineEnd::Waiting(ci);\n"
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
        [(RECOVER, "!(1..=4).contains(&kind) || ", "")],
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
        [(NOTES, "(l.at.is_some() || l.entry.is_some_and(|(at, _)| at >= c.next))", "l.entry.is_some_and(|(at, _)| at >= c.next)")],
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
        [(NOTES, _LIVE, "S::Waiting => amount(fld(line, \"liveV\")),")],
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

if __name__ == "__main__":
    task = os.environ.get("SMI_TASK", "")
    if task not in TASKS:
        sys.exit(f"SMI_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-27-sdk-missing-items")
