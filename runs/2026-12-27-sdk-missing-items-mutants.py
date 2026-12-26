# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the SDK items Zether L4 left open: OPENING (MOK-0003: an `msig`'s shield to its own UA on a token with the opening),
DECIDED (CLI-SDK-0030, Change of 2026-12-27: what a row the chain decided is kept with), TABLE (CTR-ZTH-0034, Change of
2026-12-27: the prover's gas rows and their edges), PREPARE (CLI-SDK-0042: the two caps before the decryption and the proof).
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

if __name__ == "__main__":
    task = os.environ.get("SMI_TASK", "")
    if task not in TASKS:
        sys.exit(f"SMI_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-27-sdk-missing-items")
