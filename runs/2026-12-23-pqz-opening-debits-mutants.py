# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the round that spends from `OFFCHAIN` PQZ tokens in ua-rs (debits, the holder's rollover): one list per
commit of the round, chosen by PQZOD_TASK=<n>; record runs/2026-12-23-pqz-opening-debits-<n>-mutants.txt (full output in the
git-ignored .log beside it). runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test and that
test's failure text.
Usage: PQZOD_TASK=<n> python3 -I runs/2026-12-23-pqz-opening-debits-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

UA = "clients/ua-rs"


def ua_test(args):
    """A `ua-rs` test command with feature `vectors`, from the worktree root, through scripts/capped."""
    return (
        f"cd {UA} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors {args}"
    )


TASKS = {}

# --- commit 0: the pieces shared with the PQZ pool -----------------------------------------------------------------------
_SEALER = f"{UA}/src/facade/pqz_sealer.rs"
_LIB = ua_test("--lib pqz_sealer")
_KEM = ua_test("--lib wallet::kem")
_SRC = ua_test("--test pqz_sealer the_crate_makes_one_sealer")
TASKS["0"] = [
    (
        "second-sealer",
        [
            (
                f"{UA}/src/facade/pqz_path.rs",
                "use super::pqz_pack::VP;",
                "use super::pqz_pack::VP;\n#[allow(dead_code)]\nfn second() -> pqz_ffi::opening::Sealer {\n    Default::default()\n}",
            )
        ],
        _SRC,
        "pqz_path.rs",
    ),
    (
        "poisoned-sealer-used",
        [
            (
                _SEALER,
                "    m.lock().map_err(|_| Error::PqzSealerUnusable)",
                "    Ok(m.lock().unwrap_or_else(std::sync::PoisonError::into_inner))",
            )
        ],
        _LIB,
        "a_poisoned_sealer_is_unusable",
    ),
    (
        "full-sealer-as-a-reused-seed",
        [
            (
                _SEALER,
                "        SealError::Full => Error::PqzSealerUnusable,",
                "        SealError::Full => Error::PqzSeedReused,",
            )
        ],
        _LIB,
        "sealer_refusals_are_told_apart",
    ),
    (
        "kem-pk-unchecked",
        [
            (
                f"{UA}/src/wallet/kem.rs",
                "    encaps(kem_pk, &[1; 32], &[1; 32]).map(drop)",
                "    let _ = encaps(kem_pk, &[1; 32], &[1; 32]);\n    Ok(())",
            )
        ],
        _KEM,
        "scheme 2",
    ),
    (
        "store-check-dropped",
        [
            (
                f"{UA}/src/wallet/signer.rs",
                "        Some(s) if s != handle => Err(Error::Argument),",
                "        Some(s) if s != handle => Ok(()),",
            )
        ],
        ua_test("--test zether_pool_deposit"),
        "another",
    ),
]

# --- commit 1: op 1 on a token with the opening ---------------------------------------------------------------------------
_H = f"{UA}/src/pqz3k/handle.rs"
_D = f"{UA}/src/pqz3k/handle/debit.rs"
_R = f"{UA}/src/pqz3k/reader.rs"
_O = f"{UA}/src/facade/pqz/opening.rs"


def _t(name):
    return ua_test(f"--test pqz3k handle::debit::{name}")


_OP1 = _t("op1_is_accepted_and_spent_by_its_recipient")
_REF = _t("refused_before_the_seed_is_used")
_REC = _t("reader_keys_come_from_a_verified_record")
_MSIG = _t("an_msig_recipient_is_refused_an_msig_auditor_is_not")
_NO_MSIG = """        if to.is_msig() {
            return Err(Refused::MsigRecipient);
        }
"""
TASKS["1"] = [
    (
        "gate-skipped",
        [
            (
                _H,
                "            if !ok {\n                return Err(Refused::Window);",
                "            if false && !ok {\n                return Err(Refused::Window);",
            )
        ],
        _REF,
        "unchecked",
    ),
    (
        "gap-let-through",
        [(_D, "(e.index == at).then(|| at.checked_add(1)).flatten()", "at.checked_add(1)")],
        _REF,
        "a gap",
    ),
    (
        "salt-fixed",
        [(_O, "    let salt = d.salt()?;", "    let salt = [0u8; 16];")],
        _t("two_proofs_of_one_debit_differ"),
        "two_proofs_of_one_debit_differ",
    ),
    (
        "balance-checked-after-the-seal",
        [
            (
                _D,
                """                .rest(amount.checked_add(h.fee()))
                .ok_or(Refused::Balance)?;
            opening::transfer(""",
                """                .rest(amount.checked_add(h.fee()))
                .unwrap_or(0);
            opening::transfer(""",
            )
        ],
        _REF,
        "Balance",
    ),
    (
        "sealed-outside-the-sealer",
        [
            (
                _O,
                "seal_leg(&seed, role, &credit, &c.own.u, v_f)",
                "pqz_ffi::opening::Sealer::default().seal_leg(&seed, role, &credit, &c.own.u, v_f).map_err(|_| Error::InternalFault)",
            )
        ],
        _t("vectors::a_repeated_seed_is_refused"),
        "PqzSeedReused",
    ),
    (
        "equal-keys-let-through",
        [
            (
                _D,
                "        if readers().any(|r| r.pk == self.pk) ||",
                "        if false && readers().any(|r| r.pk == self.pk) ||",
            )
        ],
        _REF,
        "another UA with the debited key",
    ),
    ("another-scope-let-through", [(_D, "if !readers().all(", "if false && !readers().all(")], _REF, "NotThisHandle"),
    (
        "record-not-verified",
        [(_R, "        .map_err(|e| Refused::Wallet(e.into()))?;", "        .ok();")],
        _REC,
        "another opening key",
    ),
    (
        "opening-key-shape-unchecked",
        [(_R, "        kem_pk_check(k.open_kem).map_err(Refused::Wallet)?;\n", "        let _ = kem_pk_check;\n")],
        _REC,
        "KemCheck",
    ),
    (
        "msig-reader-of-one-node",
        [(_R, "if r.kind == MSIG && !r.reads.strict_majority {", "if false && r.kind == MSIG {")],
        _MSIG,
        "Unconfirmed",
    ),
    ("msig-recipient-let-through", [(_D, _NO_MSIG, "")], _MSIG, "MsigRecipient"),
    (
        "msig-recipient-refused-after-the-seal",
        [
            (_D, _NO_MSIG, ""),
            (
                _D,
                "        Ok(self.proven(1, d, terms, p, action, proven))",
                "        if to.is_msig() {\n            return Err(Refused::MsigRecipient);\n        }\n        Ok(self.proven(1, d, terms, p, action, proven))",
            ),
        ],
        _MSIG,
        "assertion `left == right` failed",
    ),
    (
        "msig-auditor-refused",
        [(_D, "        if to.is_msig() {", "        if to.is_msig() || auditor.is_some_and(ReaderKeys::is_msig) {")],
        _MSIG,
        "control: the msig as the auditor",
    ),
    (
        "migration-to-an-older-version",
        [(_D, "to.ua() == self.ua && to.version() <= self.version", "false && to.ua() == self.ua")],
        _t("migration_to_the_new_version"),
        "migration_to_the_new_version",
    ),
    (
        "lease-dropped-before-the-proof",
        [
            (
                _H,
                "        let _lease = self.secret.lease();\n        let copy = self\n            .secret\n            .with(|s| s.get(at)",
                "        let _ = self.secret.lease();\n        let copy = self\n            .secret\n            .with(|s| s.get(at)",
            )
        ],
        _t("vectors::lock_waits_for_the_proof"),
        "lock() returned during the use",
    ),
    (
        "own-tag-over-u",
        [(_O, "own_tag(s.seed32, &hd, &c.own.u[..], v_f)?", "own_tag(s.seed32, &hd, &c.leg.u[..], v_f)?")],
        _OP1,
        "OwnTag",
    ),
    (
        "openings-out-of-the-memo-hash",
        [(_O, "&openings.iter().map(|o| &o[..]).collect::<Vec<_>>(),", "&[],")],
        _OP1,
        "op1_is_accepted_and_spent_by_its_recipient",
    ),
    (
        "verifier-fee-out-of-the-binding",
        [
            (
                _O,
                "Verification::Offchain { verifier_fee },",
                "Verification::Offchain { verifier_fee: 0 * verifier_fee },",
            )
        ],
        _OP1,
        "header word 17",
    ),
    (
        "witness-e2-order",
        [(_O, ".chain(&c.own.e2).chain(e2)", ".chain(e2).chain(&c.own.e2)")],
        _t("vectors::split_rows_are_reproduced"),
        "row 0",
    ),
    (
        "op7-let-through",
        [(f"{UA}/src/facade/pqz.rs", "    if *id == PQZL_ID ||", "    if *id == PQZL_ID || *id == PQZL_SPLIT_ID ||")],
        _t("the_facade_refuses_an_opening_token"),
        "proveTransferMulti",
    ),
]

# --- commit 2: burn, unwrap and refresh ----------------------------------------------------------------------------------
_OP2 = _t("burn_unwrap_and_refresh")
_LOCK = _t("vectors::lock_waits_for_the_proof")
TASKS["2"] = [
    (
        "op2-seed-from-the-counter",
        [
            (
                f"{UA}/src/facade/pqz.rs",
                "        None => os32()?,\n    });\n    let c = Wiped(answered(pqzl::try_enc_win(\n        &[&sk.0.pk],",
                "        None => crate::keccak256(&hd.concat()),\n    });\n    let c = Wiped(answered(pqzl::try_enc_win(\n        &[&sk.0.pk],",
            )
        ],
        _OP2,
        "fresh randomness",
    ),
    (
        "op2-under-the-plain-id",
        [
            (
                _O,
                "h.fill(Debit::header(form, &PQZL_SPLIT_ID));\n    if let Some((amount",
                "h.fill(Debit::header(form, &PQZL_ID));\n    if let Some((amount",
            )
        ],
        _OP2,
        "header word 1",
    ),
    (
        "op2-balance-unchecked",
        [
            (
                _D,
                "                .rest(burn.map_or(0, |b| b.0).checked_add(h.fee()))\n                .ok_or(Refused::Balance)?;",
                "                .rest(burn.map_or(0, |b| b.0).checked_add(h.fee()))\n                .unwrap_or(0);",
            )
        ],
        _OP2,
        "Balance",
    ),
    (
        "unwrap-not-folded",
        [
            (
                _D,
                "            h = h.unwrapping(&u.underlying, u.min_out);",
                "            let _ = h.clone().unwrapping(&u.underlying, u.min_out);",
            )
        ],
        _OP2,
        "header word 17",
    ),
    (
        "burn-without-its-fee",
        [(_D, "burn.map_or(0, |b| b.0).checked_add(h.fee())", "burn.map(|b| b.0).or(Some(h.fee()))")],
        _OP2,
        "burn_unwrap_and_refresh",
    ),
    (
        "op2-outside-the-sender-step",
        [
            (
                _H,
                "        let _lease = self.secret.lease();\n        let copy = self\n            .secret\n            .with(|s| s.get(at)",
                "        let _ = self.secret.lease();\n        let copy = self\n            .secret\n            .with(|s| s.get(at)",
            )
        ],
        _LOCK,
        "lock() returned during the use",
    ),
]

# --- commit 3: the debit's PqzAuth ---------------------------------------------------------------------------------------
_S = f"{UA}/src/pqz3k/handle/sign.rs"
_SIGN = _t("a_debit_is_signed_as_shown")
TASKS["3"] = [
    ("shown-not-compared", [(_S, "if *shown != b.shown {", "if false && *shown != b.shown {")], _SIGN, "change 0"),
    (
        "another-handles-debit",
        [(_S, "if b.handle != self.id {", "if false && b.handle != self.id {")],
        _SIGN,
        "NotThisHandle",
    ),
    (
        "signers-ua-not-compared",
        [
            (
                _S,
                "if crate::derive_ua(kind, &key_data, false) == Ok(self.ua) =>",
                "if crate::derive_ua(kind, &key_data, false).is_ok() =>",
            )
        ],
        _SIGN,
        "NotThisUa",
    ),
    (
        "signers-store-not-checked",
        [
            (
                _S,
                "one_store(self.secret.store_id(), key.wallet_store()).map_err(Refused::Wallet)?;",
                "let _ = one_store(self.secret.store_id(), key.wallet_store());",
            )
        ],
        _SIGN,
        "Argument",
    ),
    (
        "msig-signer-by-no-name",
        [(_S, "            KeyRef::Ua { kind: MSIG, .. } => return Err(Refused::MsigSigner),\n", "")],
        _SIGN,
        "MsigSigner",
    ),
    (
        "lease-held-over-the-signer",
        [(_S, "        let sign = || {", "        let _lease = self.secret.lease();\n        let sign = || {")],
        _SIGN,
        "the signer runs under a lease",
    ),
    (
        "proof-of-another-debit-signed",
        [(_S, "pqz_auth_message(b.op(), b.stmt(), b.proof())", "pqz_auth_message(b.op(), b.stmt(), b.stmt())")],
        _SIGN,
        "debit 0",
    ),
]

# --- commit 4: PqzRollOver -----------------------------------------------------------------------------------------------
_L = f"{UA}/src/pqz3k/handle/roll.rs"
_ROLL = _t("a_rollover_accounts_for_each_index")
TASKS["4"] = [
    (
        "unaccounted-index-rolled",
        [
            (
                _L,
                "if !(good || trivial || slot_marked(&e.slot)) {",
                "if false && !(good || trivial || slot_marked(&e.slot)) {",
            )
        ],
        _ROLL,
        "no outcome",
    ),
    (
        "mark-without-its-skip",
        [(_L, "                    _ => return Err(Refused::Unaccounted(e.index)),", "                    _ => {}")],
        _ROLL,
        "Unaccounted(4)",
    ),
    (
        "outcome-of-other-bytes",
        [(_L, "index == e.index && *content == h", "index == e.index && content != &[0; 32]")],
        _ROLL,
        "bytes",
    ),
    (
        "outcome-of-another-handle",
        [(_L, "*handle == self.id && *token", "handle != &[0; 32] && *token")],
        _ROLL,
        "another handle's skip",
    ),
    (
        "mark-from-unfinalized-reads",
        [(_L, "if !r.marks.is_empty() && !confirmed(&r.reads) {", "if false && !confirmed(&r.reads) {")],
        _ROLL,
        "Unconfirmed",
    ),
    (
        "mark-from-one-nodes-check",
        [(_L, "if !confirmed(&s.reads) {", "if false && !confirmed(&s.reads) {")],
        _ROLL,
        "a skip of one node's reads",
    ),
    (
        "token-without-openings",
        [(_L, "if !(modes.offchain && modes.opening) {", "if false && !(modes.offchain && modes.opening) {")],
        _ROLL,
        "NoOpening",
    ),
    ("roll-shown-not-compared", [(_L, "        if *shown\n", "        if false && *shown\n")], _ROLL, "NotShown"),
    ("mark-hashed-once", [(_L, ".chain(r.marks.iter().copied())", ".chain(past())")], _ROLL, "rollover 0"),
    (
        "fault-counted-as-a-skip",
        [
            (
                _H,
                "            .map_err(|_| Refused::Input(NOT_CHECKED))\n        })?;",
                "            .or(Ok(None))\n        })?;",
            )
        ],
        ua_test("--test pqz3k handle::check_that_did_not_run_is_refused_not_skipped"),
        "check_that_did_not_run_is_refused_not_skipped",
    ),
    (
        "marks-of-another-handle",
        [(_H, "s.handle != self.id || s.token != next.token", "s.token != next.token")],
        ua_test("--test pqz3k handle::debit_gates_the_secret"),
        "NotThisHandle",
    ),
]

# --- commit 5: the key of a token without the opening --------------------------------------------------------------------
_T = f"{UA}/src/facade/pqz/token_key.rs"
_TOKEN = _t("a_token_key_without_the_opening")
TASKS["5"] = [
    ("slot0-offchain-dropped", [(_T, "if !m.offchain || ", "if ")], _TOKEN, "PRECOMPILE"),
    ("slot0-own-key-dropped", [(_T, "|| !m.own_key ", "")], _TOKEN, "a shared key"),
    ("slot0-no-opening-dropped", [(_T, "|| m.opening ", "")], _TOKEN, "the opening"),
    ("slot2-dropped", [(_T, "if *slot2 != PQZL_ID {", "if false && *slot2 != PQZL_ID {")], _TOKEN, "slot 2"),
    ("another-tokens-debit", [(_T, 'f.arr::<20>("token")? != self.token || ', "")], _TOKEN, "another token"),
    ("another-chains-debit", [(_T, ' || f.word("chainUid")? != self.chain_uid', "")], _TOKEN, "another chainUid"),
    ("any-command", [(_T, " || !DEBITS.contains(&cmd)", "")], _TOKEN, "not a debit"),
]

# --- CLI-SGN-0089: an msig's cosigner ------------------------------------------------------------------------------------
_L, _C, _F = f"{UA}/src/facade/pqz/leg.rs", f"{UA}/src/facade/pqz/cosign.rs", f"{UA}/src/facade/pqz.rs"
_LEG = ua_test("--test facade_pqz a_leg_is_checked_or_refused_or_a_fault")
_COSIGN = ua_test("--test facade_pqz an_msig_cosigner_checks_the_amounts")
TASKS["7"] = [
    ("leg-u-not-compared", [(_L, "enc.0.u[..].ct_eq(l.u) & v_eq", "v_eq")], _LEG, "u changed"),
    ("leg-v-not-compared", [(_L, "enc.0.u[..].ct_eq(l.u) & v_eq", "enc.0.u[..].ct_eq(l.u)")], _LEG, "key changed"),
    ("leg-v-cut", [(_F, " & Choice::from(u8::from(v.len() == v0.len()))", "")], _LEG, "v cut at its end"),
    ("leg-of-another-key", [(_L, "if l.pk_f != self.pk {", "if false && l.pk_f != self.pk {")], _LEG, "another key"),
    ("a-false-leg-skipped", [(_C, "return Err(Error::PolicyRefused);", "continue;")], _COSIGN, "part 0"),
    ("the-word-shown-as-checked", [(_C, "checked: false,", "checked: true,")], _COSIGN, "op 1"),
    ("another-msig", [(_C, "if *w(H_FROM)? != ", "if false && *w(H_FROM)? != ")], _COSIGN, "another msig"),
    (
        "the-opening-let-through",
        [(_C, "system(id.ok_or(Error::Argument)?)?;", "let _ = system(id.ok_or(Error::Argument)?);")],
        _COSIGN,
        "the opening",
    ),
    ("amounts-not-counted", [(_C, "if amounts.len() != l.legs.len() {", "if false {")], _COSIGN, "0 amounts"),
    ("the-pools-sink-cosigned", [(_C, "if pool_struct(&td) {", "if false {")], _COSIGN, "to the pool's sink"),
    (
        "the-pools-sink-signed",
        [(f"{UA}/src/pqz3k/handle/sign.rs", "if pool_struct(&td) {", "if false {")],
        _t("a_debit_is_signed_as_shown"),
        "the pool's sink",
    ),
]

# --- M1 (plan 2026-12-23-pqz-msig-opening): the held opening secret, the ua-rs half ---------------------------------------
TASKS["M1"] = [
    (
        "token-out-of-the-info",
        [
            (
                f"{UA}/src/pqz3k.rs",
                '        token.map_or(&[][..], |t| &t[..]),\n        &v.to_be_bytes(),\n    ]\n    .concat();\n    hkdf(b"scaas.ua.kem.v1"',
                '        &v.to_be_bytes(),\n    ]\n    .concat();\n    let _ = token;\n    hkdf(b"scaas.ua.kem.v1"',
            )
        ],
        ua_test("--test pqz3k held_open_kem_seeds_equal_pqz_ffi"),
        "held_open_kem_seeds_equal_pqz_ffi",
    ),
]

if __name__ == "__main__":
    task = os.environ.get("PQZOD_TASK", "")
    if task not in TASKS:
        sys.exit(f"PQZOD_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-23-pqz-opening-debits")
