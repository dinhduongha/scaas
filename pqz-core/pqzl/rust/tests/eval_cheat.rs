// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! M8 (core L0 review 2026-12-02, Fable A-1; feature `test-hooks`; UNAUDITED): a proof of a false evaluation row
//! reaches the PQZL verifiers. Per case one honest vector row (statement, witness, rnd32) and one public word of its
//! statement changed, so one evaluation row (§7.4 rows 3-7, R_DS / R_DR's rows) is false at the witness; cheat mode 5
//! (the prover skips its own relation checks, `set_cheat`) proves it anyway. Positive control first: mode 5 on the
//! honest statement gives the row's own proof, accepted by every verifier. Each cheating proof is rejected by the four
//! verifiers (generic and specialised, Rust and, with `c-oracle`, C): the only check between it and acceptance is
//! "h's coefficients 0 and d/2 are zero" (removing it from one verifier turns this red: the mutants of
//! `pqz-core/ffi/runs/2026-12-02-audit-fixes-mutants.py`).
//! The proofs are committed as `tests/fixtures/cheating[/<set>]/eval_<case>.{stmt,proof}` (`common::cheating()`:
//! `vectors.rs`, `sv_diff.rs`, `oracle_verify.rs` read them without `test-hooks`); this test requires the committed
//! bytes equal to the fresh ones, and writes them instead under `PQZL_WRITE_EVAL=1` (`export.sh`).
use std::collections::BTreeSet;

use pqzl::{Ctx, Error, PREFIX_BYTES as P};

mod common;

/// the statement's 32-byte word at byte `off` (a uint256; the value fits 64 bits in every case)
fn word(st: &[u8], off: usize) -> u64 {
    assert!(st[off..off + 24].iter().all(|&b| b == 0), "word at {off}");
    u64::from_be_bytes(st[off + 24..off + 32].try_into().unwrap())
}

/// the header's fee (R_TX, R_TXM; `rel.rs` HDR_FEE), R_BURN's amount (HDR_AMOUNT), a disclosure's amount and kind word
/// (DISC_AMOUNT, DISC_AMOUNT + 32)
const FEE: usize = 256;
const AMOUNT: usize = 288;
const DISC_AMOUNT: usize = P + 5 * 32;
const DISC_KIND: usize = DISC_AMOUNT + 32;

/// (fixture name, the vector row, the changed word, its new value from the old): one row false at the witness each
fn cases() -> [(&'static str, &'static str, usize, fn(u64) -> u64); 9] {
    [
        // row 7: M_i + c_(i-1) = d'_i + d_i + f_i + 16 c_i, the declared fee one above what the balance pays
        ("eval_overspend", "TRANSFER", FEE, |f| f + 1),
        // row 7 with R_BURN's public amount
        ("eval_burn_amount", "BURN", AMOUNT, |a| a + 1),
        // R_DS: (pk^T r)_i + e2_i + Delta d_i - v_i = 0 with another d
        (
            "eval_disclose_sender_amount",
            "DISCLOSE-SENDER",
            DISC_AMOUNT,
            |a| a + 1,
        ),
        // R_DR: (u^T s)_(16 w + i) + e'_i + Delta d_i - v_i = 0 with another d
        (
            "eval_disclose_receiver_amount",
            "DISCLOSE-RECEIVER",
            DISC_AMOUNT,
            |a| a + 1,
        ),
        // R_DR's window w (kind = OpeningKind + 256 w, w < S_AUD): the next window of u, another leg's coefficients
        ("eval_auditor_window", "DISCLOSE-AUDITOR", DISC_KIND, |k| {
            let w = (k >> 8) % pqzl::S_AUD as u64;
            (k & 0xff) | ((w + 1) % pqzl::S_AUD as u64) << 8
        }),
        // R_TXM row 7: the legs' digits summed against the balance, the fee one above
        ("eval_txm_leg_sum", "M4-on", FEE, |f| f + 1),
        // the same of a taxed payment with every leg (op 16: payee, tax account, fee payee), of a payment with the second auditor
        // (op 18, two legs) and of a taxed one (op 19)
        ("eval_tax_overspend", "S0F1A1", FEE, |f| f + 1),
        ("eval_aud2_overspend", "aud2m21", FEE, |f| f + 1),
        ("eval_tax_aud2_overspend", "aud2t011", FEE, |f| f + 1),
    ]
}

/// the four verifiers' verdicts by name (generic and specialised; with `c-oracle` the C core's two), errors kept
fn verdicts(
    ctx: &mut Ctx,
    op: u8,
    st: &[u8],
    pf: &[u8],
) -> Vec<(&'static str, Result<bool, Error>)> {
    #[allow(unused_mut)]
    let mut v = vec![
        ("verify", ctx.try_verify(op, st, pf)),
        ("verify_fast", ctx.try_verify_fast(op, st, pf)),
    ];
    #[cfg(feature = "c-oracle")]
    v.extend([
        ("C pqz_verify", Ok(pqzl::c_oracle::c_verify(op, st, pf))),
        (
            "C pqz_verify_fast",
            Ok(pqzl::c_oracle::c_verify_fast(op, st, pf)),
        ),
    ]);
    v
}

fn cheat(ctx: &mut Ctx, op: u8, st: &[u8], w: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>, Error> {
    pqzl::set_cheat(5);
    let p = ctx.prove(op, st, w, rnd);
    pqzl::set_cheat(0);
    p
}

#[test]
fn eval_rows_cheating_rejected() {
    let rows = common::pqzl_rows();
    let dir = common::cheating_dir();
    let write = std::env::var("PQZL_WRITE_EVAL").as_deref() == Ok("1");
    let mut ctx = Ctx::new();
    let mut accepted = Vec::new();
    let cs = cases();
    // a case for every op of the relation table, but R_REG's (3: no evaluation row of its statement's words)
    let ops: BTreeSet<u8> = common::per_code().iter().map(|r| r.op).collect();
    let mut have: BTreeSet<u8> = common::EVAL_CHEATS.iter().map(|c| c.1).collect();
    have.insert(3);
    assert_eq!(have, ops, "an op without a false evaluation row");
    assert_eq!(
        cs.map(|c| c.0),
        common::EVAL_CHEATS.map(|c| c.0),
        "the fixture list"
    );
    for ((case, row, off, f), (_, op)) in cs.into_iter().zip(common::EVAL_CHEATS) {
        let r = rows
            .iter()
            .find(|r| r.name == row)
            .unwrap_or_else(|| panic!("{row}"));
        assert_eq!(r.op, op, "{case}: the op");
        let pf =
            cheat(&mut ctx, r.op, &r.stmt, &r.wit, &r.rnd32).expect("mode 5, honest statement");
        assert_eq!(pf, r.proof, "{case}: mode 5 changes the honest proof");
        for (n, g) in verdicts(&mut ctx, r.op, &r.stmt, &pf) {
            assert_eq!(g, Ok(true), "{case}: control, {n}");
        }
        let mut st = r.stmt.clone();
        let v = f(word(&st, off));
        assert_ne!(v, word(&st, off), "{case}: no change");
        st[off + 24..off + 32].copy_from_slice(&v.to_be_bytes());
        let pf = cheat(&mut ctx, r.op, &st, &r.wit, &r.rnd32)
            .unwrap_or_else(|e| panic!("{case}: the cheating prover refused ({e:?})"));
        // every verifier's verdict on every case is collected, so a red run names each case a verifier accepts
        for (n, g) in verdicts(&mut ctx, r.op, &st, &pf) {
            if g != Ok(false) {
                accepted.push(format!("{case}: {n} {g:?}"));
            }
        }
        let (fs, fp) = (
            dir.join(format!("{case}.stmt")),
            dir.join(format!("{case}.proof")),
        );
        if write {
            std::fs::write(&fs, &st).unwrap();
            std::fs::write(&fp, &pf).unwrap();
        } else {
            let rd = |p: &std::path::Path| {
                std::fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
            };
            assert!(
                rd(&fs) == st && rd(&fp) == pf,
                "{case}: the committed fixture differs (export.sh)"
            );
        }
    }
    assert!(
        accepted.is_empty(),
        "a false evaluation row not rejected: {accepted:?}"
    );
}
