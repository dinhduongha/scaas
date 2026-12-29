// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Early audit 2026-12-02, Fable PQL-1 (a), (b), (c), (e) (features `test-hooks`, `bench`; UNAUDITED): cheating proofs
//! that pass the final hash and break one check each, so that check alone stands between them and acceptance.
//! - (a) h_0's coefficient 0, then d/2, is 1, committed in tg (cheat modes 6, 7): only "h's coefficients 0 and d/2 are
//!   zero" refuses it.
//! - (c) ||z1||^2 just below / just above the z1 bound (modes 9, 10), ||z3||^2 just below / above Bz3sqr (11, 12), both
//!   within the bound / 2^10 (an l2 norm exactly at the bound is out of reach: the challenge moves it by far more than
//!   one unit), and z4's coefficient 0 exactly at Bz4 / at Bz4 + 1 (13, 14); the "below" / "at" cases must be accepted
//!   by every verifier, the others refused.
//! - (e) (a) and (c) on a debit relation: the TRANSFER vector row (R_TX).
//! - (b) every exact-l2 block of R_TX and of R_TXM M = 2 with the auditor, alone just above its l2 bound, the statement
//!   built from that witness (`pqzl::bench::Bench::over`), proved by cheat mode 5 with that block's upsilon left 0: its
//!   exact-l2 equation alone is false. The honest prover refuses each witness (the positive control of the bump).
//!
//! Positive controls: the "below" / "at" proofs (accepted) for the grinding of (c); for (b) cheat mode 5 on the unbumped
//! instance (accepted), so in a bumped one the block above its bound is the only false equation. Every proof is checked by the four verifiers
//! (generic and specialised, Rust and, with `c-oracle`, C). The proofs are committed as
//! `tests/fixtures/cheating[/<set>]/{bound_*,l2_tx_b*,l2_txm2_b*}.{stmt,proof}` (`common::cheating()`: `vectors.rs`,
//! `sv_diff.rs`, `oracle_verify.rs` read them without `test-hooks`); this test requires the committed bytes equal to the
//! fresh ones, and writes them instead under `PQZL_WRITE_BOUND=1` (`export.sh`).
use pqzl::bench::Bench;
use pqzl::{Ctx, Error};

mod common;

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

fn cheat(
    ctx: &mut Ctx,
    mode: u32,
    op: u8,
    st: &[u8],
    w: &[u8],
    rnd: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    pqzl::set_cheat(mode);
    let p = ctx.prove(op, st, w, rnd);
    pqzl::set_cheat(0);
    p
}

/// (b) on one instance: each of its `n` exact-l2 blocks alone just above its bound. The honest prover refuses the witness, the hook
/// prover proves it, every verifier rejects the proof. No fixture is kept
fn l2_blocks(ctx: &mut Ctx, b: &Bench, rel: usize, n: usize) {
    let (op, _, honest, w) = b.instance(rel);
    let name = pqzl::bench::NAMES[rel];
    let mut prove = |st: &[u8], w: &[u8], want: bool, what: &str| {
        let pf = cheat(ctx, 5, op, st, w, &[0x5c; 32])
            .unwrap_or_else(|e| panic!("{name} {what}: {e:?}"));
        for (v, g) in verdicts(ctx, op, st, &pf) {
            assert_eq!(g, Ok(want), "{name} {what}: {v}");
        }
        ctx.prove(op, st, w, &[0x5c; 32]).err()
    };
    assert_eq!(prove(honest, w, true, "the control"), None);
    for z in 0..n {
        let (_, st, w) = Bench::over(rel, z).unwrap();
        assert_ne!(
            st, honest,
            "{name} block {z}: the bump changed no statement byte"
        );
        let r = prove(&st, &w, false, &format!("block {z}"));
        assert_eq!(r, Some(Error::Input), "{name} block {z}");
    }
    let past = Bench::over(rel, n).unwrap().1;
    assert_eq!(past, honest, "{name}: a block beyond the form's {n}");
}

/// R_TX_TAX with every object, the form (1, 1, 1): 15 blocks (s_f, e_f, (r, e1) of the payment group, of the fee group, of the
/// sender's own, e2 of the three legs, of v_f, of the three copies)
#[test]
fn tax_l2_blocks() {
    let b = Bench::new().unwrap();
    l2_blocks(&mut Ctx::new(), &b, pqzl::bench::TAX_REL + 7, 15);
}

/// the payments with the second auditor: one form of each layout of the witness (two groups and a copy per leg; the sender's own
/// group; a taxed payment with every object), C's e2 vectors among the blocks
#[test]
fn aud2_l2_blocks() {
    let (mut ctx, b) = (Ctx::new(), Bench::new().unwrap());
    for name in ["aud2m21", "aud2s1", "aud2t111"] {
        let i = pqzl::AUD2_FORMS.iter().position(|f| f.name == name);
        let f = &pqzl::AUD2_FORMS[i.unwrap()];
        let legs = f.place.len();
        let n = 2 + 2 * f.groups + legs + 1 + f.aud as usize * legs + f.copies;
        l2_blocks(&mut ctx, &b, pqzl::bench::AUD2_REL + i.unwrap(), n);
    }
}

#[test]
fn bound_cheats() {
    let rows = common::pqzl_rows();
    let dir = common::cheating_dir();
    let write = std::env::var("PQZL_WRITE_BOUND").as_deref() == Ok("1");
    let mut ctx = Ctx::new();
    let mut wrong = Vec::new();
    let mut out: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
    let tx = rows
        .iter()
        .find(|r| r.name == "TRANSFER")
        .expect("the TRANSFER row");
    assert_eq!(tx.op, 1);
    for (case, mode, acc) in common::BOUND_CHEATS {
        let pf = cheat(&mut ctx, mode, tx.op, &tx.stmt, &tx.wit, &tx.rnd32)
            .unwrap_or_else(|e| panic!("{case}: the cheating prover refused ({e:?})"));
        for (n, g) in verdicts(&mut ctx, tx.op, &tx.stmt, &pf) {
            if g != Ok(acc) {
                wrong.push(format!("{case}: {n} {g:?}, want {acc}"));
            }
        }
        out.push((case.to_string(), tx.stmt.clone(), pf));
    }
    for (rel, op, pre, n) in common::l2_cheats() {
        let b = Bench::new().unwrap();
        let (o, _, honest, hw) = b.instance(rel);
        let (honest, hw) = (honest.to_vec(), hw.to_vec());
        assert_eq!(o, op, "{pre}: the op");
        // positive control: cheat mode 5 on the unbumped instance is accepted by every verifier, so in a bumped one
        // the block above its bound is the only false equation
        let pf = cheat(&mut ctx, 5, op, &honest, &hw, &[0x5a; 32]).unwrap();
        for (nm, g) in verdicts(&mut ctx, op, &honest, &pf) {
            if g != Ok(true) {
                wrong.push(format!(
                    "{pre} control (mode 5, no block above): {nm} {g:?}"
                ));
            }
        }
        for z in 0..=n {
            let (o, st, w) = Bench::over(rel, z).unwrap();
            assert_eq!(o, op, "{pre}: the op");
            if z == n {
                // past the last block nothing is bumped: the honest instance (the block count is the shape's)
                assert_eq!(st, honest, "{pre}: a block {z} beyond the shape's {n}");
                continue;
            }
            assert_ne!(st, honest, "{pre}_b{z}: the bump changed no statement byte");
            let rnd = [z as u8 ^ 0x5b; 32];
            assert_eq!(
                ctx.prove(op, &st, &w, &rnd).err(),
                Some(Error::Input),
                "{pre}_b{z}: the honest prover proves a witness above a block bound"
            );
            let pf = cheat(&mut ctx, 5, op, &st, &w, &rnd)
                .unwrap_or_else(|e| panic!("{pre}_b{z}: the cheating prover refused ({e:?})"));
            for (nm, g) in verdicts(&mut ctx, op, &st, &pf) {
                if g != Ok(false) {
                    wrong.push(format!("{pre}_b{z}: {nm} {g:?}"));
                }
            }
            out.push((format!("{pre}_b{z}"), st, pf));
        }
    }
    for (case, st, pf) in &out {
        let (fs, fp) = (
            dir.join(format!("{case}.stmt")),
            dir.join(format!("{case}.proof")),
        );
        if write {
            std::fs::write(&fs, st).unwrap();
            std::fs::write(&fp, pf).unwrap();
        } else {
            let rd = |p: &std::path::Path| {
                std::fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
            };
            assert!(
                rd(&fs) == *st && rd(&fp) == *pf,
                "{case}: the committed fixture differs (export.sh)"
            );
        }
    }
    assert!(
        wrong.is_empty(),
        "a bound cheat with the wrong verdict: {wrong:?}"
    );
}
