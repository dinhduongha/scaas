// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Mutation records: under each mutant (one binding dropped from the builder) the cheat of the named negative test in
//! `tests/neg.rs` verifies, so that negative test would go red; without the mutant it is refused. Summary in
//! `runs/2026-11-30-r1-mutants.txt`.
use pool_spike::rel::{self, fixture, Amount, Mutant};
use pool_spike::run::{prove, roundtrip, verify};
use pqzh_ligero::fq::Fq;

fn both(name: &str, run: impl Fn(Option<Mutant>) -> bool, m: Mutant) {
    assert!(
        !run(None),
        "{name}: the cheat must be refused without the mutant"
    );
    assert!(
        run(Some(m)),
        "{name}: the cheat must verify under {m:?} (the negative test would be red)"
    );
    println!("mutant {m:?}: kills {name}");
}

#[test]
fn mutants() {
    let p = pool_spike::run::params();
    let (s, w) = fixture::withdraw(false, 0);
    let ok = |s: &rel::Withdraw, w: &rel::WithdrawWit, m| roundtrip(s, w, &p, m).is_ok();
    both(
        "wrong path bit",
        |m| {
            let mut w1 = w.clone();
            w1.idx ^= 2;
            let mut s1 = s.clone();
            s1.nf = w.note.nf(&s.pool, w1.idx);
            ok(&s1, &w1, m)
        },
        Mutant::DropRoot,
    );
    both(
        "wrong sibling",
        |m| {
            let mut w1 = w.clone();
            w1.path[7][3] += Fq::ONE;
            ok(&s, &w1, m)
        },
        Mutant::DropRoot,
    );
    both(
        "unbound nullifier",
        |m| {
            let mut s1 = s.clone();
            s1.nf = fixture::d8("other-nf", 0);
            ok(&s1, &w, m)
        },
        Mutant::DropNf,
    );
    both(
        "nullifier at another index",
        |m| {
            let mut s1 = s.clone();
            s1.nf = w.note.nf(&s.pool, 4);
            let mut w1 = w.clone();
            w1.raw.nf_idx = Some(4);
            ok(&s1, &w1, m)
        },
        Mutant::DropIdx,
    );
    both(
        "change note for another owner",
        |m| {
            let other = fixture::d8("another-owner", 0);
            let (mut s1, mut w1) = (s.clone(), w.clone());
            w1.change_a = other;
            s1.change = rel::leaf_of(&s.pool, w.change_v, &w.note.label, &other, &w.change_rho);
            ok(&s1, &w1, m)
        },
        Mutant::DropOwner,
    );
    use fixture::cheat;
    for (name, (sc, wc), mu) in [
        (
            "carry (withdraw v + 1, change q - 1 - fee)",
            cheat::carry_cheat(),
            Mutant::DropCarry,
        ),
        (
            "change limb at 2^32",
            cheat::limb_cheat(),
            Mutant::DropRange,
        ),
        ("change high limb + 1", cheat::hi_cheat(), Mutant::DropHi),
        (
            "path bit 2 (duplicate leaf)",
            cheat::bit_cheat(),
            Mutant::DropBit,
        ),
        (
            "selection not the index bits",
            cheat::sel_cheat(),
            Mutant::DropSel,
        ),
    ] {
        both(name, |m| ok(&sc, &wc, m), mu);
    }
    both(
        "the zero label at an empty association slot",
        |m| {
            let (s0, mut w1) = fixture::withdraw(true, 0);
            let mut pool = fixture::pool();
            w1.note.label = [Fq::ZERO; 8];
            let i = pool.tree.insert(w1.note.leaf(&s0.pool));
            let mut s1 = s0.clone();
            s1.root = pool.tree.root;
            s1.nf = w1.note.nf(&s0.pool, i as u64);
            s1.change = rel::leaf_of(
                &s0.pool,
                w1.change_v,
                &w1.note.label,
                &w1.change_a,
                &w1.change_rho,
            );
            w1.idx = i as u64;
            w1.path = pool.tree.path(i);
            w1.asp_idx = 6;
            w1.asp_path = pool.asp.path(6);
            ok(&s1, &w1, m)
        },
        Mutant::DropAspLeaf,
    );
    both(
        "amount off by one",
        |m| {
            let mut s1 = s.clone();
            s1.amount = Amount::Public(w.w + 1);
            ok(&s1, &w, m)
        },
        Mutant::DropLo,
    );
    both(
        "context word changed",
        |m| {
            let pf = prove(&s, &w, &p, m);
            let mut s1 = s.clone();
            s1.ctx[0] ^= 1;
            verify(&s1, &pf, &p, m).is_ok()
        },
        Mutant::DropCtx,
    );
    let (sa, wa) = fixture::withdraw(true, 0);
    both(
        "label outside the association tree",
        |m| {
            let mut w1 = wa.clone();
            w1.asp_path[2][0] += Fq::ONE;
            ok(&sa, &w1, m)
        },
        Mutant::DropAsp,
    );
    let (sr, wr) = fixture::ragequit(3, true, rel::Mode::Lineage);
    both(
        "ragequit with a fresh nullifier",
        |m| {
            let mut s1 = sr.clone();
            s1.nf = fixture::d8("other-nf", 0);
            roundtrip(&s1, &wr, &p, m).is_ok()
        },
        Mutant::DropNf,
    );
    both(
        "ragequit of another leaf",
        |m| {
            let mut s1 = sr.clone();
            s1.cm = fixture::pool().tree.leaves[2];
            roundtrip(&s1, &wr, &p, m).is_ok()
        },
        Mutant::DropLeaf,
    );
    both(
        "ragequit paying another amount's encryption",
        |m| {
            let (s4, w4) = fixture::ragequit(4, true, rel::Mode::Lineage);
            let (mut s1, mut w1) = (sr.clone(), wr.clone());
            s1.payout = s4.payout.clone();
            w1.ct = w4.ct.clone();
            roundtrip(&s1, &w1, &p, m).is_ok()
        },
        Mutant::DropVRow,
    );
    let (so0, wo0) = fixture::note_out();
    both(
        "big group out of range (e1[0] above its bound, small square mod q)",
        |m| {
            let (b, q) = (pqzh_ligero::set::BETA_E as u128, pqzh_ligero::fq::Q as u128);
            let x = (1u128..)
                .find_map(|k| {
                    let x = (k * q).isqrt() + 1;
                    (x * x)
                        .checked_sub(k * q)
                        .filter(|&d| d <= b * b)
                        .map(|_| x)
                })
                .unwrap();
            let (mut s1, mut w1) = (so0.clone(), wo0.clone());
            w1.ct.e1 = vec![0; wo0.ct.e1.len()];
            w1.ct.e1[0] = x as i64;
            s1.ct = fixture::encrypt_with(so0.ct.pks.clone(), wo0.w, &w1.ct);
            roundtrip(&s1, &w1, &p, m).is_ok()
        },
        Mutant::DropBig,
    );
    let (si, wi) = fixture::note_in();
    both(
        "R_NOTE_IN wrong sink opening",
        |m| {
            let (mut s1, mut w1) = (si.clone(), wi.clone());
            w1.v += 1;
            s1.cm = rel::leaf_of(&s1.pool, w1.v, &s1.label, &w1.a, &w1.rho);
            roundtrip(&s1, &w1, &p, m).is_ok()
        },
        Mutant::DropVRow,
    );
    let (so, wo) = fixture::note_out();
    both(
        "R_NOTE_OUT wrong opening",
        |m| {
            let (mut s1, mut w1) = (so.clone(), wo.clone());
            w1.w += 1;
            s1.cw = rel::cw_of(&s1.pool, w1.w, &w1.rho_w);
            roundtrip(&s1, &w1, &p, m).is_ok()
        },
        Mutant::DropVRow,
    );
    let (sm, wm) = fixture::withdraw(false, 2);
    both(
        "merged wrong opening",
        |m| {
            let (mut s1, mut w1) = (sm.clone(), wm.clone());
            w1.w += 1;
            w1.change_v -= 1;
            s1.change = rel::leaf_of(
                &s1.pool,
                w1.change_v,
                &w1.note.label,
                &w1.change_a,
                &w1.change_rho,
            );
            roundtrip(&s1, &w1, &p, m).is_ok()
        },
        Mutant::DropVRow,
    );
}

/// L3 only (its sparse remainder): under `DropRest` the norm leaves out the group's last values
#[test]
fn mutant_rest() {
    pool_spike::cs::set_layout(pool_spike::cs::Layout::L3);
    let p = pool_spike::run::params();
    both(
        "norm covers the last values (e1's last two coefficients at the bound)",
        |m| {
            let (s, w) = fixture::cheat::e1_tail(2);
            roundtrip(&s, &w, &p, m).is_ok()
        },
        Mutant::DropRest,
    );
}
