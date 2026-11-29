// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Mutation records: under each mutant (one binding dropped from the builder) the cheat of the named negative test in
//! `tests/neg.rs` verifies, so that negative test would go red; without the mutant it is refused. Summary in
//! `runs/2026-11-30-r1-mutants.txt`.
use pool_spike::rel::{self, fixture, Amount, Mutant};
use pool_spike::run::{prove, roundtrip, verify};
use pqzh_ligero::fq::Fq;
use pqzh_ligero::Params;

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
    let p = Params::proven();
    let ell = p.ell;
    let (s, w) = fixture::withdraw(false, 0);
    let ok =
        |b: &pool_spike::cs::B, s: &rel::Withdraw, m| roundtrip(b, s.op(), &s.bytes(m), &p).is_ok();
    both(
        "wrong path bit",
        |m| {
            let mut w1 = w.clone();
            w1.idx ^= 2;
            ok(&rel::withdraw(&s, &w1, ell, m), &s, m)
        },
        Mutant::DropRoot,
    );
    both(
        "wrong sibling",
        |m| {
            let mut w1 = w.clone();
            w1.path[7][3] += Fq::ONE;
            ok(&rel::withdraw(&s, &w1, ell, m), &s, m)
        },
        Mutant::DropRoot,
    );
    both(
        "unbound nullifier",
        |m| {
            let mut s1 = s.clone();
            s1.nf = fixture::d8("other-nf", 0);
            ok(&rel::withdraw(&s1, &w, ell, m), &s1, m)
        },
        Mutant::DropNf,
    );
    both(
        "amount off by one",
        |m| {
            let mut s1 = s.clone();
            s1.amount = Amount::Public(w.w + 1);
            ok(&rel::withdraw(&s1, &w, ell, m), &s1, m)
        },
        Mutant::DropLo,
    );
    both(
        "context word changed",
        |m| {
            let pf = prove(&rel::withdraw(&s, &w, ell, m), s.op(), &s.bytes(m), &p);
            let mut s1 = s.clone();
            s1.ctx[0] ^= 1;
            verify(
                &rel::withdraw(&s1, &w, ell, m),
                s1.op(),
                &s1.bytes(m),
                &pf,
                &p,
            )
            .is_ok()
        },
        Mutant::DropCtx,
    );
    let (sa, wa) = fixture::withdraw(true, 0);
    both(
        "label outside the association tree",
        |m| {
            let mut w1 = wa.clone();
            w1.asp_path[2][0] += Fq::ONE;
            ok(&rel::withdraw(&sa, &w1, ell, m), &sa, m)
        },
        Mutant::DropAsp,
    );
    let (si, wi) = fixture::note_in();
    both(
        "R_NOTE_IN wrong sink opening",
        |m| {
            let (mut s1, mut w1) = (si.clone(), wi.clone());
            w1.v += 1;
            s1.cm = rel::leaf_of(w1.v, &s1.label, &w1.a, &w1.rho);
            roundtrip(
                &rel::note_in(&s1, &w1, ell, m),
                rel::NoteIn::OP,
                &s1.bytes(m),
                &p,
            )
            .is_ok()
        },
        Mutant::DropVRow,
    );
    let (so, wo) = fixture::note_out();
    both(
        "R_NOTE_OUT wrong opening",
        |m| {
            let (mut s1, mut w1) = (so.clone(), wo.clone());
            w1.w += 1;
            s1.cw = rel::cw_of(w1.w, &w1.rho_w);
            roundtrip(
                &rel::note_out(&s1, &w1, ell, m),
                rel::NoteOut::OP,
                &s1.bytes(m),
                &p,
            )
            .is_ok()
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
            s1.change = rel::leaf_of(w1.change_v, &w1.note.label, &w1.change_a, &w1.change_rho);
            roundtrip(&rel::withdraw(&s1, &w1, ell, m), s1.op(), &s1.bytes(m), &p).is_ok()
        },
        Mutant::DropVRow,
    );
}
