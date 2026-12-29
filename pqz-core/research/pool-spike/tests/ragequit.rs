// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Ragequit (E-3, owner 2026-11-30): the depositor opens a note it created (no owner nk) and publishes the note's
//! nullifier; a withdraw of the same note publishes the same one, so a note is paid out once. Positive control first.
use pool_spike::lig::Why;
use pool_spike::rel::{fixture, Amount, Mode, Rel};
use pool_spike::run::{prove, roundtrip, verify};
use pqzh_ligero::Params;

fn p() -> Params {
    pool_spike::run::params()
}

#[test]
fn ragequit_negatives() {
    for (hidden, mode) in [
        (false, Mode::Lineage),
        (true, Mode::Lineage),
        (false, Mode::Creator),
        (true, Mode::Creator),
    ] {
        let (s, w) = fixture::ragequit(3, hidden, mode);
        assert_eq!(
            s.build(&w, p().ell, None).check(),
            Ok(()),
            "hidden {hidden}, {mode:?}"
        );
        assert!(
            roundtrip(&s, &w, &p(), None).is_ok(),
            "positive control, hidden {hidden}, {mode:?}"
        );
        // a fresh nullifier (to dodge the nullifier set a withdraw of the note would hit)
        let mut s1 = s.clone();
        s1.nf = fixture::d8("other-nf", 0);
        assert!(
            roundtrip(&s1, &w, &p(), None).err() == Some(Why::LinearSum),
            "fresh nullifier accepted"
        );
        // the stored leaf of another note
        let mut s2 = s.clone();
        s2.cm = fixture::pool().tree.leaves[2];
        assert!(
            roundtrip(&s2, &w, &p(), None).err() == Some(Why::LinearSum),
            "another leaf accepted"
        );
    }
    // a public payout of v + 1
    let (mut s, w) = fixture::ragequit(3, false, Mode::Lineage);
    s.payout = Amount::Public(w.v + 1);
    assert!(
        roundtrip(&s, &w, &p(), None).err() == Some(Why::LinearSum),
        "payout v + 1 accepted"
    );
    // a hidden payout encrypting v + 1 while the note holds v
    let (s, w) = fixture::ragequit(3, true, Mode::Lineage);
    let (s3, w3) = fixture::ragequit(4, true, Mode::Lineage);
    let mut w4 = w.clone();
    w4.ct = w3.ct.clone();
    let mut s4 = s.clone();
    s4.payout = s3.payout.clone();
    assert!(
        roundtrip(&s4, &w4, &p(), None).err() == Some(Why::LinearSum),
        "another amount's encryption accepted"
    );
}

/// the contract model: one nullifier set for withdraws and ragequits; ragequit then withdraw of note 5, and withdraw
/// then ragequit: the second is refused, in either mode (`Lineage`: the depositor's own note; `Creator`: the creator's
/// ragequit without the owner's nk)
#[test]
fn a_note_is_paid_out_once() {
    use std::collections::HashSet;
    for mode in [Mode::Lineage, Mode::Creator] {
        let (sw, ww) = fixture::withdraw(false, 0);
        let sw = match mode {
            Mode::Lineage => sw,
            Mode::Creator => fixture::as_creator(sw, &ww),
        };
        let (sr, wr) = fixture::ragequit(5, false, mode);
        assert_eq!(
            sw.nf, sr.nf,
            "{mode:?}: a withdraw and a ragequit of one note publish one nullifier"
        );
        let w_ok = verify(&sw, &prove(&sw, &ww, &p(), None), &p(), None).is_ok();
        let r_ok = verify(&sr, &prove(&sr, &wr, &p(), None), &p(), None).is_ok();
        assert!(
            w_ok && r_ok,
            "{mode:?}: positive control: each verifies alone"
        );
        let land = |set: &mut HashSet<[u64; 8]>, ok: bool, nf: &[pqzh_ligero::fq::Fq; 8]| {
            ok && set.insert(nf.map(|x| x.0))
        };
        let mut set = HashSet::new();
        assert!(land(&mut set, r_ok, &sr.nf), "the ragequit lands");
        assert!(
            !land(&mut set, w_ok, &sw.nf),
            "{mode:?}: the withdraw after the ragequit pays twice"
        );
        let mut set = HashSet::new();
        assert!(land(&mut set, w_ok, &sw.nf), "the withdraw lands");
        assert!(
            !land(&mut set, r_ok, &sr.nf),
            "{mode:?}: the ragequit after the withdraw pays twice"
        );
    }
}

/// CTR-PQZ-0012 (owner 2026-11-30): the depositor UA (the signer, a PQ signing UA) is a public input: a proof made for
/// one depositor does not verify for another
#[test]
fn depositor_is_bound() {
    let (s, w) = fixture::ragequit(3, false, Mode::Lineage);
    let pf = prove(&s, &w, &p(), None);
    assert_eq!(verify(&s, &pf, &p(), None), Ok(()), "positive control");
    let mut s1 = s.clone();
    s1.depositor[0] ^= 1;
    assert_eq!(verify(&s1, &pf, &p(), None), Err(Why::Pow));
}
