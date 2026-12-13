// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Negative tests of the pool relations, each with its positive control first. A cheating witness reaches the proof
//! system (no honest-prover check) and the verifier builds its circuit from the statement alone, so the verifier is the
//! deciding check. `tests/mutants.rs` shows each one can fail.
use pool_spike::lig::Why;
use pool_spike::rel::{self, fixture, fixture::cheat, Amount, Rel};
use pool_spike::run::{prove, roundtrip, verify};
use pqzh_ligero::fq::Fq;
use pqzh_ligero::Params;

fn p() -> Params {
    pool_spike::run::params()
}

/// A-4: the check that refused a cheat (None: accepted), so that each negative names its reason
fn why<R: Rel>(s: &R, w: &R::W) -> Option<Why> {
    roundtrip(s, w, &p(), None).err()
}

#[test]
fn withdraw_negatives() {
    let ell = p().ell;
    let (s, w) = fixture::withdraw(false, 0);
    assert_eq!(
        s.build(&w, ell, None).check(),
        Ok(()),
        "positive control: the honest witness satisfies the circuit"
    );
    assert!(
        roundtrip(&s, &w, &p(), None).is_ok(),
        "positive control: proves and verifies"
    );

    // wrong path bit (the statement names that index's nullifier, so only the root binds)
    let mut w1 = w.clone();
    w1.idx ^= 1 << 1;
    let mut s1 = s.clone();
    s1.nf = w.note.nf(&s.pool, w1.idx);
    assert!(s1.build(&w1, ell, None).check().is_err());
    assert!(
        why(&s1, &w1) == Some(Why::LinearSum),
        "wrong path bit accepted"
    );

    // wrong sibling
    let mut w2 = w.clone();
    w2.path[7][3] += Fq::ONE;
    assert!(
        why(&s, &w2) == Some(Why::LinearSum),
        "wrong sibling accepted"
    );

    // a fresh nullifier for the same note (to dodge the contract's nullifier set)
    let mut s3 = s.clone();
    s3.nf = fixture::d8("other-nf", 0);
    assert!(
        why(&s3, &w) == Some(Why::LinearSum),
        "unbound nullifier accepted"
    );

    // amount off by one (the statement claims w + 1)
    let mut s4 = s.clone();
    s4.amount = Amount::Public(w.w + 1);
    assert!(why(&s4, &w) == Some(Why::LinearSum), "amount + 1 accepted");

    // context word changed after proving (a relayer redirecting the withdraw)
    let pf = prove(&s, &w, &p(), None);
    let mut s5 = s.clone();
    s5.ctx[0] ^= 1;
    // the context word is bound by the transcript: the grinding nonce no longer holds
    assert_eq!(
        verify(&s5, &pf, &p(), None),
        Err(Why::Pow),
        "changed context word accepted"
    );
}

/// F-1: the nullifier binds the leaf index of the path: the same note's nullifier at another index is refused (else
/// one note would give a nullifier per index)
#[test]
fn nullifier_at_another_index_refused() {
    let (s, w) = fixture::withdraw(false, 0);
    assert!(roundtrip(&s, &w, &p(), None).is_ok(), "positive control");
    let mut s1 = s.clone();
    s1.nf = w.note.nf(&s.pool, 4);
    assert!(
        why(&s1, &w) == Some(Why::LinearSum),
        "the nullifier of index 4 accepted for the leaf at index 5"
    );
}

/// E-3, the default `Lineage`: a withdraw's change note keeps the spender as owner; a change note for another owner is
/// refused (no transfer inside the pool), and the option `Creator` accepts it
#[test]
fn change_for_another_owner_refused() {
    let (s, w) = fixture::withdraw(false, 0);
    assert!(roundtrip(&s, &w, &p(), None).is_ok(), "positive control");
    let other = fixture::d8("another-owner", 0);
    let (mut s1, mut w1) = (s.clone(), w.clone());
    w1.change_a = other;
    s1.change = rel::leaf_of(&s.pool, w.change_v, &w.note.label, &other, &w.change_rho);
    assert!(
        why(&s1, &w1) == Some(Why::LinearSum),
        "a change note for another owner accepted"
    );
    let s2 = fixture::as_creator(s1, &w1);
    assert!(
        roundtrip(&s2, &w1, &p(), None).is_ok(),
        "the option Creator refuses another owner"
    );
}

/// the contract model's nullifier set: a valid proof spends once
#[test]
fn reused_nullifier_refused() {
    let (s, w) = fixture::withdraw(false, 0);
    let pf = prove(&s, &w, &p(), None);
    let mut spent = std::collections::HashSet::new();
    let mut accept = |nf: &[Fq; 8], proof: &[u8]| {
        verify(&s, proof, &p(), None).is_ok() && spent.insert(nf.map(|x| x.0))
    };
    assert!(accept(&s.nf, &pf), "positive control: the first withdraw");
    assert!(!accept(&s.nf, &pf), "the same nullifier twice");
}

#[test]
fn withdraw_asp_negative() {
    let (s, w) = fixture::withdraw(true, 0);
    assert!(roundtrip(&s, &w, &p(), None).is_ok(), "positive control");
    let mut w1 = w.clone();
    w1.asp_path[2][0] += Fq::ONE;
    assert!(
        why(&s, &w1) == Some(Why::LinearSum),
        "label outside the association tree accepted"
    );
}

/// R_NOTE_IN: the leaf claims v + 1 while the sink credit encrypts v
#[test]
fn note_in_wrong_opening() {
    let (s, w) = fixture::note_in();
    assert_eq!(s.build(&w, p().ell, None).check(), Ok(()));
    assert!(roundtrip(&s, &w, &p(), None).is_ok(), "positive control");
    let (mut s1, mut w1) = (s.clone(), w.clone());
    w1.v += 1;
    s1.cm = rel::leaf_of(&s1.pool, w1.v, &s1.label, &w1.a, &w1.rho);
    assert!(
        why(&s1, &w1) == Some(Why::LinearSum),
        "wrong sink opening accepted"
    );
}

/// R_NOTE_OUT: c_w commits to w + 1 while the ciphertext encrypts w
#[test]
fn note_out_wrong_opening() {
    let (s, w) = fixture::note_out();
    assert_eq!(s.build(&w, p().ell, None).check(), Ok(()));
    assert!(roundtrip(&s, &w, &p(), None).is_ok(), "positive control");
    let (mut s1, mut w1) = (s.clone(), w.clone());
    w1.w += 1;
    s1.cw = rel::cw_of(&s1.pool, w1.w, &w1.rho_w);
    assert!(
        why(&s1, &w1) == Some(Why::LinearSum),
        "wrong opening accepted"
    );
}

/// the merged hidden withdraw: conservation with w + 1 but the ciphertext of w
#[test]
fn merged_wrong_opening() {
    let (s, w) = fixture::withdraw(false, 2);
    assert_eq!(s.build(&w, p().ell, None).check(), Ok(()));
    assert!(roundtrip(&s, &w, &p(), None).is_ok(), "positive control");
    let (mut s1, mut w1) = (s.clone(), w.clone());
    w1.w += 1;
    w1.change_v -= 1;
    s1.change = rel::leaf_of(
        &s1.pool,
        w1.change_v,
        &w1.note.label,
        &w1.change_a,
        &w1.change_rho,
    );
    assert!(
        why(&s1, &w1) == Some(Why::LinearSum),
        "wrong opening accepted"
    );
}

/// step A (c_w) and the association forms of step A and the merged withdraw verify (positive only; their bindings are
/// (a)'s, (b)'s and (e)'s)
#[test]
fn other_forms_verify() {
    for (asp, mode) in [(false, 1), (true, 1), (true, 2)] {
        let (s, w) = fixture::withdraw(asp, mode);
        assert_eq!(s.build(&w, p().ell, None).check(), Ok(()));
        assert!(
            roundtrip(&s, &w, &p(), None).is_ok(),
            "asp {asp} mode {mode}"
        );
    }
}

/// the circuit's hash is the reference: a permutation built in the circuit gives hash::permute's output
#[test]
fn circuit_hash_is_the_reference() {
    use pool_spike::cs::B;
    let mut b = B::new(p().ell);
    let x: Vec<Fq> = pool_spike::hash::expand(b"circuit-perm", 16);
    let vs = b.frees(&x);
    let out = b.permute(&vs);
    let mut want: [Fq; 16] = x.clone().try_into().unwrap();
    pool_spike::hash::permute(&mut want);
    assert!(out.iter().zip(&want).all(|(o, w)| o.v == *w));
    assert_eq!(b.check(), Ok(()));
    // one cube changed: the builder's own check fails
    let c = b.vals.len() - 1;
    b.vals[c][0] += Fq::ONE;
    assert!(b.check().is_err());
}

/// A-1: the big groups' range in the beta form binds: R_NOTE_OUT with e1 = (x, 0, ..., 0), x a field value far above
/// the bound whose square mod q is at most B^2, so the l2 norm holds and the ciphertext is recomputed with it: only
/// the range can refuse it
#[test]
fn big_group_out_of_range_refused() {
    let (s, w) = fixture::note_out();
    let b = pqzh_ligero::set::BETA_E as u128;
    let q = pqzh_ligero::fq::Q as u128;
    let x = (1u128..)
        .find_map(|k| {
            let x = (k * q).isqrt() + 1;
            (x * x)
                .checked_sub(k * q)
                .filter(|&d| d <= b * b)
                .map(|_| x)
        })
        .unwrap();
    let with = |e0: i64| {
        let (mut s1, mut w1) = (s.clone(), w.clone());
        w1.ct.e1 = vec![0; w.ct.e1.len()];
        w1.ct.e1[0] = e0;
        s1.ct = fixture::encrypt_with(s.ct.pks.clone(), w.w, &w1.ct);
        (s1, w1)
    };
    let (s0, w0) = with(pqzh_ligero::set::BETA_E as i64);
    assert!(
        roundtrip(&s0, &w0, &p(), None).is_ok(),
        "positive control: e1[0] at its bound"
    );
    let (s1, w1) = with(x as i64);
    assert!(x > b && (x * x) % q <= b * b, "x = {x}: the norm holds");
    assert!(
        why(&s1, &w1) == Some(Why::LinearSum),
        "e1[0] = {x} (above its bound, small square mod q) accepted"
    );
}

/// the layouts (`cs::Layout`): a group's norm covers its last values (at L3 its sparse remainder, at L1 the padded
/// last rows): e1 with its last two coefficients at the bound, each in range, is refused in every layout
#[test]
fn norm_covers_the_last_values() {
    let (s, w) = cheat::e1_tail(1);
    assert!(
        roundtrip(&s, &w, &p(), None).is_ok(),
        "positive control: one coefficient at the bound"
    );
    let (s, w) = cheat::e1_tail(2);
    assert_eq!(why(&s, &w), Some(Why::LinearSum), "l2 = 2 B^2 accepted");
}

/// F-3: the inflation bindings, each cheat expressed in field values (`fixture::cheat`), each with its positive control
#[test]
fn inflation_bindings() {
    let (s, w) = fixture::withdraw(false, 0);
    assert!(roundtrip(&s, &w, &p(), None).is_ok(), "positive control");
    let (s, w) = cheat::bit_control();
    assert!(
        roundtrip(&s, &w, &p(), None).is_ok(),
        "positive control: the duplicate-leaf tree"
    );
    // the linear bindings refuse in the linear test's sum, booleanity in the quadratic test
    for (name, (s, w), want) in [
        ("carry", cheat::carry_cheat(), Why::LinearSum),
        ("limb at 2^32", cheat::limb_cheat(), Why::LinearSum),
        ("high limb + 1", cheat::hi_cheat(), Why::LinearSum),
        ("path bit 2", cheat::bit_cheat(), Why::Quadratic),
        (
            "selection not the index bits",
            cheat::sel_cheat(),
            Why::LinearSum,
        ),
    ] {
        assert_eq!(why(&s, &w), Some(want), "{name}");
    }
}

/// E-1: a note whose label is 0^8 (the empty and the excluded leaf value) does not prove membership at an empty slot
/// of the association tree: the leaf is H_asp(label)
#[test]
fn zero_label_is_no_member() {
    let (s, mut w) = fixture::withdraw(true, 0);
    assert!(roundtrip(&s, &w, &p(), None).is_ok(), "positive control");
    let mut pool = fixture::pool();
    w.note.label = [Fq::ZERO; 8];
    let i = pool.tree.insert(w.note.leaf(&s.pool));
    let mut s1 = s.clone();
    s1.root = pool.tree.root;
    s1.nf = w.note.nf(&s.pool, i as u64);
    s1.change = rel::leaf_of(
        &s.pool,
        w.change_v,
        &w.note.label,
        &w.change_a,
        &w.change_rho,
    );
    w.idx = i as u64;
    w.path = pool.tree.path(i);
    w.asp_idx = 6;
    w.asp_path = pool.asp.path(6);
    assert_eq!(
        why(&s1, &w),
        Some(Why::LinearSum),
        "the zero label at an empty slot"
    );
}

/// E-2: an exclusion voids the association roots before it: the excluded note's proof against the earlier root still
/// verifies (no relation can stop it), and the contract's window refuses that root
#[test]
fn exclusion_voids_older_association_roots() {
    let pool = fixture::pool();
    let (s, w) = fixture::withdraw(true, 0);
    let mut win = rel::AspRoots::default();
    win.push(pool.asp.root);
    assert!(
        win.accepts(&s.asp_root.unwrap()),
        "positive control: the current root"
    );
    let pf = prove(&s, &w, &p(), None);
    // the issuer excludes note 5's label: its leaf zeroed
    let mut asp = pool_spike::hash::Tree::new();
    for (i, n) in pool.notes.iter().enumerate() {
        asp.insert(if i == 5 {
            [Fq::ZERO; 8]
        } else {
            rel::asp_leaf(&s.pool, &n.label)
        });
    }
    win.exclude(asp.root);
    assert_eq!(
        verify(&s, &pf, &p(), None),
        Ok(()),
        "the proof against the earlier root verifies"
    );
    assert!(
        !win.accepts(&s.asp_root.unwrap()),
        "a root from before the exclusion accepted"
    );
    assert!(win.accepts(&asp.root));
}
