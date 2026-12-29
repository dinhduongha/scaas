// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 18 (PQP-0112, PQP-0092 "Importing a replacement opening", PQP-0039; controller call 11; R2-1, R2-6, X5-3;
//! P-4, P-10, A-3): `poolImport` of the opening a payer sent again, against the words at its position. The payer's product calls
//! seal the deposits; an opening of other fields, and a pending hidden deposit's, are sealed by its test door (feature
//! `vectors`). An imported note spent from its entry is `pqz_pool_withdraw.rs`'s. UNAUDITED.
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
use pqz_ffi::pool::hash as ph;
use scaas_ua::facade::pqz_pool::{
    deposit_lines, Elem, PqzPoolDeliveryWords, PqzPoolDepositWords, PqzPoolDomain, PqzPoolIdentity,
    PqzPoolIssueRead, PqzPoolModes, PqzPoolPages, PqzPoolPublicArgs, PqzPoolRequest,
    PqzPoolRequestOrigin, PqzPoolResend, PqzPoolScanned, PqzPoolSpend, PqzPoolToken,
    POOL_ENTRY_IMPORTED,
};
use scaas_ua::wallet::{Error, Expect, PqzPoolPayee, Result, Wallet};
use serde_json::{json, Value};

include!("support/pool_history.rs");
include!("support/pool_payee.rs");

/// The payer's resend of the delivery `d` at `(deposit_no, leaf_index)`, sealed to KEM `version`.
fn resend(t: &PqzPoolToken, d: &PqzPoolDeliveryWords, at: (u64, u32), version: u64) -> Value {
    let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
    json!({"chainUid": hx(&t.chain_uid), "token": hx(&t.token), "depositNo": hx(&at.0.to_be_bytes()),
        "leafIndex": hx(&at.1.to_be_bytes()), "kemVersion": hx(&version.to_be_bytes()),
        "kemCt": hx(&d.kem_ct), "sealedNote": hx(&d.sealed_note)})
}

/// `World::pay`, its delivery on chain unreadable: the resend of the one the payer sealed.
fn lost(w: &mut World, k: u32) -> (u64, u32, Value) {
    let (n, i) = w.pay(1, k, false);
    let d = w.hist.deliveries.last_mut().unwrap();
    let r = resend(&w.hist.token, d, (n, i), 1);
    d.sealed_note[0] ^= 1;
    (n, i, r)
}

/// The import of `r` over the read `h` with the entries `kept`.
fn import(w: &World, h: &History, r: &Value, kept: &[&str]) -> Result<PqzPoolScanned> {
    let mut h = h.clone();
    h.deliveries.clear();
    let r = PqzPoolResend::read(r).unwrap();
    scan_all(w, &h, kept, |p| w.payee.pool_import(&r, p))
}
/// A scan of `h` without its records: the entries `kept` alone.
fn recheck(w: &World, h: &History, kept: &[&str]) -> PqzPoolScanned {
    let mut h = h.clone();
    h.deliveries.clear();
    scan_all(w, &h, kept, |p| w.payee.pool_scan(p)).unwrap()
}

#[test]
fn valid_replacement_accepted() {
    let mut w = world();
    let (n, i, r) = lost(&mut w, 7);
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    assert!(s.notes.is_empty(), "the record on chain does not open");
    let a = import(&w, &w.hist, &r, &[]).unwrap();
    assert_eq!((a.notes.len(), a.kept.len(), a.unmatched.len()), (1, 1, 0));
    let x = a.notes[0];
    assert_eq!(
        (x.identity, x.position, x.v, x.beta),
        (PqzPoolIdentity::Deposit(n), Some(i), V, false)
    );
    assert_eq!((x.k, x.kem_version, x.deposit_no), (7, 1, n));
    assert_eq!(
        (a.kept[0].identity, a.kept[0].mark),
        (x.identity, POOL_ENTRY_IMPORTED)
    );
    // its nullifier, and the entry alone from then on: the same note
    assert!(x.nullifier.is_some());
    let again = recheck(&w, &w.hist, &[&a.kept[0].entry]);
    assert_eq!((again.notes, again.kept.len()), (vec![x], 0));
}

#[test]
fn wrong_position_refused() {
    let mut w = world();
    let (n1, i1, r) = lost(&mut w, 1);
    let (n2, i2, _) = lost(&mut w, 1);
    assert!(import(&w, &w.hist, &r, &[]).is_ok(), "control");
    let d = |at| {
        let mut r = r.clone();
        let x = |b: &[u8]| json!(format!("0x{}", hex::encode(b)));
        let (no, i): (u64, u32) = at;
        r["depositNo"] = x(&no.to_be_bytes());
        r["leafIndex"] = x(&i.to_be_bytes());
        r
    };
    for (what, at) in [
        ("another leaf of the same deposit", (n1, i2)),
        ("another deposit", (n2, i2)),
        ("another deposit at this leaf", (n2, i1)),
        ("a change's position", (u64::MAX, i1)),
        ("a deposit past the count", (n2 + 1, i1)),
        ("a leaf past the count", (n1, i2 + 1)),
    ] {
        let got = import(&w, &w.hist, &d(at), &[]);
        assert_eq!(got.err(), Some(Error::Argument), "{what}");
    }
    // a payer that saw the deposit in the sink names no leaf: the position is the record's
    let a = import(&w, &w.hist, &d((n1, HISTORY_PENDING)), &[]).unwrap();
    assert_eq!(a.notes[0].position, Some(i1));
}

#[test]
fn same_opening_twice_one_kept_entry() {
    let mut w = world();
    let (n, _, r) = lost(&mut w, 1);
    let a = import(&w, &w.hist, &r, &[]).unwrap();
    let b = import(&w, &w.hist, &r, &[&a.kept[0].entry]).unwrap();
    assert_eq!(b.notes, a.notes, "the note once");
    assert!(b.kept.is_empty(), "the entry held stays the one kept");
    // an entry held at another key is no reason to keep none
    let (_, _, r2) = lost(&mut w, 2);
    let c = import(&w, &w.hist, &r2, &[&a.kept[0].entry]).unwrap();
    assert_eq!((c.notes.len(), c.kept.len()), (2, 1));
    assert_ne!(c.kept[0].identity, PqzPoolIdentity::Deposit(n));
}

#[test]
fn import_refusals() {
    let mut w = world();
    let (n, i, r) = lost(&mut w, 1);
    let held = import(&w, &w.hist, &r, &[]).unwrap().kept.remove(0).entry;
    let set = |k: &str, b: &[u8]| {
        let mut r = r.clone();
        r[k] = json!(format!("0x{}", hex::encode(b)));
        r
    };
    let mut sealed = history_hex(&r["sealedNote"]);
    sealed[0] ^= 1;
    // a refused import returns no entry, the held one handed or not
    for (what, bad) in [
        (
            "another KEM version",
            set("kemVersion", &2u64.to_be_bytes()),
        ),
        ("another token", set("token", &[0x77; 20])),
        ("another chain", set("chainUid", &[0x77; 32])),
        ("a byte of the seal", set("sealedNote", &sealed)),
    ] {
        for kept in [&[][..], &[&held[..]]] {
            let got = import(&w, &w.hist, &bad, kept);
            assert_eq!(got.err(), Some(Error::Argument), "{what}");
        }
    }
    let one = PqzPoolResend::read(&r).unwrap();
    let got = scan_all(&w, &w.hist, &[], |p| w.payee.pool_import(&one, p));
    assert_eq!(got.err(), Some(Error::Argument), "a record beside it");
    // another seed's handle, and a word at the position that is not given or not this note's
    let mut h = w.hist.clone();
    h.deliveries.clear();
    let got = scan_all(&w, &h, &[], |p| w.payer.pool_import(&one, p));
    assert_eq!(got.err(), Some(Error::Argument), "not the payee");
    let mut other = h.clone();
    other.leaves.insert(i, [3; 8]);
    let mut no_leaf = h.clone();
    no_leaf.leaves.remove(&i);
    let mut no_record = h.clone();
    no_record.deposits.remove(&n);
    for (what, h) in [
        ("another leaf", other),
        ("the leaf withheld", no_leaf),
        ("the record withheld", no_record),
        ("the insert gone", h.without_last_insert()),
        ("the deposit gone", h.without_last_deposit()),
    ] {
        assert_eq!(
            import(&w, &h, &r, &[]).err(),
            Some(Error::Argument),
            "{what}"
        );
    }
    let opening = scan_all(&w, &h, &[], |p| {
        w.payee.pool_import(
            &one,
            &PqzPoolPages {
                opening: true,
                ..*p
            },
        )
    });
    let opening = opening.unwrap();
    assert_eq!(
        (opening.notes.len(), opening.needs.len()),
        (1, 0),
        "a public deposit on a token with openings"
    );
}

/// Every view tier takes an import; an incoming handle's gives no nullifier, as its scan.
#[test]
fn import_on_incoming_handle_receipt_only() {
    let mut w = world();
    let (_, _, r) = lost(&mut w, 1);
    let one = PqzPoolResend::read(&r).unwrap();
    let mut h = w.hist.clone();
    h.deliveries.clear();
    let full = w.payee.full_view().unwrap();
    let inc = w.payee.incoming_view(None).unwrap();
    let spend = import(&w, &w.hist, &r, &[]).unwrap().notes[0];
    let f = scan_all(&w, &h, &[], |p| full.pool_import(&one, p)).unwrap();
    assert_eq!(f.notes, [spend], "the full handle's");
    let i = scan_all(&w, &h, &[], |p| inc.pool_import(&one, p)).unwrap();
    assert_eq!(i.notes[0].nullifier, None, "no nullifier");
    assert_eq!((i.notes[0].v, i.notes[0].position), (V, spend.position));
    let e = [&i.kept[0].entry[..]];
    let again = scan_all(&w, &h, &e, |p| inc.pool_scan(p)).unwrap();
    assert_eq!(again.notes, i.notes);
}

/// R2-1, X5-3: an imported entry against a replaced branch: unmatched, not used, and used again once its words are back.
#[test]
fn imported_entry_rechecked_after_replay() {
    let mut w = world();
    let (n, i, r) = lost(&mut w, 1);
    let e = import(&w, &w.hist, &r, &[]).unwrap().kept.remove(0).entry;
    let mut leaf = w.hist.clone();
    leaf.leaves.insert(i, [3; 8]);
    let mut record = w.hist.clone();
    record.deposits.get_mut(&n).unwrap().commitment = [4; 8];
    for (what, h) in [
        ("another leaf", leaf),
        ("another record, the leaf as it was", record),
        ("past the leaf count", w.hist.without_last_insert()),
        ("past the deposit count", w.hist.without_last_deposit()),
    ] {
        let s = recheck(&w, &h, &[&e]);
        assert_eq!(s.notes.len(), 0, "{what}");
        assert_eq!(s.unmatched, [PqzPoolIdentity::Deposit(n)], "{what}");
    }
    assert_eq!(recheck(&w, &w.hist, &[&e]).notes.len(), 1, "its words back");
}

/// R2-6: more imports than a command takes entries, beside a scan's: every one accepted, none named as removed, each alone used.
#[test]
fn import_never_displaces() {
    let mut w = world();
    let n = scaas_ua::facade::pqz_pool::POOL_SCAN_MAX + 1;
    w.pay(1, 1, false);
    let scanned = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let mut box_ = vec![scanned.kept[0].entry.clone()];
    let (_, _, r) = lost(&mut w, 2);
    // one opening imported again and again with the store withheld: the store's count is what is tested, not its keys
    for _ in 0..n {
        let a = import(&w, &w.hist, &r, &[]).unwrap();
        assert_eq!((a.kept.len(), a.unmatched.len()), (1, 0));
        box_.push(a.kept[0].entry.clone());
    }
    for e in &box_ {
        assert_eq!(recheck(&w, &w.hist, &[e]).notes.len(), 1, "still used");
    }
}

#[cfg(feature = "vectors")]
mod sealed {
    use super::*;
    use scaas_ua::facade::pqz_pool::{MemoId, PqzPoolNote};

    /// The payer's seal of any fields for the request of `k`, anchored at `anchor`.
    fn seal(w: &World, k: u32, note: &PqzPoolNote, anchor: &Elem) -> PqzPoolDeliveryWords {
        let q = w.request(1, k);
        let d = w
            .payer
            .vectors_seal_os(&q.1, &w.t(), note, anchor, &MemoId::Deposit([9; 16]))
            .unwrap();
        PqzPoolDeliveryWords {
            leaf_index: 0,
            deposit_no: 0,
            kem_scheme: 1,
            kem_ct: d.kem_ct,
            sealed_note: d.sealed_note,
            creator_memo: d.creator_memo,
        }
    }
    fn note(v: u64, beta: bool, rho: Elem, deposit_no: u64) -> PqzPoolNote {
        PqzPoolNote {
            v,
            beta,
            rho,
            deposit_no,
            seed_leg: [0; 32],
        }
    }

    #[test]
    fn wrong_amount_refused() {
        let mut w = world();
        let rho = [21; 8];
        let p = w.hist.hash().pre(&w.request(1, 3).terms().a_k, &rho);
        let (n, i) = w.hist.public_deposit(p, V, false, None);
        for (what, x, ok) in [
            ("the deposit's", note(V, false, rho, u64::MAX), true),
            ("another amount", note(V + 1, false, rho, u64::MAX), false),
            ("another flag", note(V, true, rho, u64::MAX), false),
            ("another secret", note(V, false, [22; 8], u64::MAX), false),
        ] {
            let r = resend(&w.t(), &seal(&w, 3, &x, &p), (n, i), 1);
            let got = import(&w, &w.hist, &r, &[]);
            assert_eq!(got.is_ok(), ok, "{what}");
            assert!(ok || got.err() == Some(Error::Argument), "{what}");
        }
        // the same opening for another k of this UA: opened, another address
        let r = resend(
            &w.t(),
            &seal(&w, 4, &note(V, false, rho, u64::MAX), &p),
            (n, i),
            1,
        );
        assert_eq!(import(&w, &w.hist, &r, &[]).err(), Some(Error::Argument));
    }

    /// P-10: `k = 0` is the own-note address, no request's: refused though its leaf rebuilds.
    #[test]
    fn sealed_k_zero_refused() {
        let mut w = world();
        let t = w.t();
        let rho = [21; 8];
        for (k, ok) in [(3, true), (0, false)] {
            let a = w
                .payee
                .address(t.set, t.matrix, u64::from(k != 0), k)
                .unwrap();
            let p = w.hist.hash().pre(&a, &rho);
            let (n, i) = w.hist.public_deposit(p, V, false, None);
            let q = w.request(1, 3);
            let o = note(V, false, rho, u64::MAX);
            let id = MemoId::Deposit([9; 16]);
            let d = w
                .payer
                .vectors_seal_k(&q.1, &t, &o, (k, 0), &p, &id)
                .unwrap();
            let d = PqzPoolDeliveryWords {
                leaf_index: i,
                deposit_no: n,
                kem_scheme: 1,
                kem_ct: d.kem_ct,
                sealed_note: d.sealed_note,
                creator_memo: d.creator_memo,
            };
            let got = import(&w, &w.hist, &resend(&t, &d, (n, i), 1), &[]);
            assert_eq!(got.is_ok(), ok, "k = {k}");
        }
    }

    /// A-3: a pass's label is the sealed number, `β` with it.
    #[test]
    fn import_of_unreadable_pass_returns_deposit_number_and_beta() {
        let mut w = world();
        let (rho, no) = ([11; 8], 0u32);
        let hs = w.hist.hash();
        let leaf = hs.leaf(V, true, no, &hs.pre(&w.request(1, 5).terms().a_k, &rho));
        let i = w.hist.push_leaf(leaf);
        let d = seal(&w, 5, &note(V, true, rho, no.into()), &leaf);
        let r = resend(&w.t(), &d, (u64::MAX, i), 1);
        let a = import(&w, &w.hist, &r, &[]).unwrap();
        let x = a.notes[0];
        assert_eq!(
            (x.identity, x.position),
            (PqzPoolIdentity::Leaf(i), Some(i))
        );
        assert_eq!((x.deposit_no, x.beta, x.k), (no.into(), true, 5));
        assert!(x.nullifier.is_some());
        // another label sealed: another leaf
        let d = seal(&w, 5, &note(V, true, rho, 1), &leaf);
        let r = resend(&w.t(), &d, (u64::MAX, i), 1);
        assert_eq!(import(&w, &w.hist, &r, &[]).err(), Some(Error::Argument));
    }

    /// P-4: two deposits of one payee in the sink, checked against their commitments, each under its own number; their step 2 in
    /// the other order: read at their leaves with no other key.
    #[test]
    fn two_pending_replacements_completed_in_reverse_order() {
        let mut w = world();
        let hs = w.hist.hash();
        let a = w.request(1, 3).terms().a_k;
        let mut made = vec![];
        for x in [31u64, 32] {
            let p = hs.pre(&a, &[x; 8]);
            let c = hs.commit(&p, false);
            let n = w.hist.deposit(c, HISTORY_PENDING, 1);
            let d = seal(&w, 3, &note(V + x, false, [x; 8], u64::MAX), &c);
            let at = (n, HISTORY_PENDING);
            let s = import(&w, &w.hist, &resend(&w.t(), &d, at, 1), &[]).unwrap();
            assert_eq!((s.notes[0].position, s.notes[0].v), (None, V + x));
            assert_eq!(s.notes[0].nullifier, None, "no leaf, no nullifier");
            assert_eq!(s.kept[0].identity, PqzPoolIdentity::Deposit(n));
            // another flag or secret: another commitment
            for bad in [
                note(V, true, [x; 8], u64::MAX),
                note(V, false, [40; 8], u64::MAX),
            ] {
                let r = resend(&w.t(), &seal(&w, 3, &bad, &c), at, 1);
                assert_eq!(import(&w, &w.hist, &r, &[]).err(), Some(Error::Argument));
            }
            made.push((n, x, p, s.kept[0].entry.clone()));
        }
        let entries: Vec<&str> = made.iter().map(|m| &m.3[..]).collect();
        // a pending one past the deposit count: unmatched
        let gone = recheck(&w, &w.hist.without_last_deposit(), &entries);
        assert_eq!(gone.unmatched, [PqzPoolIdentity::Deposit(made[1].0)]);
        let mut at = vec![];
        for (n, x, p, _) in made.iter().rev() {
            let leaf = hs.leaf(V + x, false, u32::try_from(*n).unwrap(), p);
            let i = w.hist.push_leaf(leaf);
            w.hist.land(*n, i);
            at.push(i);
        }
        let s = recheck(&w, &w.hist, &entries);
        let got: Vec<_> = s.notes.iter().map(|n| (n.identity, n.position)).collect();
        let want = |j: usize, i| (PqzPoolIdentity::Deposit(made[j].0), Some(i));
        assert_eq!(got, [want(0, at[1]), want(1, at[0])]);
        assert!(s.kept.iter().all(|k| k.mark == POOL_ENTRY_IMPORTED));
        // an amount no commitment holds: shown wrong only until the leaf, then unmatched
        let (n, x, p, _) = &made[0];
        let c = hs.commit(p, false);
        let d = seal(&w, 3, &note(V, false, [*x; 8], u64::MAX), &c);
        let r = resend(&w.t(), &d, (*n, HISTORY_PENDING), 1);
        let got = import(&w, &w.hist, &r, &[]);
        assert_eq!(got.err(), Some(Error::Argument), "refused at the leaf");
    }
}
