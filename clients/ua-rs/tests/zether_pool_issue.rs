// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 12 (ZAP-0053's issuance check, "One seed for both"; ZAP-0074's published-request row; ZAP-0054's
//! `kemPkHash` word): a request is issued, and a `UAPaymentRequestRecord` signed, only when the KEM public key this
//! seed rebuilds for `(ua, 1, version)` hashes to the registry's `kemPkHash` the caller read and `a_k` is this seed's
//! for that version and `k`; the record's `kemPkHash` the rebuilt key's or zero, an `msig` cosigner's zero or the
//! version's registered hash; the same on a view handle (ZAP-0087). Known answers from `smartcontracts/vectors/
//! zether-pool/derivations.json`. UNAUDITED.
use scaas_ua::facade::zether_pool::wire::request_check;
use scaas_ua::ua_portable::{check_payment_request_record, Members, PaymentRequestRecord, UASig};
use scaas_ua::wallet::{
    zether_pool_view_import, KemRecordPair, NotOwnSeed, UaKey, ViewIncoming, ViewKeyNamed, Wallet,
    ZetherPoolSpend, ZetherPoolView, ZetherPoolViewHandle,
};
use serde_json::Value;

#[path = "support/record_custody.rs"]
mod record_custody;
use record_custody::Group;

/// A record's own terms as shown (zether-pool L3 Task 19), the stated limit with a zero word.
fn shown(r: &PaymentRequestRecord) -> scaas_ua::wallet::RequestShown {
    scaas_ua::wallet::RequestShown {
        chain_uid: r.chain_uid,
        token: r.token,
        version: r.kem_version,
        k: r.k,
        kem_pk_hash: r.kem_pk_hash,
        zero_limit: r.kem_pk_hash == [0; 32],
        not_own_seed: None,
    }
}

type Word = [u8; 32];
const NO_MEMBERS: &Members = &|_| None;
const MSIG: Word = [0x4d; 32];

fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn b32(v: &Value) -> Word {
    bytes(v).try_into().unwrap()
}
fn b20(v: &Value) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}
fn code<T>(r: scaas_ua::wallet::Result<T>) -> String {
    match r {
        Ok(_) => "accept".into(),
        Err(e) => e.code().into(),
    }
}
fn wallet(id: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = load("ua/keys.json");
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .unwrap();
    Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}
fn pool() -> (Word, [u8; 20]) {
    let d = load("zether-pool/derivations.json");
    (b32(&d["fixture"]["chainUid"]), b20(&d["fixture"]["token"]))
}
fn spend(w: &Wallet, ua: Word) -> ZetherPoolSpend {
    let (c, t) = pool();
    w.zether_pool_spend(ua, c, t).unwrap()
}
/// The registry's `kemPkHash` of `(ua, 1, version)` as the version's publisher built it.
fn registered(w: &Wallet, ua: Word, version: u64) -> Word {
    w.payment_kem_key(ua, 1, version).unwrap().kem_pk_hash()
}
fn record(
    h: &ZetherPoolSpend,
    version: u64,
    k: u32,
    a_k: Word,
    kem_pk_hash: Word,
) -> PaymentRequestRecord {
    PaymentRequestRecord {
        ua: h.ua(),
        family: 1,
        chain_uid: h.chain_uid(),
        token: h.token(),
        seq: 0,
        kem_version: version,
        kem_pk_hash,
        k,
        a_k: a_k.to_vec(),
    }
}
/// Task 11's check of a single key's stored record signature (`requirePortable`'s form: no key data, no members).
fn verified(key: &UaKey, r: &PaymentRequestRecord, sig: Vec<u8>) -> bool {
    let s = UASig {
        key_data: vec![],
        signature: sig,
        members: vec![],
    };
    check_payment_request_record(
        key.kind(),
        &key.key_data(),
        r,
        &s,
        NO_MEMBERS,
        &|_, _| None,
        None,
    )
    .is_ok()
}
/// The per-version view handle of `version`, exported by `h` and imported against its own record.
fn per_version(w: &Wallet, h: &ZetherPoolSpend, version: u64) -> ZetherPoolView<ViewIncoming> {
    let shown = h
        .view_key_export(1, Some(version), &[], None, None)
        .unwrap();
    let b = h
        .view_key_export(1, Some(version), &[], None, Some(&shown.terms.check))
        .unwrap()
        .bytes
        .unwrap();
    let named = ViewKeyNamed {
        ua: h.ua(),
        chain_uid: h.chain_uid(),
        token: h.token(),
        tier: 1,
        scope: 1,
        version: Some(version),
    };
    let rec = KemRecordPair {
        version,
        kem_pk_hash: registered(w, h.ua(), version),
    };
    match zether_pool_view_import(&b, &named, &[rec]).unwrap().handle {
        ZetherPoolViewHandle::Incoming(v) => v,
        ZetherPoolViewHandle::Full(_) => panic!("a full handle"),
    }
}

/// ZAP-0053's vector: a two-member `msig` with two seeds, member A's KEM version published; member B's request for it
/// refused (`KemHashMismatch`, nothing issued), A's issued, checked by the payer and paid, and its note opened by A.
#[test]
fn two_member_msig_only_the_publishing_seed_issues() {
    let (a, b) = (wallet("pq_kat"), wallet("bip39_test"));
    let (ha, hb) = (spend(&a, MSIG), spend(&b, MSIG));
    let reg = registered(&a, MSIG, 1);
    assert_eq!(code(hb.issue_request(1, 1, &reg)), "KemHashMismatch");
    let f = ha.issue_request(1, 1, &reg).unwrap();
    let req = request_check(&f, &ha.chain_uid(), &ha.token()).unwrap();
    assert_eq!(
        (req.recipient(), req.kem_pk_hash(), req.k()),
        (MSIG, reg, 1)
    );
    assert_eq!(req.a_k(), ha.address(1, 1).unwrap());
    let s = hb
        .seal_delivery(&req, 41, &[0x22; 32], false, 1, 3, false)
        .unwrap();
    let o = ha
        .open_delivery(1, 6, &s.leaf, &s.delivery.kem_ct, &s.delivery.sealed_note)
        .unwrap();
    assert_eq!((o.v, o.k), (41, 1));
}

/// ALL-9: three sparse versions published out of order (12, 1, 7); a request under 7 issued with the rows' `a_k` and
/// key hash (`d_k` from the version's `ivkSeed_v`), and refused under 7 with another version's registered hash.
#[test]
fn sparse_versions_middle_issued() {
    let w = wallet("pq_kat");
    let d = load("zether-pool/derivations.json");
    let seed = &d["seeds"][0];
    let h = spend(&w, b32(&seed["ua"]));
    let regs: Vec<(u64, Word)> = [12, 1, 7]
        .iter()
        .map(|&v| (v, registered(&w, h.ua(), v)))
        .collect();
    let v7 = seed["versions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["version"] == "7")
        .unwrap();
    let f = h.issue_request(7, 2, &regs[2].1).unwrap();
    let req = request_check(&f, &h.chain_uid(), &h.token()).unwrap();
    assert_eq!(req.kem_version(), 7);
    assert_eq!(req.kem_pk_hash(), b32(&v7["kemPkHash"]));
    assert_eq!(
        req.a_k(),
        b32(&v7["addresses"][1]["a"]),
        "a_k of version 7, k 2"
    );
    assert_ne!(req.a_k(), h.address(1, 2).unwrap());
    assert_eq!(code(h.issue_request(7, 2, &regs[0].1)), "KemHashMismatch");
    assert_eq!(
        code(h.issue_request(7, 0, &regs[2].1)),
        "Argument",
        "k 0 is no request's"
    );
}

/// A `UAPaymentRequestRecord` whose `a_k` comes from another seed is refused (`Argument`, nothing signed); the own one
/// signed and verified by Task 11's check; a record whose `kemPkHash` is another key's, or checked against a registry
/// hash this seed does not rebuild, refused (`KemHashMismatch`).
#[test]
fn published_record_from_another_seed_refused() {
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = key.ua().unwrap();
    let wb = wallet("bip39_test");
    let (h, other) = (spend(&w, ua), spend(&wb, ua));
    let reg = registered(&w, ua, 1);
    let theirs = record(&h, 1, 2, other.address(1, 2).unwrap(), reg);
    assert_eq!(
        code(h.sign_payment_request(&key, &theirs, &reg, &shown(&theirs), theirs.seq)),
        "Argument"
    );
    let own = record(&h, 1, 2, h.address(1, 2).unwrap(), reg);
    let sig = h
        .sign_payment_request(&key, &own, &reg, &shown(&own), own.seq)
        .unwrap();
    assert!(verified(&key, &own, sig.clone()), "the own record verified");
    let mut moved = own.clone();
    moved.k = 3;
    assert!(
        !verified(&key, &moved, sig),
        "positive control of the check"
    );
    assert_eq!(
        code(h.sign_payment_request(&key, &own, &registered(&w, ua, 2), &shown(&own), own.seq)),
        "KemHashMismatch"
    );
    let mut foreign = own.clone();
    foreign.token = [0x99; 20];
    assert_eq!(
        code(h.sign_payment_request(&key, &foreign, &reg, &shown(&foreign), foreign.seq)),
        "Argument"
    );
}

/// ZAP-0053 "One seed for both" (the published request): the wallet signs a `UAPaymentRequestRecord` only when its
/// `seq` is the token's current `paymentRequestCount` the caller read (ZAP-0054's order); a record at another position
/// (an earlier count, the next one) is refused `Argument` with nothing signed, on the spend and the view handle; at the
/// count, signed (the control).
#[test]
fn published_record_signed_only_at_the_current_count() {
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = key.ua().unwrap();
    let h = spend(&w, ua);
    let reg = registered(&w, ua, 1);
    let mut r = record(&h, 1, 2, h.address(1, 2).unwrap(), reg);
    r.seq = 3;
    for count in [2, 4] {
        assert_eq!(
            code(h.sign_payment_request(&key, &r, &reg, &shown(&r), count)),
            "Argument",
            "seq 3 at count {count}"
        );
    }
    let sig = h
        .sign_payment_request(&key, &r, &reg, &shown(&r), 3)
        .unwrap();
    assert!(verified(&key, &r, sig), "the record at the count signed");
    let v = per_version(&w, &h, 1);
    assert_eq!(
        code(v.sign_payment_request(&key, &r, &reg, &shown(&r), 4)),
        "Argument",
        "the view handle's"
    );
    assert!(v
        .sign_payment_request(&key, &r, &reg, &shown(&r), 3)
        .is_ok());
}

/// The record's `kemPkHash` (ZAP-0054, owner 2026-12-13): the issuing handle signs the rebuilt key's hash by default and
/// zero when asked, and refuses any other value with nothing signed.
#[test]
fn published_record_kem_pk_hash_word() {
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = key.ua().unwrap();
    let h = spend(&w, ua);
    let reg = registered(&w, ua, 1);
    let a_k = h.address(1, 2).unwrap();
    let full = record(&h, 1, 2, a_k, reg);
    let zero = record(&h, 1, 2, a_k, [0; 32]);
    let sf = h
        .sign_payment_request(&key, &full, &reg, &shown(&full), full.seq)
        .unwrap();
    let sz = h
        .sign_payment_request(&key, &zero, &reg, &shown(&zero), zero.seq)
        .unwrap();
    assert!(verified(&key, &full, sf) && verified(&key, &zero, sz));
    let off = record(&h, 1, 2, a_k, registered(&w, ua, 2));
    assert_eq!(
        code(h.sign_payment_request(&key, &off, &reg, &shown(&off), off.seq)),
        "KemHashMismatch"
    );
}

/// An `msig` cosigner signs the record the issuing member built when its `kemPkHash` is zero or the version's registered
/// hash, and refuses any other (`KemHashMismatch`).
#[test]
fn cosigner_kem_pk_hash_word() {
    let (a, b) = (wallet("pq_kat"), wallet("bip39_test"));
    let cosigner = b.ua_key(0x0108, 0, 0).unwrap();
    let member = a.ua_key(0x0108, 0, 0).unwrap();
    let g = Group::new(&a, &[&member, &cosigner]);
    let ha = spend(&a, g.ua);
    let reg = registered(&a, g.ua, 1);
    let a_k = ha.address(1, 1).unwrap();
    // each record with its own attestation, so what refuses it is what the row changed
    let cosign = |r: &PaymentRequestRecord, reg_: &Word, count: u32| {
        let attested = g.of_request(r, &reg);
        cosigner.cosign_payment_request(r, reg_, &shown(r), &g.custody(&attested), count)
    };
    for word in [reg, [0; 32]] {
        let r = record(&ha, 1, 1, a_k, word);
        assert!(cosign(&r, &reg, r.seq).is_ok());
    }
    let off = record(&ha, 1, 1, a_k, registered(&b, g.ua, 1));
    assert_eq!(code(cosign(&off, &reg, off.seq)), "KemHashMismatch");
    // B-03: no registered hash read (the version unpublished, `UAPaymentRequestVersion`), even for a zero word
    for word in [reg, [0; 32]] {
        let r = record(&ha, 1, 1, a_k, word);
        assert_eq!(
            code(cosign(&r, &[0; 32], r.seq)),
            "KemHashMismatch",
            "a zero registered hash"
        );
    }
    // Codex P3-9: `k = 0`, which every payer refuses, into a write-once slot: nothing signed
    let zero = record(&ha, 1, 0, a_k, reg);
    assert_eq!(code(cosign(&zero, &reg, zero.seq)), "Argument", "k = 0");
    // row 12: a `seq` that is not the token's current count as the cosigner read it, one before and one after
    let r = record(&ha, 1, 1, a_k, reg);
    for count in [r.seq + 1, r.seq.wrapping_sub(1)] {
        assert_eq!(
            code(cosign(&r, &reg, count)),
            "Argument",
            "seq {} at count {count}",
            r.seq
        );
    }
    // the issuing member's own signature over the record (member form) as the control
    assert!(ha
        .sign_payment_request(
            &member,
            &record(&ha, 1, 1, a_k, reg),
            &reg,
            &shown(&record(&ha, 1, 1, a_k, reg)),
            record(&ha, 1, 1, a_k, reg).seq
        )
        .is_ok());
}

/// Codex P0: the UA's own key with a spend handle of another wallet's store: this seed opened a second time, so nothing but the
/// store differs. `Argument`, nothing signed; the matching stores sign. An imported view handle has a store of its own, no
/// wallet's: it signs with the UA's key as before.
#[test]
fn published_request_of_two_wallets_refused() {
    let (w, again) = (wallet("pq_kat"), wallet("pq_kat"));
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = key.ua().unwrap();
    let (h, h2) = (spend(&w, ua), spend(&again, ua));
    let reg = registered(&w, ua, 3);
    let own = record(&h, 3, 5, h.address(3, 5).unwrap(), reg);
    let v = per_version(&w, &h, 3);
    let s = shown(&own);
    let of = |r: scaas_ua::wallet::Result<Vec<u8>>| code(r);
    assert_eq!(
        of(h2.sign_payment_request(&key, &own, &reg, &s, own.seq)),
        "Argument",
        "another store's handle"
    );
    assert!(
        h.sign_payment_request(&key, &own, &reg, &s, own.seq)
            .is_ok(),
        "control"
    );
    assert!(
        v.sign_payment_request(&key, &own, &reg, &s, own.seq)
            .is_ok(),
        "a view handle, of no wallet's store"
    );
}

/// On a view handle (ZAP-0087) the KEM seed comes from the export and `a_k` from the handle's `o` and `ivkSeed_v`:
/// the request it issues is the spend handle's byte for byte, the same refusals, and its record signed and verified.
#[test]
fn view_handle_same_checks() {
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = key.ua().unwrap();
    let h = spend(&w, ua);
    let v = per_version(&w, &h, 3);
    let reg = registered(&w, ua, 3);
    assert_eq!(
        v.issue_request(3, 5, &reg).unwrap(),
        h.issue_request(3, 5, &reg).unwrap()
    );
    assert_eq!(
        code(v.issue_request(3, 5, &registered(&w, ua, 4))),
        "KemHashMismatch"
    );
    assert_eq!(
        code(v.issue_request(4, 5, &registered(&w, ua, 4))),
        "Argument"
    );
    let own = record(&h, 3, 5, h.address(3, 5).unwrap(), reg);
    let sig = v
        .sign_payment_request(&key, &own, &reg, &shown(&own), own.seq)
        .unwrap();
    assert!(verified(&key, &own, sig));
    let wb = wallet("bip39_test");
    let other = spend(&wb, ua);
    let theirs = record(&h, 3, 5, other.address(3, 5).unwrap(), reg);
    assert_eq!(
        code(v.sign_payment_request(&key, &theirs, &reg, &shown(&theirs), theirs.seq)),
        "Argument"
    );
    let off = record(&h, 3, 5, h.address(3, 5).unwrap(), registered(&w, ua, 4));
    assert_eq!(
        code(v.sign_payment_request(&key, &off, &reg, &shown(&off), off.seq)),
        "KemHashMismatch"
    );
}

/// The genuine control of Task 5's seed: a request issued, checked by the payer, paid by Task 10's seal and opened by
/// the issuer with the note's value and `k`.
#[test]
fn genuine_request_issued_paid_opened() {
    let w = wallet("pq_kat");
    let d = load("zether-pool/derivations.json");
    let h = spend(&w, b32(&d["seeds"][0]["ua"]));
    let f = h.issue_request(1, 3, &registered(&w, h.ua(), 1)).unwrap();
    let req = request_check(&f, &h.chain_uid(), &h.token()).unwrap();
    let wb = wallet("bip39_test");
    let payer = spend(&wb, b32(&d["seeds"][1]["ua"]));
    let s = payer
        .seal_delivery(&req, 77_000, &[0x11; 32], false, 1, 9, false)
        .unwrap();
    let o = h
        .open_delivery(1, 2, &s.leaf, &s.delivery.kem_ct, &s.delivery.sealed_note)
        .unwrap();
    assert_eq!((o.v, o.k), (77_000, 3));
}

/// A per-version view key of `h`'s, its check confirmed.
fn exported(h: &ZetherPoolSpend, version: u64) -> Vec<u8> {
    let shown = h
        .view_key_export(1, Some(version), &[], None, None)
        .unwrap();
    let b = h.view_key_export(1, Some(version), &[], None, Some(&shown.terms.check));
    b.unwrap().bytes.unwrap().to_vec()
}
/// The import of the per-version key `b` of `h`'s UA and pool against `w`'s registered record of the version.
fn imported_view(
    w: &Wallet,
    h: &ZetherPoolSpend,
    b: &[u8],
    version: u64,
) -> ZetherPoolView<ViewIncoming> {
    let named = ViewKeyNamed {
        ua: h.ua(),
        chain_uid: h.chain_uid(),
        token: h.token(),
        tier: 1,
        scope: 1,
        version: Some(version),
    };
    let rec = KemRecordPair {
        version,
        kem_pk_hash: registered(w, h.ua(), version),
    };
    match zether_pool_view_import(b, &named, &[rec]).unwrap().handle {
        ZetherPoolViewHandle::Incoming(v) => v,
        ZetherPoolViewHandle::Full(_) => panic!("a full handle"),
    }
}
fn with(r: &PaymentRequestRecord, s: Option<NotOwnSeed>) -> scaas_ua::wallet::RequestShown {
    scaas_ua::wallet::RequestShown {
        not_own_seed: s,
        ..shown(r)
    }
}

/// B6 (owner ruling 2026-12-23, beside ZAP-0087's comparison of `check`): the signature of a published request through an
/// imported view handle compares the record's address with the one the signing key's own wallet derives from its seed.
/// The honest import (A's own key, A's seed): no statement due; one shown refused. A tampered key, the genuine KEM part
/// with another seed's address fields (the import checks the KEM part alone): without the statement refused, nothing
/// signed; with "derived from another seed" signed and verified. A UA key imported into a wallet of another seed signs
/// A's request with the statement too, refused without it.
#[test]
fn a_published_address_not_the_signing_wallets_own() {
    let (wa, wb) = (wallet("pq_kat"), wallet("bip39_test"));
    let key = wa.ua_key(0x0108, 0, 0).unwrap();
    let ua = key.ua().unwrap();
    let (ha, hb) = (spend(&wa, ua), spend(&wb, ua));
    let reg = registered(&wa, ua, 1);
    let differs = Some(NotOwnSeed::Differs);
    // the honest import
    let honest = imported_view(&wa, &ha, &exported(&ha, 1), 1);
    let own = record(&ha, 1, 2, ha.address(1, 2).unwrap(), reg);
    let sig = honest.sign_payment_request(&key, &own, &reg, &with(&own, None), own.seq);
    assert!(
        verified(&key, &own, sig.unwrap()),
        "the honest import: signed"
    );
    let e = honest.sign_payment_request(&key, &own, &reg, &with(&own, differs), own.seq);
    assert_eq!(code(e), "Argument", "a statement shown when none is due");
    // the tampered key: A's KEM part, B's seed and key words (bytes 86..150), its check made again
    let mut t = exported(&ha, 1);
    t[86..150].copy_from_slice(&exported(&hb, 1)[86..150]);
    let n = t.len() - 32;
    let check = <sha2::Sha256 as sha2::Digest>::digest(
        [b"SCAAS-ZAP-VIEWKEY-V2".as_slice(), &t[..n]].concat(),
    );
    t[n..].copy_from_slice(&check);
    let tampered = imported_view(&wa, &ha, &t, 1);
    let theirs = record(&ha, 1, 2, hb.address(1, 2).unwrap(), reg);
    let e = tampered.sign_payment_request(&key, &theirs, &reg, &with(&theirs, None), theirs.seq);
    assert_eq!(
        code(e),
        "Argument",
        "the tampered key, no statement: nothing signed"
    );
    let sig =
        tampered.sign_payment_request(&key, &theirs, &reg, &with(&theirs, differs), theirs.seq);
    assert!(
        verified(&key, &theirs, sig.unwrap()),
        "the tampered key, with the statement: signed"
    );
    // a UA key imported into a wallet of another seed (keys.json's evm import into twelve_words), A's view of that UA
    let k = load("ua/keys.json");
    let row = &k["imported"]["rows"][0];
    let wi = wallet("twelve_words");
    let net = scaas_ua::wallet::Network::from_name(row["network"].as_str().unwrap()).unwrap();
    let i = wi
        .import_native_key(net, &bytes(&row["secret"]))
        .unwrap()
        .index();
    let ik = wi.imported_ua_key(net, i, 0x0108).unwrap();
    let x = ik.ua().unwrap();
    let hx = spend(&wa, x);
    let regx = registered(&wa, x, 1);
    let view = imported_view(&wa, &hx, &exported(&hx, 1), 1);
    let rx = record(&hx, 1, 2, hx.address(1, 2).unwrap(), regx);
    assert_eq!(
        code(view.sign_payment_request(&ik, &rx, &regx, &with(&rx, None), rx.seq)),
        "Argument",
        "an imported key, no statement"
    );
    let sig = view.sign_payment_request(&ik, &rx, &regx, &with(&rx, differs), rx.seq);
    assert!(
        verified(&ik, &rx, sig.unwrap()),
        "an imported key, with the statement: signed"
    );
}
