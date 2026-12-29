// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 9 (ZAP-0076's registration paragraph; ZAP-0054): the payment KEM entries at registration, the
//! registration built unsigned then signed (`registration_build`, `registration_sign`, and `registration_args` as the two
//! in one call), the split's `setPaymentKemKey` arguments from the same entry. The signature counts are feature
//! `vectors`'; the PQZ key's proof is feature `pqz`'s. UNAUDITED.
use scaas_ua::ua_portable::{
    check_payment_kem_record, check_registration, registration_args, Members, RegistrationInput,
    UAPaymentKemAttr,
};
use scaas_ua::wallet::{
    Error, KemVersionShown, PaymentKemRecord, RegistrationOptions, UaKey, Wallet,
};
use serde_json::Value;

/// The records' own terms as shown (ZAP-0075's registration row, zether-pool L3 Task 19).
#[allow(dead_code)]
fn terms(r: &[PaymentKemRecord]) -> Vec<KemVersionShown> {
    r.iter()
        .map(|r| KemVersionShown {
            family: r.family,
            version: r.version,
            kem_pk_hash: r.kem_pk_hash,
            custody_terms: false,
        })
        .collect()
}

const NO_MEMBERS: &Members = &|_| None;

fn wallet() -> Wallet {
    let p = format!(
        "{}/../../smartcontracts/vectors/ua/keys.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let k: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let m = &k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "pq_kat")
        .unwrap();
    Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}

#[cfg(feature = "pqz")]
fn unlock() {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
}

/// Every entry's signature verifies against its record.
fn entries_verify(k: &UaKey, entries: &[UAPaymentKemAttr]) {
    let ua = k.ua().unwrap();
    for e in entries {
        check_payment_kem_record(
            k.kind(),
            &k.key_data(),
            &ua,
            e.family,
            e.version,
            &e.kem.kem_pk(),
            &e.sig.signature,
            NO_MEMBERS,
        )
        .unwrap();
    }
}

/// By default a single key's registration carries both families' version 1, each entry signed on its own; the split's
/// `setPaymentKemKey` arguments are the entries byte for byte; the PoP verifies; an entry is refused over another family
/// or version (`UAUnauthorized`).
#[test]
fn registration_carries_both_families_by_default() {
    let w = wallet();
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = k.ua().unwrap();
    let r = k
        .registration_args(&RegistrationOptions::default())
        .unwrap();
    let a = r.args.attrs();
    assert_eq!(
        a.payment_kems
            .iter()
            .map(|e| (e.family, e.version))
            .collect::<Vec<_>>(),
        vec![(1, 1), (2, 1)]
    );
    for (e, f) in a.payment_kems.iter().zip([1u8, 2]) {
        assert_eq!(
            e.kem.kem_pk(),
            w.payment_kem_key(ua, f, 1).unwrap().kem_pk()
        );
    }
    entries_verify(&k, &a.payment_kems);
    assert_eq!(r.payment_kem_keys.len(), 2);
    for (s, e) in r.payment_kem_keys.iter().zip(&a.payment_kems) {
        assert_eq!(
            (s.ua, s.family, s.version, &s.kem, &s.sig),
            (ua, e.family, e.version, &e.kem, &e.sig),
            "the split carries the entry's one signature"
        );
    }
    let RegisterArgs::Register { pop, pqz_pop, .. } = &r.args else {
        panic!("register")
    };
    check_registration(0x0108, &k.key_data(), a, pop, pqz_pop, NO_MEMBERS).unwrap();
    let e = &a.payment_kems[0];
    let refused = |family: u8, version: u64| {
        check_payment_kem_record(
            0x0108,
            &k.key_data(),
            &ua,
            family,
            version,
            &e.kem.kem_pk(),
            &e.sig.signature,
            NO_MEMBERS,
        )
        .err()
    };
    assert_eq!(refused(2, 1), Some(scaas_ua::UAError::Unauthorized));
    assert_eq!(refused(1, 2), Some(scaas_ua::UAError::Unauthorized));
}
use scaas_ua::ua_portable::RegisterArgs;

/// The PoP's `registrationDigest` does not cover the entries: the PoP is the same with and without them.
#[test]
fn pop_equal_with_and_without_entries() {
    let w = wallet();
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let none = RegistrationOptions {
        families: Some(vec![]),
        ..Default::default()
    };
    let pop = |o: &RegistrationOptions| match k.registration_args(o).unwrap().args {
        RegisterArgs::Register { pop, .. } => pop,
        _ => panic!("register"),
    };
    let without = k.registration_args(&none).unwrap();
    assert!(without.args.attrs().payment_kems.is_empty() && without.payment_kem_keys.is_empty());
    assert_eq!(pop(&RegistrationOptions::default()), pop(&none));
}

/// A group-key kind's registration carries no entry by default: the kinds with a seed-derived handle, a MuSig2
/// participant (`0x0110`, `0x0112`) and a `bls12381-multi` member (`0x0121`); a single key carries two (the control). A
/// FROST key (`0x0111`, `0x0113`) comes from its DKG, not the seed: no handle builds it, and the pure `registration_args`
/// builds only the entries its caller passes. Asked explicitly, a handle with no UA of its own is `Argument` (the group's
/// entries are its group's).
#[test]
fn group_kinds_carry_no_entry_by_default() {
    let w = wallet();
    for kind in [0x0110u16, 0x0112, 0x0121] {
        let k = w.ua_key(kind, 0, 0).unwrap();
        let f = k
            .registration_build(&RegistrationOptions::default())
            .unwrap();
        assert!(f.payment_kems.is_empty(), "{kind:#06x}: none by default");
        let asked = RegistrationOptions {
            families: Some(vec![1]),
            ..Default::default()
        };
        assert_eq!(
            k.registration_build(&asked).err(),
            Some(Error::Argument),
            "{kind:#06x}: no UA of its own"
        );
    }
    let single = w.ua_key(0x0108, 0, 0).unwrap();
    let f = single
        .registration_build(&RegistrationOptions::default())
        .unwrap();
    assert_eq!(f.payment_kems.len(), 2, "control");
}

/// A family other than 1 and 2, or one named twice, is `Argument`.
#[test]
fn families_checked() {
    let w = wallet();
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    for fs in [vec![0u8], vec![3], vec![1, 1]] {
        let o = RegistrationOptions {
            families: Some(fs.clone()),
            ..Default::default()
        };
        assert_eq!(
            k.registration_build(&o).err(),
            Some(Error::Argument),
            "{fs:?}"
        );
    }
}

/// `registration_build` makes no signature; `registration_sign` makes the PoP and one per listed record, counted apart;
/// with one of two records listed, one record signature and the PoP, byte-equal to the PoP with both listed; a record
/// signed alone is byte-equal to `registration_sign`'s for it, with no PoP.
#[cfg(feature = "vectors")]
#[test]
fn build_signs_nothing_and_sign_signs_the_list() {
    use scaas_ua::wallet::vectors_ua_signatures as signs;
    let w = wallet();
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let n0 = signs();
    let f = k
        .registration_build(&RegistrationOptions::default())
        .unwrap();
    assert_eq!(signs(), n0, "the build signs nothing");
    assert_eq!(f.payment_kems.len(), 2);
    let both = k
        .registration_sign(&f, &f.payment_kems, &terms(&f.payment_kems))
        .unwrap();
    assert_eq!(signs(), n0 + 3, "the PoP and two records");
    assert_eq!(both.payment_kems.len(), 2);
    let one = k
        .registration_sign(&f, &f.payment_kems[..1], &terms(&f.payment_kems[..1]))
        .unwrap();
    assert_eq!(signs(), n0 + 5, "the PoP and one record");
    assert_eq!(one.payment_kems.len(), 1);
    assert_eq!(one.pop, both.pop, "the PoP does not depend on the list");
    assert_eq!(one.payment_kems[0], both.payment_kems[0]);
    let pk = w.payment_kem_key(k.ua().unwrap(), 1, 1).unwrap();
    let alone = k
        .sign_payment_kem_record(&pk, &terms(&f.payment_kems[..1])[0])
        .unwrap();
    assert_eq!(signs(), n0 + 6, "one signature, no PoP");
    assert_eq!(alone, both.payment_kems[0].sig.signature);
}

/// A field altered between the build and the sign is `Argument`, nothing signed: another key, another `kemPkHash`, another
/// family or version, another key data.
#[cfg(feature = "vectors")]
#[test]
fn sign_refuses_altered_fields() {
    use scaas_ua::wallet::vectors_ua_signatures as signs;
    let w = wallet();
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let f = k
        .registration_build(&RegistrationOptions::default())
        .unwrap();
    let ua = k.ua().unwrap();
    let other_key = w.payment_kem_key(ua, 1, 2).unwrap().kem_pk();
    let n0 = signs();
    let mut cases = vec![];
    let mut r = f.payment_kems[0].clone();
    r.kem_pk = other_key.clone();
    r.kem_pk_hash = scaas_ua::keccak256(&other_key);
    cases.push(("another key", r));
    let mut r = f.payment_kems[0].clone();
    r.kem_pk_hash = [9; 32];
    cases.push(("another kemPkHash", r));
    let mut r = f.payment_kems[0].clone();
    r.family = 2;
    cases.push(("another family", r));
    let mut r = f.payment_kems[0].clone();
    r.version = 2;
    cases.push(("another version", r));
    let mut r = f.payment_kems[0].clone();
    r.ua = [7; 32];
    cases.push(("another UA", r));
    for (what, rec) in cases {
        assert_eq!(
            k.registration_sign(
                &f,
                std::slice::from_ref(&rec),
                &terms(std::slice::from_ref(&rec))
            )
            .err(),
            Some(Error::Argument),
            "{what}"
        );
    }
    let mut g = f.clone();
    g.key_data[1] ^= 1;
    assert_eq!(
        k.registration_sign(&g, &f.payment_kems, &terms(&f.payment_kems))
            .err(),
        Some(Error::Argument),
        "another key data"
    );
    // B-04: one family twice, which the registry refuses whole (`PaymentKemFamily`)
    let twice = [f.payment_kems[0].clone(), f.payment_kems[0].clone()];
    assert_eq!(
        k.registration_sign(&f, &twice, &terms(&twice)).err(),
        Some(Error::Argument),
        "one family twice"
    );
    assert_eq!(signs(), n0, "nothing signed");
    assert!(
        k.registration_sign(&f, &f.payment_kems, &terms(&f.payment_kems))
            .is_ok(),
        "control"
    );
}

/// The split carries the entry's own signature, not a second one: with a hedged kind (ML-DSA-65) a second signature would
/// differ in its bytes.
#[test]
fn split_is_the_entry_byte_for_byte() {
    let w = wallet();
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    let r = k
        .registration_args(&RegistrationOptions::default())
        .unwrap();
    let a = r.args.attrs();
    assert_eq!(a.payment_kems.len(), 2);
    entries_verify(&k, &a.payment_kems);
    for (s, e) in r.payment_kem_keys.iter().zip(&a.payment_kems) {
        assert_eq!(s.sig, e.sig);
        assert_eq!(s.kem, e.kem);
    }
}

/// The pure assembly takes the entries as given: zero entries, one and two; the split is each entry.
#[test]
fn registration_args_takes_entries() {
    let w = wallet();
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let full = k
        .registration_args(&RegistrationOptions::default())
        .unwrap();
    let RegisterArgs::Register { pop, .. } = &full.args else {
        panic!("register")
    };
    let entries = full.args.attrs().payment_kems.clone();
    for n in 0..=2 {
        let r = registration_args(&RegistrationInput {
            kind: 0x0108,
            key_data: k.key_data(),
            pop: pop.clone(),
            payment_kems: entries[..n].to_vec(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(r.args.attrs().payment_kems, entries[..n].to_vec());
        assert_eq!(r.payment_kem_keys.len(), n);
    }
}

/// With its PQZ key, two builds give two proofs; the fields signed are the first build's, byte-equal, the proof and
/// `pqzPopHash` included: the PoP verifies over the first build and not over the second.
#[cfg(feature = "pqz")]
#[test]
fn two_builds_two_proofs_first_signed() {
    unlock();
    let w = wallet();
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    let o = RegistrationOptions {
        kem: true,
        pqz: true,
        families: Some(vec![1]),
        ..Default::default()
    };
    let f1 = k.registration_build(&o).unwrap();
    let f2 = k.registration_build(&o).unwrap();
    assert!(!f1.pqz_key.is_empty() && f1.pqz_key == f2.pqz_key);
    assert_ne!(f1.pqz_pop, f2.pqz_pop, "a hedged proof per build");
    let s = k
        .registration_sign(&f1, &f1.payment_kems, &terms(&f1.payment_kems))
        .unwrap();
    let assemble = |f: &scaas_ua::wallet::RegistrationFields| {
        registration_args(&RegistrationInput {
            kind: f.kind,
            key_data: f.key_data.clone(),
            pqz_key: f.pqz_key.clone(),
            pqz_pop: f.pqz_pop.clone(),
            kem_pk: f.kem_pk.clone(),
            pop: s.pop.clone(),
            payment_kems: s.payment_kems.clone(),
            kem_commit: Some(false),
            ..Default::default()
        })
        .unwrap()
    };
    let check = |f: &scaas_ua::wallet::RegistrationFields| {
        let r = assemble(f);
        check_registration(
            f.kind,
            &f.key_data,
            r.args.attrs(),
            &s.pop,
            &f.pqz_pop,
            NO_MEMBERS,
        )
    };
    assert!(check(&f1).is_ok(), "the first build's fields");
    assert!(check(&f2).is_err(), "not the second's");
}

/// Plan review U-18 (ZAP-0079's ABI-calldata row): `ua/portable.json`'s `registrationCalldata` rows, each of the six
/// registration entries with 0, 1 and 2 payment KEM entries, built from their named arguments byte for byte; the
/// selector is the registry row's; `UARegistered`'s topic 0 is the keccak256 of its ABI signature, `UAAttrs` as the
/// registry's tuple.
#[test]
fn registration_calldata_rows() {
    use scaas_ua::wallet::entries::{registry_call, registry_rows};
    let p = format!(
        "{}/../../smartcontracts/vectors/ua/portable.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let rc = &v["registrationCalldata"];
    let rows = rc["rows"].as_array().unwrap();
    let hx = |s: &Value| hex::decode(s.as_str().unwrap().trim_start_matches("0x")).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for r in rows {
        let entry = r["entry"].as_str().unwrap();
        let n = r["paymentKemCount"].as_u64().unwrap() as usize;
        assert_eq!(
            r["args"]["attrs"]["paymentKems"].as_array().unwrap().len(),
            n
        );
        let data = registry_call(entry, &r["args"]).unwrap();
        assert_eq!(data, hx(&r["calldata"]), "{entry} with {n}");
        let row = registry_rows()
            .into_iter()
            .find(|x| x.entry == entry)
            .unwrap();
        assert_eq!(
            scaas_ua::keccak256(row.signature.as_bytes())[..4],
            hx(&r["selector"])[..],
            "{entry}"
        );
        seen.insert((entry.to_string(), n));
    }
    assert_eq!(seen.len(), 18, "six entries x 0, 1, 2");
    let attrs = registry_rows()
        .into_iter()
        .find(|x| x.entry == "register")
        .unwrap()
        .signature;
    let attrs = attrs
        .strip_prefix("register(uint16,bytes,")
        .and_then(|s| s.strip_suffix(",bytes,bytes)"))
        .unwrap();
    let event =
        format!("UARegistered(bytes32,uint16,bytes,{attrs},bytes32,bytes,uint8,uint8,uint8)");
    assert_eq!(rc["uaRegistered"]["signature"], event.as_str());
    assert_eq!(
        scaas_ua::keccak256(event.as_bytes()).to_vec(),
        hx(&rc["uaRegistered"]["topic0"])
    );
}
