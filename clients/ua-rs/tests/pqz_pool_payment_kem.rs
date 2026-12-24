// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 4 (PQP-0080 = ZAP-0054 with family 2; PQP-0112's two payment KEM rows; PQP-0115's registration
//! paragraph; PQP-0126's tier table, its KEM column): the family-2 payment KEM key of a version from each pool tier's slot
//! (spend and full: the root beside their branch; incoming shared: the root; incoming one version: that version's seed
//! only), its decapsulation inside the key worker, and the family-2 entry at registration. ZAP-0054's path, the
//! registration entries and `registration_build` / `registration_sign` are the Zether round's, one implementation with the
//! family as an input (controller call 6; `wallet/kem.rs`, zether-pool L3 Task 9): the registration tests here are family
//! 2's rows of it. Rows: `pqz-pool/<set>/seeds.json` `ua[].kem` (root, versions 1 and 258) and
//! `zether-pool/derivations.json` `paymentKem` (both families, versions 1 and 7, the key and its hash). UNAUDITED.
use scaas_ua::facade::pqz_pool::{PqzPoolFull, PqzPoolIncoming, PqzPoolSpend};
use scaas_ua::ua_portable::{
    check_payment_kem_record, check_registration, registration_args, Members, RegisterArgs,
    RegistrationInput,
};
use scaas_ua::wallet::{
    Error, KemVersionShown, PaymentKemKey, PaymentKemRecord, RegistrationOptions, Result, Wallet,
};
use serde_json::Value;

const NO_MEMBERS: &Members = &|_| None;

fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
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
/// `seeds.json`'s UAs (mnemonic `pq_kat`); the KEM rows take no set, so the default cell's file serves every build.
fn seed_rows() -> Vec<Value> {
    let v = load("pqz-pool/n2304-kmax4096/seeds.json");
    assert_eq!(v["mnemonic"], "pq_kat");
    v["ua"].as_array().unwrap().clone()
}
/// A row's versions: `(version, seed)`.
fn versions(u: &Value) -> Vec<(u64, Vec<u8>)> {
    assert_eq!(num(&u["kem"]["family"]), 2);
    u["kem"]["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (num(&v["version"]), bytes(&v["seed"])))
        .collect()
}

/// One tier's handle in a wallet of its own (so no key of the store is built before the tier builds it).
enum Tier {
    Spend(PqzPoolSpend),
    Full(PqzPoolFull),
    Incoming(PqzPoolIncoming),
}
impl Tier {
    fn key(&self, version: u64) -> Result<PaymentKemKey> {
        match self {
            Tier::Spend(h) => h.payment_kem_key(version),
            Tier::Full(h) => h.payment_kem_key(version),
            Tier::Incoming(h) => h.payment_kem_key(version),
        }
    }
}
/// The four tiers of `ua`, each in a fresh wallet (kept beside it: a dropped wallet revokes its handles): spend, full,
/// incoming shared and incoming of version `one`.
fn tiers(ua: [u8; 32], one: u64) -> Vec<(&'static str, Tier, Wallet)> {
    let t = |f: &dyn Fn(PqzPoolSpend) -> Tier| {
        let w = wallet("pq_kat");
        (f(w.pqz_pool_spend(ua).unwrap()), w)
    };
    let (s, ws) = t(&Tier::Spend);
    let (f, wf) = t(&|s| Tier::Full(s.full_view().unwrap()));
    let (i, wi) = t(&|s| Tier::Incoming(s.incoming_view(None).unwrap()));
    let (o, wo) = t(&|s| Tier::Incoming(s.incoming_view(Some(one)).unwrap()));
    vec![
        ("spend", s, ws),
        ("full", f, wf),
        ("shared", i, wi),
        ("one version", o, wo),
    ]
}

/// Every tier rebuilds the version-`v` family-2 key of the spend handle: equal to `Wallet::payment_kem_key`'s (ZAP-0054's
/// path) and, under `vectors`, its seed equal to `seeds.json`'s for versions 1 and 258; the one-version handle gives its
/// own version only (`Argument` for another). `derivations.json`'s family-2 keys and hashes at versions 1 and 7 (every
/// build) through the spend and full handles of their UA.
#[test]
fn payment_kem_key_from_rows() {
    let mut n = 0;
    for u in seed_rows() {
        let ua = arr(&u["ua"]);
        let want = wallet("pq_kat");
        for (v, _seed) in versions(&u) {
            for (name, t, _w) in tiers(ua, v) {
                let k = t.key(v).unwrap();
                assert_eq!((k.ua(), k.family(), k.version()), (ua, 2, v), "{name}");
                assert_eq!(
                    k.kem_pk(),
                    want.payment_kem_key(ua, 2, v).unwrap().kem_pk(),
                    "payment_kem_key_from_rows: {name} version {v}"
                );
                #[cfg(feature = "vectors")]
                assert_eq!(
                    &k.vectors_seed().unwrap()[..],
                    &_seed[..],
                    "payment_kem_key_from_rows: {name} version {v} seed"
                );
                n += 1;
            }
            let (_, one, _w) = tiers(ua, v).pop().unwrap();
            for other in versions(&u).iter().map(|(x, _)| *x).filter(|x| *x != v) {
                assert_eq!(
                    one.key(other).err(),
                    Some(Error::Argument),
                    "one version: {other}"
                );
            }
        }
    }
    assert_eq!(n, 2 * 2 * 4);
    let d = load("zether-pool/derivations.json");
    let r = d["paymentKem"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| num(&r["family"]) == 2)
        .unwrap();
    let ua = arr(&r["ua"]);
    let id = d["seeds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["ua"] == r["ua"])
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let rows: Vec<u64> = r["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| num(&v["version"]))
        .collect();
    assert_eq!(rows, vec![1, 7]);
    for ver in r["versions"].as_array().unwrap() {
        let v = num(&ver["version"]);
        let (ws, wf) = (wallet(&id), wallet(&id));
        let s = ws.pqz_pool_spend(ua).unwrap();
        let f = wf.pqz_pool_spend(ua).unwrap().full_view().unwrap();
        for k in [s.payment_kem_key(v).unwrap(), f.payment_kem_key(v).unwrap()] {
            assert_eq!(
                k.kem_pk(),
                bytes(&ver["kemPk"]),
                "payment_kem_key_from_rows: version {v}"
            );
            assert_eq!(k.kem_pk_hash(), arr::<32>(&ver["kemPkHash"]));
        }
    }
}

/// No answer of a tier's KEM key (its key, hash, record digest) nor of its address holds the root or a seed: no 32-byte
/// run of either (the rows' secrets), on every tier; the decapsulation is no public call (the `compile_fail` test on
/// `PqzPoolSpend::payment_kem_key`).
#[test]
fn kem_secret_never_in_answer() {
    use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
    for u in seed_rows() {
        let ua = arr(&u["ua"]);
        let root = bytes(&u["kem"]["root"]);
        let mut secrets = vec![root];
        secrets.extend(versions(&u).into_iter().map(|(_, s)| s));
        for (v, _) in versions(&u) {
            for (name, t, _w) in tiers(ua, v) {
                let k = t.key(v).unwrap();
                let mut answers = vec![
                    k.kem_pk(),
                    k.kem_pk_hash().to_vec(),
                    k.record_digest().unwrap().to_vec(),
                ];
                let a = match &t {
                    Tier::Spend(h) => h.address(PoolSet::N2304Kmax4096, PoolMatrix::Mds, v, 1),
                    Tier::Full(h) => h.address(PoolSet::N2304Kmax4096, PoolMatrix::Mds, v, 1),
                    Tier::Incoming(h) => h.address(PoolSet::N2304Kmax4096, PoolMatrix::Mds, v, 1),
                }
                .unwrap();
                answers.push(a.iter().flat_map(|w| w.to_be_bytes()).collect());
                for ans in &answers {
                    for s in &secrets {
                        assert!(
                            !s.windows(32).any(|w| ans.windows(32).any(|x| x == w)),
                            "kem_secret_never_in_answer: {name} version {v}"
                        );
                    }
                }
            }
        }
    }
}

/// Test-only reads: the slots and the decapsulation (feature `vectors`).
#[cfg(feature = "vectors")]
mod v {
    use super::*;
    use scaas_ua::wallet::kem::vectors_encaps;

    /// Whether `slot` holds a 32-byte run of `secret`.
    fn holds(slot: &[u8], secret: &[u8]) -> bool {
        secret.windows(32).any(|w| slot.windows(32).any(|x| x == w))
    }

    /// PQP-0126's KEM column: the spend slot is `poolSeed ‖ root`; the full and the shared incoming slots end with the root;
    /// the one-version slot ends with that version's seed and holds no root and no other version's seed; no slot but the
    /// one-version one holds a version's seed.
    #[test]
    fn each_tier_holds_its_kem_part() {
        for u in seed_rows() {
            let ua = arr(&u["ua"]);
            let root = bytes(&u["kem"]["root"]);
            let vs = versions(&u);
            let w = wallet("pq_kat");
            let s = w.pqz_pool_spend(ua).unwrap();
            assert_eq!(
                s.vectors_slot().unwrap(),
                [bytes(&u["poolSeed"]), root.clone()].concat(),
                "each_tier_holds_its_kem_part: spend"
            );
            for (name, slot) in [
                ("full", s.full_view().unwrap().vectors_slot().unwrap()),
                (
                    "shared",
                    s.incoming_view(None).unwrap().vectors_slot().unwrap(),
                ),
            ] {
                assert_eq!(slot.len(), 32 + 6 * 64 + 32, "{name}");
                assert!(
                    slot.ends_with(&root),
                    "each_tier_holds_its_kem_part: {name} root"
                );
                for (v, seed) in &vs {
                    assert!(
                        !holds(&slot, seed),
                        "each_tier_holds_its_kem_part: {name} holds seed {v}"
                    );
                }
            }
            for (v, seed) in &vs {
                let slot = s.incoming_view(Some(*v)).unwrap().vectors_slot().unwrap();
                assert!(
                    !holds(&slot, &root),
                    "each_tier_holds_its_kem_part: one version {v} holds the root"
                );
                assert_eq!(slot.len(), 32 + 6 * 64 + 96);
                assert!(
                    slot.ends_with(seed),
                    "each_tier_holds_its_kem_part: one version {v} seed"
                );
                for (o, other) in vs.iter().filter(|(o, _)| o != v) {
                    assert!(
                        !holds(&slot, other),
                        "each_tier_holds_its_kem_part: one version {v} holds seed {o}"
                    );
                }
            }
        }
    }

    /// A tier's key decapsulates inside the key worker: the shared secret of an encapsulation to its key, on every tier;
    /// another version's key gives another (ML-KEM's implicit rejection: the control).
    #[test]
    fn tier_key_decapsulates() {
        let u = &seed_rows()[0];
        let ua = arr(&u["ua"]);
        let (v, other) = (versions(u)[0].0, versions(u)[1].0);
        for (name, t, _w) in tiers(ua, v) {
            let k = t.key(v).unwrap();
            let (ct, eph, ss) = vectors_encaps(&k.kem_pk(), &[3; 32], &[4; 32]).unwrap();
            assert_eq!(
                *k.vectors_decaps(&ct, &eph).unwrap(),
                *ss,
                "tier_key_decapsulates: {name}"
            );
            let wo = wallet("pq_kat");
            let o = wo.payment_kem_key(ua, 2, other).unwrap();
            assert_ne!(
                *o.vectors_decaps(&ct, &eph).unwrap(),
                *ss,
                "{name}: control"
            );
        }
    }
}

// ---- the family-2 entry at registration (PQP-0115; built by zether-pool L3 Task 9, b993e06be) ----

/// The records' own terms as shown.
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
fn only(families: &[u8]) -> RegistrationOptions {
    RegistrationOptions {
        families: Some(families.to_vec()),
        ..Default::default()
    }
}
fn pop(r: &scaas_ua::ua_portable::Registration) -> Vec<u8> {
    match &r.args {
        RegisterArgs::Register { pop, .. } => pop.clone(),
        _ => panic!("register"),
    }
}

/// The PoP's `registrationDigest` does not cover the entries: the PoP with family 2's entry, with both and with none is
/// one, and it verifies with the entries in the attributes.
#[test]
fn registration_digest_equal_with_and_without_entries() {
    let w = wallet("pq_kat");
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let none = k.registration_args(&only(&[])).unwrap();
    assert!(none.args.attrs().payment_kems.is_empty());
    for o in [only(&[2]), RegistrationOptions::default()] {
        let r = k.registration_args(&o).unwrap();
        assert!(!r.args.attrs().payment_kems.is_empty());
        assert_eq!(
            pop(&r),
            pop(&none),
            "registration_digest_equal_with_and_without_entries"
        );
        let RegisterArgs::Register { pop, pqz_pop, .. } = &r.args else {
            panic!("register")
        };
        check_registration(
            0x0108,
            &k.key_data(),
            r.args.attrs(),
            pop,
            pqz_pop,
            NO_MEMBERS,
        )
        .unwrap();
    }
}

/// Family 2's entry is version 1, its own signature verifies against its record; the same signature over another family or
/// version is refused with the existing vector's code (`UAUnauthorized`).
#[test]
fn entry_signature_verifies() {
    let w = wallet("pq_kat");
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = k.ua().unwrap();
    let r = k.registration_args(&only(&[2])).unwrap();
    let e = &r.args.attrs().payment_kems[0];
    assert_eq!((e.family, e.version), (2, 1));
    let check = |family: u8, version: u64| {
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
    };
    check(2, 1).unwrap();
    entry_for_other_family_or_version_refused(&check);
}
fn entry_for_other_family_or_version_refused(
    check: &dyn Fn(u8, u64) -> std::result::Result<(), scaas_ua::UAError>,
) {
    for (f, v) in [(1, 1), (2, 2)] {
        assert_eq!(
            check(f, v).err(),
            Some(scaas_ua::UAError::Unauthorized),
            "entry_for_other_family_or_version_refused: {f}/{v}"
        );
    }
}

/// The split's `setPaymentKemKey` arguments are family 2's entry byte for byte, its one signature: on a hedged kind
/// (ML-DSA-65) a second signature would differ; under `vectors` the count is the PoP and one record.
#[test]
fn split_arguments_byte_equal_entry() {
    let w = wallet("pq_kat");
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    #[cfg(feature = "vectors")]
    let n0 = scaas_ua::wallet::vectors_ua_signatures();
    let r = k.registration_args(&only(&[2])).unwrap();
    #[cfg(feature = "vectors")]
    assert_eq!(
        scaas_ua::wallet::vectors_ua_signatures(),
        n0 + 2,
        "split_arguments_byte_equal_entry: the PoP and one record"
    );
    let e = &r.args.attrs().payment_kems[0];
    assert_eq!(r.payment_kem_keys.len(), 1);
    let s = &r.payment_kem_keys[0];
    assert_eq!(
        (s.ua, s.family, s.version, &s.kem, &s.sig),
        (k.ua().unwrap(), e.family, e.version, &e.kem, &e.sig),
        "split_arguments_byte_equal_entry"
    );
}

/// By default a single key's registration carries both families' version 1: family 1's from ZAP-0054's root and version-1
/// seed, the path `zether-pool/derivations.json` pins (its family-1 row checked here through the same call), family 2's
/// the key the spend tier rebuilds.
#[test]
fn default_registration_carries_both_families() {
    let w = wallet("pq_kat");
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = k.ua().unwrap();
    let a = k
        .registration_args(&RegistrationOptions::default())
        .unwrap()
        .args
        .attrs()
        .clone();
    let fv: Vec<_> = a
        .payment_kems
        .iter()
        .map(|e| (e.family, e.version))
        .collect();
    assert_eq!(
        fv,
        vec![(1, 1), (2, 1)],
        "default_registration_carries_both_families"
    );
    assert_eq!(
        a.payment_kems[0].kem.kem_pk(),
        w.payment_kem_key(ua, 1, 1).unwrap().kem_pk()
    );
    assert_eq!(a.payment_kems[1].kem.kem_pk(), {
        let w2 = wallet("pq_kat");
        let k2 = w2.pqz_pool_spend(ua).unwrap().payment_kem_key(1).unwrap();
        k2.kem_pk()
    });
    let d = load("zether-pool/derivations.json");
    let r = d["paymentKem"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| num(&r["family"]) == 1)
        .unwrap();
    let v1 = &r["versions"][0];
    assert_eq!(num(&v1["version"]), 1);
    let pinned = w.payment_kem_key(arr(&r["ua"]), 1, 1).unwrap();
    assert_eq!(
        pinned.kem_pk(),
        bytes(&v1["kemPk"]),
        "family 1's pinned version-1 key"
    );
    #[cfg(feature = "vectors")]
    {
        assert_eq!(
            w.vectors_payment_kem_root(arr(&r["ua"]), 1).unwrap(),
            arr::<32>(&r["root"])
        );
        assert_eq!(&pinned.vectors_seed().unwrap()[..], &bytes(&v1["seed"])[..]);
    }
}

/// An `msig` and the group-key kinds carry no entry by default: a MuSig2 participant (`0x0110`, `0x0112`) and a
/// `bls12381-multi` member (`0x0121`) build none from their handle; a FROST key (`0x0111`, `0x0113`, from its DKG) and an
/// `msig` (`0x0120`) have no seed handle and the assembly builds only the entries passed; a single key carries two (the
/// control).
#[test]
fn frost_registration_default_carries_no_entry() {
    let w = wallet("pq_kat");
    for kind in [0x0110u16, 0x0112, 0x0121] {
        let f = w
            .ua_key(kind, 0, 0)
            .unwrap()
            .registration_build(&RegistrationOptions::default());
        assert_eq!(
            f.map(|f| f.payment_kems.len()),
            Ok(0),
            "frost_registration_default_carries_no_entry: {kind:#06x}"
        );
    }
    let kinds = load("ua/kinds.json");
    let valid = kinds["valid"].as_array().unwrap();
    let mut n = 0;
    for kind in [0x0111u16, 0x0113, 0x0120] {
        let row = valid
            .iter()
            .find(|v| num(&v["kind"]) == kind as u64)
            .unwrap();
        let r = registration_args(&RegistrationInput {
            kind,
            key_data: bytes(&row["keyData"]),
            pop: vec![0; 32],
            ..Default::default()
        })
        .unwrap();
        assert!(
            r.args.attrs().payment_kems.is_empty() && r.payment_kem_keys.is_empty(),
            "{kind:#06x}"
        );
        n += 1;
    }
    assert_eq!(n, 3);
    let single = w.ua_key(0x0108, 0, 0).unwrap();
    let f = single
        .registration_build(&RegistrationOptions::default())
        .unwrap();
    assert_eq!(f.payment_kems.len(), 2, "control");
}

/// A family switched off builds no entry and no split for it: family 1 alone, family 2 alone, none.
#[test]
fn family_switched_off_builds_no_entry() {
    let w = wallet("pq_kat");
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    for fs in [vec![1u8], vec![2], vec![]] {
        let r = k.registration_args(&only(&fs)).unwrap();
        let got: Vec<u8> = r
            .args
            .attrs()
            .payment_kems
            .iter()
            .map(|e| e.family)
            .collect();
        let split: Vec<u8> = r.payment_kem_keys.iter().map(|e| e.family).collect();
        assert_eq!(got, fs, "family_switched_off_builds_no_entry");
        assert_eq!(split, fs);
    }
}

/// `registration_build` / `registration_sign` with family 2 (PQP-0115's tests for family 2; the signature counts are
/// feature `vectors`'): the build signs nothing (the sign after it the control); family 2's signed record is the built one,
/// its `kemPkHash` included, and byte-equal to the record signed alone with no PoP; of two records built, family 2's
/// passed alone gives one signature and the PoP, the PoP byte-equal to the one with both; a family-2 record with another
/// `kemPkHash` or version `Argument`, the count unchanged.
#[cfg(feature = "vectors")]
#[test]
fn family_2_built_then_signed() {
    use scaas_ua::wallet::vectors_ua_signatures as signs;
    let w = wallet("pq_kat");
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let n0 = signs();
    let f = k.registration_build(&only(&[2])).unwrap();
    assert_eq!(
        signs(),
        n0,
        "family_2_built_then_signed: the build signs nothing"
    );
    let r = &f.payment_kems[0];
    assert_eq!((r.family, r.version), (2, 1));
    let s = k
        .registration_sign(&f, &f.payment_kems, &terms(&f.payment_kems))
        .unwrap();
    assert_eq!(signs(), n0 + 2, "control: the PoP and one record");
    let e = &s.payment_kems[0];
    assert_eq!(
        (e.family, e.version, e.kem.kem_pk()),
        (2, 1, r.kem_pk.clone())
    );
    assert_eq!(scaas_ua::keccak256(&e.kem.kem_pk()), r.kem_pk_hash);
    let pk = w.payment_kem_key(k.ua().unwrap(), 2, 1).unwrap();
    let alone = k
        .sign_payment_kem_record(&pk, &terms(&f.payment_kems)[0])
        .unwrap();
    assert_eq!(signs(), n0 + 3, "one signature, no PoP");
    assert_eq!(alone, e.sig.signature, "family_2_built_then_signed: alone");
    // two built, family 2's passed alone
    let both = k
        .registration_build(&RegistrationOptions::default())
        .unwrap();
    let all = k
        .registration_sign(&both, &both.payment_kems, &terms(&both.payment_kems))
        .unwrap();
    let n1 = signs();
    let two = &both.payment_kems[1..];
    let one = k.registration_sign(&both, two, &terms(two)).unwrap();
    assert_eq!(
        signs(),
        n1 + 2,
        "family_2_built_then_signed: the PoP and family 2's record"
    );
    assert_eq!(one.payment_kems.len(), 1);
    assert_eq!(one.pop, all.pop, "family_2_built_then_signed: the PoP");
    assert_eq!(one.payment_kems[0], all.payment_kems[1]);
    // altered
    let n2 = signs();
    let mut h = r.clone();
    h.kem_pk_hash = [9; 32];
    let mut v = r.clone();
    v.version = 2;
    // a genuine version-2 record, its own key (Codex P4-7: the registration's entry is version 1 of its family)
    let pk2 = w.payment_kem_key(k.ua().unwrap(), 2, 2).unwrap();
    let mut g = r.clone();
    (g.version, g.kem_pk, g.kem_pk_hash) = (2, pk2.kem_pk(), pk2.kem_pk_hash());
    for (what, rec) in [
        ("another kemPkHash", h),
        ("another version", v),
        ("a genuine version 2", g),
    ] {
        let one = std::slice::from_ref(&rec);
        assert_eq!(
            k.registration_sign(&f, one, &terms(one)).err(),
            Some(Error::Argument),
            "family_2_built_then_signed: {what}"
        );
    }
    assert_eq!(signs(), n2, "family_2_built_then_signed: nothing signed");
}

/// With its PQZ key and family 2, two builds give two proofs; the fields signed are the first build's, byte-equal: the
/// PoP verifies over the first build's fields and not over the second's.
#[test]
fn family_2_two_builds_two_proofs() {
    let w = wallet("pq_kat");
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    let o = RegistrationOptions {
        kem: true,
        pqz: true,
        families: Some(vec![2]),
        ..Default::default()
    };
    let f1 = k.registration_build(&o).unwrap();
    let f2 = k.registration_build(&o).unwrap();
    assert_ne!(f1.pqz_pop, f2.pqz_pop, "a hedged proof per build");
    let s = k
        .registration_sign(&f1, &f1.payment_kems, &terms(&f1.payment_kems))
        .unwrap();
    let check = |f: &scaas_ua::wallet::RegistrationFields| {
        let r = registration_args(&RegistrationInput {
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
        .unwrap();
        check_registration(
            f.kind,
            &f.key_data,
            r.args.attrs(),
            &s.pop,
            &f.pqz_pop,
            NO_MEMBERS,
        )
    };
    assert!(
        check(&f1).is_ok(),
        "family_2_two_builds_two_proofs: the first build's fields"
    );
    assert!(
        check(&f2).is_err(),
        "family_2_two_builds_two_proofs: not the second's"
    );
}
