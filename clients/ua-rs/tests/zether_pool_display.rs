// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-pool L3 Task 19: the remaining signatures of ZAP-0074's table and ZAP-0075's display check, one row each
//! (plan review U-6; CLI-SGN-0027). Per row: the equal terms signed (the signature verifies), one differing term refused
//! (`Argument`, nothing signed: a counted key's count). The deposits' rows are Task 16's, the ragequit's Task 18's, the
//! view key export's confirmation Task 14's. UNAUDITED.
use scaas_ua::facade::zether_pool::typed::{self, PoolDomain};
use scaas_ua::ua_portable::{MsigMember, MsigStructure};
use scaas_ua::wallet::{
    sign_asp_root, sign_exclude, sign_group_kem_record, AspRootShown, DepositSignature,
    DepositSigner, Error, ExcludeShown, KemVersionShown, KeyRef, NativeKey, Network,
    PaymentKemRecord, RecordSigner, RegistrationOptions, SignRequest, Signer, Slot, UaKey, Wallet,
};
use scaas_ua::{derive_ua, purpose_tag, ua_message, Domain};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};

type Word = [u8; 32];

const WORDS: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const CHAIN_UID: Word = [0x22; 32];
const TOKEN: [u8; 20] = [0x33; 20];

fn wallet() -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(WORDS, "").unwrap()
}
fn hexb(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn hw(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn domain() -> PoolDomain {
    PoolDomain {
        contract: TOKEN,
        chain_id: 22779,
        chain_uid: CHAIN_UID,
    }
}
fn native_addr(n: &NativeKey) -> [u8; 20] {
    hex::decode(n.address().unwrap().trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap()
}
fn verifies(key: &UaKey, purpose: &str, digest: &Word, sig: &[u8]) -> bool {
    let tag = match purpose {
        "payment-kem" => scaas_ua::ua_portable::purpose_payment_kem(),
        p => purpose_tag(p).unwrap(),
    };
    let msg = ua_message(key.kind(), &tag, digest).unwrap();
    scaas_ua::verify::verify(key.kind(), &key.key_data(), &msg, sig, false, true)
}

/// A key whose signatures are counted: "nothing signed" is a count of zero.
struct Counted<'a> {
    key: &'a dyn Signer,
    n: AtomicU32,
}
impl<'a> Counted<'a> {
    fn new(key: &'a dyn Signer) -> Self {
        Counted {
            key,
            n: AtomicU32::new(0),
        }
    }
    fn count(&self) -> u32 {
        self.n.load(Ordering::SeqCst)
    }
}
impl Signer for Counted<'_> {
    fn key_ref(&self) -> KeyRef {
        self.key.key_ref()
    }
    fn sign_request(&self, req: &SignRequest) -> scaas_ua::wallet::Result<Vec<u8>> {
        self.n.fetch_add(1, Ordering::SeqCst);
        self.key.sign_request(req)
    }
}

/// ZAP-0075's ASP root row: the root, `seq` and the token shown; `aspUA` (a UA key, a `bls12381-multi` participant)
/// signs under `PURPOSE_ZETHER_POOL` (the signature verifies); each differing term and a native id signer refused,
/// nothing signed.
#[test]
fn asp_root_row() {
    let w = wallet();
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let c = Counted::new(&key);
    let d = domain();
    let fields = json!({"root": hw(&[0x0a; 32]), "seq": 5, "validUntilBlock": 900});
    let shown = AspRootShown {
        root: [0x0a; 32],
        seq: 5,
        token: TOKEN,
    };
    let digest = typed::asp_root(&d, &fields)
        .unwrap()
        .signed
        .unwrap()
        .digest()
        .unwrap();
    for (what, s) in [
        (
            "root",
            AspRootShown {
                root: [0x0b; 32],
                ..shown
            },
        ),
        ("seq", AspRootShown { seq: 6, ..shown }),
        (
            "token",
            AspRootShown {
                token: [0x34; 20],
                ..shown
            },
        ),
    ] {
        let r = sign_asp_root(&d, &fields, &s, &DepositSigner::Ua(&c));
        assert_eq!(
            (r.err(), c.count()),
            (Some(Error::Argument), 0),
            "asp root: {what}"
        );
    }
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let reg = Domain {
        generation: 1,
        chain_id: 22779,
        registry: [0x11; 20],
        chain_uid: CHAIN_UID,
    };
    let cn = Counted::new(&nat);
    let r = sign_asp_root(
        &d,
        &fields,
        &shown,
        &DepositSigner::Native {
            key: &cn,
            registry: &reg,
        },
    );
    assert_eq!(
        (r.err(), cn.count()),
        (Some(Error::Argument), 0),
        "asp root: a native id"
    );
    let Ok(DepositSignature::Ua(s)) = sign_asp_root(&d, &fields, &shown, &DepositSigner::Ua(&c))
    else {
        panic!("asp root not signed");
    };
    assert!(
        verifies(&key, "zether-pool", &digest, &s.signature),
        "asp root under zether-pool"
    );
    let bls: Vec<_> = (0..2).map(|a| w.ua_key(0x0121, a, 0).unwrap()).collect();
    let pk = |k: &UaKey| -> [u8; 256] { k.key_data().try_into().unwrap() };
    let (kd, _) =
        scaas_ua::bls_multi::build_key_data_unweighted(&[pk(&bls[0]), pk(&bls[1])], 2).unwrap();
    let r = sign_asp_root(
        &d,
        &fields,
        &shown,
        &DepositSigner::Group {
            key: &bls[0],
            key_data: &kd,
        },
    );
    assert!(
        matches!(r, Ok(DepositSignature::Partial(_))),
        "asp root: a bls participant's partial"
    );
}

/// `typed_ops.json`'s `UAZetherPoolExclude` row: the router's domain, its message and digest.
fn exclusion() -> ([u8; 20], u64, Word, Value, Word) {
    let p = format!(
        "{}/../../smartcontracts/vectors/typed/typed_ops.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let t: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let o = &t["ops"]["UAZetherPoolExclude"];
    let dm = &o["domains"]["gov_router"];
    (
        hexb(&dm["domain"]["verifyingContract"]).try_into().unwrap(),
        dm["domain"]["chainId"].as_str().unwrap().parse().unwrap(),
        hexb(&dm["domain"]["salt"]).try_into().unwrap(),
        o["message"].clone(),
        hexb(&dm["digest"]).try_into().unwrap(),
    )
}

/// ZAP-0075's exclusion row (CTR-GOV-0034, ZAP-0025): the label, `ref` and the chain word shown; signed under the
/// router's domain and `PURPOSE_METATX` by a UA key (it verifies over the vector's digest, the relayed form with a
/// non-zero unbound `relayer` and `feeRecipient` too) and by a native id (its own key over the digest); each differing
/// term, `ref` zero and a fee (fee mode `NONE`) refused, nothing signed.
#[test]
fn exclusion_row() {
    let w = wallet();
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let c = Counted::new(&key);
    let (router, chain_id, uid, m, digest) = exclusion();
    let shown = ExcludeShown {
        label: hexb(&m["label"]).try_into().unwrap(),
        reference: hexb(&m["ref"]).try_into().unwrap(),
        chain_uid: hexb(&m["chainUid"]).try_into().unwrap(),
    };
    let sign = |m: &Value, s: &ExcludeShown| sign_exclude(&c, &router, chain_id, &uid, m, s);
    for (what, s) in [
        (
            "label",
            ExcludeShown {
                label: [1; 32],
                ..shown
            },
        ),
        (
            "ref",
            ExcludeShown {
                reference: [1; 32],
                ..shown
            },
        ),
        (
            "chain word",
            ExcludeShown {
                chain_uid: [1; 32],
                ..shown
            },
        ),
    ] {
        assert_eq!(
            (sign(&m, &s).err(), c.count()),
            (Some(Error::Argument), 0),
            "exclusion: {what}"
        );
    }
    let mut zero = m.clone();
    zero["ref"] = json!(hw(&[0; 32]));
    let s0 = ExcludeShown {
        reference: [0; 32],
        ..shown
    };
    assert_eq!(
        (sign(&zero, &s0).err(), c.count()),
        (Some(Error::Argument), 0),
        "exclusion: ref zero"
    );
    let mut fee = m.clone();
    fee["fee"] = json!("1");
    assert_eq!(
        (sign(&fee, &shown).err(), c.count()),
        (Some(Error::Argument), 0),
        "exclusion: a fee (fee mode NONE)"
    );
    let s = sign(&m, &shown).expect("exclusion signed");
    assert!(
        verifies(&key, "metatx", &digest, &s.signature),
        "exclusion under metatx over the vector digest"
    );
    let mut relayed = m.clone();
    relayed["relayer"] = json!("0x00000000000000000000000000000000000000aa");
    relayed["feeRecipient"] = json!("0x00000000000000000000000000000000000000bb");
    let s = sign(&relayed, &shown).expect("relayed exclusion signed");
    assert!(
        verifies(&key, "metatx", &digest, &s.signature),
        "relayed exclusion over the vector digest"
    );
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let s = sign_exclude(&nat, &router, chain_id, &uid, &m, &shown).expect("native exclusion");
    assert!(
        scaas_ua::verify::native_ecdsa(&native_addr(&nat), &digest, &s.signature),
        "a native id over the digest itself"
    );
    assert!(s.key_data.is_empty() && s.members.is_empty());
}

/// The count of UA-key signatures made (feature `vectors`), else 0: "nothing signed" where a `UaKey` signs itself.
fn ua_signs() -> u64 {
    #[cfg(feature = "vectors")]
    return scaas_ua::wallet::vectors_ua_signatures();
    #[cfg(not(feature = "vectors"))]
    0
}
fn ua_of(k: &UaKey) -> Word {
    derive_ua(k.kind(), &k.key_data(), false).unwrap()
}
fn native_id(n: &NativeKey) -> Word {
    let mut id = [0u8; 32];
    id[12..].copy_from_slice(&native_addr(n));
    id
}
/// A record's own terms as shown.
fn kem_terms(r: &PaymentKemRecord, custody_terms: bool) -> KemVersionShown {
    KemVersionShown {
        family: r.family,
        version: r.version,
        kem_pk_hash: r.kem_pk_hash,
        custody_terms,
    }
}
/// `shown` with one term changed, each named.
fn kem_changed(shown: KemVersionShown) -> [(&'static str, KemVersionShown); 3] {
    [
        (
            "family",
            KemVersionShown {
                family: shown.family ^ 3,
                ..shown
            },
        ),
        (
            "version",
            KemVersionShown {
                version: shown.version + 1,
                ..shown
            },
        ),
        (
            "kemPkHash",
            KemVersionShown {
                kem_pk_hash: [9; 32],
                ..shown
            },
        ),
    ]
}
fn record_of(w: &Wallet, ua: Word, version: u64) -> PaymentKemRecord {
    let k = w.payment_kem_key(ua, 1, version).unwrap();
    PaymentKemRecord {
        ua,
        family: 1,
        version,
        kem_pk: k.kem_pk(),
        kem_pk_hash: k.kem_pk_hash(),
    }
}

/// ZAP-0075's payment KEM version row: the family, the version and `kemPkHash` shown; the UA's own record signed under
/// `PURPOSE_PAYMENT_KEM` (it verifies); each differing term refused, nothing signed.
#[test]
fn kem_version_row() {
    let w = wallet();
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = k.ua().unwrap();
    let pk = w.payment_kem_key(ua, 1, 1).unwrap();
    let shown = kem_terms(&record_of(&w, ua, 1), false);
    let n0 = ua_signs();
    for (what, s) in kem_changed(shown) {
        assert_eq!(
            k.sign_payment_kem_record(&pk, &s).err(),
            Some(Error::Argument),
            "kem version: {what}"
        );
    }
    assert_eq!(ua_signs(), n0, "kem version: nothing signed");
    let sig = k.sign_payment_kem_record(&pk, &shown).unwrap();
    assert!(
        verifies(&k, "payment-kem", &pk.record_digest().unwrap(), &sig),
        "kem version under payment-kem"
    );
}

/// ZAP-0075's registration row: per family on, the family, version 1 and `kemPkHash` shown, entry for entry; the
/// registration signed with the equal list; one entry's term changed, or a list one entry short, refused, nothing
/// signed (no PoP either).
#[test]
fn registration_row() {
    let w = wallet();
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let f = k
        .registration_build(&RegistrationOptions::default())
        .unwrap();
    assert_eq!(f.payment_kems.len(), 2);
    let shown: Vec<_> = f.payment_kems.iter().map(|r| kem_terms(r, false)).collect();
    let n0 = ua_signs();
    for (what, s) in kem_changed(shown[1]) {
        let list = [shown[0], s];
        assert_eq!(
            k.registration_sign(&f, &f.payment_kems, &list).err(),
            Some(Error::Argument),
            "registration: {what}"
        );
    }
    assert_eq!(
        k.registration_sign(&f, &f.payment_kems, &shown[..1]).err(),
        Some(Error::Argument),
        "registration: one entry shown for two"
    );
    assert_eq!(ua_signs(), n0, "registration: nothing signed");
    let s = k.registration_sign(&f, &f.payment_kems, &shown).unwrap();
    assert_eq!(s.payment_kems.len(), 2, "registration: both entries");
}

/// An `msig` of threshold 1: `[native evm-eoa, derived 0x0108]` (`with_native`), or two derived `0x0108` members (Task
/// 16's routes test's two structures).
fn structure(native: &NativeKey, a: &UaKey, b: &UaKey, with_native: bool) -> Vec<u8> {
    let first = if with_native {
        MsigMember {
            kind: 0x0001,
            id: native_id(native),
            weight: 1,
        }
    } else {
        MsigMember {
            kind: 0x0108,
            id: ua_of(b),
            weight: 1,
        }
    };
    let mut members = vec![
        first,
        MsigMember {
            kind: 0x0108,
            id: ua_of(a),
            weight: 1,
        },
    ];
    members.sort_by_key(|m| m.id);
    MsigStructure {
        threshold: 1,
        members,
    }
    .key_data()
}
fn index_of(kd: &[u8], id: &Word) -> u16 {
    let s = MsigStructure::from_key_data(kd).unwrap();
    s.members.iter().position(|m| m.id == *id).unwrap() as u16
}

/// ZAP-0075's group row (R4-1's positive rows): on Task 16's two `msig` structures (a native `evm-eoa` slot, a derived
/// slot) and on a `bls12381-multi` group, the group's record signed by the checked call once the custody terms and the
/// equal terms are shown; without the custody terms, with one term changed, for another UA's record, or for a record
/// whose `kemPkHash` is not its key's: refused, nothing signed.
#[test]
fn group_kem_version_row() {
    let w = wallet();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let b = w.ua_key(0x0108, 1, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let inner = |_: Word| None;
    let current = |_: Word, _: Option<u64>| None;
    for with_native in [true, false] {
        let kd = structure(&nat, &a, &b, with_native);
        let ua = derive_ua(0x0120, &kd, false).unwrap();
        let rec = record_of(&w, ua, 1);
        let shown = kem_terms(&rec, true);
        let (cn, ca) = (Counted::new(&nat), Counted::new(&a));
        let slot = if with_native {
            Slot::Member {
                index: index_of(&kd, &native_id(&nat)),
                key: &cn,
            }
        } else {
            Slot::Member {
                index: index_of(&kd, &ua_of(&a)),
                key: &ca,
            }
        };
        let by = RecordSigner::Msig {
            first: &kd,
            current: &current,
            inner: &inner,
            slot: &slot,
        };
        let count = || cn.count() + ca.count();
        let r = sign_group_kem_record(
            &rec,
            &KemVersionShown {
                custody_terms: false,
                ..shown
            },
            &by,
        );
        assert_eq!(
            (r.err(), count()),
            (Some(Error::Argument), 0),
            "group kem: custody terms, native {with_native}"
        );
        for (what, s) in kem_changed(shown) {
            assert_eq!(
                (sign_group_kem_record(&rec, &s, &by).err(), count()),
                (Some(Error::Argument), 0),
                "group kem: {what}, native {with_native}"
            );
        }
        let theirs = record_of(&w, ua_of(&b), 1);
        assert_eq!(
            (
                sign_group_kem_record(&theirs, &kem_terms(&theirs, true), &by).err(),
                count()
            ),
            (Some(Error::Argument), 0),
            "group kem: another UA's record, native {with_native}"
        );
        let forged = PaymentKemRecord {
            kem_pk_hash: [9; 32],
            ..rec.clone()
        };
        assert_eq!(
            (
                sign_group_kem_record(&forged, &kem_terms(&forged, true), &by).err(),
                count()
            ),
            (Some(Error::Argument), 0),
            "group kem: a kemPkHash not its key's, native {with_native}"
        );
        let Ok(DepositSignature::Member(m)) = sign_group_kem_record(&rec, &shown, &by) else {
            panic!("group kem not signed, native {with_native}");
        };
        assert_eq!(
            count(),
            1,
            "group kem: one slot signed, native {with_native}"
        );
        if with_native {
            let digest =
                scaas_ua::ua_portable::payment_kem_record_digest(&ua, 1, 1, &rec.kem_pk).unwrap();
            assert!(
                scaas_ua::verify::native_ecdsa(&native_addr(&nat), &digest, &m.sig),
                "the native member signs the record itself"
            );
        }
    }
    let bls: Vec<_> = (0..2).map(|i| w.ua_key(0x0121, i, 0).unwrap()).collect();
    let pk = |k: &UaKey| -> [u8; 256] { k.key_data().try_into().unwrap() };
    let (kd, _) =
        scaas_ua::bls_multi::build_key_data_unweighted(&[pk(&bls[0]), pk(&bls[1])], 2).unwrap();
    let rec = record_of(&w, derive_ua(0x0121, &kd, false).unwrap(), 1);
    let c = Counted::new(&bls[0]);
    let by = RecordSigner::Group {
        key: &c,
        key_data: &kd,
    };
    let r = sign_group_kem_record(&rec, &kem_terms(&rec, false), &by);
    assert_eq!(
        (r.err(), c.count()),
        (Some(Error::Argument), 0),
        "group kem: bls without the custody terms"
    );
    assert!(
        matches!(
            sign_group_kem_record(&rec, &kem_terms(&rec, true), &by),
            Ok(DepositSignature::Partial(_))
        ),
        "group kem: a bls participant's partial"
    );
}
