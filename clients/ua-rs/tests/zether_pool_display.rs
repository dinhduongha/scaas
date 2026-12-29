// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-pool L3 Task 19: the remaining signatures of ZAP-0074's table and ZAP-0075's display check, one row each
//! (plan review U-6; CLI-SGN-0027). Per row: the equal terms signed (the signature verifies), one differing term refused
//! (`Argument`, nothing signed: a counted key's count). The deposits' rows are Task 16's, the ragequit's Task 18's, the
//! view key export's confirmation Task 14's. The generic route refuses every struct of the table (Task 16's routes test
//! for the pool's structs and the exclusion, `generic_route_refuses_the_records` here for the records). UNAUDITED.
use scaas_ua::facade::zether_pool::typed::{self, PoolDomain};
use scaas_ua::ua_portable::{MsigMember, MsigStructure, PaymentRequestRecord};
use scaas_ua::wallet::{
    check_exclude, sign_asp_root, sign_exclude, sign_group_kem_record, sign_group_request,
    sign_scaas, sign_scaas_bls_multi, AspRootShown, CustodyRecord, CustodyShown, DepositSignature,
    DepositSigner, Error, ExcludeShown, Expect, KemVersionShown, KeyRef, NativeKey, Network,
    PaymentKemRecord, RecordSigner, RegistrationOptions, RequestShown, SignRequest, Signer, Slot,
    TypedData, UaKey, Wallet, ZetherPoolSpend,
};
use scaas_ua::{derive_ua, purpose_tag, ua_message, Domain};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};

#[path = "support/exclusion_msig.rs"]
mod exclusion_msig;
#[path = "support/record_custody.rs"]
mod record_custody;
#[path = "support/request_counts.rs"]
mod request_counts;
use record_custody::Group;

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
    fn wallet_store(&self) -> Option<scaas_ua::wallet::StoreId> {
        self.key.wallet_store()
    }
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
    let of = |m: &Value| typed::exclude(&router, chain_id, &uid, m).unwrap();
    let digest_of = |m: &Value| of(m).signed.unwrap().digest().unwrap();
    assert_eq!(digest_of(&m), digest, "the vector's digest");
    // the row's `from` and chain word are fillers: its key's own, and the domain's
    let m = {
        let mut m = m;
        m["from"] = json!(hw(&derive_ua(0x0108, &key.key_data(), false).unwrap()));
        m["chainUid"] = json!(hw(&uid));
        m
    };
    let digest = digest_of(&m);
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
    for (what, k) in [("another id", "from"), ("another chain", "chainUid")] {
        let mut x = m.clone();
        x[k] = json!(hw(&[1; 32]));
        let s = ExcludeShown {
            chain_uid: hexb(&x["chainUid"]).try_into().unwrap(),
            ..shown
        };
        let e = (sign(&x, &s).err(), c.count());
        assert_eq!(e, (Some(Error::Argument), 0), "exclusion: {what}");
    }
    let s = sign(&m, &shown).expect("exclusion signed");
    assert!(
        verifies(&key, "metatx", &digest, &s.signature),
        "exclusion under metatx over its digest"
    );
    let mut relayed = m.clone();
    relayed["relayer"] = json!("0x00000000000000000000000000000000000000aa");
    relayed["feeRecipient"] = json!("0x00000000000000000000000000000000000000bb");
    let s = sign(&relayed, &shown).expect("relayed exclusion signed");
    assert!(
        verifies(&key, "metatx", &digest, &s.signature),
        "relayed exclusion over the same digest"
    );
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let e = sign_exclude(&nat, &router, chain_id, &uid, &m, &shown).err();
    assert_eq!(e, Some(Error::Argument), "a native key for a UA");
    let mut m = m;
    let mut id = [0; 32];
    id[12..].copy_from_slice(&native_addr(&nat));
    m["from"] = json!(hw(&id));
    let digest = digest_of(&m);
    let s = sign_exclude(&nat, &router, chain_id, &uid, &m, &shown).expect("native exclusion");
    assert!(
        scaas_ua::verify::native_ecdsa(&native_addr(&nat), &digest, &s.signature),
        "a native id over the digest itself"
    );
    assert!(s.key_data.is_empty() && s.members.is_empty());
}

/// The same row signed by the members of an `msig` (CTR-GOV-0038): its checks are [`check_exclude`]'s, which takes no key.
#[test]
fn exclusion_by_an_msigs_members() {
    let (router, chain_id, uid, mut m, _) = exclusion();
    m["fee"] = json!("0");
    m["chainUid"] = json!(hw(&uid));
    let shown = ExcludeShown {
        label: hexb(&m["label"]).try_into().unwrap(),
        reference: hexb(&m["ref"]).try_into().unwrap(),
        chain_uid: hexb(&m["chainUid"]).try_into().unwrap(),
    };
    let from = |id: &Word| {
        let mut m = m.clone();
        m["from"] = json!(hw(id));
        m
    };
    let check = |m: &Value, s: &ExcludeShown| check_exclude(&router, chain_id, &uid, m, s);
    let wrong = ExcludeShown {
        label: [1; 32],
        ..shown
    };
    assert_eq!(check(&m, &wrong).err(), Some(Error::Argument), "the label");
    exclusion_msig::members_sign(
        &wallet(),
        |id| check(&from(id), &shown).unwrap(),
        |id| Expect::Op {
            op: "UAZetherPoolExclude".into(),
            contract: router,
            chain_id,
            chain_uid: uid,
            message: from(id),
            max_fee: "0".into(),
            fee_recipient: None,
            relayer: None,
            now: 1,
            max_window: u64::MAX / 2,
        },
    );
    exclusion_msig::members_sign_by_command(
        &wallet(),
        |id| {
            json!({"router": hw(&router), "chainId": chain_id, "chainUid": hw(&uid), "message": from(id),
                "shown": {"label": m["label"], "reference": m["ref"], "chainUid": hw(&uid)}})
        },
        |id| check(&from(id), &shown).unwrap(),
        |body, signers| {
            let handles = scaas_ua::facade::zether_pool::cmd::PoolHandles {
                signers,
                ..Default::default()
            };
            scaas_ua::facade::zether_pool::cmd::pool_call("poolSignExclude", body, &handles)
        },
    );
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

/// ZAP-0075's group row (R4-1's positive rows): on an `msig`'s two kinds of slot (a native `evm-eoa` one, a derived
/// one) and on a `bls12381-multi` group, the group's record signed by the checked call once the custody terms and the
/// equal terms are shown; without the custody terms, with one term changed, for another UA's record, or for a record
/// whose `kemPkHash` is not its key's: refused, nothing signed.
#[test]
fn group_kem_version_row() {
    let w = wallet();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let inner = |_: Word| None;
    let g = Group::new(&w, &[&a]);
    let (nat, ua) = (&g.nat[0], g.ua);
    for with_native in [true, false] {
        let rec = record_of(&w, ua, 1);
        let shown = kem_terms(&rec, true);
        let (cn, ca) = (Counted::new(nat), Counted::new(&a));
        let slot = if with_native {
            Slot::Member {
                index: g.index(&native_id(nat)),
                key: &cn,
            }
        } else {
            Slot::Member {
                index: g.index(&ua_of(&a)),
                key: &ca,
            }
        };
        let attested = g.of_kem(&rec);
        let by = RecordSigner::Msig {
            custody: g.custody(&attested),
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
        let theirs = record_of(&w, ua_of(&a), 1);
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
                scaas_ua::verify::native_ecdsa(&native_addr(nat), &digest, &m.sig),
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

/// A published request of `ua`'s pool under version 1 at `k = 1`, its `a_k` from `h`.
fn request_record(h: &ZetherPoolSpend, kem_pk_hash: Word) -> PaymentRequestRecord {
    PaymentRequestRecord {
        ua: h.ua(),
        family: 1,
        chain_uid: CHAIN_UID,
        token: TOKEN,
        seq: 1,
        kem_version: 1,
        kem_pk_hash,
        k: 1,
        a_k: h.address(1, 1).unwrap().to_vec(),
    }
}
/// A record's own terms as shown, the stated limit with a zero word.
fn request_terms(r: &PaymentRequestRecord) -> RequestShown {
    RequestShown {
        chain_uid: r.chain_uid,
        token: r.token,
        version: r.kem_version,
        k: r.k,
        kem_pk_hash: r.kem_pk_hash,
        zero_limit: r.kem_pk_hash == [0; 32],
        not_own_seed: None,
    }
}
/// `shown` with one term changed, each named.
fn request_changed(s: RequestShown) -> [(&'static str, RequestShown); 5] {
    [
        (
            "chain",
            RequestShown {
                chain_uid: [1; 32],
                ..s
            },
        ),
        (
            "token",
            RequestShown {
                token: [1; 20],
                ..s
            },
        ),
        (
            "version",
            RequestShown {
                version: s.version + 1,
                ..s
            },
        ),
        ("k", RequestShown { k: s.k + 1, ..s }),
        (
            "kemPkHash",
            RequestShown {
                kem_pk_hash: [9; 32],
                ..s
            },
        ),
    ]
}

/// ZAP-0075's published-request row: the chain, the token, the version, `k` and `kemPkHash` shown; the UA's own record
/// signed by the spend handle's checked call (it verifies) and by an `msig` cosigner's; each differing term refused,
/// nothing signed.
#[test]
fn published_request_row() {
    let w = wallet();
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = key.ua().unwrap();
    let h = w.zether_pool_spend(ua, CHAIN_UID, TOKEN).unwrap();
    let reg = w.payment_kem_key(ua, 1, 1).unwrap().kem_pk_hash();
    let r = request_record(&h, reg);
    let shown = request_terms(&r);
    // the same of a group UA, its cosigner's
    let g = Group::new(&w, &[&key]);
    let gh = w.zether_pool_spend(g.ua, CHAIN_UID, TOKEN).unwrap();
    let g_reg = w.payment_kem_key(g.ua, 1, 1).unwrap().kem_pk_hash();
    let gr = request_record(&gh, g_reg);
    let attested = g.of_request(&gr, &g_reg);
    let custody = g.custody(&attested);
    let n0 = ua_signs();
    let changed = request_changed(shown).into_iter();
    for ((what, s), (_, gs)) in changed.zip(request_changed(request_terms(&gr))) {
        assert_eq!(
            h.sign_payment_request(&key, &r, &reg, &s, r.seq).err(),
            Some(Error::Argument),
            "pubreq: {what}"
        );
        assert_eq!(
            key.cosign_payment_request(&gr, &g_reg, &gs, &custody, gr.seq)
                .err(),
            Some(Error::Argument),
            "pubreq cosign: {what}"
        );
    }
    assert_eq!(ua_signs(), n0, "pubreq: nothing signed");
    let sig = h
        .sign_payment_request(&key, &r, &reg, &shown, r.seq)
        .unwrap();
    assert!(
        verifies(&key, "payment-kem", &r.digest().unwrap(), &sig),
        "pubreq under payment-kem"
    );
    assert!(key
        .cosign_payment_request(&gr, &g_reg, &request_terms(&gr), &custody, gr.seq)
        .is_ok());
}

/// ZAP-0075's published-request row on a group UA (owner 2026-12-13; R4-1's positive rows): on an `msig`'s two kinds
/// of slot, a request with `kemPkHash` zero is signed only with ZAP-0054's stated limit shown, the same request with
/// the word set shown with the key's hash (the control); a term changed, the zero word without the limit, the set word
/// shown as zero, or another word than the registered hash: refused, nothing signed.
#[test]
fn group_published_request_row() {
    let w = wallet();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let inner = |_: Word| None;
    let g = Group::new(&w, &[&a]);
    let (nat, ua) = (&g.nat[0], g.ua);
    for with_native in [true, false] {
        let h = w.zether_pool_spend(ua, CHAIN_UID, TOKEN).unwrap();
        let reg = w.payment_kem_key(ua, 1, 1).unwrap().kem_pk_hash();
        let (cn, ca) = (Counted::new(nat), Counted::new(&a));
        let slot = if with_native {
            Slot::Member {
                index: g.index(&native_id(nat)),
                key: &cn,
            }
        } else {
            Slot::Member {
                index: g.index(&ua_of(&a)),
                key: &ca,
            }
        };
        // each record with its own attestation, so what refuses it is what the row changed
        let sign = |r: &PaymentRequestRecord, reg_: &Word, s: &RequestShown, at: u32| {
            let attested = g.of_request(r, &reg);
            let by = RecordSigner::Msig {
                custody: g.custody(&attested),
                inner: &inner,
                slot: &slot,
            };
            sign_group_request(r, reg_, s, at, &by)
        };
        let count = || cn.count() + ca.count();
        let zero = request_record(&h, [0; 32]);
        let set = request_record(&h, reg);
        let refused = |r: &PaymentRequestRecord, s: &RequestShown, what: &str| {
            assert_eq!(
                (sign(r, &reg, s, r.seq).err(), count()),
                (Some(Error::Argument), 0),
                "group pubreq: {what}, native {with_native}"
            );
        };
        refused(
            &zero,
            &RequestShown {
                zero_limit: false,
                ..request_terms(&zero)
            },
            "zero word without the limit",
        );
        refused(&set, &request_terms(&zero), "the set word shown as zero");
        for (what, s) in request_changed(request_terms(&set)) {
            refused(&set, &s, what);
        }
        let off = request_record(&h, [7; 32]);
        assert_eq!(
            (
                sign(&off, &reg, &request_terms(&off), off.seq).err(),
                count()
            ),
            (Some(Error::KemHashMismatch), 0),
            "group pubreq: another word, native {with_native}"
        );
        // B-03: no registered hash read (the version unpublished, `UAPaymentRequestVersion`), even for a zero word
        for r in [&zero, &set] {
            assert_eq!(
                (sign(r, &[0; 32], &request_terms(r), r.seq).err(), count()),
                (Some(Error::KemHashMismatch), 0),
                "group pubreq: a zero registered hash, native {with_native}"
            );
        }
        let mine = PaymentRequestRecord {
            ua: ua_of(&a),
            ..set.clone()
        };
        refused(&mine, &request_terms(&mine), "another UA's request");
        // row 12: a `seq` that is not the token's current count
        for at in [set.seq - 1, set.seq + 1] {
            assert_eq!(
                (sign(&set, &reg, &request_terms(&set), at).err(), count()),
                (Some(Error::Argument), 0),
                "group pubreq: count {at}, native {with_native}"
            );
        }
        // review MD-3: `k = 0`, which every payer refuses, into a write-once slot
        let k0 = PaymentRequestRecord {
            k: 0,
            ..set.clone()
        };
        refused(&k0, &request_terms(&k0), "k = 0");
        for r in [&zero, &set] {
            let Ok(DepositSignature::Member(m)) = sign(r, &reg, &request_terms(r), r.seq) else {
                panic!("group pubreq not signed, native {with_native}");
            };
            if with_native {
                assert!(
                    scaas_ua::verify::native_ecdsa(&native_addr(nat), &r.digest().unwrap(), &m.sig),
                    "the native member signs the request itself"
                );
            }
        }
        assert_eq!(count(), 2, "group pubreq: two signed, native {with_native}");
    }
}

/// ZAP-0054 through the JSON door: an `msig` slot and a cosigner sign a request at the token's current count alone.
#[test]
fn group_request_at_the_count_alone() {
    use scaas_ua::facade::zether_pool::cmd::{pool_call, PoolHandles};
    let w = wallet();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let g = Group::new(&w, &[&a]);
    let ua = g.ua;
    let h = w.zether_pool_spend(ua, CHAIN_UID, TOKEN).unwrap();
    let r = request_record(&h, w.payment_kem_key(ua, 1, 1).unwrap().kem_pk_hash());
    request_counts::at_the_count_alone(&r, &g, g.index(&ua_of(&a)), |cmd, body| {
        let handles = PoolHandles {
            signers: &[&a],
            ua: Some(&a),
            ..PoolHandles::default()
        };
        pool_call(cmd, body, &handles)
    });
}

/// ZAP-0053's Change of 2026-12-27: an `msig`'s member signs its KEM version and its published request over the building
/// member's verified attestation alone (Codex S2-01).
#[test]
fn group_records_need_the_attestation() {
    use scaas_ua::facade::zether_pool::cmd::{pool_call, PoolHandles};
    let w = wallet();
    let a_k = w.zether_pool_spend([5; 32], CHAIN_UID, TOKEN).unwrap();
    let a_k = a_k.address(1, 1).unwrap().to_vec();
    record_custody::signers_hold_the_check(&w, 1, a_k, ua_signs, |cmd, body, signers, ua| {
        let handles = PoolHandles {
            signers,
            ua,
            ..PoolHandles::default()
        };
        pool_call(cmd, body, &handles)
    });
}

/// ZAP-0075's custody row: the `msig`, the member and the role shown besides the record decoded from the named fields;
/// the building member's role-2 attestation of the `msig`'s version made with the equal terms; each differing term
/// refused, nothing signed.
#[test]
fn custody_row() {
    let w = wallet();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let b = w.ua_key(0x0108, 1, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let kd = structure(&nat, &a, &b, false);
    let ua = derive_ua(0x0120, &kd, false).unwrap();
    let h = w.zether_pool_spend(ua, CHAIN_UID, TOKEN).unwrap();
    let rec = record_of(&w, ua, 1);
    let c = Counted::new(&a);
    let shown = CustodyShown {
        msig: ua,
        member: ua_of(&a),
        role: 2,
    };
    for (what, s) in [
        (
            "msig",
            CustodyShown {
                msig: [1; 32],
                ..shown
            },
        ),
        (
            "member",
            CustodyShown {
                member: ua_of(&b),
                ..shown
            },
        ),
        ("role", CustodyShown { role: 3, ..shown }),
    ] {
        let r = attest_confirmed(&h, &c, CustodyRecord::KemRecord(&rec), &s);
        assert_eq!(
            (r.err(), c.count()),
            (Some(Error::Argument), 0),
            "custody: {what}"
        );
    }
    let got = attest_confirmed(&h, &c, CustodyRecord::KemRecord(&rec), &shown).unwrap();
    assert_eq!(
        (
            got.attestation.msig,
            got.attestation.member,
            got.attestation.role
        ),
        (ua, ua_of(&a), 2)
    );
    assert_eq!(got.record["record"]["version"], 1, "the record decoded");
}

/// The generic route (U-6) handed each remaining record of the table (the payment KEM record, the published request,
/// the custody attestation) with its typed fields and a check of those same fields (no shown terms): refused, nothing
/// signed, for a UA key, a native key and a `bls12381-multi` member. No pool line refuses them: no check of `sign_scaas`
/// names a portable record, so the check finds none.
#[test]
fn generic_route_refuses_the_records() {
    let w = wallet();
    let ua_key = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = ua_key.ua().unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let bls: Vec<_> = (0..2).map(|i| w.ua_key(0x0121, i, 0).unwrap()).collect();
    let pk = |k: &UaKey| -> [u8; 256] { k.key_data().try_into().unwrap() };
    let (kd, _) =
        scaas_ua::bls_multi::build_key_data_unweighted(&[pk(&bls[0]), pk(&bls[1])], 2).unwrap();
    let h = w.zether_pool_spend(ua, CHAIN_UID, TOKEN).unwrap();
    let rec = record_of(&w, ua, 1);
    let portable = json!({"name": "SCaaS UA Portable", "version": "1"});
    let f = |n: &str, t: &str| json!({"name": n, "type": t});
    let kem = json!({
        "types": {"UAPaymentKemRecord": [f("ua", "bytes32"), f("family", "uint8"), f("version", "uint64"),
            f("scheme", "uint8"), f("kemPkHash", "bytes32")]},
        "primaryType": "UAPaymentKemRecord", "domain": portable,
        "message": {"ua": hw(&ua), "family": 1, "version": 1, "scheme": 1, "kemPkHash": hw(&rec.kem_pk_hash)},
    });
    let q = request_record(&h, rec.kem_pk_hash);
    let req = json!({
        "types": {"UAPaymentRequestRecord": [f("ua", "bytes32"), f("family", "uint8"), f("chainUid", "bytes32"),
            f("token", "address"), f("seq", "uint32"), f("kemVersion", "uint64"), f("kemPkHash", "bytes32"),
            f("k", "uint32"), f("aK", "bytes")]},
        "primaryType": "UAPaymentRequestRecord", "domain": portable,
        "message": {"ua": hw(&ua), "family": 1, "chainUid": hw(&CHAIN_UID), "token": hw(&TOKEN), "seq": 1,
            "kemVersion": 1, "kemPkHash": hw(&q.kem_pk_hash), "k": 1, "aK": hw(&q.a_k)},
    });
    let custody = json!({
        "types": {"ZetherPoolCustody": [f("msig", "bytes32"), f("member", "bytes32"), f("role", "uint8"),
            f("recordDigest", "bytes32")]},
        "primaryType": "ZetherPoolCustody", "domain": portable,
        "message": {"msig": hw(&ua), "member": hw(&ua), "role": 2, "recordDigest": hw(&[5; 32])},
    });
    let digests = [
        rec_digest(&rec),
        q.digest().unwrap(),
        [0; 32], // the custody statement: no registry form to compare with
    ];
    for ((name, v), want) in [
        ("UAPaymentKemRecord", kem),
        ("UAPaymentRequestRecord", req),
        ("ZetherPoolCustody", custody),
    ]
    .into_iter()
    .zip(digests)
    {
        let td = TypedData::from_json(v.to_string().as_bytes()).unwrap();
        if want != [0; 32] {
            assert_eq!(td.digest().unwrap(), want, "{name}: the registry's digest");
        }
        let ex = Expect::Op {
            op: name.into(),
            contract: [0; 20],
            chain_id: 22779,
            chain_uid: CHAIN_UID,
            message: v["message"].clone(),
            max_fee: "0".into(),
            fee_recipient: None,
            relayer: None,
            now: 1,
            max_window: u64::MAX / 2,
        };
        for (who, key) in [
            ("UA key", &ua_key as &dyn Signer),
            ("native key", &nat as &dyn Signer),
        ] {
            let c = Counted::new(key);
            assert!(
                sign_scaas(&c, &td, ex.clone()).is_err(),
                "{name}: sign_scaas, {who}"
            );
            assert_eq!(c.count(), 0, "{name}: sign_scaas, {who}: nothing signed");
        }
        let c = Counted::new(&bls[0]);
        assert!(
            sign_scaas_bls_multi(&c, &kd, &td, ex.clone()).is_err(),
            "{name}: sign_scaas_bls_multi"
        );
        assert_eq!(c.count(), 0, "{name}: sign_scaas_bls_multi: nothing signed");
    }
}
fn rec_digest(r: &PaymentKemRecord) -> Word {
    scaas_ua::ua_portable::payment_kem_record_digest(&r.ua, r.family, r.version, &r.kem_pk).unwrap()
}

/// `custody_attest` with the record's decoded fields as `custody_decode` gives them, the fields the member confirms
/// (Codex P4-3); a record the rebuild refuses has none, and is refused before they are compared.
fn attest_confirmed(
    h: &scaas_ua::wallet::ZetherPoolSpend,
    key: &dyn scaas_ua::wallet::Signer,
    r: scaas_ua::wallet::CustodyRecord<'_>,
    t: &scaas_ua::wallet::CustodyShown,
) -> scaas_ua::wallet::Result<scaas_ua::wallet::CustodyAttested> {
    let confirmed = h.custody_decode(r).unwrap_or_default();
    h.custody_attest(key, r, t, &confirmed)
}
