// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 16 (2/3): the public deposit's checked call (ZAP-0074's public-deposit row, ZAP-0075's, ZAP-0017,
//! ZAP-0024, ZAP-0053's custody terms; plan review U-9; fix rounds 3-5, R3-1, R4-2, R5-1). Each refusal changes one shown
//! term or one input against a control that signs; "nothing signed" is the key's count of zero. UNAUDITED.
use scaas_ua::facade::zether_pool::typed::{ctx_of, PayeeTerms, PoolDomain};
use scaas_ua::facade::zether_pool::wire::{request_check, PaymentRequest};
use scaas_ua::ua_portable::{MsigMember, MsigStructure};
use scaas_ua::wallet::{
    cosign_deposit_public, CustodyMember, CustodyRecord, DepositShown, DepositSignature,
    DepositSigner, Error, KeyRef, NativeKey, Network, PublicDeposit, PublicDepositArgs,
    SignRequest, Signer, Slot, UaKey, Wallet, ZetherPoolSpend, POOL_ENTRY_LEN, POOL_KEPT_MAX,
};
use scaas_ua::{derive_ua, purpose_tag, ua_message, Domain};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};

type Word = [u8; 32];

const WORDS: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const CHAIN_UID: Word = [0x22; 32];
const TOKEN: [u8; 20] = [0x33; 20];
const DENOMINATION: u64 = 1_000_000;

fn wallet() -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(WORDS, "").unwrap()
}
fn domain() -> PoolDomain {
    PoolDomain {
        contract: TOKEN,
        chain_id: 22779,
        chain_uid: CHAIN_UID,
    }
}
fn registry(chain_uid: Word, registry: [u8; 20]) -> Domain {
    Domain {
        generation: 1,
        chain_id: 22779,
        registry,
        chain_uid,
    }
}
fn pool() -> Word {
    purpose_tag("zether-pool").unwrap()
}
fn hexw(v: &Value) -> Word {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap()
}
fn ua_of(k: &UaKey) -> Word {
    derive_ua(k.kind(), &k.key_data(), false).unwrap()
}
fn native_id(n: &NativeKey) -> Word {
    let a = hex::decode(n.address().unwrap().trim_start_matches("0x")).unwrap();
    let mut id = [0u8; 32];
    id[12..].copy_from_slice(&a);
    id
}
fn spend(w: &Wallet, ua: Word) -> ZetherPoolSpend {
    w.zether_pool_spend(ua, CHAIN_UID, TOKEN).unwrap()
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

/// The payee: UA `0x0108` at account 1 of the wallet, its request of version 1 at `k` (ZAP-0076's named fields).
fn payee_json(w: &Wallet, k: u32) -> Value {
    let ua = ua_of(&w.ua_key(0x0108, 1, 0).unwrap());
    let registered = w.payment_kem_key(ua, 1, 1).unwrap().kem_pk_hash();
    spend(w, ua).issue_request(1, k, &registered).unwrap()
}
fn checked(f: &Value) -> PaymentRequest {
    request_check(f, &CHAIN_UID, &TOKEN).unwrap()
}
fn terms(r: &PaymentRequest) -> PayeeTerms {
    PayeeTerms {
        recipient: r.recipient(),
        kem_version: r.kem_version(),
        kem_pk_hash: r.kem_pk_hash(),
        k: r.k(),
        a_k: r.a_k(),
    }
}
fn shown(payee: Option<PayeeTerms>) -> DepositShown {
    DepositShown {
        amount: DENOMINATION,
        fee: 0,
        auditor: false,
        payee,
        group_terms: false,
        attesting: None,
    }
}
fn args<'a>(
    d: &'a PoolDomain,
    payee: Option<&'a PaymentRequest>,
    nonce: u64,
) -> PublicDepositArgs<'a> {
    PublicDepositArgs {
        domain: d,
        denomination: DENOMINATION,
        payee,
        nonce,
        valid_until_block: 998_000,
        creator: false,
        dummy: false,
    }
}
fn ua_sig(s: &Option<DepositSignature>) -> &scaas_ua::ua_portable::UASig {
    match s {
        Some(DepositSignature::Ua(u)) => u,
        other => panic!("not a UASig: {other:?}"),
    }
}

/// ZAP-0024: the contract's label, `keccak256(abi.encode(LABEL_TAG, chainUid, token, depositor, 2, nonce)) mod r`.
fn contract_label(depositor: &Word, nonce: u64) -> Word {
    let mut t = [0u8; 32];
    t[12..].copy_from_slice(&TOKEN);
    let mut s = [0u8; 32];
    s[31] = 2;
    let mut n = [0u8; 32];
    n[24..].copy_from_slice(&nonce.to_be_bytes());
    let pre = [
        scaas_ua::keccak256(b"SCAAS-ZETHER-POOL-LABEL-V1"),
        CHAIN_UID,
        t,
        *depositor,
        s,
        n,
    ]
    .concat();
    ctx_of(&scaas_ua::keccak256(&pre))
}

/// A UA key's public deposit, self and for a payee: the label the contract's, the struct the builder's over the
/// returned fields, its signature `uaMessage(0x0108, PURPOSE_ZETHER_POOL, digest)` by the depositor's key.
#[test]
fn public_deposit_signed_by_the_depositor() {
    let w = wallet();
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = ua_of(&key);
    let h = spend(&w, ua);
    let d = domain();
    let req = checked(&payee_json(&w, 1));
    for payee in [None, Some(&req)] {
        let p = h
            .deposit_public(
                &args(&d, payee, 4),
                &shown(payee.map(terms)),
                Some(&DepositSigner::Ua(&key)),
            )
            .unwrap();
        assert_eq!(p.label, contract_label(&ua, 4));
        let built = scaas_ua::facade::zether_pool::typed::deposit_public(&d, &p.fields).unwrap();
        let digest = built.signed.unwrap().digest().unwrap();
        assert_eq!(p.typed.digest().unwrap(), digest);
        let s = ua_sig(&p.signature);
        assert_eq!(s.key_data, key.key_data());
        let msg = ua_message(0x0108, &pool(), &digest).unwrap();
        assert!(scaas_ua::verify::verify(
            0x0108,
            &key.key_data(),
            &msg,
            &s.signature,
            false,
            true
        ));
        assert_eq!(p.fields["delivery"]["kemScheme"], u8::from(payee.is_some()));
    }
    // a UA key that is not the depositor's
    let other = w.ua_key(0x0108, 2, 0).unwrap();
    let c = Counted::new(&other);
    let r = h.deposit_public(
        &args(&d, None, 4),
        &shown(None),
        Some(&DepositSigner::Ua(&c)),
    );
    assert_eq!((r.err(), c.count()), (Some(Error::Argument), 0));
}

/// U-9 (Codex L3L4 A-1): a native id's public deposit signed by `UAAuth` under the registry domain its handle builds,
/// accepted by that domain's check; the same `UAAuth` under another registry's domain does not verify, and a registry
/// domain of another chain word is refused before anything is signed.
#[test]
fn native_id_public_deposit_under_the_registry_domain() {
    let w = wallet();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let id = native_id(&nat);
    let h = spend(&w, id);
    let d = domain();
    let reg = registry(CHAIN_UID, [0x11; 20]);
    let c = Counted::new(&nat);
    let by = DepositSigner::Native {
        key: &c,
        registry: &reg,
    };
    let p = h
        .deposit_public(&args(&d, None, 0), &shown(None), Some(&by))
        .unwrap();
    assert_eq!(format!("{p:?}"), "PublicDeposit { .. }", "its name alone");
    let digest = p.typed.digest().unwrap();
    let s = ua_sig(&p.signature);
    assert!(s.key_data.is_empty() && s.members.is_empty());
    let addr: [u8; 20] = id[12..].try_into().unwrap();
    let under = |r: &Domain| scaas_ua::ua_auth_digest(r, &id, &pool(), &digest);
    assert!(scaas_ua::verify::native_ecdsa(
        &addr,
        &under(&reg),
        &s.signature
    ));
    let elsewhere = registry(CHAIN_UID, [0x12; 20]);
    assert!(!scaas_ua::verify::native_ecdsa(
        &addr,
        &under(&elsewhere),
        &s.signature
    ));
    assert_eq!(c.count(), 1);
    // a registry domain of another chain word: refused, nothing signed
    let foreign = registry([0x23; 32], [0x11; 20]);
    let by = DepositSigner::Native {
        key: &c,
        registry: &foreign,
    };
    let r = h.deposit_public(&args(&d, None, 0), &shown(None), Some(&by));
    assert_eq!((r.err(), c.count()), (Some(Error::Argument), 1));
}

/// ZAP-0075 (the PQZ re-read's class A-1): the request's `kemPk` and matching `kemPkHash` replaced after the terms were
/// given: nothing signed, nothing sealed; the unchanged request signed (the control).
#[test]
fn deposit_refused_on_replaced_kem_key() {
    let w = wallet();
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = spend(&w, ua_of(&key));
    let d = domain();
    let f = payee_json(&w, 1);
    let given = terms(&checked(&f));
    let payee_ua = ua_of(&w.ua_key(0x0108, 1, 0).unwrap());
    let v2 = w.payment_kem_key(payee_ua, 1, 2).unwrap();
    let mut g = f.clone();
    g["kemPk"] = format!("0x{}", hex::encode(v2.kem_pk())).into();
    g["kemPkHash"] = format!("0x{}", hex::encode(v2.kem_pk_hash())).into();
    let c = Counted::new(&key);
    let by = DepositSigner::Ua(&c);
    let replaced = checked(&g);
    let r = h.deposit_public(
        &args(&d, Some(&replaced), 4),
        &shown(Some(given)),
        Some(&by),
    );
    assert_eq!((r.err(), c.count()), (Some(Error::Argument), 0));
    let control = checked(&f);
    assert!(h
        .deposit_public(&args(&d, Some(&control), 4), &shown(Some(given)), Some(&by))
        .is_ok());
    assert_eq!(c.count(), 1);
}

/// ZAP-0075: the request's `k` alone replaced after the terms were given: nothing signed; the control signs.
#[test]
fn deposit_refused_on_replaced_k() {
    let w = wallet();
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = spend(&w, ua_of(&key));
    let d = domain();
    let f = payee_json(&w, 1);
    let given = terms(&checked(&f));
    let mut g = f.clone();
    g["k"] = "0x00000002".into();
    let c = Counted::new(&key);
    let by = DepositSigner::Ua(&c);
    let replaced = checked(&g);
    let r = h.deposit_public(
        &args(&d, Some(&replaced), 4),
        &shown(Some(given)),
        Some(&by),
    );
    assert_eq!((r.err(), c.count()), (Some(Error::Argument), 0));
    let control = checked(&f);
    assert!(h
        .deposit_public(&args(&d, Some(&control), 4), &shown(Some(given)), Some(&by))
        .is_ok());
    assert_eq!(c.count(), 1);
}

/// A shown amount, payee and fee each changed by one: refused, nothing signed; the equal terms signed.
#[test]
fn shown_terms_changed_by_one_refused() {
    let w = wallet();
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = spend(&w, ua_of(&key));
    let d = domain();
    let req = checked(&payee_json(&w, 1));
    let equal = shown(Some(terms(&req)));
    let mut amount = equal;
    amount.amount += 1;
    let mut fee = equal;
    fee.fee = 1;
    let mut recipient = equal;
    recipient.payee.as_mut().unwrap().recipient[31] ^= 1;
    let c = Counted::new(&key);
    let by = DepositSigner::Ua(&c);
    let a = args(&d, Some(&req), 4);
    for (name, s) in [
        ("amount", amount),
        ("fee", fee),
        ("payee", recipient),
        ("self", shown(None)),
    ] {
        let r = h.deposit_public(&a, &s, Some(&by));
        assert_eq!((r.err(), c.count()), (Some(Error::Argument), 0), "{name}");
    }
    // a payee shown for a self-deposit
    let r = h.deposit_public(&args(&d, None, 4), &equal, Some(&by));
    assert_eq!(
        (r.err(), c.count()),
        (Some(Error::Argument), 0),
        "payee for self"
    );
    assert!(h.deposit_public(&a, &equal, Some(&by)).is_ok());
    assert_eq!(c.count(), 1);
}

/// The builder's own partial of a `bls12381-multi` group's deposit (review of the store check, I-1): the participant's key and the
/// handle opened for the group are of one wallet store. A second open wallet's handle for the same group is refused, nothing
/// signed: its seed would own the note the group pays for.
#[test]
fn group_participant_of_another_wallet_refused() {
    let w = wallet();
    let other = Wallet::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
    )
    .unwrap();
    let bls: Vec<_> = (0..2).map(|a| w.ua_key(0x0121, a, 0).unwrap()).collect();
    let pk = |k: &UaKey| -> [u8; 256] { k.key_data().try_into().unwrap() };
    let (kd, _) =
        scaas_ua::bls_multi::build_key_data_unweighted(&[pk(&bls[0]), pk(&bls[1])], 2).unwrap();
    let group = derive_ua(0x0121, &kd, false).unwrap();
    let c = Counted::new(&bls[0]);
    let by = DepositSigner::Group {
        key: &c,
        key_data: &kd,
    };
    let mut with = shown(None);
    with.group_terms = true;
    let d = domain();
    let run = |w: &Wallet| {
        spend(w, group)
            .deposit_public(&args(&d, None, 0), &with, Some(&by))
            .err()
    };
    assert_eq!(
        run(&other),
        Some(Error::Argument),
        "another wallet's handle"
    );
    assert_eq!(c.count(), 0, "nothing signed");
    assert_eq!(run(&w), None, "control");
}

/// Codex L3L4 E-5: a `bls12381-multi` participant's partial over the group's public deposit is refused without
/// ZAP-0053's custody terms shown and given with them, by the building participant and by another one (the builder
/// not verified); the partial is the group's under `PURPOSE_ZETHER_POOL`.
#[test]
fn group_partial_needs_the_custody_terms() {
    let w = wallet();
    let bls: Vec<_> = (0..2).map(|a| w.ua_key(0x0121, a, 0).unwrap()).collect();
    let pk = |k: &UaKey| -> [u8; 256] { k.key_data().try_into().unwrap() };
    let (kd, _) =
        scaas_ua::bls_multi::build_key_data_unweighted(&[pk(&bls[0]), pk(&bls[1])], 2).unwrap();
    let group = derive_ua(0x0121, &kd, false).unwrap();
    let h = spend(&w, group);
    let d = domain();
    let c = Counted::new(&bls[0]);
    let by = DepositSigner::Group {
        key: &c,
        key_data: &kd,
    };
    let r = h.deposit_public(&args(&d, None, 0), &shown(None), Some(&by));
    assert_eq!((r.err(), c.count()), (Some(Error::Argument), 0));
    let mut with = shown(None);
    with.group_terms = true;
    // the custody terms shown, the key data another group's: refused
    let third = w.ua_key(0x0121, 2, 0).unwrap();
    let (kd2, _) =
        scaas_ua::bls_multi::build_key_data_unweighted(&[pk(&bls[0]), pk(&third)], 2).unwrap();
    let by2 = DepositSigner::Group {
        key: &c,
        key_data: &kd2,
    };
    let r = h.deposit_public(&args(&d, None, 0), &with, Some(&by2));
    assert_eq!(
        (r.err(), c.count()),
        (Some(Error::Argument), 0),
        "another group"
    );
    let p = h
        .deposit_public(&args(&d, None, 0), &with, Some(&by))
        .unwrap();
    let msg = ua_message(0x0121, &pool(), &p.typed.digest().unwrap()).unwrap();
    let Some(DepositSignature::Partial(s)) = &p.signature else {
        panic!("not a partial")
    };
    assert!(scaas_ua::bls_multi::part_ok(
        &kd,
        &pk(&bls[0]),
        &msg,
        false,
        s
    ));
    // the other participant, over the struct as proposed
    let message = p.typed.to_value()["message"].clone();
    let c1 = Counted::new(&bls[1]);
    let by1 = DepositSigner::Group {
        key: &c1,
        key_data: &kd,
    };
    let r = cosign_deposit_public(&d, &message, &shown(None), &by1);
    assert_eq!((r.err(), c1.count()), (Some(Error::Argument), 0));
    let Ok(DepositSignature::Partial(s1)) = cosign_deposit_public(&d, &message, &with, &by1) else {
        panic!("no partial")
    };
    assert!(scaas_ua::bls_multi::part_ok(
        &kd,
        &pk(&bls[1]),
        &msg,
        false,
        &s1
    ));
}

/// ZAP-0053's custody line on an `msig`: the building member builds unsigned and attests; each member's slot signs over
/// the verified attestation with the attesting member shown, refused when another member is shown or the attestation
/// is not the deposit's (nothing signed); a UA key or a native id has no co-signing path.
#[test]
fn msig_slots_sign_over_the_attestation() {
    let w = wallet();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let mut members = vec![
        MsigMember {
            kind: 0x0001,
            id: native_id(&nat),
            weight: 1,
        },
        MsigMember {
            kind: 0x0108,
            id: ua_of(&a),
            weight: 1,
        },
    ];
    members.sort_by_key(|m| m.id);
    let kd = MsigStructure {
        threshold: 2,
        members: members.clone(),
    }
    .key_data();
    let msig = derive_ua(0x0120, &kd, false).unwrap();
    let h = spend(&w, msig);
    let d = domain();
    let req = checked(&payee_json(&w, 1));
    let payee = terms(&req);
    let built = h
        .deposit_public(&args(&d, Some(&req), 0), &shown(Some(payee)), None)
        .unwrap();
    assert!(built.signature.is_none());
    let message = built.typed.to_value()["message"].clone();
    let att = attest_confirmed(
        &h,
        &a,
        CustodyRecord::Deposit {
            domain: &d,
            deposit: &message,
            payee: Some(&payee),
            delivery: &built.fields["delivery"],
            creator: false,
        },
        &scaas_ua::wallet::CustodyShown {
            msig: h.ua(),
            member: derive_ua(a.kind(), &a.key_data(), false).unwrap(),
            role: 1,
        },
    )
    .unwrap()
    .attestation;
    // review cx-F-3 (ZAP-0033): under `CREATOR` the deposit for another owner carries `passed = 1`; role 1 rebuilds its
    // right pair under `PASSED` only when told `CREATOR`, and under `PAIR` otherwise
    let mut ca = args(&d, Some(&req), 1);
    ca.creator = true;
    let cb = h.deposit_public(&ca, &shown(Some(payee)), None).unwrap();
    let cm = cb.typed.to_value()["message"].clone();
    let attest = |creator: bool| {
        attest_confirmed(
            &h,
            &a,
            CustodyRecord::Deposit {
                domain: &d,
                deposit: &cm,
                payee: Some(&payee),
                delivery: &cb.fields["delivery"],
                creator,
            },
            &scaas_ua::wallet::CustodyShown {
                msig: h.ua(),
                member: derive_ua(a.kind(), &a.key_data(), false).unwrap(),
                role: 1,
            },
        )
    };
    assert!(attest(true).is_ok(), "CREATOR: PASSED rebuilt");
    assert_eq!(attest(false).err(), Some(Error::Argument), "told LINEAGE");
    let read: Vec<CustodyMember> = members
        .iter()
        .map(|m| CustodyMember {
            kind: m.kind,
            id: m.id,
            key_data: if m.kind == 1 {
                m.id[12..].to_vec()
            } else {
                a.key_data()
            },
        })
        .collect();
    let reg = registry(CHAIN_UID, [0x11; 20]);
    let index = |id: &Word| members.iter().position(|m| m.id == *id).unwrap() as u16;
    let mut ok = shown(Some(payee));
    ok.attesting = Some(ua_of(&a));
    for (who, key, id) in [
        ("UA member", &a as &dyn Signer, ua_of(&a)),
        ("native member", &nat as &dyn Signer, native_id(&nat)),
    ] {
        let c = Counted::new(key);
        let slot = Slot::Member {
            index: index(&id),
            key: &c,
        };
        let by = DepositSigner::Msig {
            first: &kd,
            current: &|_, _| None,
            inner: &|_| None,
            slot: &slot,
            registry: Some(&reg),
            attestation: &att,
            members: &read,
        };
        let mut other = ok;
        other.attesting = Some(native_id(&nat));
        let mut self_shown = ok;
        self_shown.payee = None;
        for (name, s) in [("another member shown", other), ("self shown", self_shown)] {
            let r = cosign_deposit_public(&d, &message, &s, &by);
            assert_eq!(
                (r.err(), c.count()),
                (Some(Error::Argument), 0),
                "{who}: {name}"
            );
        }
        assert!(
            matches!(
                cosign_deposit_public(&d, &message, &ok, &by),
                Ok(DepositSignature::Member(_))
            ),
            "{who}"
        );
        assert_eq!(c.count(), 1, "{who}");
    }
    // review E-5 (ZAP-0053 "names a member of that `msig`"): an outsider's attestation, its key data added to the
    // members as read, is refused, nothing signed: membership is the `msig`'s structure's, never the caller's list
    let out = w.ua_key(0x0108, 7, 0).unwrap();
    let out_att = attest_confirmed(
        &h,
        &out,
        CustodyRecord::Deposit {
            domain: &d,
            deposit: &message,
            payee: Some(&payee),
            delivery: &built.fields["delivery"],
            creator: false,
        },
        &scaas_ua::wallet::CustodyShown {
            msig: h.ua(),
            member: ua_of(&out),
            role: 1,
        },
    )
    .unwrap()
    .attestation;
    let mut with_out = read.clone();
    with_out.push(CustodyMember {
        kind: 0x0108,
        id: ua_of(&out),
        key_data: out.key_data(),
    });
    let mut out_shown = ok;
    out_shown.attesting = Some(ua_of(&out));
    let c = Counted::new(&a);
    let slot = Slot::Member {
        index: index(&ua_of(&a)),
        key: &c,
    };
    let by = DepositSigner::Msig {
        first: &kd,
        current: &|_, _| None,
        inner: &|_| None,
        slot: &slot,
        registry: Some(&reg),
        attestation: &out_att,
        members: &with_out,
    };
    let r = cosign_deposit_public(&d, &message, &out_shown, &by);
    assert_eq!(
        (r.err(), c.count()),
        (Some(Error::Argument), 0),
        "an outsider in the members as read"
    );
    // a native slot under a registry domain of another chain word: refused, nothing signed
    let foreign = registry([0x23; 32], [0x11; 20]);
    let c = Counted::new(&nat);
    let slot = Slot::Member {
        index: index(&native_id(&nat)),
        key: &c,
    };
    let by = DepositSigner::Msig {
        first: &kd,
        current: &|_, _| None,
        inner: &|_| None,
        slot: &slot,
        registry: Some(&foreign),
        attestation: &att,
        members: &read,
    };
    let r = cosign_deposit_public(&d, &message, &ok, &by);
    assert_eq!(
        (r.err(), c.count()),
        (Some(Error::Argument), 0),
        "foreign registry"
    );
    let c = Counted::new(&a);
    for by in [
        DepositSigner::Ua(&c),
        DepositSigner::Native {
            key: &c,
            registry: &reg,
        },
    ] {
        assert_eq!(
            cosign_deposit_public(&d, &message, &ok, &by).err(),
            Some(Error::Argument)
        );
    }
    assert_eq!(c.count(), 0);
}

/// R3-1: a `LINEAGE` deposit on a checked request returns one outgoing entry, named by its label and its built leaf, its
/// opening in no clear form; a self-deposit and a `CREATOR` deposit return none.
#[test]
fn outgoing_entry_kept() {
    let w = wallet();
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = spend(&w, ua_of(&key));
    let d = domain();
    let req = checked(&payee_json(&w, 1));
    let by = DepositSigner::Ua(&key);
    let p = h
        .deposit_public(
            &args(&d, Some(&req), 4),
            &shown(Some(terms(&req))),
            Some(&by),
        )
        .unwrap();
    let o = p.outgoing.expect("an outgoing entry");
    assert_eq!((o.label, o.leaf), (p.label, p.leaf));
    assert_eq!(o.entry.len(), POOL_ENTRY_LEN);
    assert_eq!(h.outgoing_name(&o.entry).unwrap(), (p.label, p.leaf));
    #[cfg(feature = "vectors")]
    {
        let salt: [u8; 16] =
            hex::decode(p.fields["salt"].as_str().unwrap().trim_start_matches("0x"))
                .unwrap()
                .try_into()
                .unwrap();
        let rho = h.vectors_rho(2, 4, &salt, &req.a_k()).unwrap();
        use base64ct::{Base64UrlUnpadded, Encoding};
        assert!(!o.entry.contains(&hex::encode(rho)));
        assert!(!o.entry.contains(&Base64UrlUnpadded::encode_string(&rho)));
    }
    let own = h
        .deposit_public(&args(&d, None, 4), &shown(None), Some(&by))
        .unwrap();
    assert!(own.outgoing.is_none(), "self");
    // an entry of another mark is no outgoing entry
    #[cfg(feature = "vectors")]
    {
        let (e, _) = h
            .vectors_keep(1, 5, 7, &p.label, &[3; 32], false, 1, &req.a_k())
            .unwrap();
        assert_eq!(h.outgoing_name(&e).err(), Some(Error::Argument), "mark 1");
    }
    let mut creator = args(&d, Some(&req), 4);
    creator.creator = true;
    let p = h
        .deposit_public(&creator, &shown(Some(terms(&req))), Some(&by))
        .unwrap();
    assert!(p.outgoing.is_none(), "CREATOR");
    assert_eq!(hexw(&p.fields["depositor"]), ua_of(&key));
}

/// R5-1: a second build of one label (the first did not land): one label, two leaves, two names; stored under their
/// names in either order both are held, and each handed back alone opens to its own leaf.
#[test]
fn outgoing_attempts_named_apart() {
    let w = wallet();
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = spend(&w, ua_of(&key));
    let d = domain();
    let req = checked(&payee_json(&w, 1));
    let by = DepositSigner::Ua(&key);
    let build = || {
        h.deposit_public(
            &args(&d, Some(&req), 9),
            &shown(Some(terms(&req))),
            Some(&by),
        )
        .unwrap()
        .outgoing
        .unwrap()
    };
    let (x, y) = (build(), build());
    assert_eq!(x.label, y.label);
    assert_ne!(x.leaf, y.leaf);
    for order in [[&x, &y], [&y, &x]] {
        let mut store = HashMap::new();
        for e in order {
            store.insert((e.label, e.leaf), e.entry.clone());
        }
        assert_eq!(store.len(), 2);
        for e in [&x, &y] {
            assert_eq!(
                h.outgoing_name(&store[&(e.label, e.leaf)]).unwrap(),
                (e.label, e.leaf)
            );
        }
    }
}

/// R4-2: more deposits in a row than one command takes entries: each returns its entry, under its own name; under
/// `vectors` each build is byte-equal to the one made alone (no state carried from one build to the next).
#[test]
fn outgoing_entry_always_returned() {
    let w = wallet();
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = spend(&w, ua_of(&key));
    let d = domain();
    let req = checked(&payee_json(&w, 1));
    let by = DepositSigner::Ua(&key);
    let s = shown(Some(terms(&req)));
    let n = POOL_KEPT_MAX as u64 + 1;
    #[cfg(not(feature = "vectors"))]
    let build = |h: &ZetherPoolSpend, by: &DepositSigner, i: u64| {
        h.deposit_public(&args(&d, Some(&req), i), &s, Some(by))
            .unwrap()
    };
    #[cfg(feature = "vectors")]
    let build = |h: &ZetherPoolSpend, by: &DepositSigner, i: u64| {
        let r = |t: &str| scaas_ua::keccak256(format!("{t}/{i}").as_bytes());
        h.vectors_deposit_public(
            &args(&d, Some(&req), i),
            &s,
            Some(by),
            r("salt")[..16].try_into().unwrap(),
            r("m"),
            r("e"),
            r("iv")[..12].try_into().unwrap(),
        )
        .unwrap()
    };
    let mut names = std::collections::HashSet::new();
    let row: Vec<PublicDeposit> = (0..n).map(|i| build(&h, &by, i)).collect();
    for p in &row {
        let o = p.outgoing.as_ref().expect("an entry");
        assert!(names.insert((o.label, o.leaf)));
    }
    assert_eq!(names.len() as u64, n);
    #[cfg(feature = "vectors")]
    let w2 = wallet();
    // the second wallet signs with its own key (one seed, one UA): a key of another open store is refused (cx-F-1)
    #[cfg(feature = "vectors")]
    let key2 = w2.ua_key(0x0108, 0, 0).unwrap();
    #[cfg(feature = "vectors")]
    for (i, p) in row.iter().enumerate() {
        let alone = build(
            &spend(&w2, ua_of(&key2)),
            &DepositSigner::Ua(&key2),
            i as u64,
        );
        assert_eq!(p.fields, alone.fields, "{i}");
        assert_eq!(p.outgoing, alone.outgoing, "{i}");
        assert_eq!(p.signature, alone.signature, "{i}");
    }
}

/// Review cx-F-1 (ZAP-0053, ZAP-0074): two seeds, one UA. Another wallet's spend handle naming this wallet's UA, signed
/// by this wallet's key (the UA key, the native id), would let the other seed own the note this UA pays for: refused,
/// nothing signed; and its custody attestation alike. The same key on its own wallet's handle signs (the control).
#[test]
fn wallet_key_of_another_wallet_refused() {
    let w = wallet();
    let other = Wallet::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
    )
    .unwrap();
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let d = domain();
    let reg = registry(CHAIN_UID, [0x11; 20]);
    for (who, id, by) in [
        ("UA key", ua_of(&key), DepositSigner::Ua(&key)),
        (
            "native id",
            native_id(&nat),
            DepositSigner::Native {
                key: &nat,
                registry: &reg,
            },
        ),
    ] {
        let mine = spend(&w, id)
            .deposit_public(&args(&d, None, 1), &shown(None), Some(&by))
            .map(|_| ());
        assert_eq!(mine, Ok(()), "{who}: its own wallet's handle");
        let theirs = spend(&other, id)
            .deposit_public(&args(&d, None, 1), &shown(None), Some(&by))
            .map(|_| ());
        assert_eq!(
            theirs,
            Err(Error::Argument),
            "{who}: another wallet's handle"
        );
    }
    let h = spend(&other, ua_of(&key));
    let built = h
        .deposit_public(&args(&d, None, 2), &shown(None), None)
        .unwrap();
    let message = built.typed.to_value()["message"].clone();
    let att = attest_confirmed(
        &h,
        &key,
        CustodyRecord::Deposit {
            domain: &d,
            deposit: &message,
            payee: None,
            delivery: &built.fields["delivery"],
            creator: false,
        },
        &scaas_ua::wallet::CustodyShown {
            msig: h.ua(),
            member: ua_of(&key),
            role: 1,
        },
    );
    assert_eq!(
        att.err(),
        Some(Error::Argument),
        "custody: another wallet's handle"
    );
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

/// The label and the leaf of a public deposit from its public fields alone, for a cosigner that did not build it: the
/// builder's own, self and for a payee, under both ragequit modes; `rightPair`, the denomination, the depositor and the
/// counter each move the leaf; `Argument` for a `rightPair` at or above `r`. The leaf's own vectors: `notes.json`.
#[test]
fn deposit_leaf_from_the_public_fields() {
    use scaas_ua::facade::zether_pool::cmd::{pool_call, PoolHandles};
    use serde_json::json;
    let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
    let free = |b: &Value| {
        pool_call(
            "poolDepositLeaf",
            &serde_json::to_vec(b).unwrap(),
            &PoolHandles::default(),
        )
    };
    let w = wallet();
    let ua = ua_of(&w.ua_key(0x0108, 0, 0).unwrap());
    let h = spend(&w, ua);
    let d = domain();
    let req = checked(&payee_json(&w, 1));
    for (payee, creator) in [
        (None, false),
        (None, true),
        (Some(&req), false),
        (Some(&req), true),
    ] {
        let a = PublicDepositArgs {
            creator,
            ..args(&d, payee, 4)
        };
        let p = h
            .deposit_public(&a, &shown(payee.map(terms)), None)
            .unwrap();
        let body = json!({"domain": {"contract": hx(&TOKEN), "chainId": 22779, "chainUid": hx(&CHAIN_UID)},
            "depositor": p.fields["depositor"], "denomination": p.fields["denomination"],
            "rightPair": p.fields["rightPair"], "nonce": p.fields["nonce"]});
        let got: Value = serde_json::from_str(&free(&body).unwrap()).unwrap();
        assert_eq!(got, json!({"label": hx(&p.label), "leaf": hx(&p.leaf)}));
        for (k, v) in [
            ("rightPair", json!(hx(&[7; 32]))),
            ("denomination", json!(DENOMINATION + 1)),
            ("depositor", json!(hx(&[7; 32]))),
            ("nonce", json!(5)),
        ] {
            let mut other = body.clone();
            other[k] = v;
            let got: Value = serde_json::from_str(&free(&other).unwrap()).unwrap();
            assert_ne!(got["leaf"], json!(hx(&p.leaf)), "{k}");
            let label = !matches!(k, "rightPair" | "denomination");
            assert_eq!(got["label"] != json!(hx(&p.label)), label, "{k}: the label");
        }
        let mut above = body.clone();
        above["rightPair"] = json!(hx(&[0xff; 32]));
        assert_eq!(free(&above).unwrap_err(), Error::Argument);
    }
    let notes = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/zether-pool/notes.json"
    );
    let notes: Value = serde_json::from_slice(&std::fs::read(notes).unwrap()).unwrap();
    let rows = notes["leaves"].as_array().unwrap();
    assert!(!rows.is_empty());
    for r in rows {
        let (label, right) = (hexw(&r["label"]), hexw(&r["right"]));
        let leaf = scaas_ua::facade::zether_pool::tree::note_leaf(
            &label,
            r["v"].as_u64().unwrap(),
            &right,
        );
        assert_eq!(leaf.unwrap(), hexw(&r["leaf"]));
    }
}
