// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-pool L3 Task 16 (1/3): "no route of `ua-rs` signs a pool struct unchecked" (plan review U-6; fix rounds 2-5,
//! R2-5, R3-4, R4-1, R4-6, R5-4, R5-5; controller call 13), by what each route sees. The inventory, from the tree at this
//! commit (every route that returns a signature or a group partial):
//!
//! - (a) a struct or a typed record: `sign_scaas`, `sign_scaas_bls_multi` (the pool's four structs refused, any key, any
//!   check: [`generic_route_refuses_the_pool_structs`]); `sign_typed` / `sign_typed_by` under a checked expectation (its
//!   check names no pool struct: `PolicyRefused`); `sign_auditor_consent_native`, `sign_payment_kem_record`,
//!   `registration_sign`, `sign_payment_request`, `cosign_payment_request`, `custody_attest` (the checked calls of Tasks 9,
//!   12, 13); the `msig` builders handed a `record` (`msig_sig`, `msig_sig_current`, `msig_slot_sig_current`, and
//!   `msig_sig_app`, whose app-domain rule refuses a portable record): a `UAPaymentKemRecord` or a `UAPaymentRequestRecord`
//!   refused by its type under any purpose ([`record_routes_refuse_the_payment_records`]).
//! - (b) a purpose and a digest: `UaKey::sign_ua` (and its `vectors` forms), `ua_sig` (a UA key; a native key's registry
//!   `UAAuth`), `msig_sig`, `msig_sig_current`, `msig_slot_sig_current`, `UaSigRequest` (the JSON request, both forms),
//!   `webauthn_challenge`, the Zether facade's `uaSig` and zether-prover's own `uaSig` command: each refuses
//!   `PURPOSE_ZETHER_POOL` ([`digest_routes_refuse_the_pool_purpose`]). A chain-bound app route (`sign_app_record` path B,
//!   `pqvault` chain-bound) takes an explicit purpose with its record and refuses every SCaaS purpose, the pool's among
//!   them (`tests/app_core.rs` `app_record_paths_and_refusals`).
//! - (b′) a purpose fixed inside the route, not the pool's: the facade's `ownerAuth` (`zether-owner`), its `pop` (`pop` v2)
//!   and `auditorPop` (its own Schnorr challenge), the portable app routes (`sign_ua_app`, `ua_sig_app`, `msig_sig_app`,
//!   `sign_app_record` path A: `appPurpose(appId)`) ([`fixed_routes_sign_under_their_own_purpose`]); and, each pinned by
//!   its own vector rows, `membership_sig` (`membership`), the sealed container's sender (the seal purpose), PqChat's and
//!   PqVault's records and the tree scopes (their app purposes), `sign_bls_multi_pop` (the group's PoP message), the
//!   facade's PQZ key PoP (`pqz-key`).
//! - (c) a shared purpose or a finished `uaMessage`, unchanged: `sign_member`, `sign_bls_multi`, `Signer::sign_request` of a
//!   UA key (any `SignRequest`), `ExternalKey`, `Musig2Session` / `FrostSession` (their message given at the start), and
//!   `sign_ua` / `ua_sig` under `PURPOSE_PAYMENT_KEM` or `PURPOSE_METATX` with no record: a caller that built and showed
//!   the digest itself (CLI-UAL-0017). Through them a UA key signs any digest under a purpose it is told; it is never told
//!   the pool's.
//! - (d) a native key's opt-in doors, unchanged: `sign_digest` / `sign_message` and their `…_by` forms (behind
//!   `AllowRawDigest`), `sign_key_proof`, the native transaction signers (EVM, NEAR, Sui, Stellar, Hedera, Soroban,
//!   Bitcoin, Substrate), `sign_typed` under `Expect::Any`. Every native key kind reaches them (an EVM key the typed and
//!   digest doors); through them a native id can sign the registry-domain `UAAuth` digest of a pool struct, or a native
//!   member a `ZetherPoolCustody` digest, that its caller built (controller call 13's limit).
//!
//! UNAUDITED.
use scaas_ua::ua_portable::{
    app_purpose, pop_v2_tag, purpose_payment_kem, MsigMember, MsigStructure, PaymentRequestRecord,
};
use scaas_ua::wallet::{
    msig_sig, msig_sig_app, msig_sig_current, msig_slot_sig_current, registration_typed_data,
    scaas_typed_data, sign_scaas, sign_scaas_bls_multi, sign_typed_by, ua_sig, ua_sig_app,
    webauthn_challenge, Error, Expect, KeyRef, NativeKey, Network, SignRequest, Signer, Slot,
    TypedData, UaKey, UaSigRequest, Wallet,
};
use scaas_ua::{derive_ua, purpose_tag, ua_message, Domain};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};

const WORDS: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";

fn unlock() {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
}
fn hexb(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn pool() -> [u8; 32] {
    purpose_tag("zether-pool").unwrap()
}
fn metatx() -> [u8; 32] {
    purpose_tag("metatx").unwrap()
}
fn registry() -> Domain {
    Domain {
        generation: 1,
        chain_id: 22779,
        registry: [0x11; 20],
        chain_uid: [0x22; 32],
    }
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

fn typed_ops() -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/typed/typed_ops.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
/// The pool struct `name` of `typed_ops.json` (the zether domain; the exclusion the router's) and the check of its own
/// fields (no shown terms).
fn pool_struct(ops: &Value, name: &str) -> (TypedData, Expect) {
    let o = &ops["ops"][name];
    let (dk, dn) = if name == "UAZetherPoolExclude" {
        ("gov_router", "SCaaS GovernanceRouter")
    } else {
        ("zether", "SCaaS ZetherToken")
    };
    let d = &o["domains"][dk];
    let contract: [u8; 20] = hexb(&d["domain"]["verifyingContract"]).try_into().unwrap();
    let chain_id: u64 = d["domain"]["chainId"].as_str().unwrap().parse().unwrap();
    let uid: [u8; 32] = hexb(&d["domain"]["salt"]).try_into().unwrap();
    let td = scaas_typed_data(name, Some(dn), &contract, chain_id, &uid, &o["message"]).unwrap();
    assert_eq!(td.digest().unwrap().to_vec(), hexb(&d["digest"]), "{name}");
    let ex = Expect::Op {
        op: name.into(),
        contract,
        chain_id,
        chain_uid: uid,
        message: o["message"].clone(),
        max_fee: "1000000000000000000000".into(),
        fee_recipient: None,
        relayer: None,
        now: 1,
        max_window: u64::MAX / 2,
    };
    (td, ex)
}
/// `typed_ops.json`'s `UACancelNonce` on the token domain: a struct of another entry (the control).
fn other_struct(ops: &Value) -> (TypedData, Expect) {
    let o = &ops["ops"]["UACancelNonce"];
    let d = &o["domains"]["token"];
    let contract: [u8; 20] = hexb(&d["domain"]["verifyingContract"]).try_into().unwrap();
    let chain_id: u64 = d["domain"]["chainId"].as_str().unwrap().parse().unwrap();
    let uid: [u8; 32] = hexb(&d["domain"]["salt"]).try_into().unwrap();
    let td = scaas_typed_data(
        "UACancelNonce",
        Some("SCaaS MetaToken"),
        &contract,
        chain_id,
        &uid,
        &o["message"],
    )
    .unwrap();
    let ex = Expect::Op {
        op: "UACancelNonce".into(),
        contract,
        chain_id,
        chain_uid: uid,
        message: o["message"].clone(),
        max_fee: "1000000000000000000000".into(),
        fee_recipient: None,
        relayer: None,
        now: 1,
        max_window: u64::MAX / 2,
    };
    (td, ex)
}

fn native_id(n: &NativeKey) -> [u8; 32] {
    let a = hex::decode(n.address().unwrap().trim_start_matches("0x")).unwrap();
    let mut id = [0u8; 32];
    id[12..].copy_from_slice(&a);
    id
}
fn ua_of(k: &UaKey) -> [u8; 32] {
    derive_ua(k.kind(), &k.key_data(), false).unwrap()
}
/// An `msig` of threshold 1: `[native evm-eoa, derived 0x0108]` (`with_native`), or two derived `0x0108` members.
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
fn index_of(kd: &[u8], id: &[u8; 32]) -> u16 {
    let s = MsigStructure::from_key_data(kd).unwrap();
    s.members.iter().position(|m| m.id == *id).unwrap() as u16
}

/// Class (b): each route told a purpose refuses `PURPOSE_ZETHER_POOL` over a valid deposit struct's digest, on a UA key
/// and on a native key, nothing signed (the key's count stays 0); the same route signs `metatx` over the same digest (the
/// control). The Zether UA's `uaSig` is refused through the facade and through zether-prover's own command.
#[test]
fn digest_routes_refuse_the_pool_purpose() {
    unlock();
    let ops = typed_ops();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let ua = w.ua_key(0x0108, 0, 0).unwrap();
    let ua2 = w.ua_key(0x0108, 1, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let reg = registry();
    for name in ["ZetherPoolDepositPublic", "ZetherPoolDepositHidden"] {
        let digest = pool_struct(&ops, name).0.digest().unwrap();
        // UaKey::sign_ua
        #[cfg(feature = "vectors")]
        let before = scaas_ua::wallet::vectors_ua_signatures();
        assert_eq!(
            ua.sign_ua(&pool(), &digest).err(),
            Some(Error::Argument),
            "{name}: sign_ua"
        );
        #[cfg(feature = "vectors")]
        assert_eq!(
            scaas_ua::wallet::vectors_ua_signatures(),
            before,
            "{name}: sign_ua signed nothing"
        );
        assert!(
            ua.sign_ua(&metatx(), &digest).is_ok(),
            "{name}: sign_ua control"
        );
        // ua_sig, a UA key and a native key (its registry-domain `UAAuth`)
        for (who, key, domain) in [
            ("UA key", &ua as &dyn Signer, None),
            ("native key", &nat as &dyn Signer, Some(&reg)),
        ] {
            let c = Counted::new(key);
            assert_eq!(
                ua_sig(&c, domain, &pool(), &digest).err(),
                Some(Error::Argument),
                "{name}: ua_sig, {who}"
            );
            assert_eq!(c.count(), 0, "{name}: ua_sig, {who}: nothing signed");
            assert!(
                ua_sig(&c, domain, &metatx(), &digest).is_ok(),
                "{name}: ua_sig, {who}: control"
            );
        }
        // the `msig` builders, with a native member and with derived members only
        for with_native in [true, false] {
            let kd = structure(&nat, &ua, &ua2, with_native);
            let (cn, cu) = (Counted::new(&nat), Counted::new(&ua));
            let slot = if with_native {
                Slot::Member {
                    index: index_of(&kd, &native_id(&nat)),
                    key: &cn,
                }
            } else {
                Slot::Member {
                    index: index_of(&kd, &ua_of(&ua)),
                    key: &cu,
                }
            };
            let inner = |_: [u8; 32]| None;
            // review E-3 (owner ruling 2026-12-16, ZAP-0053, ZAP-0075): `PURPOSE_PAYMENT_KEM` with no record is refused
            // by both builders too, the UA-slot row (no native member) included; a group's records sign only through
            // `sign_group_kem_record` / `sign_group_request` (their own tests are the control)
            for purpose in [pool(), purpose_payment_kem(), metatx()] {
                let refused = purpose != metatx();
                let q = msig_sig(
                    &kd,
                    &inner,
                    &purpose,
                    &digest,
                    Some(&reg),
                    None,
                    std::slice::from_ref(&slot),
                );
                let q2 = msig_sig_current(
                    &kd,
                    &|_, _| None,
                    &inner,
                    &purpose,
                    &digest,
                    Some(&reg),
                    None,
                    std::slice::from_ref(&slot),
                );
                let s = msig_slot_sig_current(
                    &kd,
                    &|_, _| None,
                    &inner,
                    &purpose,
                    &digest,
                    Some(&reg),
                    None,
                    &slot,
                );
                if refused {
                    assert_eq!(
                        q.err(),
                        Some(Error::Argument),
                        "{name}: msig_sig, native {with_native}"
                    );
                    assert_eq!(
                        q2.err(),
                        Some(Error::Argument),
                        "{name}: msig_sig_current, native {with_native}"
                    );
                    assert_eq!(
                        s.err(),
                        Some(Error::Argument),
                        "{name}: msig_slot_sig_current, native {with_native}"
                    );
                    assert_eq!(
                        cn.count() + cu.count(),
                        0,
                        "{name}: msig, native {with_native}: nothing signed"
                    );
                } else {
                    assert!(
                        q.is_ok() && q2.is_ok() && s.is_ok(),
                        "{name}: msig, native {with_native}: control"
                    );
                }
            }
        }
        // the JSON request, a single key and an `msig`
        let kd = structure(&nat, &ua, &ua2, true);
        let dom = json!({"generation": 1, "chainId": 22779, "registry": hx(&[0x11; 20]), "chainUid": hx(&[0x22; 32])});
        for purpose in [pool(), metatx()] {
            let single =
                json!({"purpose": hx(&purpose), "digest": hx(&digest), "domain": dom, "key": 0});
            let multi = json!({"purpose": hx(&purpose), "digest": hx(&digest), "domain": dom,
                "msig": {"keyData": hx(&kd), "slots": [{"index": index_of(&kd, &native_id(&nat)), "key": 1}]}});
            let (cu, cn) = (Counted::new(&ua), Counted::new(&nat));
            let keys: [&dyn Signer; 2] = [&cu, &cn];
            for (form, req) in [("single", single), ("msig", multi)] {
                let r = UaSigRequest::from_json(req.to_string().as_bytes())
                    .unwrap()
                    .sign(&keys);
                if purpose == pool() {
                    assert_eq!(
                        r.err(),
                        Some(Error::Argument),
                        "{name}: UaSigRequest {form}"
                    );
                    assert_eq!(
                        cu.count() + cn.count(),
                        0,
                        "{name}: UaSigRequest {form}: nothing signed"
                    );
                } else {
                    assert!(r.is_ok(), "{name}: UaSigRequest {form}: control");
                }
            }
        }
        // the authenticator's challenge
        assert_eq!(
            webauthn_challenge(&pool(), &digest).err(),
            Some(Error::Argument),
            "{name}: webauthn"
        );
        assert!(
            webauthn_challenge(&metatx(), &digest).is_ok(),
            "{name}: webauthn control"
        );
        // the Zether UA's `uaSig`: the facade, then zether-prover's own command
        let zk = w.zether_key(60, 0, 7).unwrap();
        for (p, ok) in [("zether-pool", false), ("metatx", true)] {
            let req = json!({"curve": "bls12381", "purpose": p, "digest": hx(&digest)});
            assert_eq!(
                zk.call("uaSig", req.to_string().as_bytes()).is_ok(),
                ok,
                "{name}: facade uaSig {p}"
            );
            let mut own = req.clone();
            own["key"] = json!({"mnemonic": WORDS, "coin": 60, "account": 0});
            let r = zether_prover::api::call("uaSig", &own.to_string());
            assert_eq!(r.is_ok(), ok, "{name}: zether-prover uaSig {p}: {r:?}");
        }
    }
}

/// Class (a), the generic route (U-6): a pool struct (and the router's exclusion, Task 19) handed to `sign_scaas` (a UA key, a native key) or
/// `sign_scaas_bls_multi` (a group member's partial) with its typed fields, proof hashes included, and a check of those
/// same fields (no shown terms): `Argument`, nothing signed. The same routes sign another entry's struct (the control).
#[test]
fn generic_route_refuses_the_pool_structs() {
    let ops = typed_ops();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let ua = w.ua_key(0x0108, 0, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let bls: Vec<_> = (0..2).map(|a| w.ua_key(0x0121, a, 0).unwrap()).collect();
    let pk = |k: &UaKey| -> [u8; 256] { k.key_data().try_into().unwrap() };
    let (d, _) =
        scaas_ua::bls_multi::build_key_data_unweighted(&[pk(&bls[0]), pk(&bls[1])], 2).unwrap();
    let (other, other_ex) = other_struct(&ops);
    for name in [
        "ZetherPoolDepositPublic",
        "ZetherPoolDepositHidden",
        "ZetherPoolRagequit",
        "ZetherPoolAspRoot",
        "UAZetherPoolExclude",
    ] {
        let (td, ex) = pool_struct(&ops, name);
        for (who, key) in [
            ("UA key", &ua as &dyn Signer),
            ("native key", &nat as &dyn Signer),
        ] {
            let c = Counted::new(key);
            assert_eq!(
                sign_scaas(&c, &td, ex.clone()).err(),
                Some(Error::Argument),
                "{name}: sign_scaas, {who}"
            );
            assert_eq!(c.count(), 0, "{name}: sign_scaas, {who}: nothing signed");
            assert!(
                sign_scaas(&c, &other, other_ex.clone()).is_ok(),
                "{name}: sign_scaas, {who}: control"
            );
        }
        // review A-4 (call 13 (a)): the generic typed route under a checked expectation signs no pool struct either
        let c = Counted::new(&nat);
        assert_eq!(
            sign_typed_by(&c, &td, ex.clone()).err(),
            Some(Error::Argument),
            "{name}: sign_typed_by, native key"
        );
        assert_eq!(c.count(), 0, "{name}: sign_typed_by: nothing signed");
        assert!(
            sign_typed_by(&c, &other, other_ex.clone()).is_ok(),
            "{name}: sign_typed_by: control"
        );
        let c = Counted::new(&bls[0]);
        assert_eq!(
            sign_scaas_bls_multi(&c, &d, &td, ex.clone()).err(),
            Some(Error::Argument),
            "{name}: sign_scaas_bls_multi"
        );
        assert_eq!(c.count(), 0, "{name}: sign_scaas_bls_multi: nothing signed");
        assert!(
            sign_scaas_bls_multi(&c, &d, &other, other_ex.clone()).is_ok(),
            "{name}: bls control"
        );
    }
}

/// Class (b′): a route whose purpose is fixed inside it, by the input it really takes (R4-6): what it returns verifies
/// under its own purpose and as no signature under `PURPOSE_ZETHER_POOL`.
#[test]
fn fixed_routes_sign_under_their_own_purpose() {
    use zether_prover::curve::Bls12381;
    use zether_prover::schnorr;
    unlock();
    let ops = typed_ops();
    let digest = pool_struct(&ops, "ZetherPoolDepositPublic")
        .0
        .digest()
        .unwrap();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let zk = w.zether_key(60, 0, 7).unwrap();
    let y = zether_prover::curve::decode_point::<Bls12381>(&zk.y()).unwrap();
    let call = |cmd: &str, v: Value| -> Value {
        serde_json::from_str(&zk.call(cmd, v.to_string().as_bytes()).unwrap()).unwrap()
    };
    let raw = |v: &Value| hexb(v);
    let as_pool = |sig: &[u8], d: &[u8; 32]| {
        schnorr::verify::<Bls12381>(
            &y,
            &schnorr::ua_message::<Bls12381>(&schnorr::purpose_tag("zether-pool"), d),
            sig,
        )
        .is_ok()
    };
    // ownerAuth: a curve and a digest, signed under `zether-owner`
    let o = call(
        "ownerAuth",
        json!({"curve": "bls12381", "digest": hx(&digest)}),
    );
    let sig = raw(&o["sig"]);
    let own = schnorr::ua_message::<Bls12381>(&schnorr::purpose_tag("zether-owner"), &digest);
    assert!(
        schnorr::verify::<Bls12381>(&y, &own, &sig).is_ok(),
        "ownerAuth under zether-owner"
    );
    assert!(!as_pool(&sig, &digest), "ownerAuth is no pool signature");
    // pop: no digest, its own transcript (`pop` v2 over the registration digest)
    let p = call("pop", json!({"curve": "bls12381"}));
    let pop = raw(&p["pop"]);
    assert!(
        schnorr::verify_pop::<Bls12381>(&y, &pop).is_ok(),
        "pop verifies as the PoP"
    );
    let rd: [u8; 32] = raw(&p["registrationDigest"]).try_into().unwrap();
    assert!(!as_pool(&pop, &rd), "the PoP is no pool signature");
    // auditorPop: named fields, its own challenge over the consent digest it builds
    let a = call(
        "auditorPop",
        json!({"curve": "bls12381", "chainId": 22779, "chainUid": hx(&[0x22; 32]), "token": hx(&[0x33; 20]), "epoch": 1}),
    );
    let (ad, apop): ([u8; 32], Vec<u8>) = (raw(&a["digest"]).try_into().unwrap(), raw(&a["pop"]));
    assert!(
        schnorr::verify_auditor_pop::<Bls12381>(&y, &ad, &apop).is_ok(),
        "auditorPop verifies as its proof"
    );
    assert!(
        !as_pool(&apop, &ad),
        "the auditor's PoP is no pool signature"
    );
    // the portable app routes: an app id, never a purpose
    let app = [0x5a; 32];
    let ap = app_purpose(&app).unwrap();
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let kd = k.key_data();
    let verifies = |p: &[u8; 32], sig: &[u8]| {
        scaas_ua::verify::verify(
            0x0108,
            &kd,
            &ua_message(0x0108, p, &digest).unwrap(),
            sig,
            true,
            true,
        )
    };
    let s = k.sign_ua_app(&app, &digest).unwrap();
    assert!(
        verifies(&ap, &s) && !verifies(&pool(), &s),
        "sign_ua_app under appPurpose(appId)"
    );
    let s = ua_sig_app(&k, &app, &digest).unwrap().signature;
    assert!(
        verifies(&ap, &s) && !verifies(&pool(), &s),
        "ua_sig_app under appPurpose(appId)"
    );
    // msig_sig_app: a derived member's slot over its member digest of `uaMessage(msig, appPurpose, digest)`
    let k2 = w.ua_key(0x0108, 1, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let mkd = structure(&nat, &k, &k2, false);
    let mua = derive_ua(0x0120, &mkd, false).unwrap();
    let rec: TypedData = TypedData::from_json(
        json!({
            "types": {"AppRecord": [{"name": "x", "type": "bytes32"}]},
            "primaryType": "AppRecord",
            "domain": {"name": "My App", "version": "1", "salt": hx(&app)},
            "message": {"x": hx(&digest)},
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let slot = Slot::Member {
        index: index_of(&mkd, &ua_of(&k)),
        key: &k,
    };
    let m = msig_sig_app(
        &mkd,
        &|_, _| None,
        &|_| None,
        &app,
        &rec,
        std::slice::from_ref(&slot),
    )
    .unwrap();
    let rd = rec.digest().unwrap();
    let member = |p: &[u8; 32]| {
        k.sign_member(&mua, &ua_message(0x0120, p, &rd).unwrap())
            .unwrap()
    };
    assert_eq!(
        m.members[0].sig,
        member(&ap),
        "msig_sig_app under appPurpose(appId)"
    );
    assert_ne!(
        m.members[0].sig,
        member(&pool()),
        "msig_sig_app: not under the pool's purpose"
    );
}

/// The genuine `UAPaymentKemRecord` of `ua` (family 1, version 1, the wallet's key) and a published request of `ua`,
/// each as the typed record a native member signs, its digest the registry's.
fn payment_records(w: &Wallet, ua: [u8; 32]) -> [(&'static str, TypedData); 2] {
    let kem = w.payment_kem_key(ua, 1, 1).unwrap();
    let pk = kem.kem_pk();
    let portable = json!({"name": "SCaaS UA Portable", "version": "1"});
    let f = |n: &str, t: &str| json!({"name": n, "type": t});
    let kem_td = TypedData::from_json(
        json!({
            "types": {"UAPaymentKemRecord": [f("ua", "bytes32"), f("family", "uint8"), f("version", "uint64"),
                f("scheme", "uint8"), f("kemPkHash", "bytes32")]},
            "primaryType": "UAPaymentKemRecord",
            "domain": portable,
            "message": {"ua": hx(&ua), "family": 1, "version": 1, "scheme": 1, "kemPkHash": hx(&kem.kem_pk_hash())},
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(
        kem_td.digest().unwrap(),
        scaas_ua::ua_portable::payment_kem_record_digest(&ua, 1, 1, &pk).unwrap()
    );
    let r = PaymentRequestRecord {
        ua,
        family: 1,
        chain_uid: [0x22; 32],
        token: [0x33; 20],
        seq: 1,
        kem_version: 1,
        kem_pk_hash: kem.kem_pk_hash(),
        k: 1,
        a_k: vec![0x44; 32],
    };
    let req_td = TypedData::from_json(
        json!({
            "types": {"UAPaymentRequestRecord": [f("ua", "bytes32"), f("family", "uint8"), f("chainUid", "bytes32"),
                f("token", "address"), f("seq", "uint32"), f("kemVersion", "uint64"), f("kemPkHash", "bytes32"),
                f("k", "uint32"), f("aK", "bytes")]},
            "primaryType": "UAPaymentRequestRecord",
            "domain": portable,
            "message": {"ua": hx(&ua), "family": 1, "chainUid": hx(&r.chain_uid), "token": hx(&r.token), "seq": 1,
                "kemVersion": 1, "kemPkHash": hx(&r.kem_pk_hash), "k": 1, "aK": hx(&r.a_k)},
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(req_td.digest().unwrap(), r.digest().unwrap());
    [
        ("UAPaymentKemRecord", kem_td),
        ("UAPaymentRequestRecord", req_td),
    ]
}

/// The record routes (R4-1, R5-5): each `msig` route that takes a record, for a quorum and for one slot, handed a genuine
/// `UAPaymentKemRecord` or published request under `PURPOSE_PAYMENT_KEM` or under another portable record purpose (`pop`
/// v2), on a structure with a native `evm-eoa` member and on one with derived members only: `Argument`, nothing signed.
/// The same routes sign a record of that other purpose (a `UARegistration` under `pop` v2, the control); `msig_sig_app`'s
/// app-domain rule refuses both records.
#[test]
fn record_routes_refuse_the_payment_records() {
    unlock();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let b = w.ua_key(0x0108, 1, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    for with_native in [true, false] {
        let kd = structure(&nat, &a, &b, with_native);
        let ua = derive_ua(0x0120, &kd, false).unwrap();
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
        let inner = |_: [u8; 32]| None;
        let quorum = |purpose: &[u8; 32], rec: &TypedData| {
            msig_sig_current(
                &kd,
                &|_, _| None,
                &inner,
                purpose,
                &rec.digest().unwrap(),
                None,
                Some(rec),
                std::slice::from_ref(&slot),
            )
            .map(|_| ())
        };
        let one = |purpose: &[u8; 32], rec: &TypedData| {
            msig_slot_sig_current(
                &kd,
                &|_, _| None,
                &inner,
                purpose,
                &rec.digest().unwrap(),
                None,
                Some(rec),
                &slot,
            )
            .map(|_| ())
        };
        for (rname, rec) in payment_records(&w, ua) {
            for (pname, purpose) in [
                ("payment-kem", purpose_payment_kem()),
                ("pop v2", pop_v2_tag()),
            ] {
                for (route, r) in [
                    ("quorum", quorum(&purpose, &rec)),
                    ("slot", one(&purpose, &rec)),
                ] {
                    assert_eq!(
                        r.err(),
                        Some(Error::Argument),
                        "{rname} under {pname}, {route}, native {with_native}"
                    );
                }
                assert_eq!(
                    cn.count() + ca.count(),
                    0,
                    "{rname} under {pname}, native {with_native}: nothing signed"
                );
            }
            let app = msig_sig_app(
                &kd,
                &|_, _| None,
                &inner,
                &[0x5a; 32],
                &rec,
                std::slice::from_ref(&slot),
            );
            assert_eq!(app.err(), Some(Error::Argument), "{rname}: msig_sig_app");
        }
        // the control: a registration record under `pop` v2, both routes
        let reg = registration_typed_data(&ua, 0x0120, &[0; 32], &[0; 32]).unwrap();
        assert_eq!(
            quorum(&pop_v2_tag(), &reg),
            Ok(()),
            "registration, quorum, native {with_native}"
        );
        assert_eq!(
            one(&pop_v2_tag(), &reg),
            Ok(()),
            "registration, slot, native {with_native}"
        );
    }
}
