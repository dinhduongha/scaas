// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 11 (PQP-0109, PQP-0112, PQP-0114; controller calls 5 and 12): the typed builders of the pool's
//! structs against `smartcontracts/vectors/pqz-pool/<set>/{typed,auth,typed-signer}.json` and the token's own rows
//! (`entries-fixture.json`, `entries.json`); the three signed structs by their checked calls only, each shown term changed
//! alone refused with nothing signed; and the signing routes of `ua-rs` by what each sees (the inventory is
//! `runs/2026-12-09-pqz-pool-l3-11-routes.txt`): a route told a pool purpose, handed a pool struct or handed a payment or
//! custody record signs nothing. UNAUDITED.
use pqz_ffi::pool::hash::PoolSet;
use scaas_ua::facade::pqz_pool::{
    check_exclude, custody_typed_data, sign_asp_root, sign_exclude, sign_ragequit,
    PqzPoolCustodyRecord, PqzPoolCustodyShown, PqzPoolDomain, PqzPoolSignature, PqzPoolSigner,
};
use scaas_ua::ua_portable::{
    app_purpose, pop_v2_tag, purpose_payment_kem, MsigMember, MsigStructure, PaymentRequestRecord,
};
use scaas_ua::wallet::{
    msig_sig, msig_sig_app, msig_sig_current, msig_slot_sig_current, pqz_pool_typed_data,
    registration_typed_data, scaas_typed_data, sign_group_kem_record, sign_group_request,
    sign_scaas, sign_scaas_bls_multi, sign_typed_by, ua_sig, ua_sig_app, webauthn_challenge,
    DepositSignature, Error, Expect, KemVersionShown, KeyRef, NativeKey, Network, PaymentKemRecord,
    PqzPoolRagequitPayout, RecordSigner, RequestShown, SignRequest, Signer, Slot, TypedData, UaKey,
    UaSigRequest, Wallet,
};
use scaas_ua::{derive_ua, keccak256, purpose_tag, ua_message, Domain, UAError};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};

#[path = "support/exclusion_msig.rs"]
mod exclusion_msig;
#[path = "support/record_custody.rs"]
mod record_custody;
#[path = "support/request_counts.rs"]
mod request_counts;
use record_custody::Group;

const WORDS: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";

fn unlock() {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
}
fn wallet() -> Wallet {
    unlock();
    Wallet::from_mnemonic(WORDS, "").unwrap()
}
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
fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}
fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
/// The two tags only the pool's checked calls use, by their preimages (contract `PqzPoolTyped.PURPOSE_PQZ_POOL`; VS-0003).
fn pool_tag() -> [u8; 32] {
    keccak256(b"scaas.ua.purpose.pqz-pool.v1")
}
fn verify_request_tag() -> [u8; 32] {
    keccak256(b"scaas.ua.purpose.pqz-verify-request.v1")
}
fn metatx() -> [u8; 32] {
    purpose_tag("metatx").unwrap()
}
fn registry() -> Domain {
    Domain {
        generation: 1,
        chain_id: 22779,
        registry: [0x11; 20],
        chain_uid: [7; 32],
    }
}

/// A key whose signatures are counted: "nothing signed" is a count that did not move.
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

fn native_id(n: &NativeKey) -> [u8; 32] {
    let a = hex::decode(n.address().unwrap().trim_start_matches("0x")).unwrap();
    let mut id = [0u8; 32];
    id[12..].copy_from_slice(&a);
    id
}
fn ua_of(k: &UaKey) -> [u8; 32] {
    derive_ua(k.kind(), &k.key_data(), false).unwrap()
}
/// The key data of the `msig` of `(kind, id, weight)` members at `threshold`.
fn msig_of(threshold: u16, members: &[(u16, [u8; 32], u16)]) -> Vec<u8> {
    let mut members: Vec<MsigMember> = members
        .iter()
        .map(|&(kind, id, weight)| MsigMember { kind, id, weight })
        .collect();
    members.sort_by_key(|m| m.id);
    MsigStructure { threshold, members }.key_data()
}
/// An `msig` of threshold 1: `[native evm-eoa, derived 0x0108]` (`with_native`), or two derived `0x0108` members.
fn structure(native: &NativeKey, a: &UaKey, b: &UaKey, with_native: bool) -> Vec<u8> {
    let first = if with_native {
        (0x0001, native_id(native), 1)
    } else {
        (0x0108, ua_of(b), 1)
    };
    msig_of(1, &[first, (0x0108, ua_of(a), 1)])
}
fn index_of(kd: &[u8], id: &[u8; 32]) -> u16 {
    let s = MsigStructure::from_key_data(kd).unwrap();
    s.members.iter().position(|m| m.id == *id).unwrap() as u16
}
fn no_inner(_: [u8; 32]) -> Option<Vec<u8>> {
    None
}

// ------------------------------------------------------------------ the rows

/// The build's pool set's directory, `None` at a set without a pool (`n2816-kmax65536`: no row, no pool).
fn rows(f: &str) -> Option<Value> {
    let set = PoolSet::from_name(pqz_ffi::stmt::SET)?;
    let v = load(&format!("pqz-pool/{}/{f}", set.name()));
    assert!(v.get("set").is_none_or(|s| s == set.name()), "{f}");
    Some(v)
}
fn list<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    v[k].as_array().unwrap()
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
/// A row's struct by its builder: the relayed envelope an op of the token, any other the pool's builder.
fn built(name: &str, contract: [u8; 20], chain: u64, uid: [u8; 32], value: &Value) -> TypedData {
    if name == "UAPqzPoolDepositHidden" {
        scaas_typed_data(name, Some("SCaaS PqzToken"), &contract, chain, &uid, value).unwrap()
    } else {
        pqz_pool_typed_data(name, &contract, chain, &uid, value).unwrap()
    }
}
/// The struct a proof's `ctx` hashes, by the relation.
fn ctx_struct(relation: &str) -> &'static str {
    match relation {
        "NOTE-IN" => "PqzPoolNoteIn",
        "WITHDRAW" => "PqzPoolWithdraw",
        "WITHDRAW-HIDDEN" => "PqzPoolWithdrawHidden",
        "WITHDRAW-COMMIT" => "PqzPoolWithdrawStepA",
        "NOTE-OUT" => "PqzPoolWithdrawStepB",
        "NOTE-OUT-TAX" | "NOTE-OUT-TAX-FEE" | "NOTE-OUT-TAX-FEE2" => "PqzPoolPayWithTax",
        "RAGEQUIT-HID" | "RAGEQUIT-PUB" => "PqzPoolRagequit",
        "LINK" => "PqzPoolLinkOpen",
        r => panic!("relation {r}"),
    }
}

/// The four structs with a second auditor (SAU-0033): `clientkeys`' rows, and one more or one less field refused.
#[test]
fn second_auditor_rows() {
    let v = load("pqz-pool/typed-second-auditor.json");
    assert_eq!(list(&v, "rows").len(), 4);
    for r in list(&v, "rows") {
        let name = r["struct"].as_str().unwrap();
        let td = built(name, [0x11; 20], 1, [7; 32], &r["value"]);
        assert_eq!(td.encode_type(), r["typeString"], "{name}");
        assert_eq!(td.struct_hash().unwrap(), arr(&r["ctx"]), "{name}");
        let mut more = r["value"].clone();
        more["amount"] = 1.into();
        let mut less = r["value"].clone();
        less.as_object_mut().unwrap().remove("feeRecipient");
        for bad in [more, less] {
            assert!(pqz_pool_typed_data(name, &[0x11; 20], 1, &[7; 32], &bad).is_err());
        }
    }
}

/// Each struct's `encodeType` and typehash (`typed.json`), from the crate's own table; then the token's side
/// (`entries-fixture.json`, `entries.json`): the domain separator each fixture token answers, and the `ctx` word of each
/// statement whose row gives the call's struct, which only the token's own typehash gives.
#[test]
fn typehash_rows() {
    let Some(t) = rows("typed.json") else { return };
    let auth = rows("auth.json").unwrap();
    let samples: Vec<(&str, &Value)> = list(&t, "ctx")
        .iter()
        .chain(list(&t, "signed"))
        .chain(list(&auth, "signed"))
        .map(|r| (r["struct"].as_str().unwrap(), &r["value"]))
        .collect();
    let hashes = list(&t, "typehashes");
    assert_eq!(hashes.len(), 12);
    for h in hashes {
        let name = h["name"].as_str().unwrap();
        let (_, value) = samples.iter().find(|(n, _)| *n == name).unwrap();
        let td = built(name, [0x11; 20], 1, [7; 32], value);
        let ty = td.encode_type();
        assert_eq!(ty, h["typeString"], "{name}");
        assert_eq!(keccak256(ty.as_bytes()), arr(&h["typehash"]), "{name}");
    }

    let fx = rows("entries-fixture.json").unwrap();
    let (chain, uid) = (num(&fx["chainId"]), arr(&fx["chainUid"]));
    let root = json!({"chainUid": hx(&uid), "root": {"w0": hx(&[0; 32]), "w1": hx(&[0; 32])},
        "batch": 0, "nonce": 0, "validUntilBlock": 0});
    for tk in list(&fx, "tokens") {
        let mut m = root.clone();
        m["token"] = tk["address"].clone();
        let td = pqz_pool_typed_data("PqzPoolAspRoot", &arr(&tk["address"]), chain, &uid, &m);
        assert_eq!(
            td.unwrap().domain_separator().unwrap(),
            arr(&tk["domainSeparator"]),
            "{}",
            tk["variant"]
        );
    }
    let e = rows("entries.json").unwrap();
    let mut seen = std::collections::BTreeMap::new();
    for tk in list(&e, "tokens") {
        for r in list(tk, "rows") {
            if r["ctxSource"] != "call" || !r["args"].is_object() {
                continue;
            }
            let name = ctx_struct(r["relation"].as_str().unwrap());
            let td = pqz_pool_typed_data(name, &arr(&tk["address"]), chain, &uid, &r["args"]);
            let ctx = td.unwrap().struct_hash().unwrap();
            let stmt = bytes(&rows(r["rowFile"].as_str().unwrap()).unwrap()["stmt"]);
            // the header's `ctx` word itself (word 5, bytes 160..192), not any word that happens to equal it (P2-9, A-4)
            assert_eq!(
                stmt.get(160..192),
                Some(&ctx[..]),
                "{} {name}: the statement's ctx word",
                tk["variant"]
            );
            *seen.entry(name).or_insert(0) += 1;
        }
    }
    // every `ctx` struct; `n2560-kmax16384`'s script has no hidden withdraw, `n2304-kmax4096`'s alone pays with the tax
    let set = pqz_ffi::stmt::SET;
    let (hidden, tax) = (set != "n2560-kmax16384", set == "n2304-kmax4096");
    let want = 6 + usize::from(hidden) + usize::from(tax);
    assert_eq!(seen.len(), want, "{seen:?}");
}

/// `ctx = hashStruct` of every row of `typed.json`.
#[test]
fn ctx_rows() {
    let Some(t) = rows("typed.json") else { return };
    let mut seen = std::collections::BTreeSet::new();
    for r in list(&t, "ctx") {
        let name = ctx_struct(r["relation"].as_str().unwrap());
        assert_eq!(name, r["struct"]);
        let td = built(name, [0x11; 20], 1, [7; 32], &r["value"]);
        assert_eq!(td.struct_hash().unwrap(), arr(&r["ctx"]), "{name}");
        seen.insert(name);
        // one field left out is refused, never signed as its zero
        let mut short = r["value"].clone();
        short.as_object_mut().unwrap().remove("validUntilBlock");
        assert_eq!(
            pqz_pool_typed_data(name, &[0x11; 20], 1, &[7; 32], &short).err(),
            Some(Error::Argument),
            "{name}: a field missing"
        );
        // and a token or a chain word that is not the domain's
        for (contract, uid) in [([0x12; 20], [7; 32]), ([0x11; 20], [8; 32])] {
            assert_eq!(
                pqz_pool_typed_data(name, &contract, 1, &uid, &r["value"]).err(),
                Some(Error::Argument),
                "{name}: another domain"
            );
        }
    }
    assert_eq!(seen.len(), 8, "{seen:?}");
}

/// Every signed digest of `typed.json`; then `typed-signer.json`, every value of each row recomputed: its domain and named
/// fields, `hashStruct`, the digest, and what a signer of each form signs; the structs, forms and kinds pinned.
#[test]
fn signed_digest_rows() {
    let Some(t) = rows("typed.json") else { return };
    for r in list(&t, "signed") {
        let d = &r["domain"];
        let td = built(
            r["struct"].as_str().unwrap(),
            arr(&d["contract"]),
            num(&d["chainId"]),
            arr(&d["chainUid"]),
            &r["value"],
        );
        assert_eq!(td.digest().unwrap(), arr(&r["digest"]), "{}", r["struct"]);
    }
    let s = rows("typed-signer.json").unwrap();
    let names: Vec<&Value> = list(&s, "poolSigned")
        .iter()
        .map(|r| &r["struct"])
        .collect();
    assert_eq!(
        names,
        [
            "PqzPoolPublicDeposit",
            "PqzPoolRagequitAuth",
            "PqzPoolAspRoot"
        ]
    );
    for r in list(&s, "poolSigned") {
        let name = r["struct"].as_str().unwrap();
        let d = &r["domain"];
        let td = built(
            name,
            arr(&d["contract"]),
            1,
            arr(&d["chainUid"]),
            &r["value"],
        );
        // the chain word may be a 256-bit id: set in the typed data itself
        let mut v = td.to_value();
        v["domain"]["chainId"] = d["chainId"].clone();
        let td = TypedData::from_json(v.to_string().as_bytes()).unwrap();
        assert_eq!(td.struct_hash().unwrap(), arr(&r["hashStruct"]), "{name}");
        let digest = td.digest().unwrap();
        assert_eq!(digest, arr(&r["digest"]), "{name}");
        assert_eq!(r["purpose"], "scaas.ua.purpose.pqz-pool.v1");
        assert_eq!(pool_tag(), arr(&r["purposeTag"]));
        let signs = list(r, "signs");
        let forms: Vec<_> = signs
            .iter()
            .map(|x| (&x["form"], num(&x["kind"])))
            .collect();
        let ua = &json!("uaMessage");
        assert_eq!(forms, [(ua, 0x0131), (ua, 0x0120)], "{name}");
        for x in signs {
            let m = ua_message(num(&x["kind"]) as u16, &pool_tag(), &digest);
            assert_eq!(m.unwrap(), arr(&x["message"]), "{name}");
        }
    }
}

/// `auth.json`: the ragequit authorization's digest, its `proofHash` from the stored proof, in the domain of the
/// statement's own chain word (a 256-bit id, so set in the typed data itself).
#[test]
fn ragequit_auth_row() {
    let Some(a) = rows("auth.json") else { return };
    let r = &a["signed"][0];
    let proof = rows("proofs/RAGEQUIT-PUB-A0C0L0U0-mds.bin.json").unwrap();
    let hash = keccak256(&bytes(&proof["proof"]));
    assert_eq!(hash, arr(&r["value"]["proofHash"]));
    let m = json!({"op": r["value"]["op"], "proofHash": hx(&hash)});
    let td = built("PqzPoolRagequitAuth", [0x11; 20], 1, [7; 32], &m);
    let mut v = td.to_value();
    v["domain"]["chainId"] = r["domain"]["chainId"].clone();
    let td = TypedData::from_json(v.to_string().as_bytes()).unwrap();
    assert_eq!(td.digest().unwrap(), arr(&r["digest"]));
}

// ------------------------------------------------------------------ the checked calls

const CHAIN: u64 = 22779;
fn domain() -> PqzPoolDomain {
    PqzPoolDomain {
        contract: [0x11; 20],
        chain_id: CHAIN,
        chain_uid: [7; 32],
    }
}
fn words(e: &[u64; 8]) -> Value {
    let half = |w: &[u64]| hx(&w.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>());
    json!({"w0": half(&e[..4]), "w1": half(&e[4..])})
}
const PROOF: &[u8] = b"a ragequit proof's bytes";
/// A ragequit's named fields by `ua`: its value public (payout 1), or a hidden credit (payout 2).
fn ragequit(ua: [u8; 32], credit: bool) -> Value {
    json!({"chainUid": hx(&[7; 32]), "token": hx(&[0x11; 20]), "depositor": hx(&ua), "depositNo": 17,
        "leafIndex": 3, "nullifier": words(&[1; 8]), "payout": if credit { 2 } else { 1 },
        "amount": if credit { "0" } else { "1000000" }, "keyVersion": if credit { 4 } else { 0 },
        "salt": hx(&[0x5e; 16]), "openingsHash": hx(&[u8::from(credit); 32]), "validUntilBlock": 900})
}
fn ragequit_shown(ua: [u8; 32], payout: PqzPoolRagequitPayout) -> Expect {
    Expect::PqzPoolRagequit {
        token: [0x11; 20],
        chain_id: CHAIN,
        chain_uid: [7; 32],
        depositor: ua,
        deposit_no: 17,
        payout,
        valid_until_block: 900,
    }
}
const PUBLIC: PqzPoolRagequitPayout = PqzPoolRagequitPayout::Public { value: 1_000_000 };
const CREDIT: PqzPoolRagequitPayout = PqzPoolRagequitPayout::Credit { key_version: 4 };
fn asp_root() -> Value {
    json!({"chainUid": hx(&[7; 32]), "token": hx(&[0x11; 20]), "root": words(&[9; 8]), "batch": 1,
        "nonce": "11", "validUntilBlock": 900})
}
fn asp_shown() -> Expect {
    Expect::PqzPoolAspRoot {
        token: [0x11; 20],
        chain_id: CHAIN,
        chain_uid: [7; 32],
        root: [9; 8],
        batch: "1".into(),
        nonce: "11".into(),
        valid_until_block: 900,
    }
}
/// `$e` with each named field changed alone, beside its name.
macro_rules! each_changed {
    ($e:expr, $v:path, $($f:ident = $x:expr),+ $(,)?) => {
        vec![$({
            let mut e = $e.clone();
            match &mut e {
                $v { $f, .. } => {
                    let to = $x;
                    assert!(*$f != to, stringify!($f));
                    *$f = to;
                }
                _ => unreachable!(),
            }
            (stringify!($f), e)
        }),+]
    };
}
/// The digest a `UASig` of an `mldsa65` key is over, under `purpose`.
fn over(k: &UaKey, s: &PqzPoolSignature, purpose: &[u8; 32], digest: &[u8; 32]) -> bool {
    let PqzPoolSignature::Ua(s) = s else {
        panic!("a single key's UASig")
    };
    assert!(s.members.is_empty());
    let m = ua_message(0x0131, purpose, digest).unwrap();
    scaas_ua::verify::verify(0x0131, &k.key_data(), &m, &s.signature, false, false)
}
fn auth_digest(op: &Value, proof: &[u8]) -> [u8; 32] {
    let m = json!({"op": op, "proofHash": hx(&keccak256(proof))});
    built("PqzPoolRagequitAuth", [0x11; 20], CHAIN, [7; 32], &m)
        .digest()
        .unwrap()
}

#[test]
fn sign_ragequit_as_confirmed() {
    let w = wallet();
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    for (credit, payout) in [(false, PUBLIC), (true, CREDIT)] {
        let op = ragequit(ua_of(&k), credit);
        let shown = ragequit_shown(ua_of(&k), payout);
        let s = sign_ragequit(&domain(), &op, PROOF, &shown, &PqzPoolSigner::Ua(&k)).unwrap();
        assert!(over(&k, &s, &pool_tag(), &auth_digest(&op, PROOF)));
    }
}

/// PQP-0114's ragequit row, each term changed alone: `PolicyRefused`, nothing signed.
#[test]
fn sign_ragequit_refused_on_changed_term() {
    let w = wallet();
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    let ua = ua_of(&k);
    let c = Counted::new(&k);
    let by = PqzPoolSigner::Ua(&c);
    for (credit, right, others) in [
        (
            false,
            PUBLIC,
            [
                PqzPoolRagequitPayout::Public { value: 999_999 },
                PqzPoolRagequitPayout::Credit { key_version: 0 },
            ],
        ),
        (
            true,
            CREDIT,
            [
                PqzPoolRagequitPayout::Credit { key_version: 5 },
                PqzPoolRagequitPayout::Public { value: 0 },
            ],
        ),
    ] {
        let op = ragequit(ua, credit);
        let shown = ragequit_shown(ua, right);
        let mut wrong = each_changed!(
            shown,
            Expect::PqzPoolRagequit,
            token = [0x12; 20],
            chain_id = 1,
            chain_uid = [8; 32],
            depositor = [1; 32],
            deposit_no = 18,
            valid_until_block = 901,
        );
        wrong.extend(others.map(|p| ("payout", ragequit_shown(ua, p))));
        wrong.push(("another struct's terms", asp_shown()));
        for (term, e) in &wrong {
            let r = sign_ragequit(&domain(), &op, PROOF, e, &by);
            assert_eq!(r.err(), Some(Error::PolicyRefused), "{credit}: {term}");
        }
        assert_eq!(c.count(), 0, "nothing signed");
        // review MB-3: a credit whose struct carries an amount, which the token refuses (`PoolPayoutKind`)
        if credit {
            let mut op = op.clone();
            op["amount"] = "5".into();
            let r = sign_ragequit(&domain(), &op, PROOF, &shown, &by);
            assert_eq!(r.err(), Some(Error::PolicyRefused), "a credit of amount 5");
            assert_eq!(c.count(), 0, "a credit of amount 5: nothing signed");
        }
        // another UA's deposit is not this signer's to leave with
        let theirs = ragequit([1; 32], credit);
        let e = ragequit_shown([1; 32], right);
        assert_eq!(
            sign_ragequit(&domain(), &theirs, PROOF, &e, &by).err(),
            Some(Error::Argument)
        );
        assert_eq!(c.count(), 0, "nothing signed");
    }
}

/// Payout 1 of 0 (shown and struct alike) is one the token refuses (`PoolPayoutKind`, PQP-0030 "payout 1: `amount > 0`"):
/// `Argument`, nothing signed; 1 is signed (Codex part A B-4).
#[test]
fn sign_ragequit_public_zero_refused() {
    let w = wallet();
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    let ua = ua_of(&k);
    let c = Counted::new(&k);
    let by = PqzPoolSigner::Ua(&c);
    for value in [0u64, 1] {
        let mut op = ragequit(ua, false);
        op["amount"] = json!(value.to_string());
        let shown = ragequit_shown(ua, PqzPoolRagequitPayout::Public { value });
        let r = sign_ragequit(&domain(), &op, PROOF, &shown, &by);
        if value == 0 {
            assert_eq!(
                (r.err(), c.count()),
                (Some(Error::Argument), 0),
                "0: refused, nothing signed"
            );
        } else {
            assert!(r.is_ok() && c.count() == 1, "1: signed");
        }
    }
}

/// No proof, no signature; the hash signed is the proof's own, never one a caller gives.
#[test]
fn ragequit_auth_needs_the_proof() {
    let w = wallet();
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    let c = Counted::new(&k);
    let by = PqzPoolSigner::Ua(&c);
    let op = ragequit(ua_of(&k), false);
    let shown = ragequit_shown(ua_of(&k), PUBLIC);
    assert_eq!(
        sign_ragequit(&domain(), &op, &[], &shown, &by).err(),
        Some(Error::Argument)
    );
    let mut with_hash = op.clone();
    with_hash["proofHash"] = hx(&keccak256(PROOF)).into();
    assert_eq!(
        sign_ragequit(&domain(), &with_hash, PROOF, &shown, &by).err(),
        Some(Error::Argument)
    );
    assert_eq!(c.count(), 0, "nothing signed");
    let mut other = PROOF.to_vec();
    other[0] ^= 1;
    let s = sign_ragequit(&domain(), &op, &other, &shown, &by).unwrap();
    assert!(over(&k, &s, &pool_tag(), &auth_digest(&op, &other)));
    assert!(
        !over(&k, &s, &pool_tag(), &auth_digest(&op, PROOF)),
        "one byte of the proof changed: another proofHash"
    );
}

#[test]
fn sign_asp_root_as_confirmed() {
    let w = wallet();
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    let s = sign_asp_root(&domain(), &asp_root(), &asp_shown(), &PqzPoolSigner::Ua(&k)).unwrap();
    let td = built("PqzPoolAspRoot", [0x11; 20], CHAIN, [7; 32], &asp_root());
    assert!(over(&k, &s, &pool_tag(), &td.digest().unwrap()));
}

/// A signer is caller code: the ragequit's and the ASP root's calls hold no lease of any store (they take no handle), so one
/// that locks its own wallet once it signed is answered (P1-01). A `lock()` that finds a lease fails here (feature `vectors`)
/// instead of waiting for its own thread.
#[test]
fn a_signer_that_locks_its_wallet_signs_ragequit_and_asp_root() {
    struct Locking(Wallet, UaKey, KeyRef);
    impl Signer for Locking {
        fn wallet_store(&self) -> Option<scaas_ua::wallet::StoreId> {
            None
        }
        fn key_ref(&self) -> KeyRef {
            self.2.clone()
        }
        fn sign_request(&self, r: &SignRequest) -> scaas_ua::wallet::Result<Vec<u8>> {
            let s = self.1.sign_request(r);
            self.0.lock();
            s
        }
    }
    for asp in [false, true] {
        let w = wallet();
        let k = w.ua_key(0x0131, 0, 0).unwrap();
        let (ua, id) = (ua_of(&k), k.key_ref());
        let c = Locking(w, k, id);
        let by = PqzPoolSigner::Ua(&c);
        #[cfg(feature = "vectors")]
        scaas_ua::wallet::vectors_before_lock_waits(|| panic!("the signer's lock() was waited on"));
        let r = if asp {
            sign_asp_root(&domain(), &asp_root(), &asp_shown(), &by)
        } else {
            let shown = ragequit_shown(ua, PUBLIC);
            sign_ragequit(&domain(), &ragequit(ua, false), PROOF, &shown, &by)
        };
        assert_eq!(r.map(drop), Ok(()), "asp: {asp}");
    }
}

/// PQP-0114's ASP root row, each term changed alone.
#[test]
fn sign_asp_root_refused_on_changed_term() {
    let w = wallet();
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    let c = Counted::new(&k);
    let mut wrong = each_changed!(
        asp_shown(),
        Expect::PqzPoolAspRoot,
        token = [0x12; 20],
        chain_id = 1,
        chain_uid = [8; 32],
        root = [9, 9, 9, 9, 9, 9, 9, 8],
        batch = "0".to_string(),
        nonce = "12".to_string(),
        valid_until_block = 901,
    );
    wrong.push(("another struct's terms", ragequit_shown(ua_of(&k), PUBLIC)));
    for (term, e) in &wrong {
        let r = sign_asp_root(&domain(), &asp_root(), e, &PqzPoolSigner::Ua(&c));
        assert_eq!(r.err(), Some(Error::PolicyRefused), "{term}");
    }
    assert_eq!(c.count(), 0, "nothing signed");
}

/// The payload is signed under the pool's purpose and no other.
#[test]
fn purpose_is_pqz_pool() {
    let w = wallet();
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    assert_eq!(scaas_ua::pqz_pool_purpose_tag(), pool_tag());
    assert_eq!(
        scaas_ua::pqz_verify_request_purpose_tag(),
        verify_request_tag()
    );
    let by = PqzPoolSigner::Ua(&k);
    let s = sign_asp_root(&domain(), &asp_root(), &asp_shown(), &by).unwrap();
    let td = built("PqzPoolAspRoot", [0x11; 20], CHAIN, [7; 32], &asp_root());
    let d = td.digest().unwrap();
    assert!(over(&k, &s, &pool_tag(), &d), "under PURPOSE_PQZ_POOL");
    for p in [metatx(), verify_request_tag()] {
        assert!(!over(&k, &s, &p, &d), "under no other purpose");
    }
    for name in [
        "PqzPoolPublicDeposit",
        "PqzPoolRagequitAuth",
        "PqzPoolAspRoot",
    ] {
        let Some(t) = rows("typed.json") else { return };
        let auth = rows("auth.json").unwrap();
        let r = list(&t, "signed")
            .iter()
            .chain(list(&auth, "signed"))
            .find(|r| r["struct"] == name)
            .unwrap();
        let td = built(name, [0x11; 20], 1, [7; 32], &r["value"]);
        assert_eq!(scaas_ua::wallet::scaas_purpose(&td).unwrap(), pool_tag());
    }
}

/// CTR-PQZ-0012: a kind that holds no PQZ key signs no pool struct, nor a member of an `msig` that is not PQ-eligible as it
/// stands now, whatever its first structure was.
#[test]
fn non_holder_kind_refused() {
    let w = wallet();
    let pq = w.ua_key(0x0131, 0, 0).unwrap();
    let ec = w.ua_key(0x0108, 0, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let try_by = |by: &PqzPoolSigner, ua: [u8; 32]| {
        let r = sign_ragequit(
            &domain(),
            &ragequit(ua, false),
            PROOF,
            &ragequit_shown(ua, PUBLIC),
            by,
        );
        let a = sign_asp_root(&domain(), &asp_root(), &asp_shown(), by);
        assert_eq!(r.as_ref().err(), a.as_ref().err());
        r
    };
    let holder = |k: u16| Some(Error::Ua(UAError::PqzHolder(k)));
    let c = Counted::new(&ec);
    assert_eq!(
        try_by(&PqzPoolSigner::Ua(&c), ua_of(&ec)).err(),
        holder(0x0108)
    );
    assert_eq!(c.count(), 0, "secp256k1: nothing signed");
    let c = Counted::new(&nat);
    assert_eq!(
        try_by(&PqzPoolSigner::Ua(&c), native_id(&nat)).err(),
        Some(Error::Argument)
    );
    assert_eq!(c.count(), 0, "native: nothing signed");

    // an msig of a PQ member (weight 2) and a secp256k1 one (weight 1): PQ-eligible at threshold 2, not at 1
    let of = |t: u16| msig_of(t, &[(0x0131, ua_of(&pq), 2), (0x0108, ua_of(&ec), 1)]);
    let (good, bad) = (of(2), of(1));
    let c = Counted::new(&pq);
    let all = [0xff; 32];
    let only_pq_of = |kd: &[u8]| {
        let mut en = [0u8; 32];
        en[31] = 1 << index_of(kd, &ua_of(&pq));
        en
    };
    let only_pq = only_pq_of(&bad);
    let nested = msig_of(1, &[(0x0131, ua_of(&pq), 1), (0x0120, [0xee; 32], 1)]);
    type Now = Option<(Vec<u8>, [u8; 32], u64)>;
    let refused = holder(0x0120);
    for (what, first, now, want) in [
        ("eligible", &good, None as Now, None),
        ("not eligible", &bad, None, refused),
        (
            "eligible once, not now",
            &good,
            Some((bad.clone(), all, 2)),
            refused,
        ),
        (
            "eligible now, not once",
            &bad,
            Some((good.clone(), all, 2)),
            None,
        ),
        (
            "an unsupplied msig slot disabled",
            &nested,
            Some((nested.clone(), only_pq_of(&nested), 2)),
            None,
        ),
        (
            "an unsupplied msig slot enabled",
            &nested,
            Some((nested.clone(), all, 2)),
            Some(Error::Ua(UAError::MemberUnknown)),
        ),
        (
            "its classical slot disabled",
            &bad,
            Some((bad.clone(), only_pq, 2)),
            None,
        ),
    ] {
        let ua = derive_ua(0x0120, first, false).unwrap();
        let at = |id: [u8; 32], _: Option<u64>| now.clone().filter(|_| id == ua);
        let slot = Slot::Member {
            index: index_of(first, &ua_of(&pq)),
            key: &c,
        };
        let by = |registry| PqzPoolSigner::Msig {
            first,
            current: &at,
            inner: &no_inner,
            slot: &slot,
            registry,
        };
        let before = c.count();
        let r = try_by(&by(None), ua);
        assert_eq!(r.as_ref().err(), want.as_ref(), "{what}");
        assert_eq!(
            c.count() - before,
            if want.is_none() { 2 } else { 0 },
            "{what}"
        );
        if let Ok(s) = r {
            let PqzPoolSignature::Member(m) = s else {
                panic!("a slot's MemberSig")
            };
            assert_eq!(m.index, index_of(first, &ua_of(&pq)), "{what}");
            // a registry of another chain word
            let reg = registry();
            let other = Domain {
                chain_uid: [8; 32],
                ..registry()
            };
            assert!(try_by(&by(Some(&reg)), ua).is_ok(), "{what}: control");
            let e = try_by(&by(Some(&other)), ua).err();
            assert_eq!(e, Some(Error::Argument), "{what}: another chain");
        }
    }
    // an `msig` member one level down counts by its own structure; one not given is unknown
    let inner = |t: u16| {
        let kd = of(t);
        (derive_ua(0x0120, &kd, false).unwrap(), kd)
    };
    for (t, updated, want) in [
        (2, None, None),
        (1, None, holder(0x0120)),
        (2, Some(of(1)), holder(0x0120)), // the member's structure as it stands now
    ] {
        let (id, kd) = inner(t);
        let outer = msig_of(1, &[(0x0131, ua_of(&pq), 1), (0x0120, id, 1)]);
        let ua = derive_ua(0x0120, &outer, false).unwrap();
        let slot = Slot::Member {
            index: index_of(&outer, &ua_of(&pq)),
            key: &c,
        };
        let at = |x: [u8; 32], _: Option<u64>| {
            let kd = updated.clone().filter(|_| x == id)?;
            Some((kd, all, 2))
        };
        let given = |x: [u8; 32]| (x == id).then(|| kd.clone());
        for (f, want) in [
            (&given as &dyn Fn([u8; 32]) -> Option<Vec<u8>>, want),
            (&no_inner, Some(Error::Ua(UAError::MemberUnknown))),
        ] {
            let by = PqzPoolSigner::Msig {
                first: &outer,
                current: &at,
                inner: f,
                slot: &slot,
                registry: None,
            };
            assert_eq!(try_by(&by, ua).err(), want, "inner threshold {t}");
        }
    }
}

/// `POOL_SINK` (PQP-0005), by its preimage.
fn sink() -> [u8; 32] {
    keccak256(b"scaas.pqz.pool.sink.v1")
}
/// `typed_ops.json`'s op `name` in its domain `dk`, `message` its fields, beside the check that signs an ordinary one.
fn op(name: &str, dk: &str, message: &Value) -> (TypedData, Expect) {
    let ops = load("typed/typed_ops.json");
    let d = &ops["ops"][name]["domains"][dk]["domain"];
    let (contract, uid) = (arr(&d["verifyingContract"]), arr(&d["salt"]));
    let chain_id = num(&d["chainId"]);
    let td = scaas_typed_data(name, d["name"].as_str(), &contract, chain_id, &uid, message);
    let ex = Expect::Op {
        op: name.into(),
        contract,
        chain_id,
        chain_uid: uid,
        message: message.clone(),
        max_fee: "1000000000000000000000".into(),
        fee_recipient: None,
        relayer: None,
        now: 1,
        max_window: u64::MAX / 2,
    };
    (td.unwrap(), ex)
}
fn op_message(name: &str) -> Value {
    load("typed/typed_ops.json")["ops"][name]["message"].clone()
}
/// What each generic route answers for `td` under `ex`, and how often its key signed: `sign_scaas` by a UA key,
/// `sign_scaas` and `sign_typed_by` by a native key, `sign_scaas_bls_multi` by a group's member.
fn generic_routes(td: &TypedData, ex: &Expect) -> [(&'static str, Option<Error>, u32); 4] {
    let w = wallet();
    let ua = w.ua_key(0x0131, 0, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let bls = [0, 1].map(|a| w.ua_key(0x0121, a, 0).unwrap());
    let pk = |i: usize| -> [u8; 256] { bls[i].key_data().try_into().unwrap() };
    let (d, _) = scaas_ua::bls_multi::build_key_data_unweighted(&[pk(0), pk(1)], 2).unwrap();
    let (c0, c1, c2, c3) = (
        Counted::new(&ua),
        Counted::new(&nat),
        Counted::new(&nat),
        Counted::new(&bls[0]),
    );
    let e = [
        sign_scaas(&c0, td, ex.clone()).err(),
        sign_scaas(&c1, td, ex.clone()).err(),
        sign_typed_by(&c2, td, ex.clone()).err(),
        sign_scaas_bls_multi(&c3, &d, td, ex.clone()).err(),
    ];
    [
        ("sign_scaas, UA key", e[0], c0.count()),
        ("sign_scaas, native key", e[1], c1.count()),
        ("sign_typed_by", e[2], c2.count()),
        ("sign_scaas_bls_multi", e[3], c3.count()),
    ]
}
fn all_refuse(what: &str, td: &TypedData, ex: &Expect) {
    for (route, e, n) in generic_routes(td, ex) {
        assert_eq!(e, Some(Error::Argument), "{route}: {what}");
        assert_eq!(n, 0, "{route}: {what}: nothing signed");
    }
}
fn all_sign(what: &str, td: &TypedData, ex: &Expect) {
    for (route, e, n) in generic_routes(td, ex) {
        assert_eq!((e, n), (None, 1), "{route}: {what}: control");
    }
}

/// Class (a): the generic routes, handed a pool struct or custody record, refuse it for a UA key, a native key and a
/// `bls12381-multi` member. The two signed structs and the ops come with the very check that approves them, so without the
/// refusal the route signs (or, a UA key under the pool's purpose, fails later by another code). No check approves the
/// others (a custody record, `PqzVerifyRequest`, a public deposit whose payee this file does not know): `Argument` there
/// tells the refusal from the check's own `PolicyRefused`.
#[test]
fn generic_routes_refuse_the_pool_structs() {
    let ua = ua_of(&wallet().ua_key(0x0131, 0, 0).unwrap());
    let auth = json!({"op": ragequit(ua, false), "proofHash": hx(&keccak256(PROOF))});
    let m = op_message("UACancelNonce");
    let (td, ex) = op("UACancelNonce", "pqz", &m);
    all_sign("UACancelNonce", &td, &ex);
    for (name, dk) in [
        ("UAPqzPoolExclude", "gov_router"),
        ("UAZetherPoolExclude", "gov_router"),
        ("UAPqzPoolDepositHidden", "pqz"),
    ] {
        let mut m = op_message(name);
        if name == "UAPqzPoolDepositHidden" {
            // refused by its type too, not only for the sink it names
            m["args"]["toUA"] = hx(&[0x22; 32]).into();
        }
        let (td, ex) = op(name, dk, &m);
        all_refuse(name, &td, &ex);
    }
    let own = |name: &str, m: &Value| built(name, [0x11; 20], CHAIN, [7; 32], m);
    all_refuse(
        "PqzPoolRagequitAuth",
        &own("PqzPoolRagequitAuth", &auth),
        &ragequit_shown(ua, PUBLIC),
    );
    all_refuse(
        "PqzPoolAspRoot",
        &own("PqzPoolAspRoot", &asp_root()),
        &asp_shown(),
    );
    let mut unapproved = custody_records(ua, ua);
    unapproved.push((
        "PqzVerifyRequest",
        portable(
            "PqzVerifyRequest",
            &[("x", "bytes32")],
            json!({"x": hx(&[1; 32])}),
        ),
    ));
    if let Some(t) = rows("typed.json") {
        let r = list(&t, "signed").iter();
        let r = r.clone().find(|r| r["struct"] == "PqzPoolPublicDeposit");
        let v = &r.unwrap()["value"];
        let td = built("PqzPoolPublicDeposit", [0x11; 20], 1, [7; 32], v);
        unapproved.push(("PqzPoolPublicDeposit", td));
    }
    for (what, td) in &unapproved {
        all_refuse(what, td, &asp_shown());
    }
}

/// The struct of the taxed payout (op 17) is a statement word and signed by nobody: every generic route refuses it, as each row
/// of `typed.json` gives it.
#[test]
fn pool_tax_no_generic_signing() {
    let Some(t) = rows("typed.json") else { return };
    let mut n = 0;
    for r in list(&t, "ctx") {
        if r["struct"] == "PqzPoolPayWithTax" {
            let td = built("PqzPoolPayWithTax", [0x11; 20], CHAIN, [7; 32], &r["value"]);
            all_refuse("PqzPoolPayWithTax", &td, &asp_shown());
            n += 1;
        }
    }
    assert!(n > 0);
}

/// Every place of a PQZ struct the token refuses `POOL_SINK` in (`PoolSinkReserved`), or takes it in step 1 alone.
const SINK_PLACES: &[(&str, &str)] = &[
    ("PqzAuth", "/to"),
    ("PqzAuth", "/beneficiary"),
    ("PqzAuth", "/recipient"),
    ("UAPqzTransferSingle", "/args/toUA"),
    ("UAPqzTransferSingle", "/args/beneficiaryUA"),
    ("UAPqzTransferSingleCompact", "/args/toUA"),
    ("UAPqzTransferSingleCompact", "/args/beneficiaryUA"),
    ("UAPqzTransfer", "/args/legs/0/ua"),
    ("UAPqzTransfer", "/args/beneficiaryUA"),
    ("UAPqzTransferCompact", "/args/legs/0/ua"),
    ("UAPqzTransferCompact", "/args/beneficiaryUA"),
    ("UAPqzUnshield", "/recipient"),
    ("UAPqzUnshield", "/args/beneficiaryUA"),
    ("UAPqzUnshieldUnwrap", "/unwrap/recipient"),
    ("UAPqzUnshieldUnwrap", "/args/beneficiaryUA"),
    ("UAShield", "/toUA"),
    ("WrapShield", "/toUA"),
];

/// Review I-1: a hidden deposit's step 1 is a `PqzAuth` to `POOL_SINK`, signed by its own checked call alone (Task 13). Each
/// struct that names the sink is refused by the typed value, however its hex is spelled, under the check that signs the
/// ordinary one (the control).
#[test]
fn generic_routes_refuse_the_pool_sink() {
    let hex_digits = hex::encode(sink());
    for (name, place) in SINK_PLACES {
        let mut m = op_message(name);
        if m.get("mode").is_some() {
            // no relayer named and no fee: only the place under test differs
            (m["mode"], m["fee"]) = ("0".into(), "0".into());
            for k in ["relayer", "feeRecipient"] {
                m[k] = hx(&[0; 20]).into();
            }
        }
        let (td, ex) = op(name, "pqz", &m);
        all_sign(&format!("{name}, an ordinary {place}"), &td, &ex);
        for spelled in [
            format!("0x{hex_digits}"),
            format!("0x{}", hex_digits.to_uppercase()),
            hex_digits.clone(),
        ] {
            *m.pointer_mut(place).unwrap() = spelled.clone().into();
            let (td, ex) = op(name, "pqz", &m);
            // the builder's value is canonical: the spelling put back in the value handed to the route
            let mut v = td.to_value();
            *v["message"].pointer_mut(place).unwrap() = spelled.clone().into();
            let td = TypedData::from_json(v.to_string().as_bytes()).unwrap();
            all_refuse(&format!("{name}{place} = {spelled}"), &td, &ex);
        }
    }
}

/// The same question of the routes handed a record: a pool struct or a struct naming the sink, handed beside its digest
/// to an `msig` route under the purpose it is checked by, is refused; an ordinary `PqzAuth` signs.
#[test]
fn record_routes_refuse_the_pool_sink() {
    let w = wallet();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let b = w.ua_key(0x0108, 1, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let kd = structure(&nat, &a, &b, true);
    let c = Counted::new(&nat);
    let slot = Slot::Member {
        index: index_of(&kd, &native_id(&nat)),
        key: &c,
    };
    let slots = std::slice::from_ref(&slot);
    let (reg, p) = (registry(), purpose_tag("zether-auth").unwrap());
    let at = |_: [u8; 32], _: Option<u64>| None;
    let both = |td: &TypedData| {
        let d = td.digest().unwrap();
        let r = Some(td);
        [
            msig_sig_current(&kd, &at, &no_inner, &p, &d, Some(&reg), r, slots).err(),
            msig_slot_sig_current(&kd, &at, &no_inner, &p, &d, Some(&reg), r, &slot).err(),
        ]
    };
    let mut m = op_message("PqzAuth");
    assert_eq!(both(&op("PqzAuth", "pqz", &m).0), [None; 2], "control");
    let n = c.count();
    m["to"] = hx(&sink()).into();
    let refused = [Some(Error::Argument); 2];
    let td = op("PqzAuth", "pqz", &m).0;
    assert_eq!(both(&td), refused, "PqzAuth to the sink");
    let td = built("PqzPoolAspRoot", [0x11; 20], CHAIN, [7; 32], &asp_root());
    assert_eq!(both(&td), refused, "PqzPoolAspRoot");
    assert_eq!(c.count(), n, "nothing signed");
}

/// The public deposit's checked call; its genuine precommitment is computed here from the handle's own `ρ`, read under
/// feature `vectors` alone.
#[cfg(feature = "vectors")]
mod deposit {
    use super::*;
    use pqz_ffi::pool::hash::{tcompress, PoolMatrix};
    use scaas_ua::facade::pqz_pool::{
        Line, Out, PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolSpend, PqzPoolToken,
    };
    use scaas_ua::wallet::PqzPoolPayee;

    const SALT: [u8; 16] = [0x5e; 16];

    fn token(set: PoolSet) -> PqzPoolToken {
        PqzPoolToken {
            chain_uid: [7; 32],
            token: [0x11; 20],
            set,
            matrix: PoolMatrix::Mds,
            pool_psid: pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
        }
    }
    fn request() -> PqzPoolRequest {
        let f = rows("requests.json").unwrap();
        let r = &list(&f, "requests")[0];
        assert_eq!(r["name"], "genuine/note-only");
        PqzPoolRequest::read(&r["fields"], PqzPoolRequestOrigin::OffChain).unwrap()
    }
    fn payee() -> PqzPoolPayee {
        let f = rows("requests.json").unwrap();
        let r = &list(&f, "requests")[0];
        let a: Vec<u64> = list(r, "aK").iter().map(num).collect();
        PqzPoolPayee {
            recipient: arr(&r["fields"]["recipient"]),
            kem_version: num(&r["kemVersion"]),
            kem_pk_hash: arr(&r["fields"]["kemPkHash"]),
            k: num(&r["k"]) as u32,
            a_k: a.try_into().unwrap(),
        }
    }
    /// `C_7(a, ρ)` of `h`'s seed for `owner`, under `derive.json`'s `π` of the token.
    fn precommitment(h: &PqzPoolSpend, set: PoolSet, owner: &[u64; 8]) -> [u64; 8] {
        let line = Line::Rho {
            chain_uid: [7; 32],
            token: [0x11; 20],
            salt: SALT,
        };
        let Out::W(rho) = h.vectors_derive(set, &line).unwrap() else {
            panic!("an element")
        };
        let d = rows("derive.json").unwrap();
        let pi = list(&d, "pi")
            .iter()
            .find(|r| r["chainUid"] == hx(&[7; 32]) && r["token"] == hx(&[0x11; 20]))
            .unwrap();
        let pi: Vec<u64> = list(pi, "pi").iter().map(num).collect();
        let mut p = [0; 8];
        tcompress(
            set,
            PoolMatrix::Mds,
            7,
            &pi.try_into().unwrap(),
            owner,
            &rho,
            &mut p,
        )
        .unwrap();
        p
    }
    /// The delivery of a deposit for another owner (PQP-0081's lengths), or a self-deposit's empty one.
    fn delivery(payee: bool) -> Value {
        let b = |n: usize| hx(&vec![0x5d; if payee { n } else { 0 }]);
        json!({"kemScheme": u8::from(payee), "kemCt": b(1600), "sealedNote": b(133), "creatorMemo": b(81)})
    }
    fn fields(ua: [u8; 32], payee: bool, passed: u8, pre: &[u64; 8]) -> Value {
        json!({"chainUid": hx(&[7; 32]), "token": hx(&[0x11; 20]), "depositor": hx(&ua),
            "denomination": 1_000_000, "passed": passed, "precommitment": words(pre), "salt": hx(&SALT),
            "delivery": delivery(payee),
            "batch": 2, "nonce": "9", "validUntilBlock": 900})
    }
    fn shown(ua: [u8; 32], creator: bool, payee: Option<PqzPoolPayee>) -> Expect {
        Expect::PqzPoolPublicDeposit {
            token: [0x11; 20],
            chain_id: CHAIN,
            chain_uid: [7; 32],
            depositor: ua,
            denomination: 1_000_000,
            creator,
            payee,
            batch: "2".into(),
            nonce: "9".into(),
            valid_until_block: 900,
        }
    }
    fn digest(f: &Value) -> [u8; 32] {
        built("PqzPoolPublicDeposit", [0x11; 20], CHAIN, [7; 32], f)
            .digest()
            .unwrap()
    }

    /// A self-deposit and a deposit for another owner under both ragequit modes; an `msig` building member's slot.
    #[test]
    fn sign_public_deposit_as_confirmed() {
        let Some(set) = PoolSet::from_name(pqz_ffi::stmt::SET) else {
            return;
        };
        let w = wallet();
        let k = w.ua_key(0x0131, 0, 0).unwrap();
        let ua = ua_of(&k);
        let h = w.pqz_pool_spend(ua).unwrap();
        let (t, req) = (token(set), request());
        let a0 = h.address(set, PoolMatrix::Mds, 0, 0).unwrap();
        for (creator, to, passed) in [
            (false, None, 0),
            (true, None, 0),
            (false, Some(payee()), 0),
            (true, Some(payee()), 1),
        ] {
            let owner = to.map_or(a0, |p| p.a_k);
            let f = fields(ua, to.is_some(), passed, &precommitment(&h, set, &owner));
            let r = to.is_some().then_some(&req);
            let e = shown(ua, creator, to);
            let by = PqzPoolSigner::Ua(&k);
            let s = h.vectors_sign_public_deposit(&t, &domain(), &f, r, &e, &by);
            assert!(
                over(&k, &s.unwrap(), &pool_tag(), &digest(&f)),
                "creator {creator}, payee {}",
                to.is_some()
            );
        }
        // an `msig` of one PQ member: its own `ua`'s handle, the member's slot
        let kd = msig_of(1, &[(0x0131, ua, 1)]);
        let mua = derive_ua(0x0120, &kd, false).unwrap();
        let h = w.pqz_pool_spend(mua).unwrap();
        let a0 = h.address(set, PoolMatrix::Mds, 0, 0).unwrap();
        let f = fields(mua, false, 0, &precommitment(&h, set, &a0));
        let slot = Slot::Member { index: 0, key: &k };
        let by = PqzPoolSigner::Msig {
            first: &kd,
            current: &|_, _| None,
            inner: &no_inner,
            slot: &slot,
            registry: None,
        };
        let e = shown(mua, false, None);
        let s = h.vectors_sign_public_deposit(&t, &domain(), &f, None, &e, &by);
        assert!(matches!(s, Ok(PqzPoolSignature::Member(m)) if m.index == 0));
    }

    fn bad_all(f: &Value, d: Value) -> Value {
        let mut f = f.clone();
        f["delivery"] = d;
        f
    }

    /// PQP-0114's public deposit row, each term changed alone, and a precommitment not this seed's for the owner shown.
    #[test]
    fn sign_public_deposit_refused_on_changed_term() {
        let Some(set) = PoolSet::from_name(pqz_ffi::stmt::SET) else {
            return;
        };
        let w = wallet();
        let k = w.ua_key(0x0131, 0, 0).unwrap();
        let ua = ua_of(&k);
        let h = w.pqz_pool_spend(ua).unwrap();
        let (t, req) = (token(set), request());
        let c = Counted::new(&k);
        let by = PqzPoolSigner::Ua(&c);
        let paid = precommitment(&h, set, &payee().a_k);
        let own = precommitment(&h, set, &h.address(set, PoolMatrix::Mds, 0, 0).unwrap());
        let f = fields(ua, true, 1, &paid);
        let ok = shown(ua, true, Some(payee()));
        let with = |g: &dyn Fn(&mut PqzPoolPayee)| {
            let mut p = payee();
            g(&mut p);
            Some(p)
        };
        let mut wrong = each_changed!(
            ok,
            Expect::PqzPoolPublicDeposit,
            token = [0x12; 20],
            chain_id = 1,
            chain_uid = [8; 32],
            depositor = [1; 32],
            denomination = 999_999,
            creator = false,
            payee = None,
            payee = with(&|p| p.recipient = [1; 32]),
            payee = with(&|p| p.kem_version += 1),
            payee = with(&|p| p.kem_pk_hash = [1; 32]),
            payee = with(&|p| p.k += 1),
            payee = with(&|p| p.a_k[7] ^= 1),
            batch = "1".to_string(),
            nonce = "10".to_string(),
            valid_until_block = 901,
        );
        wrong.push(("another struct's terms", asp_shown()));
        for (i, (term, e)) in wrong.iter().enumerate() {
            let r = h.vectors_sign_public_deposit(&t, &domain(), &f, Some(&req), e, &by);
            assert_eq!(r.err(), Some(Error::PolicyRefused), "{i}: {term}");
        }
        // the terms as shown, over a struct that pays someone else
        let refused = |what: &str, f: &Value, r: Option<&PqzPoolRequest>, e: &Expect, want| {
            let s = h.vectors_sign_public_deposit(&t, &domain(), f, r, e, &by);
            assert_eq!(s.err(), Some(want), "{what}");
        };
        let self_shown = shown(ua, true, None);
        refused(
            "the payee shown, the note this UA's",
            &fields(ua, true, 1, &own),
            Some(&req),
            &ok,
            Error::PolicyRefused,
        );
        refused(
            "self shown, the note the payee's",
            &fields(ua, false, 0, &paid),
            None,
            &self_shown,
            Error::PolicyRefused,
        );
        refused(
            "self shown, a request handed",
            &fields(ua, true, 0, &own),
            Some(&req),
            &self_shown,
            Error::PolicyRefused,
        );
        let mut salt = f.clone();
        salt["salt"] = hx(&[0x5f; 16]).into();
        refused("another salt", &salt, Some(&req), &ok, Error::PolicyRefused);
        // a delivery that cannot be one: for a payee PQP-0081's exact form, for self the empty one
        let bad = |f: &Value, field: &str, v: Value| {
            let mut f = f.clone();
            f["delivery"][field] = v;
            f
        };
        let mine = fields(ua, false, 0, &own);
        let mut forms = vec![
            ("a payee, none", bad_all(&f, delivery(false)), true),
            ("a payee, scheme 0", bad(&f, "kemScheme", 0.into()), true),
            ("a payee, scheme 2", bad(&f, "kemScheme", 2.into()), true),
            ("self, a record", bad_all(&mine, delivery(true)), false),
            ("self, scheme 1", bad(&mine, "kemScheme", 1.into()), false),
        ];
        for (field, n) in [("kemCt", 1600), ("sealedNote", 133), ("creatorMemo", 81)] {
            for n in [0, n - 1, n + 1] {
                let v = hx(&vec![0x5d; n]).into();
                forms.push((field, bad(&f, field, v), true));
            }
            forms.push((field, bad(&mine, field, "0x5d".into()), false));
        }
        for (what, f, to) in &forms {
            let (r, e) = if *to {
                (Some(&req), &ok)
            } else {
                (None, &self_shown)
            };
            refused(what, f, r, e, Error::Argument);
        }
        let r = h.vectors_sign_public_deposit(&t, &domain(), &mine, None, &self_shown, &by);
        assert!(r.is_ok(), "self, the empty delivery: control");
        assert_eq!(c.count(), 1);
        // another UA's struct; a token that is not the domain's; an instance that is not the token's
        refused(
            "another depositor",
            &fields([1; 32], true, 1, &paid),
            Some(&req),
            &shown([1; 32], true, Some(payee())),
            Error::Argument,
        );
        let mut other = domain();
        other.contract = [0x12; 20];
        let r = h.vectors_sign_public_deposit(&t, &other, &f, Some(&req), &ok, &by);
        assert_eq!(r.err(), Some(Error::Argument), "another domain");
        let mut p2 = t;
        p2.matrix = PoolMatrix::P2;
        let r = h.vectors_sign_public_deposit(&p2, &domain(), &f, Some(&req), &ok, &by);
        assert_eq!(r.err(), Some(Error::PqzSetMismatch), "another instance");
        // a key of another UA of the wallet
        let k2 = w.ua_key(0x0131, 1, 0).unwrap();
        let c2 = Counted::new(&k2);
        let by2 = PqzPoolSigner::Ua(&c2);
        let r = h.vectors_sign_public_deposit(&t, &domain(), &f, Some(&req), &ok, &by2);
        assert_eq!(r.err(), Some(Error::Argument), "another UA's key");
        assert_eq!((c.count(), c2.count()), (1, 0), "nothing more signed");
        // the control
        let r = h.vectors_sign_public_deposit(&t, &domain(), &f, Some(&req), &ok, &by);
        assert!(r.is_ok());
        // a locked wallet
        w.lock();
        let r = h.vectors_sign_public_deposit(&t, &domain(), &f, Some(&req), &ok, &by);
        assert_eq!(r.err(), Some(Error::KeyRevoked));
    }
}

// ------------------------------------------------------------------ the routes

/// Class (b): each route told a purpose, with a digest, refuses both pool tags by its own code (`UAPurposeUnknown`: neither
/// tag is in the list the generic check accepts) on a UA key, a native key (its registry `UAAuth`) and an `msig`, nothing
/// signed; the same route signs `metatx` over the same digest (the control). The checked pool call signs under the first
/// tag: [`purpose_is_pqz_pool`].
#[test]
fn pool_purposes_refused_on_digest_routes() {
    let w = wallet();
    let ua = w.ua_key(0x0108, 0, 0).unwrap();
    let pq = w.ua_key(0x0131, 0, 0).unwrap();
    let ua2 = w.ua_key(0x0108, 1, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let reg = registry();
    let digest = [0x5a; 32];
    let unknown = Some(Error::Ua(UAError::PurposeUnknown));
    let dom = json!({"generation": 1, "chainId": 22779, "registry": hx(&[0x11; 20]), "chainUid": hx(&[7; 32])});
    for (tag, purpose, refused) in [
        ("pqz-pool", pool_tag(), true),
        ("pqz-verify-request", verify_request_tag(), true),
        ("metatx", metatx(), false),
    ] {
        let expect = |route: &str, e: Option<Error>, signed: u32| {
            if refused {
                assert_eq!(e, unknown, "{tag}: {route}");
                assert_eq!(signed, 0, "{tag}: {route}: nothing signed");
            } else {
                assert_eq!(e, None, "{tag}: {route}: control");
            }
        };
        for (who, k) in [("secp256k1", &ua), ("mldsa65", &pq)] {
            #[cfg(feature = "vectors")]
            let before = scaas_ua::wallet::vectors_ua_signatures();
            let e = k.sign_ua(&purpose, &digest).err();
            #[cfg(feature = "vectors")]
            let signed = scaas_ua::wallet::vectors_ua_signatures() - before;
            #[cfg(not(feature = "vectors"))]
            let signed = 0;
            expect(&format!("sign_ua, {who}"), e, signed as u32);
        }
        for (who, key, domain) in [
            ("UA key", &ua as &dyn Signer, None),
            ("PQ key", &pq as &dyn Signer, None),
            ("native key", &nat as &dyn Signer, Some(&reg)),
        ] {
            let c = Counted::new(key);
            let e = ua_sig(&c, domain, &purpose, &digest).err();
            expect(&format!("ua_sig, {who}"), e, c.count());
        }
        for with_native in [true, false] {
            let kd = structure(&nat, &ua, &ua2, with_native);
            let id = if with_native {
                native_id(&nat)
            } else {
                ua_of(&ua)
            };
            let c = Counted::new(if with_native { &nat } else { &ua });
            let slot = Slot::Member {
                index: index_of(&kd, &id),
                key: &c,
            };
            let slots = std::slice::from_ref(&slot);
            let at = |_: [u8; 32], _: Option<u64>| None;
            let e = msig_sig(&kd, &no_inner, &purpose, &digest, Some(&reg), None, slots).err();
            expect(&format!("msig_sig, native {with_native}"), e, c.count());
            let e = msig_sig_current(
                &kd,
                &at,
                &no_inner,
                &purpose,
                &digest,
                Some(&reg),
                None,
                slots,
            )
            .err();
            expect(
                &format!("msig_sig_current, native {with_native}"),
                e,
                c.count(),
            );
            let e = msig_slot_sig_current(
                &kd,
                &at,
                &no_inner,
                &purpose,
                &digest,
                Some(&reg),
                None,
                &slot,
            )
            .err();
            expect(
                &format!("msig_slot_sig_current, native {with_native}"),
                e,
                c.count(),
            );
        }
        // the JSON request, a single key and an `msig`
        let kd = structure(&nat, &ua, &ua2, true);
        let single =
            json!({"purpose": hx(&purpose), "digest": hx(&digest), "domain": dom, "key": 0});
        let multi = json!({"purpose": hx(&purpose), "digest": hx(&digest), "domain": dom,
            "msig": {"keyData": hx(&kd), "slots": [{"index": index_of(&kd, &native_id(&nat)), "key": 1}]}});
        for (form, req) in [("single", single), ("msig", multi)] {
            let (cu, cn) = (Counted::new(&ua), Counted::new(&nat));
            let keys: [&dyn Signer; 2] = [&cu, &cn];
            let e = UaSigRequest::from_json(req.to_string().as_bytes())
                .unwrap()
                .sign(&keys)
                .err();
            expect(&format!("UaSigRequest {form}"), e, cu.count() + cn.count());
        }
        expect(
            "webauthn_challenge",
            webauthn_challenge(&purpose, &digest).err(),
            0,
        );
    }
    // the Zether UA's `uaSig` names its purpose: neither tag's name is one of its list
    #[cfg(feature = "zether")]
    {
        let zk = w.zether_key(60, 0, 7).unwrap();
        for (p, ok) in [
            ("pqz-pool", false),
            ("pqz-verify-request", false),
            ("metatx", true),
        ] {
            let mut req = json!({"curve": "bls12381", "purpose": p, "digest": hx(&digest)});
            assert_eq!(
                zk.call("uaSig", req.to_string().as_bytes()).is_ok(),
                ok,
                "facade uaSig {p}"
            );
            req["key"] = json!({"mnemonic": WORDS, "coin": 60, "account": 0});
            assert_eq!(
                zether_prover::api::call("uaSig", &req.to_string()).is_ok(),
                ok,
                "zether-prover uaSig {p}"
            );
        }
    }
}

const PORTABLE: &str = "SCaaS UA Portable";
/// A record in the registry's portable domain, from its named fields.
fn portable(primary: &str, fields: &[(&str, &str)], message: Value) -> TypedData {
    let f: Vec<Value> = fields
        .iter()
        .map(|(n, t)| json!({"name": n, "type": t}))
        .collect();
    TypedData::from_json(
        json!({"types": {primary: f}, "primaryType": primary, "domain": {"name": PORTABLE, "version": "1"}, "message": message})
            .to_string()
            .as_bytes(),
    )
    .unwrap()
}

/// The genuine family-2 `UAPaymentKemRecord` of `ua` (version 1, the wallet's key) and a published family-2 request of
/// `ua` (note-only), each as the typed record a native member signs, its digest the registry's.
fn payment_records(w: &Wallet, ua: [u8; 32]) -> [(&'static str, TypedData); 2] {
    let kem = w.payment_kem_key(ua, 2, 1).unwrap();
    let kem_td = portable(
        "UAPaymentKemRecord",
        &[
            ("ua", "bytes32"),
            ("family", "uint8"),
            ("version", "uint64"),
            ("scheme", "uint8"),
            ("kemPkHash", "bytes32"),
        ],
        json!({"ua": hx(&ua), "family": 2, "version": 1, "scheme": 1, "kemPkHash": hx(&kem.kem_pk_hash())}),
    );
    assert_eq!(
        kem_td.digest().unwrap(),
        scaas_ua::ua_portable::payment_kem_record_digest(&ua, 2, 1, &kem.kem_pk()).unwrap()
    );
    let r = PaymentRequestRecord {
        ua,
        family: 2,
        chain_uid: [7; 32],
        token: [0x33; 20],
        seq: 1,
        kem_version: 1,
        kem_pk_hash: kem.kem_pk_hash(),
        k: 1,
        a_k: [0, 0, 0, 0, 0, 0, 0, 9].repeat(8),
    };
    let req_td = portable(
        "UAPaymentRequestRecord",
        &[
            ("ua", "bytes32"),
            ("family", "uint8"),
            ("chainUid", "bytes32"),
            ("token", "address"),
            ("seq", "uint32"),
            ("kemVersion", "uint64"),
            ("kemPkHash", "bytes32"),
            ("k", "uint32"),
            ("aK", "bytes"),
        ],
        json!({"ua": hx(&ua), "family": 2, "chainUid": hx(&r.chain_uid), "token": hx(&r.token), "seq": 1,
            "kemVersion": 1, "kemPkHash": hx(&r.kem_pk_hash), "k": 1, "aK": hx(&r.a_k)}),
    );
    assert_eq!(req_td.digest().unwrap(), r.digest().unwrap());
    [
        ("UAPaymentKemRecord", kem_td),
        ("UAPaymentRequestRecord", req_td),
    ]
}

/// A custody attestation record of `family` by `member` of `msig`, and role 1's record beside it (PQP-0112, ZAP-0053).
fn custody_records(msig: [u8; 32], member: [u8; 32]) -> Vec<(&'static str, TypedData)> {
    let custody = [
        ("msig", "bytes32"),
        ("member", "bytes32"),
        ("role", "uint8"),
        ("recordDigest", "bytes32"),
    ];
    let m = json!({"msig": hx(&msig), "member": hx(&member), "role": 2, "recordDigest": hx(&[0x44; 32])});
    let deposit = |a_k: &'static str| {
        [
            ("depositDigest", "bytes32"),
            ("recipient", "bytes32"),
            ("kemVersion", "uint64"),
            ("kemPkHash", "bytes32"),
            ("k", "uint32"),
            ("aK", a_k),
        ]
    };
    let d = |a_k: &[u8]| json!({"depositDigest": hx(&[0x45; 32]), "recipient": hx(&[0; 32]), "kemVersion": 0, "kemPkHash": hx(&[0; 32]), "k": 0, "aK": hx(a_k)});
    vec![
        (
            "PqzPoolCustody",
            portable("PqzPoolCustody", &custody, m.clone()),
        ),
        (
            "PqzPoolCustodyDeposit",
            portable("PqzPoolCustodyDeposit", &deposit("bytes"), d(&[])),
        ),
        (
            "ZetherPoolCustody",
            portable("ZetherPoolCustody", &custody, m),
        ),
        (
            "ZetherPoolCustodyDeposit",
            portable("ZetherPoolCustodyDeposit", &deposit("bytes32"), d(&[0; 32])),
        ),
    ]
}

/// The records handed to the routes: of a wallet, the `msig`'s UA and the signing member's id.
type Records<'a> = &'a dyn Fn(&Wallet, [u8; 32], [u8; 32]) -> Vec<(&'static str, TypedData)>;

/// Each `msig` route that takes a record (a quorum: `msig_sig`, `msig_sig_current`; one slot: `msig_slot_sig_current`;
/// `msig_sig_app`, whose app-domain rule refuses a portable record) handed each of `records(w, msig)` under each of
/// `purposes`, on a structure with a native `evm-eoa` member and on one with derived members only: `Argument`, nothing
/// signed. The control: the same route signs a registration record under `pop` v2.
fn refused_by_record_routes(records: Records, purposes: &[(&str, [u8; 32])]) {
    let w = wallet();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let b = w.ua_key(0x0108, 1, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    for with_native in [true, false] {
        let kd = structure(&nat, &a, &b, with_native);
        let ua = derive_ua(0x0120, &kd, false).unwrap();
        let id = if with_native {
            native_id(&nat)
        } else {
            ua_of(&a)
        };
        let c = Counted::new(if with_native { &nat } else { &a });
        let slot = Slot::Member {
            index: index_of(&kd, &id),
            key: &c,
        };
        let slots = std::slice::from_ref(&slot);
        let at = |_: [u8; 32], _: Option<u64>| None;
        type Route<'a> = (
            &'a str,
            &'a dyn Fn(&[u8; 32], &TypedData) -> scaas_ua::wallet::Result<()>,
        );
        let routes: [Route; 3] = [
            ("quorum (msig_sig_current)", &|p, r| {
                let d = r.digest().unwrap();
                msig_sig_current(&kd, &at, &no_inner, p, &d, None, Some(r), slots).map(|_| ())
            }),
            ("quorum (msig_sig)", &|p, r| {
                let d = r.digest().unwrap();
                msig_sig(&kd, &no_inner, p, &d, None, Some(r), slots).map(|_| ())
            }),
            ("slot", &|p, r| {
                let d = r.digest().unwrap();
                msig_slot_sig_current(&kd, &at, &no_inner, p, &d, None, Some(r), &slot).map(|_| ())
            }),
        ];
        let reg = registration_typed_data(&ua, 0x0120, &[0; 32], &[0; 32]).unwrap();
        for (route, sign) in &routes {
            for (rname, rec) in records(&w, ua, id) {
                for (pname, purpose) in purposes {
                    let before = c.count();
                    assert_eq!(
                        sign(purpose, &rec).err(),
                        Some(Error::Argument),
                        "{route}: {rname} under {pname}, native {with_native}"
                    );
                    assert_eq!(
                        c.count(),
                        before,
                        "{route}: {rname} under {pname}, native {with_native}: nothing signed"
                    );
                }
                let before = c.count();
                let app = msig_sig_app(&kd, &at, &no_inner, &[0x5a; 32], &rec, slots);
                assert_eq!(app.err(), Some(Error::Argument), "msig_sig_app: {rname}");
                assert_eq!(c.count(), before, "msig_sig_app: {rname}: nothing signed");
            }
            assert_eq!(
                sign(&pop_v2_tag(), &reg),
                Ok(()),
                "{route}: registration under pop v2, native {with_native}: control"
            );
        }
    }
}

/// Controller call 12 (R2-7, X5-5): the two payment records are refused by their type, under `PURPOSE_PAYMENT_KEM` and
/// under another portable record purpose.
#[test]
fn record_routes_refuse_an_unchecked_payment_kem_record() {
    refused_by_record_routes(
        &|w, ua, _| payment_records(w, ua).into(),
        &[
            ("payment-kem", purpose_payment_kem()),
            ("pop v2", pop_v2_tag()),
        ],
    );
}

/// R3-5: a native member signs a custody record as a portable-domain typed digest, so the record routes refuse it too.
#[test]
fn record_routes_refuse_an_unchecked_custody_record() {
    refused_by_record_routes(
        &|_, ua, member| custody_records(ua, member),
        &[("pop v2", pop_v2_tag())],
    );
}

/// A published family-2 request's record and terms, those of [`payment_records`]' second record.
fn request_of(w: &Wallet, ua: [u8; 32]) -> (PaymentRequestRecord, RequestShown) {
    let r = PaymentRequestRecord {
        ua,
        family: 2,
        chain_uid: [7; 32],
        token: [0x33; 20],
        seq: 1,
        kem_version: 1,
        kem_pk_hash: w.payment_kem_key(ua, 2, 1).unwrap().kem_pk_hash(),
        k: 1,
        a_k: [0, 0, 0, 0, 0, 0, 0, 9].repeat(8),
    };
    let shown = RequestShown {
        chain_uid: r.chain_uid,
        token: r.token,
        version: 1,
        k: 1,
        kem_pk_hash: r.kem_pk_hash,
        zero_limit: false,
        not_own_seed: None,
    };
    (r, shown)
}
/// The family-2 KEM record of `ua` at version 1 and its terms.
fn kem_of(w: &Wallet, ua: [u8; 32]) -> (PaymentKemRecord, KemVersionShown) {
    let k = w.payment_kem_key(ua, 2, 1).unwrap();
    let r = PaymentKemRecord {
        ua,
        family: 2,
        version: 1,
        kem_pk: k.kem_pk(),
        kem_pk_hash: k.kem_pk_hash(),
    };
    let shown = KemVersionShown {
        family: 2,
        version: 1,
        kem_pk_hash: r.kem_pk_hash,
        custody_terms: true,
    };
    (r, shown)
}

/// Runs `f` with the signers of the UA member `a` of an `msig`, over the attestations of [`kem_of`]'s and [`request_of`]'s
/// records, the `msig`'s UA, and the key's count.
fn with_slot(f: impl Fn(&Wallet, &UaKey, [u8; 32], &[RecordSigner; 2], &Counted)) {
    let w = wallet();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let g = Group::new(&w, &[&a]);
    let c = Counted::new(&a);
    let slot = Slot::Member {
        index: g.index(&ua_of(&a)),
        key: &c,
    };
    let (kem, req) = (kem_of(&w, g.ua).0, request_of(&w, g.ua).0);
    let (kem, req) = (g.of_kem(&kem), g.of_request(&req, &kem.kem_pk_hash));
    let by = |a| RecordSigner::Msig {
        custody: g.custody(a),
        inner: &no_inner,
        slot: &slot,
    };
    f(&w, &a, g.ua, &[by(&kem), by(&req)], &c);
}
/// Whether `s` is `a`'s slot over `digest` for the group `ua` under `PURPOSE_PAYMENT_KEM`.
fn slot_over(a: &UaKey, ua: &[u8; 32], s: DepositSignature, digest: &[u8; 32]) -> bool {
    let DepositSignature::Member(m) = s else {
        panic!("a slot's MemberSig")
    };
    let group = ua_message(0x0120, &purpose_payment_kem(), digest).unwrap();
    let md = scaas_ua::member_digest(ua, &group);
    let msg = ua_message(0x0108, &purpose_tag("member").unwrap(), &md).unwrap();
    scaas_ua::verify::verify(0x0108, &a.key_data(), &msg, &m.sig, false, false)
}

/// PQP-0114's group row: no participant signs the group's family-2 KEM version before PQP-0090's custody terms were shown.
#[test]
fn group_kem_version_needs_custody_terms() {
    with_slot(|w, a, ua, [by, _], c| {
        let (r, shown) = kem_of(w, ua);
        let bare = KemVersionShown {
            custody_terms: false,
            ..shown
        };
        let e = sign_group_kem_record(&r, &bare, by).err();
        assert_eq!(
            (e, c.count()),
            (Some(Error::Argument), 0),
            "the custody terms not shown"
        );
        let digest = payment_records(w, ua)[0].1.digest().unwrap();
        let s = sign_group_kem_record(&r, &shown, by).unwrap();
        assert!(slot_over(a, &ua, s, &digest), "control");
    });
}

/// PQP-0114 through the JSON door: an `msig` slot and a cosigner sign a request at the token's current count alone.
#[test]
fn group_request_at_the_count_alone() {
    use scaas_ua::facade::pqz_pool::{pqz_pool_call, PqzPoolHandles};
    let w = wallet();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let g = Group::new(&w, &[&a]);
    let (r, _) = request_of(&w, g.ua);
    request_counts::at_the_count_alone(&r, &g, g.index(&ua_of(&a)), |cmd, body| {
        let slot = cmd == "poolSignGroupRequest";
        let handles = PqzPoolHandles {
            signers: if slot { &[&a] } else { &[] },
            ua: (!slot).then_some(&a),
            ..PqzPoolHandles::default()
        };
        pqz_pool_call(cmd, body, &handles)
    });
}

/// PQP-0090's Change of 2026-12-27: an `msig`'s member signs its KEM version and its published request over the building
/// member's verified attestation alone (Codex S2-01).
#[test]
fn group_records_need_the_attestation() {
    use scaas_ua::facade::pqz_pool::{pqz_pool_call, PqzPoolHandles};
    fn signs() -> u64 {
        #[cfg(feature = "vectors")]
        return scaas_ua::wallet::vectors_ua_signatures();
        #[cfg(not(feature = "vectors"))]
        0
    }
    let w = wallet();
    let a_k = request_of(&w, [5; 32]).0.a_k;
    record_custody::signers_hold_the_check(&w, 2, a_k, signs, |cmd, body, signers, ua| {
        let handles = PqzPoolHandles {
            signers,
            ua,
            ..PqzPoolHandles::default()
        };
        pqz_pool_call(cmd, body, &handles)
    });
}

/// X5-6, R3-5: the records [`refused_by_record_routes`] refuses are signed by their checked calls, over the same digests, once
/// their terms are shown; one shown term changed: refused, nothing signed.
#[test]
fn checked_calls_sign_the_records_the_routes_refused() {
    with_slot(|w, a, ua, [by, by_req], c| {
        let [(_, kem), (_, req)] = payment_records(w, ua);
        let ((r, terms), (q, shown)) = (kem_of(w, ua), request_of(w, ua));
        let refused = Some(Error::Argument);
        let other = KemVersionShown {
            version: 2,
            ..terms
        };
        assert_eq!(sign_group_kem_record(&r, &other, by).err(), refused);
        let more = RequestShown { k: 2, ..shown };
        let e = sign_group_request(&q, &q.kem_pk_hash, &more, q.seq, by_req).err();
        assert_eq!((e, c.count()), (refused, 0), "a changed term");
        let s = sign_group_kem_record(&r, &terms, by).unwrap();
        assert!(slot_over(a, &ua, s, &kem.digest().unwrap()), "KEM record");
        let s = sign_group_request(&q, &q.kem_pk_hash, &shown, q.seq, by_req).unwrap();
        assert!(slot_over(a, &ua, s, &req.digest().unwrap()), "request");

        // the custody attestation of that KEM record, as the member itself (feature-independent of a pool set)
        if PoolSet::from_name(pqz_ffi::stmt::SET).is_none() {
            return;
        }
        let h = w.pqz_pool_spend(ua).unwrap();
        let record = PqzPoolCustodyRecord::KemRecord(&r);
        let shown = |role| PqzPoolCustodyShown {
            msig: ua,
            member: ua_of(a),
            role,
            payee: None,
        };
        let fields = h.custody_decode(&record).unwrap();
        let n = c.count();
        let e = h.custody_attest(c, &record, &shown(3), &fields).err();
        assert_eq!((e, c.count()), (refused, n), "another role shown");
        let s = h.custody_attest(c, &record, &shown(2), &fields).unwrap();
        let td = custody_typed_data(&ua, &ua_of(a), 2, &kem.digest().unwrap()).unwrap();
        let m = ua_message(0x0108, &pool_tag(), &td.digest().unwrap()).unwrap();
        let sig = &s.attestation.signature;
        assert!(
            scaas_ua::verify::verify(0x0108, &a.key_data(), &m, sig, false, false),
            "attestation"
        );
    });
}

// ------------------------------------------------------------------ the relayed structs' rows (Task 20)

/// `typed_ops.json`'s row of `op`: its message, domain and digest.
fn op_row(op: &str, domain: &str) -> (Value, [u8; 20], u64, [u8; 32], [u8; 32]) {
    let o = load("typed/typed_ops.json")["ops"][op].clone();
    let d = &o["domains"][domain];
    let c = &d["domain"];
    (
        o["message"].clone(),
        arr(&c["verifyingContract"]),
        c["chainId"].as_str().unwrap().parse().unwrap(),
        arr(&c["salt"]),
        arr(&d["digest"]),
    )
}

/// CTR-GOV-0034, PQP-0109: each relayed struct's digest is its row's, and that of a copy with a non-zero unbound `relayer` and
/// `feeRecipient` the same one.
#[test]
fn envelope_row() {
    for (op, domain) in [
        ("UAPqzPoolDepositHidden", "pqz"),
        ("UAPqzPoolExclude", "gov_router"),
    ] {
        let (mut m, contract, chain, uid, digest) = op_row(op, domain);
        let of = |m: &Value| {
            let td = scaas_typed_data(op, None, &contract, chain, &uid, m).unwrap();
            td.digest().unwrap()
        };
        assert_eq!(of(&m), digest, "{op}");
        m["mode"] = json!(0);
        m["fee"] = json!("0");
        m["relayer"] = json!(hx(&[0; 20]));
        m["feeRecipient"] = json!(hx(&[0; 20]));
        let zero = of(&m);
        m["relayer"] = json!(hx(&[0xaa; 20]));
        m["feeRecipient"] = json!(hx(&[0xbb; 20]));
        assert_eq!(of(&m), zero, "{op}: unbound ids");
    }
}

const NOW: u64 = 1_800_000_000;
/// The row's exclusion `from` the id given, valid at [`NOW`], and the whole of it as shown.
fn exclusion(from: [u8; 32]) -> (Value, [u8; 20], u64, [u8; 32]) {
    let (mut m, router, chain, uid, _) = op_row("UAPqzPoolExclude", "gov_router");
    for (k, v) in [
        ("from", json!(hx(&from))),
        ("chainUid", json!(hx(&uid))),
        ("validUntil", json!((NOW + 60).to_string())),
        ("mode", json!(0)),
        ("fee", json!("0")),
        ("relayer", json!(hx(&[0; 20]))),
        ("feeRecipient", json!(hx(&[0; 20]))),
    ] {
        m[k] = v;
    }
    (m, router, chain, uid)
}
fn exclusion_shown(op: &str, m: &Value, router: [u8; 20], chain: u64, uid: [u8; 32]) -> Expect {
    Expect::Op {
        op: op.into(),
        contract: router,
        chain_id: chain,
        chain_uid: uid,
        message: m.clone(),
        max_fee: "0".into(),
        fee_recipient: None,
        relayer: None,
        now: NOW,
        max_window: 3600,
    }
}

/// PQP-0114's exclusion row, signed under the router's domain: by a UA key under `PURPOSE_METATX`, by a native id over the digest
/// itself, each as itself.
#[test]
fn exclude_row() {
    let w = wallet();
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    for (key, id) in [(&k as &dyn Signer, ua_of(&k)), (&nat, native_id(&nat))] {
        let (m, router, chain, uid) = exclusion(id);
        let shown = exclusion_shown("UAPqzPoolExclude", &m, router, chain, uid);
        let s = sign_exclude(key, &router, chain, &uid, &m, &shown).unwrap();
        let td = scaas_typed_data("UAPqzPoolExclude", None, &router, chain, &uid, &m).unwrap();
        let d = td.digest().unwrap();
        if id == ua_of(&k) {
            let msg = ua_message(0x0108, &metatx(), &d).unwrap();
            assert!(scaas_ua::verify::verify(
                0x0108,
                &k.key_data(),
                &msg,
                &s.signature,
                false,
                false
            ));
        } else {
            let a: [u8; 20] = id[12..].try_into().unwrap();
            assert!(scaas_ua::verify::native_ecdsa(&a, &d, &s.signature));
            assert!(s.key_data.is_empty() && s.members.is_empty());
        }
    }
}

/// The same row signed by the members of an `msig` (CTR-GOV-0038): its checks are [`check_exclude`]'s, which takes no key; the
/// path of a pool whose association step is 2 is empty.
#[test]
fn exclusion_by_an_msigs_members() {
    let w = wallet();
    for path in [None, Some(json!([]))] {
        let of = |id: &[u8; 32]| {
            let (mut m, router, chain, uid) = exclusion(*id);
            if let Some(p) = &path {
                m["path"] = p.clone();
            }
            (m, router, chain, uid)
        };
        let expect = |id: &[u8; 32]| {
            let (m, router, chain, uid) = of(id);
            exclusion_shown("UAPqzPoolExclude", &m, router, chain, uid)
        };
        let check = |id: &[u8; 32], shown: &Expect| {
            let (m, router, chain, uid) = of(id);
            check_exclude(&router, chain, &uid, &m, shown)
        };
        let e = check(&[1; 32], &expect(&[2; 32])).err();
        assert_eq!(e, Some(Error::PolicyRefused), "shown from another id");
        exclusion_msig::members_sign(&w, |id| check(id, &expect(id)).unwrap(), expect);
        exclusion_msig::members_sign_by_command(
            &w,
            |id| {
                let (m, router, chain, uid) = of(id);
                json!({"router": hx(&router), "chainId": chain, "chainUid": hx(&uid), "message": m,
                    "shown": {"op": "UAPqzPoolExclude", "contract": hx(&router), "chainId": chain,
                        "chainUid": hx(&uid), "message": m, "maxFee": "0", "now": NOW, "maxWindow": 3600}})
            },
            |id| check(id, &expect(id)).unwrap(),
            |body, signers| {
                let handles = scaas_ua::facade::pqz_pool::PqzPoolHandles {
                    signers,
                    ..Default::default()
                };
                scaas_ua::facade::pqz_pool::pqz_pool_call("poolSignExclude", body, &handles)
            },
        );
    }
}

/// Each shown term changed alone (the deposit number, `ref`, the chain word, the target, the path, the envelope's), an unbound
/// relayer; a zero `ref`, a fee, a chain word that is not the router's chain's and another id's exclusion: nothing signed.
#[test]
fn exclude_refused_on_changed_term() {
    let w = wallet();
    let k = w.ua_key(0x0108, 0, 0).unwrap();
    let c = Counted::new(&k);
    let (m, router, chain, uid) = exclusion(ua_of(&k));
    let sign = |m: &Value, shown: &Value| {
        let e = exclusion_shown("UAPqzPoolExclude", shown, router, chain, uid);
        sign_exclude(&c, &router, chain, &uid, m, &e).err()
    };
    let with = |k: &str, v: Value| {
        let mut x = m.clone();
        assert_ne!(x[k], v, "{k}");
        x[k] = v;
        x
    };
    for (what, v) in [
        ("depositNo", json!("8")),
        ("ref", json!(hx(&[1; 32]))),
        ("chainUid", json!(hx(&[1; 32]))),
        ("target", json!(hx(&[1; 20]))),
        ("path", json!([])),
        ("validUntil", json!((NOW + 61).to_string())),
    ] {
        let e = sign(&m, &with(what, v));
        assert_eq!(e, Some(Error::PolicyRefused), "shown changed: {what}");
    }
    let relayer = with("relayer", json!(hx(&[0xaa; 20])));
    let e = sign(&relayer, &relayer);
    assert_eq!(e, Some(Error::PolicyRefused), "an unbound relayer");
    for (what, v) in [
        ("ref", json!(hx(&[0; 32]))),
        ("fee", json!("1")),
        ("chainUid", json!(hx(&[1; 32]))),
        ("from", json!(hx(&[1; 32]))),
    ] {
        let x = with(what, v);
        assert_eq!(sign(&x, &x), Some(Error::Argument), "signed: {what}");
    }
    let zether = exclusion_shown("UAZetherPoolExclude", &m, router, chain, uid);
    let e = sign_exclude(&c, &router, chain, &uid, &m, &zether).err();
    assert_eq!(e, Some(Error::PolicyRefused), "shown as the other family's");
    assert_eq!(c.count(), 0, "nothing signed");
    assert_eq!(sign(&m, &m), None, "control");
}

/// Class (b′): a route whose purpose is fixed inside it signs under that purpose, by the input it really takes, and under
/// neither pool tag.
#[test]
fn fixed_purpose_routes_sign_their_own_purpose() {
    let w = wallet();
    let digest = [0x5a; 32];
    // the portable app routes take an app id, never a purpose
    let app = [0x5b; 32];
    let ap = app_purpose(&app).unwrap();
    assert!(ap != pool_tag() && ap != verify_request_tag());
    let k = w.ua_key(0x0131, 0, 0).unwrap();
    let kd = k.key_data();
    let verifies = |p: &[u8; 32], sig: &[u8]| {
        let m = ua_message(0x0131, p, &digest).unwrap();
        scaas_ua::verify::verify(0x0131, &kd, &m, sig, true, true)
    };
    for (route, s) in [
        ("sign_ua_app", k.sign_ua_app(&app, &digest).unwrap()),
        (
            "ua_sig_app",
            ua_sig_app(&k, &app, &digest).unwrap().signature,
        ),
    ] {
        assert!(verifies(&ap, &s), "{route} under appPurpose(appId)");
        for tag in [pool_tag(), verify_request_tag()] {
            assert!(!verifies(&tag, &s), "{route}: not under a pool tag");
        }
    }
    // msig_sig_app: a derived member's slot over its member digest of `uaMessage(msig, appPurpose, digest)`
    let (a, b) = (
        w.ua_key(0x0108, 0, 0).unwrap(),
        w.ua_key(0x0108, 1, 0).unwrap(),
    );
    let mkd = msig_of(1, &[(0x0108, ua_of(&a), 1), (0x0108, ua_of(&b), 1)]);
    let mua = derive_ua(0x0120, &mkd, false).unwrap();
    let rec = TypedData::from_json(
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
        index: index_of(&mkd, &ua_of(&a)),
        key: &a,
    };
    let m = msig_sig_app(
        &mkd,
        &|_, _| None,
        &no_inner,
        &app,
        &rec,
        std::slice::from_ref(&slot),
    )
    .unwrap();
    let member = |p: &[u8; 32]| {
        let msg = ua_message(0x0120, p, &rec.digest().unwrap()).unwrap();
        a.sign_member(&mua, &msg).unwrap()
    };
    assert_eq!(
        m.members[0].sig,
        member(&ap),
        "msig_sig_app under appPurpose"
    );
    assert_ne!(
        m.members[0].sig,
        member(&pool_tag()),
        "msig_sig_app: not the pool's"
    );
    // the Zether UA's proofs of possession, each over its own transcript
    #[cfg(feature = "zether")]
    {
        use zether_prover::{curve::Bls12381, schnorr};
        let zk = w.zether_key(60, 0, 7).unwrap();
        let y = zether_prover::curve::decode_point::<Bls12381>(&zk.y()).unwrap();
        let call = |cmd: &str, v: Value| -> Value {
            serde_json::from_str(&zk.call(cmd, v.to_string().as_bytes()).unwrap()).unwrap()
        };
        let as_pool = |sig: &[u8], d: &[u8; 32]| {
            let m = schnorr::ua_message::<Bls12381>(&pool_tag(), d);
            schnorr::verify::<Bls12381>(&y, &m, sig).is_ok()
        };
        let p = call("pop", json!({"curve": "bls12381"}));
        assert!(
            schnorr::verify_pop::<Bls12381>(&y, &bytes(&p["pop"])).is_ok(),
            "pop verifies as the proof of possession"
        );
        assert!(
            !as_pool(&bytes(&p["pop"]), &arr(&p["registrationDigest"])),
            "pop: no signature under the pool tag"
        );
        let o = call(
            "ownerAuth",
            json!({"curve": "bls12381", "digest": hx(&digest)}),
        );
        let own = schnorr::ua_message::<Bls12381>(&schnorr::purpose_tag("zether-owner"), &digest);
        assert!(
            schnorr::verify::<Bls12381>(&y, &own, &bytes(&o["sig"])).is_ok(),
            "ownerAuth under zether-owner"
        );
        assert!(!as_pool(&bytes(&o["sig"]), &digest), "ownerAuth");
    }
}

/// X5-4: the chain-bound app route takes an explicit purpose with its typed record: each pool tag and the taxed payment's is
/// refused as a SCaaS purpose (`AppPurposeRefused`) on a UA key and a native key, nothing signed; an app's own purpose signs (the
/// control).
#[cfg(feature = "app-core")]
#[test]
fn chain_bound_app_route_refuses_the_pool_purposes() {
    use scaas_ua::wallet::{app_record_digest, is_scaas_purpose, sign_app_record, AppPath};
    let w = wallet();
    let ua = w.ua_key(0x0131, 0, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let reg = registry();
    let rec = TypedData::from_json(
        json!({
            "types": {"AppRecord": [{"name": "x", "type": "bytes32"}]},
            "primaryType": "AppRecord",
            "domain": {"name": "My App", "version": "1", "chainId": "22779", "verifyingContract": hx(&[0x33; 20])},
            "message": {"x": hx(&[1; 32])},
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    for (tag, purpose, refused) in [
        ("pqz-pool", pool_tag(), true),
        ("pqz-verify-request", verify_request_tag(), true),
        (
            "pqz-tax-auth",
            keccak256(b"scaas.ua.purpose.pqz-tax-auth.v1"),
            true,
        ),
        ("an app's own", keccak256(b"an app's own purpose"), false),
    ] {
        // a hidden deposit's step 1 is in the token's domain, which no app path takes
        let mut m = op_message("PqzAuth");
        m["to"] = hx(&sink()).into();
        let step1 = op("PqzAuth", "pqz", &m).0;
        let e = sign_app_record(&ua, Some(&reg), &AppPath::ChainBound { purpose }, &step1).err();
        assert_eq!(
            e,
            Some(Error::AppDomainRefused),
            "{tag}: a PqzAuth to the sink"
        );
        let path = AppPath::ChainBound { purpose };
        assert_eq!(is_scaas_purpose(&purpose), refused, "{tag}");
        assert_eq!(app_record_digest(&path, &rec).is_err(), refused, "{tag}");
        for (who, key) in [
            ("UA key", &ua as &dyn Signer),
            ("native key", &nat as &dyn Signer),
        ] {
            let c = Counted::new(key);
            let e = sign_app_record(&c, Some(&reg), &path, &rec).err();
            if refused {
                assert_eq!(e, Some(Error::AppPurposeRefused), "{tag}, {who}");
                assert_eq!(c.count(), 0, "{tag}, {who}: nothing signed");
            } else {
                assert_eq!(e, None, "{tag}, {who}: control");
            }
        }
    }
}

/// Codex P2-4 (PQP-0008): a `PqzPoolDigest` lane at or above the set's q is a struct the token refuses at every entry
/// (`PoolNotCanonical`): `Argument`, the lane `q - 1` the control; a lane of the high word and one nested in a ragequit's
/// `op` alike.
#[test]
fn digest_lanes_below_q() {
    let q = pqz_ffi::stmt::Q;
    let root = |w0: u64, w1: u64| {
        let word = |x: u64| hx(&[[0u8; 24].as_slice(), &x.to_be_bytes()].concat());
        json!({"chainUid": hx(&[7; 32]), "token": hx(&[0x11; 20]), "root": {"w0": word(w0), "w1": word(w1)},
            "batch": 1, "nonce": "11", "validUntilBlock": 900})
    };
    let td = |m: &Value| pqz_pool_typed_data("PqzPoolAspRoot", &[0x11; 20], CHAIN, &[7; 32], m);
    assert!(td(&root(q - 1, q - 1)).is_ok(), "q - 1");
    assert_eq!(td(&root(q, 0)).err(), Some(Error::Argument), "w0 = q");
    assert_eq!(td(&root(0, q)).err(), Some(Error::Argument), "w1 = q");
    let mut op = ragequit([1; 32], false);
    op["nullifier"] = json!({"w0": words(&[q; 8])["w0"], "w1": words(&[0; 8])["w1"]});
    let m = json!({"op": op, "proofHash": hx(&[0; 32])});
    let r = pqz_pool_typed_data("PqzPoolRagequitAuth", &[0x11; 20], CHAIN, &[7; 32], &m);
    assert_eq!(r.err(), Some(Error::Argument), "nested in op");
}
