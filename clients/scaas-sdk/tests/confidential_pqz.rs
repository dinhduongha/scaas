// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T16: the SDK's PQZ reading layer (spec §9.2, §9.4) against the fake chain of `tests/common/fake_chain.rs` (local only)
//! holding a PQZ token's storage: the factory record, the clone's code, `psid`, slot 0, the registry's `pqzKey` and
//! `pqzVersions`, the account's slots, the pending window and the blobs, written from the shared rows
//! `smartcontracts/vectors/pqz/<set>/wallet_state.json` (`pqz_key_version` of the `pq_kat` mnemonic, the SDK's seed here).
//! Every refusal beside its control.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[path = "common/fake_chain.rs"]
mod fake_chain;
#[path = "common/pqz_made.rs"]
mod pqz_made;
#[path = "common/pqz_world.rs"]
mod pqz_world;

use fake_chain::{fake, fake_verifier, serve, uid, Fake, CHAIN_ID};
use pqz_world::*;
use scaas_sdk::confidential::{
    PqzBalanceRequest, PqzReceived, PqzReceivedFrom, PqzReceivedPage, PqzReceivedRequest,
    PqzShieldPayer, PqzTaxRole, PqzUnread,
};
use scaas_sdk::op::{InFlight, KeyRef, OpState};
use scaas_sdk::vault::MemoryStore;
use scaas_sdk::{ChainProfile, Limits, RuntimeChoice, Sdk, SdkConfig, SdkError};
use scaas_ua::factory::{clone_runtime, ChainEnv};
use scaas_ua::keccak256;
use scaas_ua::wallet::SecretBytes;
use serde_json::Value;
use std::sync::Arc;
use zeroize::Zeroizing;

/// One fake holding row `name` for the UA of index `index`.
async fn one(name: &str, index: u32) -> (Arc<Sdk>, String, Fake, Value) {
    let c = fake();
    let url = serve(c.clone()).await;
    let (s, seed) = sdk(chain_profile(vec![endpoint(&url)])).await;
    let r = row(name);
    pqz_state(&c, &ua_of(&s, &seed, index).await, &r);
    (s, seed, c, r)
}

/// Review F2 (CTR-UA-0070): the reading layers' only `eth_call`s are the line's address reads on the bound registry,
/// `holderOf(bytes32)` and `kindHome(uint16)`; every confidential word stays a storage read.
fn only_line_calls(c: &Fake) {
    for r in log(c).iter().filter(|r| r["method"] == "eth_call") {
        let p = &r["params"][0];
        let data = p["input"]
            .as_str()
            .or(p["data"].as_str())
            .unwrap_or_default();
        assert!(
            data.starts_with("0xfe6a9a8c") || data.starts_with("0x0b2eb5cc"),
            "an eth_call other than holderOf / kindHome: {data}"
        );
        assert_eq!(
            p["to"].as_str().unwrap_or_default().to_ascii_lowercase(),
            REGISTRY
        );
    }
}

/// `holderOf(ua)`'s answer on the bound registry: `(holder, kind, pqzHome)`.
fn holder_answer(c: &Fake, ua: &W, holder: &str, kind: u16, home: &str) {
    let mut a = [0u8; 96];
    a[12..32].copy_from_slice(&a20(holder));
    a[62..64].copy_from_slice(&kind.to_be_bytes());
    a[76..96].copy_from_slice(&a20(home));
    c.lock().unwrap().answers.push((
        REGISTRY.into(),
        format!("0xfe6a9a8c{}", &hx(ua)[2..]),
        hx(&a),
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn pqz_balance_of_the_shared_rows() {
    // B: a pending credit and a TRIVIAL entry (index 1); A v1: the migrated credit pending (index 0, key version 1)
    for (name, index) in [("B:", 1), ("A v1", 0)] {
        let (s, seed, c, r) = one(name, index).await;
        let v = r["request"]["keyVersion"].as_u64().unwrap();
        let b = s
            .confidential()
            .pqz_balance(req(&seed, index, v))
            .await
            .unwrap();
        assert_eq!(b.amount, r["value"].to_string(), "{name}");
        only_line_calls(&c);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn set_mismatch_before_parse() {
    // control
    let (s, seed, c, _) = one("B:", 1).await;
    s.confidential()
        .pqz_balance(req(&seed, 1, 0))
        .await
        .unwrap();
    // another set's psid and account words that do not parse: the set's name, and no account word read
    let root = root();
    let mut other = w(&row("B:")["request"]["psid"]);
    other[0] ^= 1;
    put(&c, TOKEN, &add(&root, 2), &other);
    let ua = ua_of(&s, &seed, 1).await;
    put(
        &c,
        TOKEN,
        &map(&be(0), &map(&ua, &add(&root, 8))),
        &[0xff; 32],
    );
    c.lock().unwrap().requests.clear();
    assert_eq!(
        code(s.confidential().pqz_balance(req(&seed, 1, 0)).await),
        "PqzSetMismatch"
    );
    assert_eq!(
        count(&c, "eth_getStorageAt"),
        3,
        "the token's key class, the factory record and psid only"
    );
    let words = map(&be(0), &map(&ua, &add(&root, 8)));
    let asked = c.lock().unwrap().requests.clone();
    let of = &hx(&words)[2..];
    assert!(!asked.iter().any(|r| r.contains(of)), "its account");
    assert_eq!(count(&c, "eth_getCode"), 1, "the token's code only");
}

#[tokio::test(flavor = "multi_thread")]
async fn pqz_token_checks() {
    let (s, seed, c, _) = one("B:", 1).await;
    assert_eq!(
        s.confidential()
            .pqz_balance(req(&seed, 1, 0))
            .await
            .unwrap()
            .amount,
        "257"
    );
    // R5: not a PQZ token of this factory
    let t = a20(TOKEN);
    let mut tw = [0u8; 32];
    tw[12..].copy_from_slice(&t);
    let slot = add(&map(&tw, &be(8)), 1);
    for (class, kind) in [(0u8, 4u8), (1, 2), (1, 6)] {
        let mut rec = [0u8; 32];
        rec[29] = kind;
        rec[31] = class;
        put(&c, FACTORY, &slot, &rec);
        assert_eq!(
            code(s.confidential().pqz_balance(req(&seed, 1, 0)).await),
            "TokenUncatalogued"
        );
    }
    let mut rec = [0u8; 32];
    rec[29] = 12;
    rec[31] = 1;
    put(&c, FACTORY, &slot, &rec);
    assert_eq!(
        s.confidential()
            .pqz_balance(req(&seed, 1, 0))
            .await
            .unwrap()
            .amount,
        "257",
        "NORMAL_PQZ_REGULATED"
    );
    // T15 (review 2026-11-20), R2: a clone of another chain (its `ChainEnv` names another `chain_uid`): `ChainProfileMismatch`
    let good = c.lock().unwrap().code.get(TOKEN).cloned().unwrap();
    let env = ChainEnv {
        chain_uid: [7; 32],
        registry: a20(REGISTRY),
        gov_router: [0; 20],
        smart_key_account_impl: [0; 20],
        hedera: false,
        deps: vec![],
        params: vec![],
    };
    c.lock()
        .unwrap()
        .code
        .insert(TOKEN.into(), hx(&clone_runtime(&a20(IMPL), &env)));
    assert_eq!(
        code(s.confidential().pqz_balance(req(&seed, 1, 0)).await),
        "ChainProfileMismatch"
    );
    c.lock().unwrap().code.insert(TOKEN.into(), good);
    // T16-b: `proofStore` read from slot 0's storage word, NONE / LOG; another value, the removed 2 among them (PFS-0015), is refused
    let mut slot0 = [0u8; 32];
    slot0[32 - 23 - 1] = 1;
    put(&c, TOKEN, &root(), &slot0);
    assert_eq!(
        s.confidential()
            .pqz_balance(req(&seed, 1, 0))
            .await
            .unwrap()
            .amount,
        "257",
        "LOG"
    );
    slot0[32 - 23 - 1] = 2;
    put(&c, TOKEN, &root(), &slot0);
    assert_eq!(
        code(s.confidential().pqz_balance(req(&seed, 1, 0)).await),
        "TokenUncatalogued"
    );
    only_line_calls(&c);
    // the module reaches no view (the line's address reads are `words.rs`'s two, review F2)
    let src = include_str!("../src/confidential/pqz.rs");
    for v in ["call_at(", "call_tx(", "raw_read", "simulate", "eth_call("] {
        assert!(!src.contains(v), "pqz.rs uses {v}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pqz_leg_of_another_key_refused() {
    let (s, seed, c, r) = one("B:", 1).await;
    assert_eq!(
        s.confidential()
            .pqz_balance(req(&seed, 1, 0))
            .await
            .unwrap()
            .amount,
        "257"
    );
    let ua = ua_of(&s, &seed, 1).await;
    let slot = map(&be(0), &map(&ua, &be(2)));
    let good = w(&r["request"]["keyRecord"]);
    // not proven; no record; the key of another index (the handle's key is not the registry's)
    let mut k = good;
    k[11] = 0;
    put(&c, REGISTRY, &slot, &k);
    assert_eq!(
        code(s.confidential().pqz_balance(req(&seed, 1, 0)).await),
        "LegKeyMismatch"
    );
    put(&c, REGISTRY, &slot, &[0; 32]);
    assert_eq!(
        code(s.confidential().pqz_balance(req(&seed, 1, 0)).await),
        "LegKeyMismatch"
    );
    put(&c, REGISTRY, &slot, &good);
    let c2 = fake();
    let url = serve(c2.clone()).await;
    let (s2, seed2) = sdk(chain_profile(vec![endpoint(&url)])).await;
    // index 2's UA holding index 1's account words: its handle (index 2) is not the registered key
    pqz_state(&c2, &ua_of(&s2, &seed2, 2).await, &r);
    assert_eq!(
        code(s2.confidential().pqz_balance(req(&seed2, 2, 0)).await),
        "LegKeyMismatch"
    );
    // a signing key that cannot hold a PQZ key
    let mut q = req(&seed, 1, 0);
    q.signer = KeyRef::Ua {
        seed: seed.clone(),
        kind: 0x0108,
        account: 0,
        index: 1,
    };
    assert_eq!(code(s.confidential().pqz_balance(q).await), "Argument");
}

#[tokio::test(flavor = "multi_thread")]
async fn pqz_word_failure_never_fails_over() {
    // control: one read's requests
    let (s, seed, c, r) = one("B:", 1).await;
    c.lock().unwrap().requests.clear();
    s.confidential()
        .pqz_balance(req(&seed, 1, 0))
        .await
        .unwrap();
    let words = count(&c, "eth_getStorageAt");
    // the first endpoint's pending credit blob is cut short: the facade refuses the words after the pool returned; the
    // second endpoint is never asked
    let (a, b) = (fake(), fake());
    let (ua, ub) = (serve(a.clone()).await, serve(b.clone()).await);
    let (s, seed) = sdk(chain_profile(vec![endpoint(&ua), endpoint(&ub)])).await;
    let holder = ua_of(&s, &seed, 1).await;
    pqz_state(&a, &holder, &r);
    pqz_state(&b, &holder, &r);
    let blob = r["request"]["blobs"][1]["address"]
        .as_str()
        .unwrap()
        .to_string();
    let short = a.lock().unwrap().code[&blob][..200].to_string();
    a.lock().unwrap().code.insert(blob, short);
    a.lock().unwrap().requests.clear();
    assert_eq!(
        code(s.confidential().pqz_balance(req(&seed, 1, 0)).await),
        "Argument"
    );
    assert_eq!(
        b.lock().unwrap().requests.len(),
        0,
        "no request to the next endpoint"
    );
    assert_eq!(
        count(&a, "eth_getStorageAt"),
        words,
        "one read, never a second"
    );
}

// --- verdicts (spec §9.3; owner 2026-11-19, T16-a, T16-c) ---

const STMT: &str = "0x01020304";
const PROOF: &str = "0x0a0b";

fn verdict_of(psid: &str) -> Value {
    serde_json::json!({"token": TOKEN, "chainId": CHAIN_ID, "proofSystemId": psid,
        "statementHash": hx(&keccak256(&unhex(STMT))), "proofHash": hx(&keccak256(&unhex(PROOF))),
        "pqzVerifierEpoch": EPOCH, "validUntil": now() + 600})
}

fn vreq() -> scaas_sdk::confidential::PqzVerdictRequest {
    scaas_sdk::confidential::PqzVerdictRequest {
        chain: "local".into(),
        token: TOKEN.into(),
        op: fake_verifier::request("mtxConfidentialTransferSingle/signed")["op"].clone(),
        statement: STMT.into(),
        proof: PROOF.into(),
    }
}

/// A fake holding row B and naming the verifier of index 7, an SDK whose chain profile lists `verifiers` (the fake itself when
/// `None`) under `policy`.
async fn verdict_setup(
    verifiers: Option<Vec<String>>,
    policy: scaas_rpc::Policy,
) -> (Arc<Sdk>, Fake, String) {
    let c = fake();
    let url = serve(c.clone()).await;
    let mut p = chain_profile(vec![endpoint(&url)]);
    p.verifiers = verifiers
        .unwrap_or_else(|| vec![url.clone()])
        .iter()
        .map(|u| endpoint(u))
        .collect();
    p.verifier_policy = policy;
    let (s, seed) = sdk(p).await;
    let r = row("B:");
    pqz_state(&c, &ua_of(&s, &seed, 1).await, &r);
    name_verifier(&c, 7);
    // a verdict is judged by the chain head's time (OPL-0003)
    c.lock().unwrap().timestamp = now();
    (s, c, r["request"]["psid"].as_str().unwrap().to_string())
}

/// core-l0 cx D-7 (= E-9): the token's verifier state and the verifier's registry record are public; CLI-SDK-0010 says these
/// are not reads that feed a decryption, so they are plain: a chain profile of discovered nodes only gets the verdict
/// checked (never `NoTrustedEndpoint`).
#[tokio::test(flavor = "multi_thread")]
async fn verdict_reads_are_plain() {
    let c = fake();
    let url = serve(c.clone()).await;
    let mut ep = endpoint(&url);
    ep.class = scaas_rpc::Class::Discovered;
    let mut p = chain_profile(vec![ep]);
    p.verifiers = vec![endpoint(&url)];
    p.verifier_policy = scaas_rpc::Policy::Failover;
    let (s, seed) = sdk(p).await;
    let r = row("B:");
    pqz_state(&c, &ua_of(&s, &seed, 1).await, &r);
    name_verifier(&c, 7);
    let psid = r["request"]["psid"].as_str().unwrap().to_string();
    {
        let mut cc = c.lock().unwrap();
        cc.timestamp = now();
        cc.verdict = Some((200, verdict_answer(&verdict_of(&psid), 7)));
    }
    let v = s.confidential().request_verdict(vreq()).await.unwrap();
    assert_eq!(v["pqzVerdict"]["pqzVerifierEpoch"], EPOCH);
}

#[tokio::test(flavor = "multi_thread")]
async fn verdict_checked_before_attach() {
    let (s, c, psid) = verdict_setup(None, scaas_rpc::Policy::Failover).await;
    // control: the token's verifier signs the verdict of this statement and proof
    c.lock().unwrap().verdict = Some((200, verdict_answer(&verdict_of(&psid), 7)));
    let v = s.confidential().request_verdict(vreq()).await.unwrap();
    assert_eq!(
        v["pqzVerdict"]["statementHash"],
        serde_json::json!(hx(&keccak256(&unhex(STMT))))
    );
    assert_eq!(v["pqzVerdict"]["pqzVerifierEpoch"], EPOCH);
    assert_eq!(
        v["sig"]["keyData"],
        serde_json::json!(hx(&verifier_key(7).1.key_data()))
    );
    let body: Value = serde_json::from_str(&c.lock().unwrap().verdict_bodies[0]).unwrap();
    assert_eq!(
        body["pqzVerifierEpoch"], EPOCH,
        "the epoch read at the final block"
    );
    assert_eq!(
        (
            body["statement"].as_str(),
            body["proof"].as_str(),
            body["chainId"].as_u64()
        ),
        (Some(STMT), Some(PROOF), Some(CHAIN_ID))
    );
    // signed by another UA; another statement, proof, epoch, token, set; past its validUntil: refused, nothing attached
    let refuse = |m: Value, index: u32| {
        let c = c.clone();
        let s = s.clone();
        async move {
            c.lock().unwrap().verdict = Some((200, verdict_answer(&m, index)));
            code(s.confidential().request_verdict(vreq()).await)
        }
    };
    assert_eq!(
        refuse(verdict_of(&psid), 8).await,
        "VerdictRefused",
        "another signer"
    );
    // the verifier's own key, its signature over another verdict
    let mut other = verdict_of(&psid);
    other["validUntil"] = serde_json::json!(now() + 900);
    let mut a = verdict_answer(&other, 7);
    a["pqzVerdict"] = verdict_of(&psid);
    c.lock().unwrap().verdict = Some((200, a));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused",
        "a signature over another verdict"
    );
    for (k, v) in [
        ("statementHash", serde_json::json!(hx(&[1; 32]))),
        ("proofHash", serde_json::json!(hx(&[2; 32]))),
        ("pqzVerifierEpoch", serde_json::json!(EPOCH + 1)),
        ("proofSystemId", serde_json::json!(hx(&[3; 32]))),
        ("validUntil", serde_json::json!(now() - 1)),
        // T3 (review 2026-11-20): a verdict of another token or another chain, signed by the verifier's own key
        ("token", serde_json::json!(hx(&[4; 20]))),
        ("chainId", serde_json::json!(CHAIN_ID + 1)),
    ] {
        let mut m = verdict_of(&psid);
        m[k] = v;
        assert_eq!(refuse(m, 7).await, "VerdictRefused", "{k}");
    }
    // a derived-key verifier's signature with members (an `msig` form): refused; the same answer without them is the control
    let mut a = verdict_answer(&verdict_of(&psid), 7);
    a["pqzVerdictSig"]["members"] = serde_json::json!([{"index": 0, "members": [], "sig": "0x00"}]);
    c.lock().unwrap().verdict = Some((200, a));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused",
        "members"
    );
    assert_eq!(
        refuse(verdict_of(&psid), 7).await,
        "Ok",
        "control: no members"
    );
    // the right key whose registry record names another kind
    let ua = verifier_key(7).1.ua().unwrap();
    let good: W = w(&serde_json::json!(c.lock().unwrap().storage
        [&(REGISTRY.to_ascii_lowercase(), hx(&map(&ua, &be(0))))]
        .clone()));
    let mut rec = good;
    rec[31] = 0x07;
    put(&c, REGISTRY, &map(&ua, &be(0)), &rec);
    assert_eq!(
        refuse(verdict_of(&psid), 7).await,
        "VerdictRefused",
        "the record's kind"
    );
    put(&c, REGISTRY, &map(&ua, &be(0)), &good);
    // the record's key pointer holding another key: the signer is checked against the registry's record (T16-c)
    let kc = c.lock().unwrap().code[VKEYPTR].clone();
    let mut other = vec![0u8];
    other.extend(verifier_key(8).1.key_data());
    c.lock().unwrap().code.insert(VKEYPTR.into(), hx(&other));
    assert_eq!(
        refuse(verdict_of(&psid), 7).await,
        "VerdictRefused",
        "the record's key"
    );
    // M6 (review 2026-11-20): that other key also signs: the key data matches the pointer and the signature verifies, but
    // the key is not the verifier UA's (its derived id differs): refused
    assert_eq!(
        refuse(verdict_of(&psid), 8).await,
        "VerdictRefused",
        "a key that is not the verifier's"
    );
    c.lock().unwrap().code.insert(VKEYPTR.into(), kc);
    assert_eq!(refuse(verdict_of(&psid), 7).await, "Ok", "control again");
    let cc = c.lock().unwrap();
    assert!(cc.sent.is_empty() && cc.bodies.is_empty(), "nothing sent");
}

/// verifier-pq-sign Task 4a (Q15): the `mldsa65` verdict the service's signer made
/// (`scaas-pqz-verifier/tests/fixtures/verdict-mldsa65.json`, its generator `tests/verdict_fixture.rs` there), whose
/// context is this file's fake chain.
fn pq_fixture() -> Value {
    let p = format!(
        "{}/../../scaas-pqz-verifier/tests/fixtures/verdict-mldsa65.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// The token names the fixture's `mldsa65` verifier at epoch 3; the registry holds its record (kind 0x0131) and its stored
/// key (`0x00 ‖ pk` at the key pointer).
fn name_pq_verifier(c: &Fake, f: &Value) {
    let ua: W = unhex(f["ua"].as_str().unwrap()).try_into().unwrap();
    let root = root();
    put(c, TOKEN, &add(&root, 13), &ua);
    put(c, TOKEN, &add(&root, 15), &be(EPOCH));
    let mut r = [0u8; 32];
    r[5..25].copy_from_slice(&a20(VKEYPTR));
    r[30] = 0x01;
    r[31] = 0x31;
    put(c, REGISTRY, &map(&ua, &be(0)), &r);
    let mut code = vec![0u8];
    code.extend(unhex(f["keyData"].as_str().unwrap()));
    c.lock().unwrap().code.insert(VKEYPTR.into(), hx(&code));
}

/// Q15: a verifier of a stored-key kind (`mldsa65`): the key is the registry's, the answer's `keyData` must be empty and
/// the attached `keyData` is empty; the answer with `keyData` filled, or with one signature byte changed, is
/// `VerdictRefused`. The built derived `secp256k1` case (the control) is unchanged: its key data attached.
#[tokio::test(flavor = "multi_thread")]
async fn verdict_of_a_stored_key() {
    let (s, c, psid) = verdict_setup(None, scaas_rpc::Policy::Failover).await;
    let f = pq_fixture();
    assert_eq!(
        f["pqzVerdict"]["proofSystemId"].as_str(),
        Some(psid.as_str()),
        "the fixture's context is this test's"
    );
    // the control: the built derived secp256k1 verifier, its key data attached
    c.lock().unwrap().verdict = Some((200, verdict_answer(&verdict_of(&psid), 7)));
    let v = s.confidential().request_verdict(vreq()).await.unwrap();
    assert_ne!(
        v["sig"]["keyData"], "0x",
        "control: a derived secp256k1 key's data attached"
    );
    // the mldsa65 verifier
    name_pq_verifier(&c, &f);
    let sig = f["pqzVerdictSig"]["signature"].as_str().unwrap();
    let a = fake_verifier::answer(&f["pqzVerdict"], "0x", sig);
    c.lock().unwrap().verdict = Some((200, a.clone()));
    let v = s
        .confidential()
        .request_verdict(vreq())
        .await
        .expect("mldsa65: the stored key's verdict");
    assert_eq!(v["sig"]["keyData"], "0x", "attached with empty keyData");
    assert_eq!(v["sig"]["signature"], f["pqzVerdictSig"]["signature"]);
    let mut filled = a.clone();
    filled["pqzVerdictSig"]["keyData"] = f["keyData"].clone();
    c.lock().unwrap().verdict = Some((200, filled));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused",
        "keyData filled"
    );
    let mut sig = unhex(f["pqzVerdictSig"]["signature"].as_str().unwrap());
    sig[100] ^= 1;
    let mut flipped = a.clone();
    flipped["pqzVerdictSig"]["signature"] = hx(&sig).into();
    c.lock().unwrap().verdict = Some((200, flipped));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused",
        "one signature byte changed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn verdict_unreachable_sends_nothing() {
    let (s, c, psid) = verdict_setup(None, scaas_rpc::Policy::Failover).await;
    // unreachable (503), a refusal (4xx): VerdictRefused
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused"
    );
    c.lock().unwrap().verdict = Some(fake_verifier::error("VERDICT_ZERO"));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused"
    );
    // a token naming no verifier: no verifier is asked
    c.lock().unwrap().verdict = Some((200, verdict_answer(&verdict_of(&psid), 7)));
    put(&c, TOKEN, &add(&root(), 13), &[0; 32]);
    let n = c.lock().unwrap().verdict_bodies.len();
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused"
    );
    assert_eq!(c.lock().unwrap().verdict_bodies.len(), n, "no request");
    name_verifier(&c, 7);
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "Ok",
        "control"
    );
    assert!(
        c.lock().unwrap().sent.is_empty() && c.lock().unwrap().bodies.is_empty(),
        "nothing sent"
    );
    // a chain profile listing no verifier
    let (s2, _, _) = verdict_setup(Some(vec![]), scaas_rpc::Policy::Failover).await;
    assert_eq!(
        code(s2.confidential().request_verdict(vreq()).await),
        "VerdictRefused"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn verdict_verifiers_strict_majority() {
    // T16-a: the verifier list's own policy; two verifiers answering two different verdicts have no majority
    let (a, b) = (fake(), fake());
    let (ua, ub) = (serve(a.clone()).await, serve(b.clone()).await);
    let (s, c, psid) = verdict_setup(Some(vec![ua, ub]), scaas_rpc::Policy::StrictMajority).await;
    let m = verdict_of(&psid);
    a.lock().unwrap().verdict = Some((200, verdict_answer(&m, 7)));
    b.lock().unwrap().verdict = Some((200, verdict_answer(&m, 7)));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "Ok",
        "control: both agree"
    );
    // F14 (review 2026-11-20): another `validUntil` (each verifier's own clock) is the same verdict: a majority
    let mut m2 = m.clone();
    m2["validUntil"] = serde_json::json!(now() + 900);
    b.lock().unwrap().verdict = Some((200, verdict_answer(&m2, 7)));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "Ok",
        "validUntil apart"
    );
    // another verdict (another statement) has no majority
    let mut m3 = m.clone();
    m3["statementHash"] = serde_json::json!(format!("0x{}", "ab".repeat(32)));
    b.lock().unwrap().verdict = Some((200, verdict_answer(&m3, 7)));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused"
    );
    assert!(
        c.lock().unwrap().verdict_bodies.is_empty(),
        "the chain's endpoint is no verifier here"
    );
}

// --- the PQZ rows without a proof (spec §9.2, §21) ---

#[tokio::test(flavor = "multi_thread")]
async fn pqz_plain_pairs() {
    use scaas_sdk::confidential::{PqzAccountOp, PqzShield, PqzWrapShield};
    let c = fake();
    let url = serve(c.clone()).await;
    let mut pr = chain_profile(vec![endpoint(&url)]);
    pr.gateways = vec![endpoint(&url)];
    pr.gas = with_tx(scaas_sdk::GasRows {
        base: ["mtxShield", "mtxPrepareAcc", "mtxRollOver"]
            .iter()
            .flat_map(|e| {
                [true, false].map(|fresh| scaas_sdk::GasBase {
                    variant: None,
                    per_item_also: None,
                    entry: (*e).into(),
                    kind: "pqz".into(),
                    fresh,
                    gas: 100_000,
                    per_byte: None,
                    save: None,
                    fee_extra: None,
                    ua_extra: None,
                    per_item: None,
                    regular: None,
                })
            })
            .collect(),
        verify: vec![scaas_sdk::GasVerify {
            line: Default::default(),
            signer: KIND,
            gas: 0,
            sig_bytes: 0,
            margin: 0,
            per_item: None,
        }],
    });
    let (s, seed) = sdk(pr).await;
    {
        let mut cc = c.lock().unwrap();
        cc.timestamp = now();
        cc.domains
            .insert(TOKEN.into(), ("SCaaS PqzToken".into(), uid()));
    }
    let ua = ua_of(&s, &seed, 1).await;
    pqz_state(&c, &ua, &row("B:"));
    let ua = hx(&ua);
    fake_chain::holds(&c, REGISTRY, &ua, Some(KIND));
    let cf = s.confidential();
    let acct = |value: &str| PqzAccountOp {
        signer: signer(&seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        ua: ua.clone(),
        key_version: 2,
        value: value.into(),
        envelope: env(),
    };
    let ps = [
        cf.prepare_pqz_shield(PqzShield {
            signer: signer(&seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            to_ua: ua.clone(),
            amount: "4".into(),
            envelope: env(),
        })
        .await
        .unwrap(),
        cf.prepare_pqz_prepare_acc(acct("1")).await.unwrap(),
        cf.prepare_pqz_roll_over(acct("3")).await.unwrap(),
    ];
    for (p, (entry, field)) in ps.iter().zip([
        ("mtxShield", ("amount", "4")),
        ("mtxPrepareAcc", ("half", "1")),
        ("mtxRollOver", ("n", "3")),
    ]) {
        assert_eq!(p.entry(), entry);
        let has = |n: &str, v: &str| p.review().iter().any(|f| f.name == n && f.value == v);
        assert!(has("from", &ua) && has(field.0, field.1), "{entry}");
        if entry != "mtxShield" {
            assert!(has("keyVersion", "2") && has("ua", &ua), "{entry}");
        }
    }
    // each signed under its check by the ML-DSA UA and sent: the gateway receives the entry
    for (n, p) in ps.into_iter().enumerate() {
        let entry = p.entry();
        let q = s
            .op()
            .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
            .await
            .unwrap();
        s.op().submit(p, q).await.unwrap();
        let mut body = Value::Null;
        for _ in 0..100 {
            if let Some(b) = c.lock().unwrap().bodies.get(n) {
                body = serde_json::from_str(b).unwrap();
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(body["op"]["entry"], serde_json::json!(entry));
    }
    let ws = |record: bool| PqzWrapShield {
        signer: KeyRef::Native {
            seed: seed.clone(),
            network: "evm".into(),
            index: 0,
        },
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        underlying: "0x5ca00000000000000000000000000000000000a1".into(),
        amount_in: "4".into(),
        to_ua: ua.clone(),
        underlying_fee_on_top: record,
        envelope: env(),
    };
    // PWR-0015: the client's fee-on-top record refuses the deposit, no request made; without it the same request is prepared
    let before = c.lock().unwrap().requests.len();
    assert_eq!(
        code(cf.prepare_pqz_wrap_shield(ws(true)).await),
        "UnderlyingFeeOnTop"
    );
    assert_eq!(c.lock().unwrap().requests.len(), before, "no request made");
    let p = cf.prepare_pqz_wrap_shield(ws(false)).await.unwrap();
    assert_eq!(p.entry(), "mtxWrapShield");
    // spec §7.1: a UA of a kind that signs without a key this token reads is a payee and no account of it: neither shield credits it
    let bare = format!("0x{}", "5a".repeat(32));
    fake_chain::holds(&c, REGISTRY, &bare, Some(KIND));
    let to_bare = PqzWrapShield {
        to_ua: bare.clone(),
        ..ws(false)
    };
    let r = cf.prepare_pqz_wrap_shield(to_bare).await;
    assert_eq!(code(r), "ReceiverUnregistered");
    let to_bare = PqzShield {
        signer: signer(&seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        to_ua: bare,
        amount: "4".into(),
        envelope: env(),
    };
    let r = cf.prepare_pqz_shield(to_bare).await;
    assert_eq!(code(r), "ReceiverUnregistered");
    // another domain (a Zether token's) is not a PQZ pair, even for a struct both domains have
    c.lock()
        .unwrap()
        .domains
        .insert(TOKEN.into(), ("SCaaS ZetherToken".into(), uid()));
    assert_eq!(code(cf.prepare_pqz_roll_over(acct("3")).await), "Argument");
    let shield = PqzShield {
        signer: signer(&seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        to_ua: ua.clone(),
        amount: "4".into(),
        envelope: env(),
    };
    assert_eq!(code(cf.prepare_pqz_shield(shield).await), "Argument");
}

// --- the PQZ debits (spec §9.2, §9.3; plan T16 part 3) ---

const DEBITS: [&str; 6] = [
    "mtxConfidentialTransferSingle",
    "mtxConfidentialTransferSingleCompact",
    "mtxConfidentialTransfer",
    "mtxConfidentialTransferCompact",
    "mtxUnshield",
    "mtxUnshieldUnwrap",
];

/// The rows of what a debit's account adds, under the taxed payment's entry.
const PARTS: [&str; 5] = [
    "pqz.credit",
    "pqz.materialised",
    "pqz.epoch",
    "pqz.log",
    "pqz.version",
];

/// A fake holding B (index 1: 257 units at key version 0) and A (index 0, its current key version 1), a gateway, the PQZ
/// token's domain, the debits' gas rows. `offchain`: the token verifies off chain (`pqzVerifyMode` 1, the token's scope), each holder's
/// scoped record holding its key, the verifier of index 7 named and answering from what it is sent.
async fn debit_setup(offchain: bool) -> (Arc<Sdk>, String, Fake, W, W, Arc<MemoryStore>) {
    debit_setup_l1(offchain, None).await
}

/// [`debit_setup`] on a chain profile of L1 fee model `l1` (core-l0 G-1), its oracle answering 1 wei (`OpStack`) or 1 gas
/// (`InEstimate`) to every read.
async fn debit_setup_l1(
    offchain: bool,
    l1: Option<scaas_sdk::L1Fee>,
) -> (Arc<Sdk>, String, Fake, W, W, Arc<MemoryStore>) {
    let (c, pr) = debit_chain(offchain, l1).await;
    debit_on(c, pr, offchain).await
}

/// [`debit_setup_l1`]'s fake and its chain profile.
async fn debit_chain(offchain: bool, l1: Option<scaas_sdk::L1Fee>) -> (Fake, ChainProfile) {
    let c = fake();
    {
        let mut cc = c.lock().unwrap();
        let w = |n: u8| format!("{:064x}", n);
        cc.answers.push((
            "0x420000000000000000000000000000000000000f".into(),
            "0x49948e0e".into(),
            format!("0x{}", w(1)),
        ));
        // the token serves the registry its holders' keys are in
        let named = format!("0x{:0>64}", &REGISTRY[2..]);
        let registry = fake_chain::keccak_hex(b"registry()")[..10].to_owned();
        cc.answers.push((TOKEN.into(), registry, named));
        cc.answers.push((
            "0x00000000000000000000000000000000000000c8".into(),
            "0x77d488a2".into(),
            format!("0x{}{}{}", w(1), w(0), w(0)),
        ));
    }
    let url = serve(c.clone()).await;
    let mut pr = chain_profile(vec![endpoint(&url)]);
    pr.l1_fee = l1;
    pr.gateways = vec![endpoint(&url)];
    if offchain {
        pr.verifiers = vec![endpoint(&url)];
    }
    pr.gas = with_tx(scaas_sdk::GasRows {
        // what a debit's account adds to its row ([`credits_cost`]); 0 here: the other tests count the debit's own row
        base: PARTS
            .iter()
            .map(|kind| scaas_sdk::GasBase {
                variant: None,
                per_item_also: None,
                entry: "mtxConfidentialPayWithTax".into(),
                kind: (*kind).into(),
                fresh: true,
                gas: 0,
                per_byte: None,
                save: None,
                fee_extra: None,
                ua_extra: None,
                per_item: None,
                regular: None,
            })
            .chain(DEBITS.iter().flat_map(|e| {
                [true, false].map(|fresh| scaas_sdk::GasBase {
                    // CLI-SDK-0009: the row of the token's own path answers, no other
                    variant: offchain.then(|| "path=offchain".into()),
                    per_item_also: None,
                    entry: (*e).into(),
                    kind: "pqz".into(),
                    fresh,
                    gas: 100_000,
                    per_byte: None,
                    save: None,
                    fee_extra: None,
                    ua_extra: None,
                    per_item: None,
                    regular: None,
                })
            }))
            .collect(),
        // the holders' kind and the verifier's
        verify: [KIND, 0x0108]
            .map(|signer| scaas_sdk::GasVerify {
                line: Default::default(),
                signer,
                gas: 0,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            })
            .to_vec(),
    });
    (c, pr)
}

/// [`debit_setup_l1`]'s SDK and holders on the fake `c`.
async fn debit_on(
    c: Fake,
    pr: ChainProfile,
    offchain: bool,
) -> (Arc<Sdk>, String, Fake, W, W, Arc<MemoryStore>) {
    let (s, seed, store) = sdk_with(pr).await;
    let (a, b) = (ua_of(&s, &seed, 0).await, ua_of(&s, &seed, 1).await);
    pqz_state(&c, &a, &row("A v1"));
    pqz_state(&c, &b, &row("B:"));
    {
        let mut cc = c.lock().unwrap();
        cc.timestamp = now();
        cc.domains
            .insert(TOKEN.into(), ("SCaaS PqzToken".into(), uid()));
    }
    if offchain {
        // each holder's record at the token's own scope is the key its wallet derives for this token (CTR-PQZ-0037)
        own_key_token(&c);
        own_key(&c, 0, "A v1", 700);
        own_key(&c, 1, "B:", 250);
        name_verifier(&c, 7);
        verifier_read(&c, &verifier_key(7).1);
        c.lock().unwrap().verdict_fn = Some(verifier_answers);
    }
    (s, seed, c, a, b, store)
}

/// Submits `p` through the gateway (NODE-GW-0008: a PQZ debit fits the job submission's body cap, P-T16-8); the job (`op`) the
/// gateway received, equal to the operation's row in the store, its body within `OP_BODY_MAX`. The lane's nonce then moves on,
/// as once it landed: the next debit is prepared on it (OPL-0005).
async fn relay(
    s: &Arc<Sdk>,
    c: &Fake,
    store: &Arc<MemoryStore>,
    p: Arc<scaas_sdk::op::Prepared>,
) -> (String, Value) {
    use scaas_sdk::vault::SecureStore;
    let before = c.lock().unwrap().bodies.len();
    let q = s
        .op()
        .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
        .await
        .unwrap();
    let op = s.op().submit(p, q).await.unwrap();
    let mut body = None;
    for _ in 0..100 {
        if let Some(b) = c.lock().unwrap().bodies.get(before) {
            body = Some(b.clone());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let body = body.expect("the gateway received the debit");
    assert!(body.len() <= scaas_rpc::node::OP_BODY_MAX);
    let body: Value = serde_json::from_str(&body).unwrap();
    let item = store
        .get("sdk.state".into(), "test".into())
        .await
        .unwrap()
        .unwrap();
    let st: Value = serde_json::from_slice(&item.bytes).unwrap();
    let row = st["ops"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["op"] == serde_json::json!(op))
        .unwrap()
        .clone();
    assert_eq!(
        body["op"], row["op_json"],
        "the row's job is what the gateway took"
    );
    *c.lock().unwrap().nonces.entry(TOKEN.into()).or_insert(0) += 1;
    (op, body["op"].clone())
}

/// The reviewed `PqzAuth` message of `p` and its typed digest in the token's domain.
fn auth_of(p: &scaas_sdk::op::Prepared) -> (Value, W) {
    let mut m = serde_json::Map::new();
    for f in p.review() {
        if let Some(k) = f.name.strip_prefix("pqzAuth.") {
            let v = match k {
                "op" | "auditorCheck" => serde_json::json!(f.value.parse::<u64>().unwrap()),
                "auditorOn" => serde_json::json!(f.value == "true"),
                _ => serde_json::json!(f.value),
            };
            m.insert(k.into(), v);
        }
    }
    let m = Value::Object(m);
    let uid: W = unhex(&uid()).try_into().unwrap();
    let td = scaas_ua::wallet::scaas_typed_data(
        "PqzAuth",
        Some("SCaaS PqzToken"),
        &a20(TOKEN),
        CHAIN_ID,
        &uid,
        &m,
    )
    .unwrap();
    (m, td.digest().unwrap())
}

/// The holder's `pqzAuth` in the job verifies over `digest` under `zether-auth` (P-T16-1), never under `metatx`.
fn pqz_auth_ok(op: &Value, digest: &W) {
    let a = &op["args"]["pqzAuth"];
    // the holder's key (index 1): an ML-DSA UA's signature carries no key data, the registry holds it
    let kd = scaas_ua::wallet::Wallet::from_mnemonic(PQ_KAT, "")
        .unwrap()
        .ua_key(KIND, 0, 1)
        .unwrap()
        .key_data();
    let sig = unhex(a["signature"].as_str().unwrap());
    let ok = |p: &str| {
        let m = scaas_ua::ua_message(KIND, &scaas_ua::purpose_tag(p).unwrap(), digest).unwrap();
        scaas_ua::verify::verify(KIND, &kd, &m, &sig, false, false)
    };
    assert!(ok("zether-auth"), "pqzAuth under zether-auth: {a}");
    assert!(!ok("metatx"), "never metatx");
}

fn transfer(seed: &str, to: &W, amount: &str) -> scaas_sdk::confidential::PqzTransfer {
    scaas_sdk::confidential::PqzTransfer {
        accept_token_key_exposure: accepted(TOKEN),
        signer: signer(seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        key_version: 0,
        to_ua: hx(to),
        amount: amount.into(),
        valid_until_block: 1000,
        envelope: env(),
        rebuilds: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pqz_transfer_single_pairs() {
    let (s, seed, c, a, b, store) = debit_setup(false).await;
    let cf = s.confidential();
    // a balance below the amount: refused before anything is signed or sent
    assert_eq!(
        code(cf.prepare_pqz_transfer(transfer(&seed, &a, "258")).await),
        "Argument"
    );
    for (n, compact) in [false, true].into_iter().enumerate() {
        let r = transfer(&seed, &a, "100");
        let p = if compact {
            cf.prepare_pqz_transfer_compact(r).await
        } else {
            cf.prepare_pqz_transfer(r).await
        }
        .unwrap();
        assert_eq!(p.entry(), DEBITS[n]);
        assert_eq!(learns(&p), None, "a PRECOMPILE token asks no verifier");
        let rv = p.review();
        let req = |k: &str| {
            rv.iter()
                .find(|f| f.name == k)
                .map(|f| (f.value.clone(), f.source))
        };
        assert_eq!(
            req("request.amount"),
            Some(("100".into(), scaas_sdk::op::Source::Request))
        );
        assert_eq!(
            req("request.to"),
            Some((hx(&a), scaas_sdk::op::Source::Request))
        );
        let (m, d) = auth_of(&p);
        assert_eq!(
            (m["from"].as_str(), m["to"].as_str(), m["op"].as_u64()),
            (Some(hx(&b).as_str()), Some(hx(&a).as_str()), Some(1))
        );
        let (_, op) = relay(&s, &c, &store, p).await;
        assert_eq!(op["entry"], serde_json::json!(DEBITS[n]));
        pqz_auth_ok(&op, &d);
        let args = &op["args"]["args"];
        assert_eq!(
            (args["fromUA"].as_str(), args["toUA"].as_str()),
            (Some(hx(&b).as_str()), Some(hx(&a).as_str()))
        );
        assert_eq!(
            args["p"].as_str(),
            Some(m["p"].as_str().unwrap()),
            "the proof's p"
        );
        // commit-reveal keeps the 42-byte sealed memo, the bundle none; no auditor on this token
        let memo = unhex(args["sealedMemo"].as_str().unwrap()).len();
        assert_eq!(memo, if compact { 42 } else { 0 });
        assert_eq!(args["vAuditor"], serde_json::json!("0x"));
        named_auditor(&op["args"], &m, &[0; 32], 0);
        assert!(
            op["args"].get("pqz_verdict").is_none(),
            "no verdict on a PRECOMPILE token"
        );
    }
    // a token whose `proofStore` is 1 prepares as one of 0; 2 is no release of ours (PFS-0015)
    let mut slot0 = [0u8; 32];
    for (mode, want) in [(1, None), (2, Some("TokenUncatalogued")), (0, None)] {
        slot0[32 - 23 - 1] = mode;
        put(&c, TOKEN, &root(), &slot0);
        let r = cf.prepare_pqz_transfer(transfer(&seed, &a, "100")).await;
        match want {
            None => assert_eq!(r.unwrap().entry(), DEBITS[0], "proofStore {mode}"),
            Some(e) => assert_eq!(code(r), e, "proofStore {mode}"),
        }
    }
    // the recipient's key pointer holding another key size: unregistered as the token reads it
    let ar = row("A v1");
    let ptr = format!("0x{}", hex_tail(&w(&ar["request"]["keyRecord"])));
    let good = c.lock().unwrap().code[&ptr].clone();
    c.lock().unwrap().code.insert(ptr.clone(), "0x00".into());
    assert_eq!(
        code(cf.prepare_pqz_transfer(transfer(&seed, &a, "100")).await),
        "ReceiverUnregistered"
    );
    c.lock().unwrap().code.insert(ptr, good);
}

/// ABS-0001: the job and the signed `PqzAuth` name the auditor `ua`, its key version `v` and flag 0.
fn named_auditor(args: &Value, auth: &Value, ua: &W, v: u64) {
    for m in [args, auth] {
        assert_eq!(m["auditorUA"], serde_json::json!(hx(ua)));
        assert_eq!(m["auditorKeyVersion"], serde_json::json!(v.to_string()));
        assert_eq!(m["auditorCheck"], serde_json::json!(0));
    }
}

/// The low 20 bytes of a word, hex without `0x`.
fn hex_tail(w: &W) -> String {
    hx(&w[12..])[2..].to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn pqz_transfer_multi_pairs() {
    use scaas_sdk::confidential::{PqzLeg, PqzTransferMulti};
    let (s, seed, c, a, b, store) = debit_setup(false).await;
    let cf = s.confidential();
    let r = || PqzTransferMulti {
        accept_token_key_exposure: accepted(TOKEN),
        signer: signer(&seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        key_version: 0,
        legs: vec![PqzLeg {
            to_ua: hx(&a),
            amount: "60".into(),
        }],
        decoys: 0,
        decoy_fee: "0".into(),
        valid_until_block: 1000,
        envelope: env(),
        rebuilds: None,
        second_auditor: None,
    };
    for (n, compact) in [false, true].into_iter().enumerate() {
        let p = if compact {
            cf.prepare_pqz_transfer_multi_compact(r()).await
        } else {
            cf.prepare_pqz_transfer_multi(r()).await
        }
        .unwrap();
        assert_eq!(p.entry(), DEBITS[2 + n]);
        let (m, d) = auth_of(&p);
        assert_eq!(
            (m["from"].as_str(), m["op"].as_u64()),
            (Some(hx(&b).as_str()), Some(7))
        );
        let (_, op) = relay(&s, &c, &store, p).await;
        assert_eq!(op["entry"], serde_json::json!(DEBITS[2 + n]));
        pqz_auth_ok(&op, &d);
        let args = &op["args"]["args"];
        assert_eq!(args["legs"][0]["ua"].as_str(), Some(hx(&a).as_str()));
        assert_eq!(
            args["u"].as_array().unwrap().len(),
            1,
            "one randomness group for one leg"
        );
        // the header's recipients hash is the legs' UAs
        assert_eq!(m["to"].as_str(), Some(hx(&keccak256(&a)).as_str()));
        assert_eq!(
            unhex(args["sealedMemo"].as_str().unwrap()).len(),
            if compact { 42 } else { 0 }
        );
    }
}

/// T26 B2-2 (CTR-UA-0029, as Zether's): an op 7's decoys are the SDK's draw from the registry line's `0x0142` lists, never the
/// caller's: with `decoys: 1` the SDK reads the line, and a line holding no one but the holder and the recipient refuses the
/// draw; the control without a decoy prepares.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_op7_draws_its_decoys_from_the_line() {
    use scaas_sdk::confidential::{PqzLeg, PqzTransferMulti};
    let (s, seed, c, a, _, _) = debit_setup(false).await;
    let sel = |sig: &str| fake_chain::keccak_hex(sig.as_bytes())[..10].to_string();
    {
        let mut cc = c.lock().unwrap();
        for (f, v) in [
            ("predecessor()", 0),
            ("kindEnabled(uint16)", 1),
            ("uaCount(uint16)", 0),
        ] {
            cc.answers
                .push((REGISTRY.into(), sel(f), format!("0x{v:064x}")));
        }
    }
    let r = |decoys| PqzTransferMulti {
        accept_token_key_exposure: accepted(TOKEN),
        signer: signer(&seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        key_version: 0,
        legs: vec![PqzLeg {
            to_ua: hx(&a),
            amount: "60".into(),
        }],
        decoys,
        decoy_fee: "0".into(),
        valid_until_block: 1000,
        envelope: env(),
        rebuilds: None,
        second_auditor: None,
    };
    let cf = s.confidential();
    assert!(
        cf.prepare_pqz_transfer_multi(r(1)).await.is_err(),
        "no candidate to draw"
    );
    let count = sel("uaCount(uint16)");
    let reads = c
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|q| q.contains(&count[2..]))
        .count();
    assert!(reads > 0, "the line's 0x0142 list read");
    assert!(cf.prepare_pqz_transfer_multi(r(0)).await.is_ok(), "control");
}

/// T26 B2-11: a chain profile disabling `pqz` refuses a PQZ debit (`KindDisabled`) before any read, proof or verdict request;
/// the control is every debit test above, on a chain profile that does not.
#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_pqz_refuses_before_any_read() {
    let c = fake();
    let url = serve(c.clone()).await;
    let mut pr = chain_profile(vec![endpoint(&url)]);
    pr.disabled_kinds = vec!["pqz".into()];
    let (s, seed, _) = sdk_with(pr).await;
    let a = ua_of(&s, &seed, 0).await;
    c.lock().unwrap().requests.clear();
    assert_eq!(
        code(
            s.confidential()
                .prepare_pqz_transfer(transfer(&seed, &a, "100"))
                .await
        ),
        "KindDisabled"
    );
    let calls = c
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|r| r.contains("eth_call"))
        .count();
    assert_eq!(calls, 0, "nothing read");
}

#[tokio::test(flavor = "multi_thread")]
async fn pqz_unshield_pairs() {
    use scaas_sdk::confidential::{PqzUnshield, PqzUnshieldUnwrap};
    let (s, seed, c, _, b, store) = debit_setup(false).await;
    let cf = s.confidential();
    let to = hx(&[3u8; 32]);
    let p = cf.prepare_pqz_unshield(PqzUnshield {
        accept_token_key_exposure: accepted(TOKEN),
        signer: signer(&seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        key_version: 0,
        recipient: to.clone(),
        amount: "7".into(),
        valid_until_block: 1000,
        envelope: env(),
    });
    let under = "0x5ca00000000000000000000000000000000000a1";
    let pu = cf.prepare_pqz_unshield_unwrap(PqzUnshieldUnwrap {
        accept_token_key_exposure: accepted(TOKEN),
        signer: signer(&seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "1".into(),
        key_version: 0,
        underlying: under.into(),
        recipient: to.clone(),
        amount: "7".into(),
        min_out: "5".into(),
        valid_until_block: 1000,
        envelope: env(),
    });
    // built as it is awaited: the second once the first passed (OPL-0005)
    let built: [std::pin::Pin<Box<dyn std::future::Future<Output = _> + Send + '_>>; 2] =
        [Box::pin(p), Box::pin(pu)];
    for (n, p) in built.into_iter().enumerate() {
        let p: Arc<scaas_sdk::op::Prepared> = p.await.unwrap();
        assert_eq!(p.entry(), DEBITS[4 + n]);
        let (m, d) = auth_of(&p);
        assert_eq!(
            (
                m["from"].as_str(),
                m["recipient"].as_str(),
                m["amount"].as_str(),
                m["op"].as_u64()
            ),
            (Some(hx(&b).as_str()), Some(to.as_str()), Some("7"), Some(2))
        );
        let (_, op) = relay(&s, &c, &store, p).await;
        assert_eq!(op["entry"], serde_json::json!(DEBITS[4 + n]));
        pqz_auth_ok(&op, &d);
        if n == 1 {
            assert_eq!(op["args"]["unwrap"]["minOut"].as_str(), Some("5"), "{op}");
            assert_eq!(op["args"]["unwrap"]["underlying"].as_str(), Some(under));
        }
    }
}

/// The verifier-mode token (round 3f): the facade's statement is the one the verifier sees and the holder's `pqzAuth` signs
/// (its header words, `bodyHash` over its body, `proofHash` over the proof), the arguments are its parts, the envelope word the binding folded by the
/// form, and the checked verdict is attached (at `submit`: CTR-PQZ-0081, core-l0 T5a).
#[tokio::test(flavor = "multi_thread")]
async fn pqz_auth_attached_by_the_facade() {
    use scaas_ua::facade::pqz::{
        bind_mode, envelope_binding, pqz_set, Mode, PqzEnvelope, Verification, V_BYTES,
    };
    let (s, seed, c, a, b, store) = debit_setup(true).await;
    let p = s
        .confidential()
        .prepare_pqz_transfer(transfer(&seed, &a, "100"))
        .await
        .unwrap();
    let (m, d) = auth_of(&p);
    let (_, op) = relay(&s, &c, &store, p).await;
    let asked = c.lock().unwrap().verdict_bodies.clone();
    assert_eq!(
        asked.len(),
        1,
        "the token's verifier asked for this debit's verdict"
    );
    let body: Value = serde_json::from_str(&asked[0]).unwrap();
    let stmt = unhex(body["statement"].as_str().unwrap());
    assert_eq!(
        m["bodyHash"].as_str(),
        Some(hx(&keccak256(&stmt[640..])).as_str()),
        "bodyHash over the statement"
    );
    // ARCH-POS-0033: the one signature binds the proof the verifier was asked about (signed after proving)
    let proof = unhex(body["proof"].as_str().unwrap());
    assert_eq!(
        m["proofHash"].as_str(),
        Some(hx(&keccak256(&proof)).as_str()),
        "proofHash over the proof"
    );
    for (k, i) in [
        ("opTag", 0),
        ("from", 5),
        ("to", 6),
        ("chainUid", 16),
        ("binding", 17),
        ("memoHash", 19),
    ] {
        assert_eq!(
            m[k].as_str(),
            Some(hx(&stmt[i * 32..i * 32 + 32]).as_str()),
            "{k}"
        );
    }
    pqz_auth_ok(&op, &d);
    // the arguments are the statement's parts: header ‖ pk_f ‖ pk_t ‖ T ‖ u ‖ v_t ‖ v_f
    let (pk, v) = (pqz_set().pk_len, V_BYTES);
    let off = 640 + 2 * pk + pk + v;
    let args = &op["args"]["args"];
    for (k, at, n) in [
        ("u", off, pk),
        ("vTo", off + pk, v),
        ("vFrom", off + pk + v, v),
    ] {
        assert_eq!(
            args[k].as_str(),
            Some(hx(&stmt[at..at + n]).as_str()),
            "{k}"
        );
    }
    assert_eq!(
        args["salt"].as_str(),
        Some(hx(&stmt[18 * 32 + 16..19 * 32]).as_str())
    );
    // the envelope word: the job's envelope bound (`envelope_binding`), then the form's mode folded (BUNDLE, OFFCHAIN fee 0)
    let e = &op["envelope"];
    let word = |x: &Value| -> W {
        let n: u128 = x
            .as_str()
            .map(|s| s.parse().unwrap())
            .unwrap_or_else(|| x.as_u64().unwrap().into());
        be(n as u64)
    };
    let zero = [0u8; 32];
    let pe = PqzEnvelope {
        from: b,
        batch: word(&e["batch"]),
        nonce: word(&e["nonce"]),
        valid_until: word(&e["validUntil"]),
        mode: word(&e["mode"]),
        relayer: zero,
        fee: word(&e["fee"]),
        fee_recipient: zero,
    };
    let uid: W = unhex(&uid()).try_into().unwrap();
    let binding = envelope_binding(CHAIN_ID, &uid, &a20(TOKEN), &pe);
    let want = bind_mode(
        &binding,
        Mode::Bundle,
        Verification::Offchain { verifier_fee: 0 },
    );
    assert_eq!(
        &stmt[17 * 32..18 * 32],
        &want[..],
        "the header's envelope word"
    );
    // the verdict the token's verifier signed over this statement and proof, checked and attached
    let pv = &op["args"]["pqz_verdict"];
    assert_eq!(pv["pqzVerifierEpoch"], serde_json::json!(EPOCH), "{op}");
    assert_eq!(body["proof"], op["args"]["proof"]);
    // a verifier that signs another statement: refused at `submit` (core-l0 G-1: the row's id answered, its state
    // `VerdictPending`, `refusal` the code), nothing sent
    let n = c.lock().unwrap().bodies.len();
    c.lock().unwrap().verdict_fn = None;
    c.lock().unwrap().verdict = Some((200, verdict_answer(&verdict_of(&hx(&stmt[32..64])), 7)));
    let p = s
        .confidential()
        .prepare_pqz_transfer(transfer(&seed, &a, "100"))
        .await
        .unwrap();
    let q = s
        .op()
        .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
        .await
        .unwrap();
    let op = s.op().submit(p, q).await.unwrap();
    assert_eq!(
        s.op().refusal(op).await.unwrap().as_deref(),
        Some("VerdictRefused")
    );
    let c = c.lock().unwrap();
    assert_eq!((c.sent.len(), c.bodies.len()), (0, n), "nothing more sent");
}

/// The proof runs off the async workers: on a one-worker runtime a `seeds()` call answers at once while the proof runs (the
/// words and the lane's nonce read, then no request while the facade proves).
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn proof_runs_off_the_async_workers() {
    use std::time::{Duration, Instant};
    let (s, seed, c, a, _, _) = debit_setup(false).await;
    let base = c.lock().unwrap().requests.len();
    let (s2, seed2) = (s.clone(), seed.clone());
    let job = tokio::spawn(async move {
        s2.confidential()
            .prepare_pqz_transfer(transfer(&seed2, &a, "100"))
            .await
    });
    let mut last = (base, Instant::now());
    while !job.is_finished() {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let n = c.lock().unwrap().requests.len();
        if n != last.0 {
            last = (n, Instant::now());
        } else if n > base && last.1.elapsed() > Duration::from_millis(150) {
            break;
        }
    }
    // the call on the runtime's one worker (the one the debit's task runs on)
    let t0 = Instant::now();
    let s3 = s.clone();
    tokio::spawn(async move { s3.vault().seeds().await })
        .await
        .unwrap()
        .unwrap();
    let took = t0.elapsed();
    assert!(!job.is_finished(), "the proof was still running");
    assert!(
        took < Duration::from_millis(300),
        "seeds answered while the proof ran: {took:?}"
    );
    job.await.unwrap().unwrap();
}

/// A proof of words the chain moved past (another debit after the read block): the node's refusal leaves the operation in
/// flight, never terminal; the user retries with fresh words.
#[tokio::test(flavor = "multi_thread")]
async fn stale_proof_is_not_terminal() {
    let (s, seed, c, a, _, store) = debit_setup(false).await;
    let p = s
        .confidential()
        .prepare_pqz_transfer(transfer(&seed, &a, "100"))
        .await
        .unwrap();
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let q = s
        .op()
        .quote(p.clone(), scaas_sdk::op::SubmitPath::SelfRelay { payer })
        .await
        .unwrap();
    // the chain moved after the read block: the signed debit's simulation reverts
    c.lock().unwrap().call_revert = true;
    let op = s.op().submit(p, q).await.unwrap();
    let mut st = s.op().state(op.clone()).await.unwrap();
    for _ in 0..100 {
        if st
            != (scaas_sdk::op::OpState::InFlight {
                detail: scaas_sdk::op::InFlight::Signed,
            })
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        st = s.op().state(op.clone()).await.unwrap();
    }
    assert_eq!(
        st,
        scaas_sdk::op::OpState::InFlight {
            detail: scaas_sdk::op::InFlight::SimRefused
        }
    );
    assert!(
        !st.is_terminal() && c.lock().unwrap().sent.is_empty(),
        "in flight, nothing sent"
    );
    let _ = store;
}

// --- P-T16-3: a native-id verifier; P-T16-5: every key version's balance ---

/// The EVM key `index` of the `pq_kat` seed, its 20-byte address, beside its wallet.
fn native_verifier(
    index: u32,
) -> (
    scaas_ua::wallet::Wallet,
    scaas_ua::wallet::NativeKey,
    [u8; 20],
) {
    use scaas_ua::wallet::Signer;
    let w = scaas_ua::wallet::Wallet::from_mnemonic(PQ_KAT, "").unwrap();
    let k = w
        .native_key(scaas_ua::wallet::Network::Evm, index, None)
        .unwrap();
    let scaas_ua::wallet::KeyRef::Native {
        address: Some(a), ..
    } = k.key_ref()
    else {
        panic!("an EVM key")
    };
    let a = a20(&a.to_ascii_lowercase());
    (w, k, a)
}

/// `m` signed by the EVM key `index` as a native-id verifier: `uaAuthDigest` under the registry's generation-`generation` domain.
fn native_answer(m: &Value, index: u32, generation: u32) -> Value {
    let uid: W = unhex(&uid()).try_into().unwrap();
    // the verdict's own token and chain (a verdict of another token or chain is signed as such: T3)
    let token = a20(m["token"].as_str().unwrap_or(TOKEN));
    let chain = m["chainId"].as_u64().unwrap_or(CHAIN_ID);
    let mut m = m.clone();
    m["chainId"] = chain.into();
    let d = scaas_ua::wallet::pqz_verdict_typed_data(&token, chain, &uid, &m)
        .unwrap()
        .digest()
        .unwrap();
    let (_w, k, _) = native_verifier(index);
    let dom = scaas_ua::Domain {
        generation,
        chain_id: CHAIN_ID,
        registry: a20(REGISTRY),
        chain_uid: uid,
    };
    let s = scaas_ua::wallet::ua_sig(
        &k,
        Some(&dom),
        &scaas_ua::purpose_tag("pqz-verdict").unwrap(),
        &d,
    )
    .unwrap();
    fake_verifier::answer(&m, "0x", &hx(&s.signature))
}

#[tokio::test(flavor = "multi_thread")]
async fn verdict_native_verifier() {
    let (s, c, psid) = verdict_setup(None, scaas_rpc::Policy::Failover).await;
    // the token names the EVM address of key 3 (a native id, no registry record)
    let (_w, _k, addr) = native_verifier(3);
    let mut id = [0u8; 32];
    id[12..].copy_from_slice(&addr);
    put(&c, TOKEN, &add(&root(), 13), &id);
    let m = verdict_of(&psid);
    // core-l0 cx E-8 (CTR-UA-0070): the domain of the bound registry's own `generation()`, read at the same block, and no
    // other (was any of the line's 1 to 16, merge review A2): the fake's registry answers 1
    c.lock().unwrap().verdict = Some((200, native_answer(&m, 3, 1)));
    let v = s.confidential().request_verdict(vreq()).await.unwrap();
    assert_eq!(
        (
            v["sig"]["keyData"].as_str(),
            v["sig"]["members"].as_array().map(Vec::len)
        ),
        (Some("0x"), Some(0)),
        "gen 1"
    );
    for g in [2, 3, 16, 17] {
        c.lock().unwrap().verdict = Some((200, native_answer(&m, 3, g)));
        assert_eq!(
            code(s.confidential().request_verdict(vreq()).await),
            "VerdictRefused",
            "gen {g} at a registry of generation 1"
        );
    }
    // a registry of generation 3: its domain only
    c.lock().unwrap().answers.push((
        REGISTRY.into(),
        hx(&keccak256(b"generation()")[..4]),
        hx(&be(3)),
    ));
    c.lock().unwrap().verdict = Some((200, native_answer(&m, 3, 3)));
    assert!(
        s.confidential().request_verdict(vreq()).await.is_ok(),
        "gen 3 at 3"
    );
    c.lock().unwrap().verdict = Some((200, native_answer(&m, 3, 1)));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused",
        "gen 1 at a registry of generation 3"
    );
    c.lock().unwrap().answers.pop();
    // another EOA's signature; key data beside it; the address holding code (ERC-1271, not checked off chain): refused
    c.lock().unwrap().verdict = Some((200, native_answer(&m, 4, 1)));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused",
        "another key"
    );
    let mut a = native_answer(&m, 3, 1);
    a["pqzVerdictSig"]["keyData"] = serde_json::json!("0x01");
    c.lock().unwrap().verdict = Some((200, a));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused",
        "key data"
    );
    c.lock().unwrap().verdict = Some((200, native_answer(&m, 3, 1)));
    c.lock().unwrap().code.insert(hx(&addr), "0x6000".into());
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused",
        "code at the address"
    );
    c.lock().unwrap().code.remove(&hx(&addr));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "Ok",
        "control again"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pqz_balance_all_versions() {
    // A holds version 0 (the migration's reference) and version 1 (the migrated credit pending)
    let (s, seed, c, r1) = one("A v1", 0).await;
    let r0 = row("A v0");
    pqz_state(&c, &ua_of(&s, &seed, 0).await, &r0);
    let all = s
        .confidential()
        .pqz_balance_all(req(&seed, 0, 7))
        .await
        .unwrap();
    let (v0, v1) = (
        r0["value"].to_string().parse::<u128>().unwrap(),
        r1["value"].to_string().parse::<u128>().unwrap(),
    );
    assert_eq!(all.versions.len(), 2);
    assert_eq!(
        (
            all.versions[0].amount.clone(),
            all.versions[1].amount.clone()
        ),
        (v0.to_string(), v1.to_string())
    );
    assert_eq!(all.amount, (v0 + v1).to_string());
    only_line_calls(&c);
    // M5 (review 2026-11-20), F3: both versions read at one final block: the block requests of two versions are those of
    // one version's read, and both name the same block
    let blocks = |c: &Fake| count(c, "eth_getBlockByNumber") + count(c, "eth_blockNumber");
    c.lock().unwrap().requests.clear();
    s.confidential()
        .pqz_balance(req(&seed, 0, 0))
        .await
        .unwrap();
    let one = blocks(&c);
    c.lock().unwrap().requests.clear();
    let all = s
        .confidential()
        .pqz_balance_all(req(&seed, 0, 7))
        .await
        .unwrap();
    assert_eq!(blocks(&c), one, "one block read for every version");
    assert_eq!(all.versions[0].block, all.versions[1].block);
}

/// Review F2 (CTR-UA-0070, accounts.md "Off-chain readers"): a holder whose key records a predecessor holds, read through the later
/// generation the token binds, is read at the PQZ home `holderOf` names, never the bound registry's storage alone. Control: with
/// no `holderOf` answer (a registry before the line) the bound registry is read and the moved records are not found. The
/// words module calls `eth_call` only in its two line reads.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_holder_in_predecessor_read_at_home() {
    const G1: &str = "0x5ca00000000000000000000000000000000000e1";
    let (s, seed, c, r) = one("B:", 1).await;
    let ua = ua_of(&s, &seed, 1).await;
    let v = r["request"]["keyVersion"].as_u64().unwrap();
    let (rec, ver) = (map(&be(v), &map(&ua, &be(2))), map(&ua, &be(17)));
    put(&c, G1, &rec, &w(&r["request"]["keyRecord"]));
    put(&c, G1, &ver, &w(&r["request"]["keyVersions"]));
    put(&c, REGISTRY, &rec, &[0; 32]);
    put(&c, REGISTRY, &ver, &[0; 32]);
    assert_eq!(
        code(s.confidential().pqz_balance(req(&seed, 1, v)).await),
        "LegKeyMismatch",
        "control: the bound registry alone"
    );
    holder_answer(&c, &ua, G1, 0x0131, G1);
    let b = s
        .confidential()
        .pqz_balance(req(&seed, 1, v))
        .await
        .unwrap();
    assert_eq!(b.amount, r["value"].to_string(), "read at the home");
    only_line_calls(&c);
    // the home another generation than the holder (merge review A4): read at the home, never at the holder
    const G2: &str = "0x5ca00000000000000000000000000000000000e2";
    put(&c, G2, &rec, &w(&r["request"]["keyRecord"]));
    put(&c, G2, &ver, &w(&r["request"]["keyVersions"]));
    put(&c, G1, &rec, &[0; 32]);
    put(&c, G1, &ver, &[0; 32]);
    c.lock().unwrap().answers.clear();
    holder_answer(&c, &ua, G1, 0x0131, G2);
    let b = s
        .confidential()
        .pqz_balance(req(&seed, 1, v))
        .await
        .unwrap();
    assert_eq!(
        b.amount,
        r["value"].to_string(),
        "read at the home, not the holder"
    );
    let words = include_str!("../src/confidential/words.rs");
    assert_eq!(
        words.matches("call_at(").count(),
        2,
        "holderOf and kindHome only"
    );
}

/// Review F2 (CTR-UA-0070): the token's verifier UA whose record a predecessor holds is read where `holderOf` names it; control:
/// with no answer the bound registry alone is read and its signature is refused (`VerdictRefused`).
#[tokio::test(flavor = "multi_thread")]
async fn verdict_verifier_in_predecessor_read_at_holder() {
    const G1: &str = "0x5ca00000000000000000000000000000000000e1";
    let (s, c, psid) = verdict_setup(None, scaas_rpc::Policy::Failover).await;
    let ua = verifier_key(7).1.ua().unwrap();
    let slot = map(&ua, &be(0));
    let rec: W = unhex(
        c.lock()
            .unwrap()
            .storage
            .get(&(REGISTRY.into(), hx(&slot)))
            .unwrap(),
    )
    .try_into()
    .unwrap();
    put(&c, G1, &slot, &rec);
    put(&c, REGISTRY, &slot, &[0; 32]);
    c.lock().unwrap().verdict = Some((200, verdict_answer(&verdict_of(&psid), 7)));
    assert_eq!(
        code(s.confidential().request_verdict(vreq()).await),
        "VerdictRefused",
        "control: the bound registry alone"
    );
    holder_answer(
        &c,
        &ua,
        G1,
        0x0108,
        "0x0000000000000000000000000000000000000000",
    );
    let v = s.confidential().request_verdict(vreq()).await.unwrap();
    assert_eq!(v["pqzVerdict"]["pqzVerifierEpoch"], EPOCH);
    only_line_calls(&c);
}

/// The round's merge review A4 (CTR-UA-0070): a debit's recipient whose key records a predecessor holds is read at its PQZ home
/// (`holderOf` of the recipient on the bound registry); control: with no answer the bound registry alone is read, and the
/// recipient's key is missing there: refused before anything is signed.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_recipient_in_predecessor_read_at_home() {
    const G1: &str = "0x5ca00000000000000000000000000000000000e1";
    let (s, seed, c, a, _b, _store) = debit_setup(false).await;
    let r = row("A v1");
    let v = r["request"]["keyVersion"].as_u64().unwrap();
    let (rec, ver) = (map(&be(v), &map(&a, &be(2))), map(&a, &be(17)));
    put(&c, G1, &rec, &w(&r["request"]["keyRecord"]));
    put(&c, G1, &ver, &w(&r["request"]["keyVersions"]));
    put(&c, REGISTRY, &rec, &[0; 32]);
    put(&c, REGISTRY, &ver, &[0; 32]);
    assert!(
        s.confidential()
            .prepare_pqz_transfer(transfer(&seed, &a, "100"))
            .await
            .is_err(),
        "control: the bound registry alone has no key of the recipient"
    );
    holder_answer(&c, &a, G1, KIND, G1);
    s.confidential()
        .prepare_pqz_transfer(transfer(&seed, &a, "100"))
        .await
        .unwrap();
}

/// A2-4: on an `OFFCHAIN` token the holder's key need not be proven (`PqzCore._usable`: `proven || OFFCHAIN`, the holder's
/// check too): B's unproven scoped record still reads its balance and debits; the same record on a `PRECOMPILE` token is
/// `LegKeyMismatch` (the balance test's refusal).
#[tokio::test(flavor = "multi_thread")]
async fn offchain_holder_key_need_not_be_proven() {
    let (s, seed, c, a, b, _) = debit_setup(true).await;
    let at = scoped(&b, 0).0;
    let slot = (REGISTRY.to_ascii_lowercase(), hx(&at));
    let mut k: W = unhex(&c.lock().unwrap().storage[&slot]).try_into().unwrap();
    assert_eq!(k[11], 1);
    k[11] = 0;
    put(&c, REGISTRY, &at, &k);
    assert_eq!(
        s.confidential()
            .pqz_balance(PqzBalanceRequest {
                accept_token_key_exposure: accepted(TOKEN),
                ..req(&seed, 1, 0)
            })
            .await
            .unwrap()
            .amount,
        "257"
    );
    s.confidential()
        .prepare_pqz_transfer(transfer(&seed, &a, "100"))
        .await
        .unwrap();
}

/// `rows` with the transaction row at Ethereum's figures (T26 B2-1: the SDK carries no gas figure; a test's table does).
fn with_tx(mut rows: scaas_sdk::GasRows) -> scaas_sdk::GasRows {
    let tx = scaas_sdk::GasBase {
        variant: None,
        per_item_also: None,
        entry: "transaction".into(),
        kind: "evm".into(),
        fresh: false,
        gas: 21_000,
        per_byte: Some(scaas_sdk::GasPerByte {
            input: "calldata".into(),
            gas: 64,
            regular: None,
            measured_max: None,
        }),
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    };
    // the check of a verdict is held to the chain's limits, a new slot's gas among them
    rows.base.push(scaas_sdk::GasBase {
        entry: "transaction.standard".into(),
        per_item: Some(scaas_sdk::GasPerItem {
            item: "slots".into(),
            gas: 0,
            regular: None,
            measured_max: None,
        }),
        ..tx.clone()
    });
    rows.base.push(tx);
    rows
}

// --- X-PQZ-1, ZP-CZT-1 (core-l0 T5a; CLI-SDK-0010's order, owner 2026-12-03): `prepare` makes every request before the facade
// proves and none after it, so its requests are the same for every outcome of the decryption; an `OFFCHAIN` verdict is
// `submit`'s ---

/// The chain requests since the last clear: method and parameters (the ids dropped).
fn trace(c: &Fake) -> Vec<Value> {
    log(c)
        .into_iter()
        .map(|r| serde_json::json!([r["method"], r["params"]]))
        .collect()
}

/// The outcome of `f` on a cleared fake: its code, the chain requests it made and how many verifier bodies.
async fn traced<T>(
    c: &Fake,
    f: impl std::future::Future<Output = Result<T, SdkError>>,
) -> (&'static str, Vec<Value>, usize) {
    {
        let mut cc = c.lock().unwrap();
        cc.requests.clear();
        cc.verdict_bodies.clear();
    }
    let r = code(f.await);
    let v = c.lock().unwrap().verdict_bodies.len();
    (r, trace(c), v)
}

/// The debit of op `op` (1 a single transfer, 7 an op 7, 11 and 17 their compact forms, 2 an unshield, 3 an unshield-unwrap) of
/// `amount` by B (to A).
async fn debit(
    s: &Arc<Sdk>,
    seed: &str,
    to: &W,
    op: u8,
    amount: &str,
) -> Result<Arc<scaas_sdk::op::Prepared>, SdkError> {
    debit_with(s, seed, to, op, amount, accepted(TOKEN)).await
}

/// [`debit`] with `accept` as the holder's word on the exposure of its key of the token.
async fn debit_with(
    s: &Arc<Sdk>,
    seed: &str,
    to: &W,
    op: u8,
    amount: &str,
    accept: Option<scaas_sdk::confidential::AcceptPqzTokenKeyExposure>,
) -> Result<Arc<scaas_sdk::op::Prepared>, SdkError> {
    use scaas_sdk::confidential::{PqzLeg, PqzTransferMulti, PqzUnshield, PqzUnshieldUnwrap};
    let cf = s.confidential();
    match op {
        3 => {
            cf.prepare_pqz_unshield_unwrap(PqzUnshieldUnwrap {
                accept_token_key_exposure: accept,
                signer: signer(seed, 1),
                chain: "local".into(),
                token: TOKEN.into(),
                batch: "0".into(),
                key_version: 0,
                underlying: "0x5ca00000000000000000000000000000000000a1".into(),
                recipient: hx(&[3u8; 32]),
                amount: amount.into(),
                min_out: "5".into(),
                valid_until_block: 1000,
                envelope: env(),
            })
            .await
        }
        1 | 11 => {
            let t = scaas_sdk::confidential::PqzTransfer {
                accept_token_key_exposure: accept,
                ..transfer(seed, to, amount)
            };
            match op {
                1 => cf.prepare_pqz_transfer(t).await,
                _ => cf.prepare_pqz_transfer_compact(t).await,
            }
        }
        7 | 17 => {
            let t = PqzTransferMulti {
                accept_token_key_exposure: accept,
                signer: signer(seed, 1),
                chain: "local".into(),
                token: TOKEN.into(),
                batch: "0".into(),
                key_version: 0,
                legs: vec![PqzLeg {
                    to_ua: hx(to),
                    amount: amount.into(),
                }],
                decoys: 0,
                decoy_fee: "0".into(),
                valid_until_block: 1000,
                envelope: env(),
                rebuilds: None,
                second_auditor: None,
            };
            match op {
                7 => cf.prepare_pqz_transfer_multi(t).await,
                _ => cf.prepare_pqz_transfer_multi_compact(t).await,
            }
        }
        _ => {
            cf.prepare_pqz_unshield(PqzUnshield {
                accept_token_key_exposure: accept,
                signer: signer(seed, 1),
                chain: "local".into(),
                token: TOKEN.into(),
                batch: "0".into(),
                key_version: 0,
                recipient: hx(&[3u8; 32]),
                amount: amount.into(),
                valid_until_block: 1000,
                envelope: env(),
            })
            .await
        }
    }
}

/// Spec §7.1: an unshield's recipient and an unwrap leg's are under the receiver rule the token runs, checked before the balance is
/// read (an amount above it answers the same) and before the proof; a signing kind passes.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_unshield_to_a_derived_recipient() {
    let (s, seed, c, a, _, _) = debit_setup(false).await;
    let to = hx(&[3u8; 32]);
    for (kind, want) in [
        (None, "ReceiverUnregistered"),
        (Some(0x0142), "ReceiverKindNotAccepted"),
        (Some(0x0140), "ReceiverKindNotAccepted"),
        (Some(0x0102), "Ok"),
        (Some(0x0141), "Ok"),
    ] {
        fake_chain::holds(&c, REGISTRY, &to, kind);
        for op in [2, 3] {
            let r = debit(&s, &seed, &a, op, "100").await;
            assert_eq!(code(r), want, "{op}: {kind:?}");
            if want != "Ok" {
                let r = debit(&s, &seed, &a, op, "258").await;
                assert_eq!(code(r), want, "{op}: {kind:?}, above the balance");
            }
        }
    }
    // each is asked of the token that pays it, on that one's own registry's line (CTR-UA-0073)
    const UNDERLYING: &str = "0x5ca00000000000000000000000000000000000a1";
    let line = ["0x5ca00000000000000000000000000000000000d3", REGISTRY];
    let late = "ReceiverUnregistered";
    for (token, underlying, want) in [(1, 2, [late, "Ok"]), (2, 1, ["Ok", late])] {
        for (contract, serves) in [(TOKEN, token), (UNDERLYING, underlying)] {
            fake_chain::serves(&c, &line, (contract, serves), (&to, 2, 0x0101));
        }
        for (op, want) in [2, 3].into_iter().zip(want) {
            let r = debit(&s, &seed, &a, op, "100").await;
            assert_eq!(code(r), want, "{op}: {token} {underlying}");
        }
    }
}

/// X-PQZ-1 (P1; OPL-0007): each of the six debits (core-l0 Fable D-8 / cx E-15) of an amount B holds (100 of
/// 257) and one it does not (258) make the same requests; the second is the facade's refusal. On a `PRECOMPILE` and on an
/// `OFFCHAIN` token, where no verifier is asked in `prepare`.
#[tokio::test(flavor = "multi_thread")]
async fn prepare_requests_equal_for_every_outcome() {
    for offchain in [false, true] {
        let (s, seed, c, a, _, _) = debit_setup(offchain).await;
        // the pool's first contact (its chain pin) is a session's, not an operation's
        let _ = debit(&s, &seed, &a, 2, "258").await;
        for op in [1u8, 11, 7, 17, 2, 3] {
            let (ok, t_ok, v_ok) = traced(&c, debit(&s, &seed, &a, op, "100")).await;
            let (no, t_no, v_no) = traced(&c, debit(&s, &seed, &a, op, "258")).await;
            assert_eq!(
                (ok, no),
                ("Ok", "Argument"),
                "op {op}, offchain {offchain}: covered, uncovered"
            );
            assert_eq!(
                (v_ok, v_no),
                (0, 0),
                "op {op}, offchain {offchain}: no verifier request in prepare"
            );
            assert!(!t_ok.is_empty());
            assert!(
                t_ok == t_no,
                "op {op}, offchain {offchain}: the requests of prepare are the same for both outcomes ({} and {})",
                t_ok.len(),
                t_no.len()
            );
        }
    }
}

/// core-l0 G-1 (cx G-1 / cx D-1; ARCH-POS-0013): a covered debit's `prepare` and its review quotes on the gateway and the
/// self-relay path, the holder leaving without confirming, make the same requests (chain, gateway, verifier) as an uncovered
/// one's refused `prepare`: the quote of a decrypting operation reads nothing; `submit` checks after the holder confirms.
/// The six debits, on a `PRECOMPILE` and an `OFFCHAIN` token, and on `OpStack` and
/// `InEstimate` chain profiles (the L1 figure computed locally from the probes `prepare` read).
#[tokio::test(flavor = "multi_thread")]
async fn review_quote_requests_equal_for_every_outcome() {
    use scaas_sdk::op::SubmitPath;
    use scaas_sdk::L1Fee::{InEstimate, Linea, OpStack};
    for (offchain, l1) in [
        (false, None),
        (true, None),
        (false, Some(OpStack)),
        (false, Some(InEstimate)),
        (false, Some(Linea)),
    ] {
        let (s, seed, c, a, _, _) = debit_setup_l1(offchain, l1).await;
        // the pool's first contact (its chain pin) is a session's, not an operation's
        let _ = debit(&s, &seed, &a, 2, "258").await;
        for op in [1u8, 11, 7, 17, 2, 3] {
            let reviewed = async {
                let p = debit(&s, &seed, &a, op, "100").await?;
                let g = s.op().quote(p.clone(), SubmitPath::Gateway).await?;
                let r = s
                    .op()
                    .quote(
                        p,
                        SubmitPath::SelfRelay {
                            payer: payer_of(&seed),
                        },
                    )
                    .await?;
                Ok::<_, SdkError>((g, r))
            };
            c.lock().unwrap().gateway_gets = 0;
            let (ok, t_ok, v_ok) = traced(&c, reviewed).await;
            let g_ok = std::mem::take(&mut c.lock().unwrap().gateway_gets);
            let (no, t_no, v_no) = traced(&c, debit(&s, &seed, &a, op, "258")).await;
            let g_no = std::mem::take(&mut c.lock().unwrap().gateway_gets);
            assert_eq!(
                (ok, no),
                ("Ok", "Argument"),
                "op {op}, offchain {offchain}: covered and quoted, uncovered"
            );
            assert_eq!(
                (v_ok, g_ok),
                (v_no, g_no),
                "op {op}, offchain {offchain}: the verifier's and the gateways' requests"
            );
            assert!(
                t_ok == t_no,
                "op {op}, offchain {offchain}: prepare and its quotes, prepare refused: the same chain requests ({} and {})",
                t_ok.len(),
                t_no.len()
            );
        }
    }
}

/// core-l0 G-1: the review quote of a decrypting operation reads nothing of the self-relay payer, so `submit`, after the
/// holder confirms, checks its code (a delegated payer `PayerDelegated`, nothing sent) and signs at its nonce read then.
#[tokio::test(flavor = "multi_thread")]
async fn decrypting_self_relay_payer_checked_at_submit() {
    use scaas_sdk::op::SubmitPath;
    let (s, seed, c, a, _, _) = debit_setup(false).await;
    let path = SubmitPath::SelfRelay {
        payer: payer_of(&seed),
    };
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = s.op().quote(p.clone(), path.clone()).await.unwrap();
    let from = q.payer.clone().unwrap().to_ascii_lowercase();
    c.lock()
        .unwrap()
        .code
        .insert(from.clone(), format!("0xef0100{}", "11".repeat(20)));
    assert_eq!(code(s.op().submit(p, q).await), "PayerDelegated");
    assert!(c.lock().unwrap().sent.is_empty(), "nothing sent");
    {
        let mut cc = c.lock().unwrap();
        cc.code.remove(&from);
        cc.tx_count = 7;
    }
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = s.op().quote(p.clone(), path).await.unwrap();
    assert_eq!(q.tx_nonce, 0, "the review quote read no nonce");
    s.op().submit(p, q).await.unwrap();
    assert!(until(&c, |c| !c.sent.is_empty()).await, "sent");
    assert_eq!(tx_nonces(&c), vec![7], "the payer's nonce read at submit");
}

/// The SDK of [`debit_setup`] on a `Linea` chain profile whose blocks carry the header's two costs, the holders' signature bytes
/// counted as the reference rows count them: a signed call is no longer than its quote took it.
async fn linea_setup(offchain: bool) -> (Arc<Sdk>, String, Fake, W) {
    let (c, mut pr) = debit_chain(offchain, Some(scaas_sdk::L1Fee::Linea)).await;
    for v in &mut pr.gas.verify {
        v.sig_bytes = 6_000;
    }
    c.lock().unwrap().extra_data = fake_chain::linea_header();
    let (s, seed, c, a, _, _) = debit_on(c, pr, offchain).await;
    (s, seed, c, a)
}

fn own_path(seed: &str) -> scaas_sdk::op::SubmitPath {
    scaas_sdk::op::SubmitPath::SelfRelay {
        payer: payer_of(seed),
    }
}

/// The fees of the last transaction the fake received: `(priority, maximum)`, and its gas limit.
fn last_fees(c: &Fake) -> ((u64, u64), u64) {
    let c = c.lock().unwrap();
    let raw = unhex(c.sent.last().expect("a transaction"));
    let at = |n| fake_chain::rlp_uint_at(&raw[1..], n);
    ((at(2), at(3)), at(4))
}

/// docs/clients/scaas-sdk.md#linea-local-quote, points 2 and 3: a debit's quote on a `Linea` chain has the chain's priority fee for its
/// own length, from the header its prepare read, with no request. Two proofs of one form differ by some bytes; the content of equal
/// lengths is the Zether test's. The control: the same debit with no `l1_fee` shows the chain's own fees.
#[tokio::test(flavor = "multi_thread")]
async fn linea_debit_is_priced_from_the_header() {
    let (s, seed, c, a) = linea_setup(false).await;
    let (plain, seed_p, c_p, a_p, ..) = debit_setup(false).await;
    let wei = |s: &str| s.parse::<u128>().unwrap();
    let mut seen = vec![];
    for (op, amount) in [(1, "100"), (7, "100")] {
        let p = debit(&s, &seed, &a, op, amount).await.unwrap();
        assert!(!p.review().iter().any(|f| f.name == "warning.networkFee"));
        c.lock().unwrap().requests.clear();
        let q = s.op().quote(p, own_path(&seed)).await.unwrap();
        assert!(c.lock().unwrap().requests.is_empty(), "no request");
        // the fixture's rows: 21,000, the debit's 100,000 and 64 a byte
        let n = (q.regular_gas - 121_000) / 64;
        assert!(n > 10_000 && q.regular_gas == 121_000 + 64 * n, "{n}");
        let asked = fake_chain::linea_priority(n, q.regular_gas);
        assert_eq!(wei(&q.max_priority_fee_per_gas), asked, "{op}, {amount}");

        let p = debit(&plain, &seed_p, &a_p, op, amount).await.unwrap();
        let own = plain.op().quote(p, own_path(&seed_p)).await.unwrap();
        let tip = wei(&own.max_priority_fee_per_gas);
        assert!(tip < asked, "the control: {tip}");
        let max = wei(&own.max_fee_per_gas) + asked - tip;
        assert_eq!(wei(&q.max_fee_per_gas), max, "raised by as much");
        assert_eq!(wei(&q.max_cost), u128::from(q.gas_limit) * max);
        seen.push((n, asked * u128::from(q.regular_gas)));
    }
    seen.sort_unstable();
    assert!(
        seen[0].0 < seen[1].0 && seen[0].1 < seen[1].1,
        "the longer one costs more"
    );
    assert!(c_p.lock().unwrap().sent.is_empty());

    // the chain's own fee where it is the higher one
    c.lock().unwrap().prio = 1_000_000_000;
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = s.op().quote(p, own_path(&seed)).await.unwrap();
    assert_eq!(q.max_priority_fee_per_gas, "1000000000");
}

/// Points 4 and 5: a debit whose signed call costs what was confirmed is sent with the fees the chain asked. Above it, by one wei,
/// nothing is sent: it answers the new quote, stays an operation that may land and holds its lane's nonce, and goes out once the new
/// quote is confirmed. On a `PRECOMPILE` and an `OFFCHAIN` token, whose call is made after its verdict.
#[tokio::test(flavor = "multi_thread")]
async fn linea_debit_above_its_quote_waits_for_a_new_one() {
    for offchain in [false, true] {
        let (s, seed, c, a) = linea_setup(offchain).await;
        let op = s.op();
        let quoted = async || {
            let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
            let q = s.op().quote(p.clone(), own_path(&seed)).await.unwrap();
            (p, q)
        };
        let fee = 90_000_000u128;
        c.lock().unwrap().linea = Some(fake_chain::linea_asks(fee));
        c.lock().unwrap().tx_count = 7;
        let (p, mut q) = quoted().await;
        let cost = u128::from(q.gas_limit) * fee;
        q.max_cost = (cost - 1).to_string();
        c.lock().unwrap().requests.clear();
        let id = op.submit(p, q).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let asked = c.lock().unwrap().requests.concat();
        assert!(asked.contains("linea_estimateGas"), "{offchain}");
        assert!(!asked.contains("eth_sendRawTransaction"), "{offchain}");
        assert_eq!(
            op.refusal(id.clone()).await.unwrap().as_deref(),
            Some("QuoteRaised"),
            "{offchain}"
        );
        let refused = OpState::InFlight {
            detail: InFlight::SimRefused,
        };
        assert_eq!(op.state(id.clone()).await.unwrap(), refused);
        let new = op.raised_quote(id.clone()).await.unwrap().unwrap();
        assert_eq!(new.max_cost, cost.to_string(), "{offchain}");
        assert_eq!(new.max_fee_per_gas, fee.to_string());

        // the endpoint has the call: nothing stands beside it, nobody drops it, and nothing but the person's word sends it
        let beside = debit(&s, &seed, &a, 1, "100").await;
        assert_eq!(code(beside), "LaneCommitted", "{offchain}");
        assert_eq!(code(op.drop_unsent(id.clone()).await), "Argument");
        assert_eq!(op.resume().await.unwrap(), 0);
        // it went up again meanwhile: another quote, not sent either
        c.lock().unwrap().linea = Some(fake_chain::linea_asks(fee + 1));
        match op.resend(id.clone(), new.clone()).await {
            Err(SdkError::QuoteRaised(q)) => {
                assert_eq!(q.max_fee_per_gas, (fee + 1).to_string());
                let kept = op.raised_quote(id.clone()).await.unwrap();
                assert_eq!(kept, Some(*q), "{offchain}");
            }
            r => panic!("{offchain}: {r:?}"),
        }
        assert!(c.lock().unwrap().sent.is_empty(), "{offchain}");
        c.lock().unwrap().linea = Some(fake_chain::linea_asks(fee));
        op.resend(id.clone(), new).await.unwrap();
        assert!(until(&c, |c| !c.sent.is_empty()).await, "{offchain}");
        assert_eq!(last_fees(&c).0, (fee as u64, fee as u64));
        assert_eq!(tx_nonces(&c), vec![7], "read when it is signed");
        assert_eq!(op.raised_quote(id.clone()).await.unwrap(), None);
        assert_eq!(op.refusal(id).await.unwrap(), None);

        // the control: at the confirmed cost it is sent, with the fees the chain asked
        let (s, seed, c, a) = linea_setup(offchain).await;
        c.lock().unwrap().linea = Some(fake_chain::linea_asks(fee));
        let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
        let mut q = s.op().quote(p.clone(), own_path(&seed)).await.unwrap();
        q.max_cost = (u128::from(q.gas_limit) * fee).to_string();
        s.op().submit(p, q.clone()).await.unwrap();
        assert!(until(&c, |c| !c.sent.is_empty()).await, "{offchain}");
        assert_eq!(last_fees(&c), ((fee as u64, fee as u64), q.gas_limit));
    }
}

/// Point 5: what nobody confirmed ends as any operation that may land: by its lane's nonce, or by its deadline; the next debit is then
/// built.
#[tokio::test(flavor = "multi_thread")]
async fn linea_unconfirmed_debit_ends_by_a_chain_fact() {
    for spent in [true, false] {
        let (s, seed, c, a) = linea_setup(false).await;
        c.lock().unwrap().linea = Some(fake_chain::linea_asks(1 << 40));
        let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
        let q = s.op().quote(p.clone(), own_path(&seed)).await.unwrap();
        let id = s.op().submit(p, q).await.unwrap();
        assert_eq!(
            code(debit(&s, &seed, &a, 1, "100").await),
            "LaneCommitted",
            "the control"
        );
        match spent {
            true => drop(c.lock().unwrap().nonces.insert(TOKEN.into(), 1)),
            false => c.lock().unwrap().timestamp += 100_000,
        }
        let end = s.op().state(id.clone()).await.unwrap();
        match spent {
            true => assert!(matches!(end, OpState::Consumed { .. }), "{end:?}"),
            false => assert!(matches!(end, OpState::Expired { .. }), "{end:?}"),
        }
        assert_eq!(s.op().raised_quote(id).await.unwrap(), None);
    }
}

/// Point 6: a header of another version, or with a tail that is not zero, gives no number: the review says so in words, and the cost
/// is asked once the call has one, however small.
#[tokio::test(flavor = "multi_thread")]
async fn linea_debit_of_an_unread_header_is_asked_twice() {
    let (s, seed, c, a) = linea_setup(false).await;
    let (head, op) = (fake_chain::linea_header(), s.op());
    c.lock().unwrap().linea = Some(fake_chain::linea_asks(1));
    for other in [
        format!("0x02{}", &head[4..]),
        format!("{}01", &head[..head.len() - 2]),
    ] {
        c.lock().unwrap().extra_data = other;
        let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
        let said = p.review();
        let line = said.iter().find(|f| f.name == "warning.networkFee");
        let line = line.expect("the review's word").value.clone();
        assert!(line.contains("only once the proof is made"), "{line}");
        assert!(!line.contains(|c: char| c.is_ascii_digit()), "{line}");
        let q = op.quote(p, own_path(&seed)).await.unwrap();
        assert_eq!(q.max_cost, "", "no number");
    }
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = op.quote(p.clone(), own_path(&seed)).await.unwrap();
    let id = op.submit(p, q).await.unwrap();
    let new = op.raised_quote(id.clone()).await.unwrap().expect("asked");
    assert_eq!(new.max_cost, new.gas_limit.to_string());
    assert!(c.lock().unwrap().sent.is_empty());
    op.resend(id, new).await.unwrap();
    assert!(until(&c, |c| !c.sent.is_empty()).await);
}

/// The rows of `store`'s operation state (none when no state was written).
async fn rows(store: &Arc<MemoryStore>) -> Vec<Value> {
    use scaas_sdk::vault::SecureStore;
    let Some(item) = store.get("sdk.state".into(), "test".into()).await.unwrap() else {
        return vec![];
    };
    let st: Value = serde_json::from_slice(&item.bytes).unwrap();
    st["ops"].as_array().unwrap().clone()
}

/// PQP-0114: what the review of `p` says its verifier learns; one line or none.
fn learns(p: &scaas_sdk::op::Prepared) -> Option<String> {
    let of = p
        .review()
        .into_iter()
        .filter(|f| f.name == "verifier.learns");
    let mut of: Vec<String> = of.map(|f| f.value).collect();
    assert!(of.len() < 2, "one line");
    of.pop()
}

/// CLI-SDK-0010 (T5a property 4): an `OFFCHAIN` debit is prepared without a verdict and reviews its commitment `at-send`;
/// `submit` asks the verifier after the write ahead and attaches the checked verdict before the node gets the job. A refused
/// verdict is `VerdictRefused`: nothing sent, the written-ahead row kept, the verdict asked again at `resume`.
#[tokio::test(flavor = "multi_thread")]
async fn offchain_verdict_asked_at_submit() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    assert_eq!(c.lock().unwrap().verdict_bodies.len(), 0, "none in prepare");
    assert!(
        p.review()
            .iter()
            .any(|f| f.name == "commitment" && f.value == "at-send"),
        "the commitment reviewed"
    );
    // PQP-0097: and why, as the refusal of a pool call names it
    assert!(
        p.review()
            .iter()
            .any(|f| f.name == "commitment.reason" && f.value == "signer-path-unconfigured"),
        "no `pqz_signers`: the reason reviewed"
    );
    // PQP-0114: before the request is made, the common line and the payment's; the token has its own key and no opening
    let said = learns(&p).expect("the verifier's line");
    for words in [
        "its RPC nodes",
        "only while it has not recovered",
        "that this UA makes it",
    ] {
        assert!(said.contains(words), "{words}: {said}");
    }
    assert!(!said.contains("learn no amount"), "{said}");
    let (_, op) = relay(&s, &c, &store, p).await;
    assert_eq!(
        c.lock().unwrap().verdict_bodies.len(),
        1,
        "asked once, at submit"
    );
    assert_eq!(
        op["args"]["pqz_verdict"]["pqzVerifierEpoch"],
        serde_json::json!(EPOCH),
        "{op}"
    );
    // a verifier answering for another statement: refused (core-l0 G-1: the row's id answered, `refusal` the code), nothing
    // sent, the row kept
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let psid = row("B:")["request"]["psid"].as_str().unwrap().to_string();
    {
        let mut cc = c.lock().unwrap();
        cc.verdict_fn = None;
        cc.verdict = Some((200, verdict_answer(&verdict_of(&psid), 7)));
    }
    let q = s
        .op()
        .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
        .await
        .unwrap();
    let n = c.lock().unwrap().bodies.len();
    let op = s.op().submit(p.clone(), q).await.unwrap();
    assert_eq!(
        s.op().refusal(op).await.unwrap().as_deref(),
        Some("VerdictRefused")
    );
    assert_eq!(c.lock().unwrap().bodies.len(), n, "zero sends");
    let kept = rows(&store).await;
    let kept = kept
        .iter()
        .find(|r| r["digest"] == serde_json::json!(p.id()))
        .expect("the written-ahead row kept");
    assert_eq!(kept["state"], "signed");
    // a user's `resend` of the row without its verdict sends nothing either
    let q = s
        .op()
        .quote(
            debit(&s, &seed, &a, 1, "100").await.unwrap(),
            scaas_sdk::op::SubmitPath::Gateway,
        )
        .await
        .unwrap();
    let _ = s.op().resend(kept["op"].as_str().unwrap().into(), q).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        c.lock().unwrap().bodies.len(),
        n,
        "no send without a verdict"
    );
    // the verifier answers again: `resume` asks, attaches and sends
    c.lock().unwrap().verdict_fn = Some(verifier_answers);
    assert_eq!(s.op().resume().await.unwrap(), 1);
    let mut body = None;
    for _ in 0..100 {
        if let Some(b) = c.lock().unwrap().bodies.get(n) {
            body = Some(b.clone());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let body: Value = serde_json::from_str(&body.expect("sent after resume")).unwrap();
    assert_eq!(
        body["op"]["args"]["pqz_verdict"]["pqzVerifierEpoch"],
        serde_json::json!(EPOCH)
    );
}

/// CTR-PQZ-0082 (job-api.md#pqz-proof-carry): on a token that takes a proof by its hash every debit's job names it, the proof still beside
/// it; a token that takes it whole has no such field in its job. What tells them apart is a word the debit reads anyway. A verdict over
/// another proof's hash is refused, nothing sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_hash_tokens_debit_names_its_proof() {
    for hash in [false, true] {
        let (s, seed, c, a, _, store) = debit_setup(true).await;
        if hash {
            hash_token(&c);
        }
        for op in [1, 2, 3, 7, 11, 17] {
            let p = debit(&s, &seed, &a, op, "100").await.unwrap();
            let (_, job) = relay(&s, &c, &store, p).await;
            pqz_made::carried(&job, hash);
        }
        let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
        c.lock().unwrap().verdict_fn = Some(|body| {
            let mut other = body.clone();
            other["proof"] = "0xb8".into();
            verifier_answers(&other)
        });
        let (o, path) = (s.op(), scaas_sdk::op::SubmitPath::Gateway);
        let q = o.quote(p.clone(), path).await.unwrap();
        let n = c.lock().unwrap().bodies.len();
        let op = s.op().submit(p, q).await.unwrap();
        let why = s.op().refusal(op).await.unwrap();
        assert_eq!(why.as_deref(), Some("VerdictRefused"), "{hash}");
        assert_eq!(c.lock().unwrap().bodies.len(), n, "{hash}: zero sends");
    }
}

// --- core-l0 D-1, E-1, G-1, G-4, G-5, cx G-2 / D-4: an `OFFCHAIN` debit written ahead, its verdict later ---

/// The verifier of index 7 answering for 10 s past the margin only: a verdict that expires before a retry.
fn short_answers(body: &Value) -> (u16, Value) {
    let (st, pr) = (
        unhex(body["statement"].as_str().unwrap()),
        unhex(body["proof"].as_str().unwrap()),
    );
    let m = serde_json::json!({"token": TOKEN, "chainId": CHAIN_ID, "proofSystemId": hx(&st[32..64]),
        "statementHash": hx(&keccak256(&st)), "proofHash": hx(&keccak256(&pr)), "pqzVerifierEpoch": EPOCH,
        "validUntil": now() + 190});
    (200, verdict_answer(&m, 7))
}

/// The verifier of index 7 at the token's next epoch (`EPOCH + 1`).
fn next_epoch_answers(body: &Value) -> (u16, Value) {
    let (st, pr) = (
        unhex(body["statement"].as_str().unwrap()),
        unhex(body["proof"].as_str().unwrap()),
    );
    let m = serde_json::json!({"token": TOKEN, "chainId": CHAIN_ID, "proofSystemId": hx(&st[32..64]),
        "statementHash": hx(&keccak256(&st)), "proofHash": hx(&keccak256(&pr)), "pqzVerifierEpoch": EPOCH + 1,
        "validUntil": now() + 600});
    (200, verdict_answer(&m, 7))
}

fn payer_of(seed: &str) -> KeyRef {
    KeyRef::Native {
        seed: seed.into(),
        network: "evm".into(),
        index: 0,
    }
}

/// Waits (5 s at most) until `f` holds on the fake.
async fn until(c: &Fake, f: impl Fn(&fake_chain::Chain) -> bool) -> bool {
    for _ in 0..100 {
        if f(&c.lock().unwrap()) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    f(&c.lock().unwrap())
}

/// The payer nonce of each self-relay transaction the fake received, in order.
fn tx_nonces(c: &Fake) -> Vec<u64> {
    c.lock()
        .unwrap()
        .sent
        .iter()
        .map(|r| {
            let raw = unhex(r);
            assert_eq!(raw[0], 2, "an EIP-1559 transaction");
            fake_chain::rlp_uint_at(&raw[1..], 1)
        })
        .collect()
}

/// The row of `op` in `store`.
async fn row_of(store: &Arc<MemoryStore>, op: &str) -> Option<Value> {
    rows(store)
        .await
        .into_iter()
        .find(|r| r["op"] == serde_json::json!(op))
}

fn verdict_pending() -> scaas_sdk::op::OpState {
    scaas_sdk::op::OpState::InFlight {
        detail: scaas_sdk::op::InFlight::VerdictPending,
    }
}

/// PQP-0097, PQP-0098 of a plain debit, by the chain profile's own `pqz_signers`: a verifier whose signer is named but cannot be asked in
/// time is `NoFittingPath` in `prepare`, nothing proved, asked or written; with 300 s it is `at-request`.
#[tokio::test(flavor = "multi_thread")]
async fn a_debit_below_the_threshold_is_refused_in_prepare() {
    let (_w, k) = verifier_key(7);
    for (secs, want) in [(240, "NoFittingPath"), (300, "ok")] {
        let (c, mut pr) = debit_chain(true, None).await;
        pr.pqz_signers = vec![scaas_sdk::config::PqzSignerConfig {
            ua: hx(&k.ua().unwrap()),
            endpoints: pr.verifiers.clone(),
            stores: vec![],
            sig_max: None,
            request_max_secs: None,
            valid_max_secs: Some(secs),
        }];
        let (s, seed, c, a, _, store) = debit_on(c, pr, true).await;
        verifier_read(&c, &k);
        let got = debit(&s, &seed, &a, 1, "100").await;
        match got {
            Ok(p) => {
                assert_eq!(want, "ok");
                let r = p.review();
                let f = r.iter().find(|f| f.name == "commitment").unwrap();
                assert_eq!(f.value, "at-request");
            }
            Err(e) => assert_eq!(e.code(), want),
        }
        assert!(c.lock().unwrap().requests.iter().all(|b| {
            let b: Value = serde_json::from_str(b).unwrap_or_default();
            b.get("pqzAuth").is_none()
        }));
        assert!(rows(&store).await.is_empty(), "{secs}");
    }
}

/// The paths changed between `prepare` and `submit`: the row says which case it is, nothing was asked, and it goes on once the chain profile
/// names the path again.
#[tokio::test(flavor = "multi_thread")]
async fn a_committed_debit_names_its_missing_path() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    let (_w, k) = verifier_key(7);
    let ua = k.ua().unwrap();
    let url = serve(c.clone()).await;
    verifier_read(&c, &k);
    s.verify_at("local", ua, &url).unwrap();
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    s.verify_at("local", [0x5e; 32], &url).unwrap();
    let q = s.op().quote(p.clone(), GATEWAY).await.unwrap();
    let op = s.op().submit(p, q).await.unwrap();
    let r = row_of(&store, &op).await.unwrap();
    assert_eq!(r["detail"], "VerdictCommitted");
    assert_eq!(r["refusal"], "SignerPathUnconfigured");
    let asked = |c: &Fake| {
        let r = c.lock().unwrap().requests.clone();
        let of = r.iter().filter(|b| b.contains("\"pqzAuth\""));
        of.count()
    };
    assert_eq!(asked(&c), 0);
    s.verify_at("local", ua, &url).unwrap();
    let _ = s.op().resume().await;
    for _ in 0..100 {
        if asked(&c) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(asked(&c) > 0, "asked once its path is named");
}

/// OPL-0005 (b) (PQZ pool L4 Task 25): where the verifier takes authenticated requests, a burn and a payment review `at-request`, ask
/// nothing in `prepare`, and their request is the one `scaas-ua` names from the operation's own fields, a payment's auditor among them
/// (VS-0001), with its `pqzAuth`; the row is Committed and not dropped.
#[tokio::test(flavor = "multi_thread")]
async fn a_debit_with_an_authenticated_request_is_committed() {
    use scaas_sdk::confidential::PqzUnshield;
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    let (_w, k) = verifier_key(7);
    let ua = k.ua().unwrap();
    let url = serve(c.clone()).await;
    verifier_read(&c, &k);
    // the path of a signer that is not this token's verifier commits nothing at the request
    s.verify_at("local", [0x5e; 32], &url).unwrap();
    let other = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let r = other.review();
    let said = |n: &str| r.iter().find(|f| f.name == n).map(|f| f.value.as_str());
    assert_eq!(said("commitment"), Some("at-send"));
    assert_eq!(said("commitment.reason"), Some("signer-path-unconfigured"));
    s.verify_at("local", ua, &url).unwrap();
    let commitment = |p: &scaas_sdk::op::Prepared| {
        let r = p.review();
        r.iter()
            .find(|f| f.name == "commitment")
            .unwrap()
            .value
            .clone()
    };
    let pay = debit(&s, &seed, &a, 1, "100").await.unwrap();
    assert_eq!(commitment(&pay), "at-request");
    let why = |p: &scaas_sdk::op::Prepared| {
        let r = p.review();
        r.into_iter()
            .find(|f| f.name == "commitment.reason")
            .map(|f| f.value)
    };
    assert_eq!(why(&pay), None, "a path is named");
    assert!(learns(&pay).is_some());
    let p = s
        .confidential()
        .prepare_pqz_unshield(PqzUnshield {
            accept_token_key_exposure: accepted(TOKEN),
            signer: signer(&seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            key_version: 0,
            recipient: hx(&[3u8; 32]),
            amount: "7".into(),
            valid_until_block: 1000,
            envelope: env(),
        })
        .await
        .unwrap();
    assert_eq!(commitment(&p), "at-request");
    assert_eq!(
        learns(&p),
        learns(&pay),
        "a burn is a debit as a payment is"
    );
    let asked = |c: &Fake| -> Vec<Value> {
        let r = c.lock().unwrap().requests.clone();
        let of = r.iter().filter_map(|b| serde_json::from_str(b).ok());
        of.filter(|b: &Value| b["op"]["entry"].is_string() && b.get("pqzAuth").is_some())
            .collect()
    };
    assert!(asked(&c).is_empty(), "none in prepare");
    let q = s.op().quote(p.clone(), GATEWAY).await.unwrap();
    let op = s.op().submit(p.clone(), q).await.unwrap();
    let sent = asked(&c);
    assert_eq!(sent.len(), 1);
    let r = row_of(&store, &op).await.unwrap();
    assert_eq!(r["detail"], "VerdictCommitted");
    assert_eq!(sent[0]["pqzAuth"], r["verdict"]["extra"]["pqzAuth"]);
    assert_eq!(sent[0]["op"]["amount"], "7");
    assert_eq!(
        sent[0]["op"]["args"], r["message"]["args"],
        "the operation's own fields"
    );
    assert_eq!(sent[0]["proof"], r["message"]["proof"]);
    assert!(
        c.lock().unwrap().verdict_bodies.is_empty(),
        "not the other route"
    );
    assert_eq!(code(s.op().drop_unsent(op).await), "Argument");
    // a second debit of the account waits while the burn is Committed (OPL-0005), so the payment is another wallet's
    let q = s.op().quote(pay.clone(), GATEWAY).await.unwrap();
    assert_eq!(code(s.op().submit(pay, q).await), "PreparedStale");
    assert_eq!(asked(&c).len(), 1, "nothing asked of the verifier");
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    let url = serve(c.clone()).await;
    verifier_read(&c, &k);
    s.verify_at("local", ua, &url).unwrap();
    let pay = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = s.op().quote(pay.clone(), GATEWAY).await.unwrap();
    let op = s.op().submit(pay, q).await.unwrap();
    let r = row_of(&store, &op).await.unwrap();
    assert_eq!(r["detail"], "VerdictCommitted");
    let sent = asked(&c);
    assert_eq!(sent.len(), 1);
    let (o, m) = (&sent[0]["op"], &r["message"]);
    for k in ["args", "auditorUA", "auditorKeyVersion", "auditorCheck"] {
        assert!(!m[k].is_null());
        assert_eq!(o[k], m[k], "{k}");
    }
}

/// VS-0007, VS-0020: the request of every debit, by either route, has the form the verifier service reads: [`fake_chain::made`].
#[tokio::test(flavor = "multi_thread")]
async fn every_debits_request_is_the_services() {
    let (_w, k) = verifier_key(7);
    for at_request in [false, true] {
        for (n, op) in [1, 11, 7, 17, 0, 3].into_iter().enumerate() {
            let (s, seed, c, a, _, _) = debit_setup(true).await;
            if at_request {
                let url = serve(c.clone()).await;
                verifier_read(&c, &k);
                s.verify_at("local", k.ua().unwrap(), &url).unwrap();
            }
            let p = debit(&s, &seed, &a, op, "100").await.unwrap();
            assert_eq!(p.entry(), DEBITS[n]);
            let q = s.op().quote(p.clone(), GATEWAY).await.unwrap();
            s.op().submit(p, q).await.unwrap();
            let c = c.lock().unwrap();
            let (route, all) = match at_request {
                true => ("lean", &c.requests),
                false => ("kept", &c.verdict_bodies),
            };
            let all = all.iter().filter_map(|b| serde_json::from_str(b).ok());
            let mut all = all.filter(|b: &Value| b["op"]["entry"] == DEBITS[n]);
            pqz_made::made(route, &all.next().unwrap());
        }
    }
}

/// G-1 (+ codex D-4): a refused verdict at `submit` answers the written-ahead row's id, its state `VerdictPending`, nothing
/// sent; an explicit `resend` while the verifier still refuses is `VerdictRefused` by name (never `Ok` with zero sends);
/// `Op::drop_unsent` ends the never-sent row, and a later `resume` sends nothing; a sent row is not dropped (`Argument`).
#[tokio::test(flavor = "multi_thread")]
async fn refused_verdict_answers_the_row_and_drops() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    {
        let mut cc = c.lock().unwrap();
        cc.verdict_fn = None;
        cc.verdict = None;
    }
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = s
        .op()
        .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
        .await
        .unwrap();
    let n = c.lock().unwrap().bodies.len();
    let op = s
        .op()
        .submit(p, q.clone())
        .await
        .expect("the written-ahead row's id with the refusal");
    assert_eq!(s.op().state(op.clone()).await.unwrap(), verdict_pending());
    assert_eq!(
        s.op().refusal(op.clone()).await.unwrap().as_deref(),
        Some("VerdictRefused")
    );
    assert_eq!(
        code(s.op().resend(op.clone(), q.clone()).await),
        "VerdictRefused"
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(c.lock().unwrap().bodies.len(), n, "zero sends");
    s.op().drop_unsent(op.clone()).await.unwrap();
    assert!(row_of(&store, &op).await.is_none(), "the row ended");
    c.lock().unwrap().verdict_fn = Some(verifier_answers);
    assert_eq!(s.op().resume().await.unwrap(), 0, "nothing left to send");
    assert_eq!(c.lock().unwrap().bodies.len(), n);
    // control: a row whose bytes left (sent to the gateway) is not dropped
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let (sent, _) = relay(&s, &c, &store, p).await;
    assert_eq!(code(s.op().drop_unsent(sent).await), "Argument");
}

/// codex G-2 (+ D-4): a path change of a row still waiting for its verdict is refused before anything reads its signed
/// calldata: gateway to self-relay is `Argument`, no request of the trace carries the calldata, no transaction is sent.
#[tokio::test(flavor = "multi_thread")]
async fn pending_verdict_path_change_refused() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    {
        let mut cc = c.lock().unwrap();
        cc.verdict_fn = None;
        cc.verdict = None;
    }
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = s
        .op()
        .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
        .await
        .unwrap();
    let op = s.op().submit(p, q).await.unwrap();
    let calldata = row_of(&store, &op).await.unwrap()["calldata"]
        .as_str()
        .unwrap()
        .trim_start_matches("0x")
        .to_string();
    assert!(calldata.len() > 64);
    let self_q = s
        .op()
        .quote(
            debit(&s, &seed, &a, 1, "100").await.unwrap(),
            scaas_sdk::op::SubmitPath::SelfRelay {
                payer: payer_of(&seed),
            },
        )
        .await
        .unwrap();
    c.lock().unwrap().requests.clear();
    assert_eq!(code(s.op().resend(op.clone(), self_q).await), "Argument");
    let cc = c.lock().unwrap();
    assert!(
        !cc.requests.iter().any(|r| r.contains(&calldata)),
        "the signed calldata reached no RPC"
    );
    assert!(cc.sent.is_empty(), "no transaction");
}

/// D-1 + G-5: payer P self-relays debit A, whose verdict is refused; P then self-relays debit B (signed and broadcast at the
/// nonce A's quote named); A's verdict arrives at `resume`: A's transaction takes the next nonce, never B's.
#[tokio::test(flavor = "multi_thread")]
async fn deferred_self_relay_takes_a_fresh_payer_nonce() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    let path = || scaas_sdk::op::SubmitPath::SelfRelay {
        payer: payer_of(&seed),
    };
    {
        let mut cc = c.lock().unwrap();
        cc.verdict_fn = None;
        cc.verdict = None;
    }
    let pa = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let qa = s.op().quote(pa.clone(), path()).await.unwrap();
    let op_a = s.op().submit(pa, qa).await.unwrap();
    assert_eq!(s.op().state(op_a.clone()).await.unwrap(), verdict_pending());
    c.lock().unwrap().verdict_fn = Some(verifier_answers);
    // on another lane: on A's, B's write would end A (OPL-0005 (a))
    let op_b = sent_on(&s, &seed, &a, "1", path()).await.unwrap();
    assert!(until(&c, |c| c.sent.len() == 1).await, "B broadcast");
    let mut b_sent = false;
    for _ in 0..100 {
        if row_of(&store, &op_b).await.unwrap()["state"] == "sent" {
            b_sent = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(b_sent, "B's row sent");
    assert_eq!(s.op().resume().await.unwrap(), 1, "A attached and sent");
    assert!(until(&c, |c| c.sent.len() == 2).await, "A broadcast");
    let n = tx_nonces(&c);
    assert_ne!(n[0], n[1], "two payer nonces: {n:?}");
    assert_eq!(n, vec![n[0], n[0] + 1]);
}

/// E-1 + G-4 (gateway path): a verdict attached at `submit` whose send nothing accepted (every gateway unreachable) expires
/// before the retry; `resume` asks the verifier again and sends the new verdict, with no new holder signature.
#[tokio::test(flavor = "multi_thread")]
async fn expired_verdict_fetched_again_gateway() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    {
        let mut cc = c.lock().unwrap();
        cc.verdict_fn = Some(short_answers);
        cc.gw = fake_chain::Gw::Down;
    }
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = s
        .op()
        .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
        .await
        .unwrap();
    let op = s.op().submit(p, q).await.unwrap();
    assert!(
        until(&c, |c| c.bodies.len() == 1).await,
        "the first send tried"
    );
    let first: Value = serde_json::from_str(&c.lock().unwrap().bodies[0]).unwrap();
    let v1 = first["op"]["args"]["pqz_verdict"]["validUntil"].clone();
    let sig = row_of(&store, &op).await.unwrap()["verdict"]["sig"].clone();
    // its bytes may have reached a gateway (a 503): not a never-sent row
    assert_eq!(row_of(&store, &op).await.unwrap()["state"], "signed");
    assert_eq!(code(s.op().drop_unsent(op.clone()).await), "Argument");
    {
        let mut cc = c.lock().unwrap();
        cc.timestamp += 60;
        cc.verdict_fn = Some(verifier_answers);
        cc.gw = fake_chain::Gw::Queue;
    }
    assert_eq!(s.op().resume().await.unwrap(), 1);
    assert!(
        until(&c, |c| c.bodies.len() == 2).await,
        "sent after resume"
    );
    let (asked, body) = {
        let c2 = c.lock().unwrap();
        (c2.verdict_bodies.len(), c2.bodies[1].clone())
    };
    assert_eq!(asked, 2, "the verdict asked again");
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_ne!(
        body["op"]["args"]["pqz_verdict"]["validUntil"], v1,
        "the new verdict"
    );
    assert_eq!(
        row_of(&store, &op).await.unwrap()["verdict"]["sig"],
        sig,
        "the holder's signatures kept, none new"
    );
}

/// E-1 + G-4 (gateway path, the verifier's epoch moved): an attached verdict of epoch 3 never accepted is fetched again at
/// `resume` once the token's epoch is 4.
#[tokio::test(flavor = "multi_thread")]
async fn stale_epoch_verdict_fetched_again() {
    let (s, seed, c, a, _, _) = debit_setup(true).await;
    c.lock().unwrap().gw = fake_chain::Gw::Down;
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = s
        .op()
        .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
        .await
        .unwrap();
    s.op().submit(p, q).await.unwrap();
    assert!(
        until(&c, |c| c.bodies.len() == 1).await,
        "the first send tried"
    );
    put(&c, TOKEN, &add(&root(), 15), &be(EPOCH + 1));
    {
        let mut cc = c.lock().unwrap();
        cc.verdict_fn = Some(next_epoch_answers);
        cc.gw = fake_chain::Gw::Queue;
    }
    assert_eq!(s.op().resume().await.unwrap(), 1);
    assert!(
        until(&c, |c| c.bodies.len() == 2).await,
        "sent after resume"
    );
    let body: Value = serde_json::from_str(&c.lock().unwrap().bodies[1]).unwrap();
    assert_eq!(
        body["op"]["args"]["pqz_verdict"]["pqzVerifierEpoch"],
        serde_json::json!(EPOCH + 1)
    );
}

/// E-1 + G-4 (self-relay path): the verdict attached at `submit`; the payer's transaction simulates to more gas than its
/// signed limit (`SimRefused`, never broadcast) and the verdict expires; the user's `resend` asks the verifier again, rebuilds
/// the calldata and signs a new transaction at a fresh payer nonce (the old bytes would carry the expired verdict).
#[tokio::test(flavor = "multi_thread")]
async fn expired_verdict_fetched_again_self_relay() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    c.lock().unwrap().verdict_fn = Some(short_answers);
    let path = || scaas_sdk::op::SubmitPath::SelfRelay {
        payer: payer_of(&seed),
    };
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = s.op().quote(p.clone(), path()).await.unwrap();
    let gas = c.lock().unwrap().gas;
    c.lock().unwrap().gas = 1 << 40;
    let op = s.op().submit(p, q).await.unwrap();
    let refused = scaas_sdk::op::OpState::InFlight {
        detail: scaas_sdk::op::InFlight::SimRefused,
    };
    let mut st = s.op().state(op.clone()).await.unwrap();
    for _ in 0..100 {
        if st == refused {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        st = s.op().state(op.clone()).await.unwrap();
    }
    assert_eq!(st, refused, "the first send's simulation refused it");
    c.lock().unwrap().timestamp += 60;
    let before = row_of(&store, &op).await.unwrap();
    {
        let mut cc = c.lock().unwrap();
        cc.verdict_fn = Some(verifier_answers);
        cc.gas = gas;
    }
    let q2 = resend_quote(&s, &seed, &a, path()).await;
    s.op().resend(op.clone(), q2).await.unwrap();
    assert!(
        until(&c, |c| c.sent.len() == 1).await,
        "broadcast after resend"
    );
    assert_eq!(
        c.lock().unwrap().verdict_bodies.len(),
        2,
        "the verdict asked again"
    );
    let after = row_of(&store, &op).await.unwrap();
    assert_ne!(
        after["calldata"], before["calldata"],
        "the new verdict's calldata"
    );
    assert_ne!(after["raw"], before["raw"], "a new transaction");
    assert_eq!(c.lock().unwrap().sent[0], after["raw"].as_str().unwrap());
}

/// G-1 (a path change persists its path and quote together): a gateway row whose attached verdict no gateway accepted, resent
/// by a payer, keeps the self-relay quote beside its verdict request (a later re-attach signs on that path, never with the
/// gateway quote).
#[tokio::test(flavor = "multi_thread")]
async fn path_change_persists_the_quote() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    c.lock().unwrap().gw = fake_chain::Gw::Down;
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = s
        .op()
        .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
        .await
        .unwrap();
    let op = s.op().submit(p, q).await.unwrap();
    assert!(
        until(&c, |c| c.bodies.len() == 1).await,
        "the first send tried"
    );
    let path = scaas_sdk::op::SubmitPath::SelfRelay {
        payer: payer_of(&seed),
    };
    let self_q = resend_quote(&s, &seed, &a, path).await;
    s.op().resend(op.clone(), self_q).await.unwrap();
    assert!(until(&c, |c| c.sent.len() == 1).await, "self-relayed");
    let r = row_of(&store, &op).await.unwrap();
    assert_eq!(r["path"], "self");
    assert!(
        r["verdict"]["quote"]["path"].get("SelfRelay").is_some(),
        "the self-relay quote beside the verdict request: {}",
        r["verdict"]["quote"]
    );
}

/// core-l0 cx D-10 (Fable D-7): a hand-off of a confidential kind is refused before anything is signed or written (the
/// payee's import refuses it, `ImportKindRefused`): `Argument`, no row; an `OFFCHAIN` debit and a `PRECOMPILE` one alike.
#[tokio::test(flavor = "multi_thread")]
async fn hand_off_of_a_confidential_debit_refused() {
    for offchain in [true, false] {
        let (s, seed, _c, a, _, store) = debit_setup(offchain).await;
        let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
        assert_eq!(
            code(s.op().hand_off(p).await),
            "Argument",
            "offchain {offchain}"
        );
        assert!(rows(&store).await.is_empty(), "no row: offchain {offchain}");
    }
}

/// core-l0 cx G-3 (+ E-2, E-3; VS-0020 is the wire): the verdict request's `op.args` as the reference verifier decodes them
/// (`scaas-pqz-verifier` abi.rs: `uint64 p`, `uint64 keyVersion` from JSON numbers, its own anvil test sends `"p": 0,
/// "keyVersion": 0`); the node job keeps its decimal strings. The verifier's answer carries `chainId` as its `uint256`'s
/// serde form, a `0x` quantity (`"0x7a69"`): checked and attached as the chain's id.
#[tokio::test(flavor = "multi_thread")]
async fn verdict_wire_as_the_verifier_reads_it() {
    let (s, seed, c, a, _, _) = debit_setup(true).await;
    let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
    let q = s
        .op()
        .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
        .await
        .unwrap();
    s.op().submit(p, q).await.unwrap();
    assert!(until(&c, |c| c.bodies.len() == 1).await, "sent");
    let (req, job) = {
        let cc = c.lock().unwrap();
        (cc.verdict_bodies[0].clone(), cc.bodies[0].clone())
    };
    let req: Value = serde_json::from_str(&req).unwrap();
    let job: Value = serde_json::from_str(&job).unwrap();
    for k in ["p", "keyVersion"] {
        assert!(
            req["op"]["args"][k].is_u64(),
            "the request's {k}: {}",
            req["op"]["args"][k]
        );
        let j = &job["op"]["args"]["args"][k];
        assert!(j.is_string(), "the job's {k}: {j}");
    }
    // the verifier's `chainId` form, the answer row's
    let (s, c, psid) = verdict_setup(None, scaas_rpc::Policy::Failover).await;
    let a = verdict_answer(&verdict_of(&psid), 7);
    assert_eq!(a["pqzVerdict"]["chainId"], format!("{CHAIN_ID:#x}"));
    c.lock().unwrap().verdict = Some((200, a));
    let v = s.confidential().request_verdict(vreq()).await.unwrap();
    assert_eq!(v["pqzVerdict"]["chainId"], serde_json::json!(CHAIN_ID));
}

/// core-l0 cx D-5 (CLI-SDK-0010 "while it is unexpired"): `resume` judges a row waiting for its verdict by the chain's head
/// (its time against `validUntil`, its number against `validUntilBlock`), as `fresh` does, never the device's clock: a
/// device clock past `validUntil` while the chain is not still attaches and sends; a head past `validUntilBlock` does not.
#[tokio::test(flavor = "multi_thread")]
async fn pending_verdict_expiry_by_the_chain_head() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    {
        let mut cc = c.lock().unwrap();
        cc.timestamp = now() - 1000;
        cc.verdict_fn = None;
        cc.verdict = None;
    }
    let submit = |vub: u64| {
        let (s, seed) = (s.clone(), seed.clone());
        async move {
            let mut t = transfer(&seed, &a, "100");
            t.envelope.valid_until = now() + 3;
            t.valid_until_block = vub;
            let p = s.confidential().prepare_pqz_transfer(t).await.unwrap();
            let q = s
                .op()
                .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
                .await
                .unwrap();
            s.op().submit(p, q).await.unwrap()
        }
    };
    let op = submit(1000).await;
    assert_eq!(s.op().state(op.clone()).await.unwrap(), verdict_pending());
    tokio::time::sleep(std::time::Duration::from_millis(4100)).await;
    // the device's clock is past `validUntil`; the chain's time is not
    c.lock().unwrap().verdict_fn = Some(verifier_answers);
    assert_eq!(
        s.op().resume().await.unwrap(),
        1,
        "live on the chain: attached and sent"
    );
    assert!(until(&c, |c| c.bodies.len() == 1).await, "sent");
    // a head past the row's `validUntilBlock`: never sent
    {
        let mut cc = c.lock().unwrap();
        cc.verdict_fn = None;
        cc.nonces.insert(TOKEN.into(), 1); // the first landed
    }
    let op2 = submit(0x30).await;
    c.lock().unwrap().verdict_fn = Some(verifier_answers);
    {
        let mut cc = c.lock().unwrap();
        cc.head = 0x30;
        cc.finalized = 0x30;
    }
    assert_eq!(
        s.op().resume().await.unwrap(),
        0,
        "past its validUntilBlock"
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(c.lock().unwrap().bodies.len(), 1);
    assert_eq!(row_of(&store, &op2).await.unwrap()["state"], "signed");
}

/// XPQZ2-2, CTR-PQZ-0037: the shared scope goes with the opening: a token of it without one is none of the factory's; control: the
/// token's own scope prepares.
#[tokio::test(flavor = "multi_thread")]
async fn a_shared_scope_without_the_opening_is_no_token() {
    let (s, seed, c, a, _, _) = debit_setup(true).await;
    assert_eq!(code(debit(&s, &seed, &a, 1, "100").await), "Ok", "control");
    let mut slot0 = [0u8; 32];
    slot0[32 - 22 - 1] = 1;
    put(&c, TOKEN, &root(), &slot0);
    let got = code(debit(&s, &seed, &a, 1, "100").await);
    assert_eq!(got, "TokenUncatalogued");
    let got = code(s.confidential().pqz_balance(req(&seed, 1, 0)).await);
    assert_eq!(got, "TokenUncatalogued");
}

/// The holder of a token with the sealed opening; its credits are laid with `scaas-ua`'s test-only encryptions.
#[cfg(feature = "test-hooks")]
#[path = "common/pqz_opening_holder.rs"]
mod opening_holder;

/// PQP-0142, PQP-0143 point 7: on a token of its own key without the opening every debit and every read of the holder takes the holder's
/// word on that key's exposure for this token on this chain: without it, or with another's, refused by name before a word of the holder is
/// read; with it served, a debit's review naming the token and the chain. What the registry holds at that scope is still compared: the
/// holder's registry key there is `LegKeyMismatch`, nothing proven.
#[tokio::test(flavor = "multi_thread")]
async fn a_tokens_own_key_is_used_under_the_holders_word() {
    let (s, seed, c, a, b, _) = debit_setup(true).await;
    // the words of the holder: its versions and its key's code
    let named = [hx(&scoped(&b, 0).1), hx(&[0xd7; 20])].map(|x| x[2..].to_owned());
    let mut elsewhere = accepted(TOKEN);
    elsewhere.as_mut().unwrap().chain_uid = hx(&[7; 32]);
    let not = "TokenKeyExposureNotAccepted";
    for (accept, want) in [
        (None, not),
        (accepted(REGISTRY), not),
        (elsewhere, not),
        (accepted(TOKEN), "Ok"),
    ] {
        for op in [1u8, 11, 7, 17, 2, 3] {
            c.lock().unwrap().requests.clear();
            let p = debit_with(&s, &seed, &a, op, "100", accept.clone()).await;
            assert_eq!(p.as_ref().map_or_else(|e| e.code(), |_| "Ok"), want, "{op}");
            let read = |c: &Fake| {
                let c = c.lock().unwrap();
                named
                    .iter()
                    .all(|x| c.requests.iter().any(|r| r.contains(x)))
            };
            assert_eq!(read(&c), want == "Ok", "{op}: a word of the holder");
            if let Ok(p) = p {
                let r = p.review();
                let f = r.iter().find(|f| f.name == "exposure.tokenKey").unwrap();
                assert!(f.value.contains(TOKEN) && f.value.contains(&uid()), "{op}");
            }
        }
        let cf = s.confidential();
        let ask = |v| PqzBalanceRequest {
            accept_token_key_exposure: accept.clone(),
            ..req(&seed, 1, v)
        };
        c.lock().unwrap().requests.clear();
        let one = cf.pqz_balance(ask(0)).await;
        let all = cf.pqz_balance_all(ask(0)).await;
        assert_eq!(code(one.map(|b| assert_eq!(b.amount, "257"))), want);
        assert_eq!(code(all), want);
        let came = cf.pqz_received(PqzReceivedRequest {
            accept_token_key_exposure: accept.clone(),
            ..from(&seed, 1, (0, 0), 0)
        });
        let first = |p: PqzReceivedPage| p.credits[0].amount.clone();
        let came = came
            .await
            .map(|p| assert_eq!(first(p).as_deref(), Some("250")));
        assert_eq!(code(came), want);
        let r = c.lock().unwrap().requests.clone();
        assert_eq!(r.iter().any(|r| r.contains(&named[0])), want == "Ok");
    }
    assert!(c.lock().unwrap().bodies.is_empty());
    let wallet = scaas_ua::wallet::Wallet::from_mnemonic(PQ_KAT, "").unwrap();
    let registry = wallet.pqz_key_version(0, 1, 0).unwrap().pk();
    scoped_key(&c, &b, 0, &registry, [0xe7; 20]);
    for op in [1u8, 7, 2, 3] {
        let e = debit(&s, &seed, &a, op, "100").await;
        assert_eq!(code(e), "LegKeyMismatch", "{op}");
    }
    let of = PqzBalanceRequest {
        accept_token_key_exposure: accepted(TOKEN),
        ..req(&seed, 1, 0)
    };
    let balance = s.confidential().pqz_balance(of).await;
    assert_eq!(code(balance), "LegKeyMismatch");
}

/// PQP-0143 point 7: the key the registration's own write carries is the one the holder's next debit on that token opens with.
#[tokio::test(flavor = "multi_thread")]
async fn a_debit_opens_with_the_key_it_registered() {
    use scaas_sdk::account::RegisterPqzScopedKey;
    let (s, seed, c, a, b, _) = debit_setup(true).await;
    let slot = (REGISTRY.to_ascii_lowercase(), hx(&scoped(&b, 0).0));
    assert!(c.lock().unwrap().storage.remove(&slot).is_some());
    assert_ne!(
        code(debit(&s, &seed, &a, 1, "100").await),
        "Ok",
        "no key registered"
    );
    for (view, out) in [
        ("pqzScopedKeyLatest(bytes32,address)", hx(&[0; 32])),
        ("pqzScopedKeyAt(bytes32,address,uint64)", hx(&[0; 96])),
        (
            "pqzScopedPopOf(bytes32,address,uint64)",
            hx(&[be(32), be(0)].concat()),
        ),
    ] {
        let sel = fake_chain::keccak_hex(view.as_bytes())[..10].to_owned();
        c.lock().unwrap().answers.push((REGISTRY.into(), sel, out));
    }
    let r = RegisterPqzScopedKey {
        signer: KeyRef::Ua {
            seed: seed.clone(),
            kind: KIND,
            account: 0,
            index: 1,
        },
        chain: "local".into(),
        token: Some(TOKEN.into()),
        valid_until_block: 1_000_000,
        path: None,
        accept_token_key_exposure: accepted(TOKEN),
    };
    let v = s.account().review_pqz_scoped_key(r.clone()).await.unwrap();
    let made = s.account().sign_pqz_scoped_key(r, v).await.unwrap();
    let args: Value = serde_json::from_str(&made.job.unwrap().args).unwrap();
    assert_eq!(
        (&args["version"], &args["ua"]),
        (&"0".into(), &hx(&b).into())
    );
    scoped_key(
        &c,
        &b,
        0,
        &unhex(args["pqzKey"].as_str().unwrap()),
        [0xd7; 20],
    );
    assert_eq!(code(debit(&s, &seed, &a, 1, "100").await), "Ok");
}

/// The public roll-over of an account of such a token: anyone's, it decrypts nothing, so no word is asked and none is shown.
#[tokio::test(flavor = "multi_thread")]
async fn a_roll_over_on_a_token_of_its_own_key_asks_no_word() {
    let (s, seed, c, _, b, _) = debit_setup(true).await;
    fake_chain::holds(&c, REGISTRY, &hx(&b), Some(KIND));
    let roll = scaas_sdk::confidential::PqzAccountOp {
        signer: signer(&seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        ua: hx(&b),
        key_version: 0,
        value: "2".into(),
        envelope: env(),
    };
    let p = s.confidential().prepare_pqz_roll_over(roll).await.unwrap();
    assert_eq!(p.entry(), "mtxRollOver");
    assert!(p.review().iter().all(|f| f.name != "exposure.tokenKey"));
}

/// ARCH-POS-0015: which key a token reads feeds a decryption too, so a discovered node alone answers neither that nor the balance under the
/// token's own key; the same node named by the user does.
#[tokio::test(flavor = "multi_thread")]
async fn a_tokens_own_key_is_not_read_from_a_discovered_node_alone() {
    for (class, want) in [
        (scaas_rpc::Class::Discovered, "NoTrustedEndpoint"),
        (scaas_rpc::Class::Named, "Ok"),
    ] {
        let (c, mut pr) = debit_chain(true, None).await;
        pr.rpc[0].class = class;
        let (s, seed, c, ..) = debit_on(c, pr, true).await;
        let of = PqzBalanceRequest {
            accept_token_key_exposure: accepted(TOKEN),
            ..req(&seed, 1, 0)
        };
        c.lock().unwrap().requests.clear();
        assert_eq!(code(s.confidential().pqz_balance(of).await), want);
        // the token's mode word names the key: the balance behind it is refused by the same name, so this alone tells the two reads apart
        let asked = hx(&root())[2..].to_owned();
        let r = c.lock().unwrap().requests.clone();
        assert_eq!(r.iter().any(|r| r.contains(&asked)), want == "Ok");
    }
}

/// core-l0 F-2 (CZT-8's PQZ twin): with the auditor copies on, an op 7 never draws the token's auditor as a decoy
/// (`PqzCore._noAuditorParty`: `AuditorAsParty`; the facade's `KeyReused` first). The line's `0x0142` list holds the auditor
/// and one other holder (a key of its own); one decoy, twenty runs, no refusal (about half refused before). The same with one
/// more registration waiting in the pool, its key in no block yet.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_auditor_never_a_decoy() {
    use scaas_sdk::confidential::{PqzLeg, PqzTransferMulti};
    let (s, seed, c, a, _, _) = debit_setup(false).await;
    let mut slot0 = [0u8; 32];
    slot0[32 - 21 - 1] = 1;
    put(&c, TOKEN, &root(), &slot0);
    // the auditor (row "A v0"'s key) and another holder: A v0's key with one lane's low bit cleared (still below q)
    let (aud, oth) = (ua_of(&s, &seed, 2).await, ua_of(&s, &seed, 3).await);
    let r0 = row("A v0");
    pqz_state(&c, &aud, &r0);
    let rec = w(&r0["request"]["keyRecord"]);
    let ptr = |r: &W| format!("0x{}", hex_tail(r));
    let key = unhex(&c.lock().unwrap().code[&ptr(&rec)]);
    let mut other = key.clone();
    let i = (0..(other.len() - 1) / 8)
        .map(|j| 1 + 8 * j + 7)
        .find(|&b| other[b] & 1 == 1)
        .unwrap();
    other[i] &= 0xfe;
    let mut orec = rec;
    orec[12..].copy_from_slice(&[0x0b; 20]);
    c.lock().unwrap().code.insert(ptr(&orec), hx(&other));
    for v in 0..4 {
        put(&c, REGISTRY, &map(&be(v), &map(&aud, &be(2))), &rec);
        put(&c, REGISTRY, &map(&be(v), &map(&oth, &be(2))), &orec);
    }
    put(&c, TOKEN, &add(&root(), 7), &aud);
    // the line: one generation whose `0x0142` list is [auditor, other]
    let sel = |sig: &str| fake_chain::keccak_hex(sig.as_bytes())[..10].to_string();
    let n = |v: u64| format!("{v:064x}");
    let word = |u: &W| hx(u)[2..].to_string();
    {
        let mut cc = c.lock().unwrap();
        for (f, v) in [
            ("predecessor()", n(0)),
            ("kindEnabled(uint16)", n(1)),
            ("uaCount(uint16)", n(2)),
        ] {
            cc.answers.push((REGISTRY.into(), sel(f), format!("0x{v}")));
        }
        cc.answers.push((
            REGISTRY.into(),
            sel("uaPage(uint16,uint256,uint256)"),
            format!("0x{}{}{}{}", n(32), n(2), word(&aud), word(&oth)),
        ));
        for (u, r) in [(&aud, &rec), (&oth, &orec)] {
            cc.answers.push((
                REGISTRY.into(),
                format!("{}{}", sel("pqzKeyOf(bytes32)"), word(u)),
                format!("0x{}{}{}{}", n(1), word(r), n(0), n(1)),
            ));
        }
    }
    let late = [0x2d; 32];
    let waiting = vec![
        (
            REGISTRY.into(),
            sel("uaCount(uint16)"),
            format!("0x{}", n(3)),
        ),
        (
            REGISTRY.into(),
            sel("uaPage(uint16,uint256,uint256)"),
            format!(
                "0x{}{}{}{}{}",
                n(32),
                n(3),
                word(&aud),
                word(&oth),
                word(&late)
            ),
        ),
        (
            REGISTRY.into(),
            format!("{}{}", sel("pqzKeyOf(bytes32)"), word(&late)),
            format!("0x{}{}{}{}", n(1), n(0x0c), n(0), n(1)),
        ),
    ];
    let cf = s.confidential();
    let one = |rebuilds: Option<&str>, decoys| {
        cf.prepare_pqz_transfer_multi(PqzTransferMulti {
            accept_token_key_exposure: accepted(TOKEN),
            signer: signer(&seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            key_version: 0,
            legs: vec![PqzLeg {
                to_ua: hx(&a),
                amount: "10".into(),
            }],
            decoys,
            decoy_fee: "0".into(),
            valid_until_block: 1000,
            envelope: env(),
            rebuilds: rebuilds.map(Into::into),
            second_auditor: None,
        })
    };
    for i in 0..21 {
        if i == 20 {
            c.lock().unwrap().pending_answers = waiting.clone();
        }
        assert_eq!(code(one(None, 1).await), "Ok", "run {i}");
    }
}

/// ABS-0007 with CTR-UA-0029 (review F-1): who saw two attempts of a payment reads no payee from what both have. A rebuild has the
/// earlier attempt's legs in their order, whatever else the list holds; a decoy the token would refuse now is drawn again alone, in its
/// place; another count of decoys is another payment.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_rebuild_keeps_its_legs_and_their_order() {
    use scaas_sdk::confidential::{PqzLeg, PqzTransferMulti};
    let (s, seed, c, a, _, store) = debit_setup(false).await;
    let mut slot0 = [0u8; 32];
    slot0[32 - 21 - 1] = 1;
    put(&c, TOKEN, &root(), &slot0);
    // the auditor, then six holders, each with a key of its own: "A v0"'s with another lane's low bit cleared
    let r0 = row("A v0");
    let rec = w(&r0["request"]["keyRecord"]);
    let ptr = |r: &W| format!("0x{}", hex_tail(r));
    let mut all = vec![];
    for i in 2..9 {
        all.push(ua_of(&s, &seed, i).await);
    }
    pqz_state(&c, &all[0], &r0);
    let key = unhex(&c.lock().unwrap().code[&ptr(&rec)]);
    let lanes = (0..(key.len() - 1) / 8).map(|j| 1 + 8 * j + 7);
    let mut odd = lanes.filter(|b| key[*b] & 1 == 1);
    let sel = |sig: &str| fake_chain::keccak_hex(sig.as_bytes())[..10].to_string();
    let n = |v: u64| format!("{v:064x}");
    let word = |u: &W| hx(u)[2..].to_string();
    for (i, ua) in all.iter().enumerate() {
        let mut own = rec;
        if i > 0 {
            own[12..].copy_from_slice(&[0xc0 + i as u8; 20]);
            let mut k = key.clone();
            k[odd.next().unwrap()] &= 0xfe;
            c.lock().unwrap().code.insert(ptr(&own), hx(&k));
        }
        for v in 0..4 {
            put(&c, REGISTRY, &map(&be(v), &map(ua, &be(2))), &own);
        }
        let versions = w(&r0["request"]["keyVersions"]);
        put(&c, REGISTRY, &map(ua, &be(17)), &versions);
        c.lock().unwrap().answers.push((
            REGISTRY.into(),
            format!("{}{}", sel("pqzKeyOf(bytes32)"), word(ua)),
            format!("0x{}{}{}{}", n(1), word(&own), n(0), n(1)),
        ));
    }
    let auditor = |ua: &W| put(&c, TOKEN, &add(&root(), 7), ua);
    auditor(&all[0]);
    let listed: String = all.iter().map(word).collect();
    let count = all.len() as u64;
    for (f, v) in [
        ("predecessor()", n(0)),
        ("kindEnabled(uint16)", n(1)),
        ("uaCount(uint16)", n(count)),
        (
            "uaPage(uint16,uint256,uint256)",
            format!("{}{}{listed}", n(32), n(count)),
        ),
    ] {
        let mut c = c.lock().unwrap();
        c.answers.push((REGISTRY.into(), sel(f), format!("0x{v}")));
    }
    let cf = s.confidential();
    let build = |rebuilds: Option<&str>, decoys| {
        cf.prepare_pqz_transfer_multi(PqzTransferMulti {
            accept_token_key_exposure: accepted(TOKEN),
            signer: signer(&seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            key_version: 0,
            legs: vec![PqzLeg {
                to_ua: hx(&a),
                amount: "10".into(),
            }],
            decoys,
            decoy_fee: "0".into(),
            valid_until_block: 1000,
            envelope: env(),
            rebuilds: rebuilds.map(Into::into),
            second_auditor: None,
        })
    };
    refuse(&c, "AuditorNotListed(bytes32)");
    // builds, sends and is refused: its id and the UAs of its legs, as signed
    let attempt = async |rebuilds: Option<&str>| {
        let p = build(rebuilds, 3).await.unwrap();
        let q = s.op().quote(p.clone(), GATEWAY).await.unwrap();
        let op = s.op().submit(p, q).await.unwrap();
        refused(&s, &op, "AuditorNotListed").await;
        let row = row_of(&store, &op).await.unwrap();
        let legs = row["message"]["args"]["legs"].as_array().unwrap().clone();
        let ua = |l: &Value| w(&l["ua"]);
        (op, legs.iter().map(ua).collect::<Vec<W>>())
    };
    let (mut op, legs) = attempt(None).await;
    assert!(legs.len() == 4 && legs.contains(&a) && !legs.contains(&all[0]));
    for i in 0..4 {
        let (next, got) = attempt(Some(&op)).await;
        assert_eq!(got, legs, "rebuild {i}");
        op = next;
    }
    for decoys in [0, 1, 7] {
        let r = build(Some(&op), decoys).await;
        assert_eq!(code(r), "LaneCommitted", "{decoys} decoys");
    }
    // C3-1: a node that answers otherwise about one leg after another learns nothing of which it is: the same rebuild and the same
    // requests with a leg left out of its list, the payee's or a decoy's, and one refusal for the leg that is the auditor
    let page = |uas: &[W]| {
        let list: String = uas.iter().map(word).collect();
        let n = n(uas.len() as u64);
        let mut c = c.lock().unwrap();
        for (f, v) in [
            ("uaCount(uint16)", n.clone()),
            (
                "uaPage(uint16,uint256,uint256)",
                format!("{:064x}{n}{list}", 32),
            ),
        ] {
            let f = sel(f);
            let a = c.answers.iter_mut().find(|a| a.1 == f).unwrap();
            a.2 = format!("0x{v}");
        }
    };
    // what was asked of the chain since the last look, in no order: a block's reads go out together
    let asked = || {
        let all = std::mem::take(&mut c.lock().unwrap().requests);
        let calls = |r: &String| match serde_json::from_str(r).unwrap() {
            Value::Array(a) => a,
            v => vec![v],
        };
        let one = |v: Value| format!("{}{}", v["method"], v["params"]);
        let mut all: Vec<String> = all.iter().flat_map(calls).map(one).collect();
        all.sort();
        all
    };
    let mut seen = vec![];
    for (i, gone) in legs.iter().enumerate() {
        let short: Vec<W> = all.iter().filter(|u| *u != gone).copied().collect();
        page(&short);
        asked();
        let p = build(Some(&op), 3)
            .await
            .unwrap_or_else(|e| panic!("leg {i}: {e:?}"));
        seen.push(asked());
        drop(p);
    }
    assert!(!seen[0].is_empty() && seen.iter().all(|s| *s == seen[0]));
    page(&all);
    let (next, got) = attempt(Some(&op)).await;
    assert_eq!(got, legs, "the control");
    op = next;
    let mut seen = vec![];
    for (i, leg) in legs.iter().enumerate() {
        auditor(leg);
        asked();
        let r = build(Some(&op), 3).await;
        assert_eq!(code(r), "PreparedStale", "the auditor is leg {i}");
        seen.push(asked().len());
    }
    assert!(
        seen[0] > 0 && seen.iter().all(|n| *n == seen[0]),
        "{seen:?}"
    );
    auditor(&all[0]);
    assert_eq!(attempt(Some(&op)).await.1, legs, "the auditor of before");
}

/// The token's auditor `aud`, a third UA: registered with row "A v0"'s key (another key than the recipient's) at versions 0 to 3,
/// `current` the one its versions word names, a version other than 0 where a client that drops it is to be seen.
fn audited(c: &Fake, aud: &W, current: u64) {
    let mut slot0 = [0u8; 32];
    slot0[32 - 21 - 1] = 1;
    put(c, TOKEN, &root(), &slot0);
    let r0 = row("A v0");
    pqz_state(c, aud, &r0);
    for v in 0..4 {
        let at = map(&be(v), &map(aud, &be(2)));
        put(c, REGISTRY, &at, &w(&r0["request"]["keyRecord"]));
    }
    put(c, TOKEN, &add(&root(), 7), aud);
    // `latest(64) ‖ current(64) ‖ listed(8)`
    let mut versions = w(&r0["request"]["keyVersions"]);
    versions[16..24].copy_from_slice(&current.to_be_bytes());
    versions[24..].copy_from_slice(&current.to_be_bytes());
    put(c, REGISTRY, &map(aud, &be(17)), &versions);
}

/// core-l0 T5b (CZT-7's PQZ twin, `pkA` on ops 1 and 7 only): an audited token (`auditorMode` 1, `auditorUA` a third
/// registered UA) on every debit form. The transfers (single and multi, each in both forms) read the auditor's key and carry its
/// part (`vAuditor` non-empty on the single), and name it, its current key version and flag 0 in the job and in `PqzAuth`
/// (ABS-0001); the burns (`proveBurn`, plain and unwrapping) take no `pkA`, sign the three words 0 and prepare.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_audited_token_every_form() {
    use scaas_sdk::confidential::{PqzLeg, PqzTransferMulti, PqzUnshield, PqzUnshieldUnwrap};
    let (s, seed, c, a, _, store) = debit_setup(false).await;
    let aud = ua_of(&s, &seed, 2).await;
    audited(&c, &aud, 3);
    let cf = s.confidential();
    for compact in [false, true] {
        let r = transfer(&seed, &a, "10");
        let p = if compact {
            cf.prepare_pqz_transfer_compact(r).await
        } else {
            cf.prepare_pqz_transfer(r).await
        }
        .unwrap_or_else(|e| panic!("single, compact {compact}: {e:?}"));
        let (auth, digest) = auth_of(&p);
        let (_, op) = relay(&s, &c, &store, p).await;
        pqz_auth_ok(&op, &digest);
        named_auditor(&op["args"], &auth, &aud, 3);
        assert_ne!(
            op["args"]["args"]["vAuditor"],
            serde_json::json!("0x"),
            "single, compact {compact}"
        );
        let m = PqzTransferMulti {
            accept_token_key_exposure: accepted(TOKEN),
            signer: signer(&seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            key_version: 0,
            legs: vec![PqzLeg {
                to_ua: hx(&a),
                amount: "10".into(),
            }],
            decoys: 0,
            decoy_fee: "0".into(),
            valid_until_block: 1000,
            envelope: env(),
            rebuilds: None,
            second_auditor: None,
        };
        let p = if compact {
            cf.prepare_pqz_transfer_multi_compact(m).await
        } else {
            cf.prepare_pqz_transfer_multi(m).await
        };
        let p = p.unwrap_or_else(|e| panic!("multi, compact {compact}: {e:?}"));
        let (auth, _) = auth_of(&p);
        let (_, op) = relay(&s, &c, &store, p).await;
        named_auditor(&op["args"], &auth, &aud, 3);
    }
    let to = hx(&[3u8; 32]);
    let p = cf
        .prepare_pqz_unshield(PqzUnshield {
            accept_token_key_exposure: accepted(TOKEN),
            signer: signer(&seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            key_version: 0,
            recipient: to.clone(),
            amount: "7".into(),
            valid_until_block: 1000,
            envelope: env(),
        })
        .await
        .unwrap();
    let (auth, _) = auth_of(&p);
    named_auditor(&auth, &auth, &[0; 32], 0);
    cf.prepare_pqz_unshield_unwrap(PqzUnshieldUnwrap {
        accept_token_key_exposure: accepted(TOKEN),
        signer: signer(&seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "1".into(),
        key_version: 0,
        underlying: "0x5ca00000000000000000000000000000000000a1".into(),
        recipient: to,
        amount: "7".into(),
        min_out: "5".into(),
        valid_until_block: 1000,
        envelope: env(),
    })
    .await
    .unwrap();
}

// --- S3 (the confidential operation's lifecycle), OPL-0002 to OPL-0006, OPL-0008; PQZ pool L4 Tasks 2 to 4 ---

/// The verifier of index 7 over the statement and proof it was sent, its verdict valid until `until`.
fn answers_until(body: &Value, until: u64) -> (u16, Value) {
    let (_, a) = verifier_answers(body);
    let mut m = a["pqzVerdict"].clone();
    m["validUntil"] = serde_json::json!(until);
    (200, verdict_answer(&m, 7))
}

/// A verdict of the verifier for 3000 s of the device's clock.
fn long_answers(body: &Value) -> (u16, Value) {
    answers_until(body, now() + 3000)
}

fn no_verifier(c: &Fake) {
    let mut cc = c.lock().unwrap();
    (cc.verdict_fn, cc.verdict) = (None, None);
}

const GATEWAY: scaas_sdk::op::SubmitPath = scaas_sdk::op::SubmitPath::Gateway;

/// A debit of 100 by B on lane `batch`.
async fn on_lane(
    s: &Arc<Sdk>,
    seed: &str,
    to: &W,
    batch: &str,
) -> Result<Arc<scaas_sdk::op::Prepared>, SdkError> {
    let mut t = transfer(seed, to, "100");
    t.batch = batch.into();
    s.confidential().prepare_pqz_transfer(t).await
}

/// A quote for a `resend` on `path`: of a shield, which no debit in flight keeps back (OPL-0005).
async fn resend_quote(
    s: &Arc<Sdk>,
    seed: &str,
    to: &W,
    path: scaas_sdk::op::SubmitPath,
) -> scaas_sdk::op::SubmitQuote {
    let shield = scaas_sdk::confidential::PqzShield {
        signer: evm_signer(seed),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "9".into(),
        to_ua: hx(to),
        amount: "1".into(),
        envelope: env(),
    };
    let p = s.confidential().prepare_pqz_shield(shield).await.unwrap();
    s.op().quote_with_gas(p, path, 3_000_000).await.unwrap()
}

/// [`on_lane`] submitted on `path`: its id.
async fn sent_on(
    s: &Arc<Sdk>,
    seed: &str,
    to: &W,
    batch: &str,
    path: scaas_sdk::op::SubmitPath,
) -> Result<String, SdkError> {
    let p = on_lane(s, seed, to, batch).await?;
    let q = s.op().quote(p.clone(), path).await?;
    s.op().submit(p, q).await
}

/// Waits until `op`'s row holds the state `state` and the detail `detail`; the row.
async fn row_at(store: &Arc<MemoryStore>, op: &str, state: &str, detail: &str) -> Value {
    let mut last = Value::Null;
    for _ in 0..100 {
        last = row_of(store, op).await.unwrap_or_default();
        if last["state"] == state && last["detail"] == detail {
            return last;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!(
        "{op} never {state}/{detail}: {}/{}",
        last["state"], last["detail"]
    )
}

/// OPL-0003: the device's clock is behind the chain's: a verdict past the head's time, though not past the device's, is asked
/// again and never sent.
#[tokio::test(flavor = "multi_thread")]
async fn verdict_judged_by_the_head_time_device_behind() {
    let (s, seed, c, a, _, _) = debit_setup(true).await;
    c.lock().unwrap().gw = fake_chain::Gw::Down;
    sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    assert!(until(&c, |c| c.bodies.len() == 1).await, "the first tried");
    {
        let mut cc = c.lock().unwrap();
        // `verifier_answers` gives 600 s of the device's clock
        cc.timestamp = now() + 700;
        cc.verdict_fn = Some(long_answers);
        cc.gw = fake_chain::Gw::Queue;
    }
    assert_eq!(s.op().resume().await.unwrap(), 1);
    assert!(until(&c, |c| c.bodies.len() == 2).await, "sent");
    let cc = c.lock().unwrap();
    assert_eq!(cc.verdict_bodies.len(), 2, "asked again");
    let body: Value = serde_json::from_str(&cc.bodies[1]).unwrap();
    let until = body["op"]["args"]["pqz_verdict"]["validUntil"].to_string();
    let until: u64 = until.trim_matches('"').parse().unwrap();
    assert!(until > cc.timestamp, "the verdict sent holds on the chain");
}

/// OPL-0003: the device's clock is ahead: a verdict past it that still holds on the chain is attached and not asked again.
#[tokio::test(flavor = "multi_thread")]
async fn verdict_judged_by_the_head_time_device_ahead() {
    let (s, seed, c, a, _, _) = debit_setup(true).await;
    {
        let mut cc = c.lock().unwrap();
        cc.timestamp = now() - 1000;
        cc.verdict_fn = Some(|b| answers_until(b, now() - 500));
        cc.gw = fake_chain::Gw::Down;
    }
    let op = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    assert_eq!(s.op().refusal(op).await.unwrap(), None, "attached");
    assert!(until(&c, |c| c.bodies.len() == 1).await, "the first tried");
    c.lock().unwrap().gw = fake_chain::Gw::Queue;
    assert_eq!(s.op().resume().await.unwrap(), 1);
    assert!(until(&c, |c| c.bodies.len() == 2).await, "sent");
    assert_eq!(c.lock().unwrap().verdict_bodies.len(), 1, "no needless ask");
}

/// OPL-0003: a verdict holds from the head's time plus the margin (180 s) on: one second less is refused.
#[tokio::test(flavor = "multi_thread")]
async fn margin_added_to_the_head_time() {
    static HEAD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let head = now();
    HEAD.store(head, std::sync::atomic::Ordering::SeqCst);
    let at = || HEAD.load(std::sync::atomic::Ordering::SeqCst);
    let (s, seed, c, a, _, _) = debit_setup(true).await;
    {
        let mut cc = c.lock().unwrap();
        cc.timestamp = at();
        cc.gw = fake_chain::Gw::Down;
        cc.verdict_fn = Some(|b| {
            let head = HEAD.load(std::sync::atomic::Ordering::SeqCst);
            answers_until(b, head + 180)
        });
    }
    let op = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    assert_eq!(s.op().refusal(op).await.unwrap(), None, "at the margin");
    assert!(until(&c, |c| c.bodies.len() == 1).await, "sent");
    // attached: one second of the chain later the same verdict no longer holds, and the same answer is refused
    c.lock().unwrap().timestamp = head + 1;
    assert_eq!(s.op().resume().await.unwrap(), 0, "one second below it");
    let cc = c.lock().unwrap();
    assert_eq!((cc.verdict_bodies.len(), cc.bodies.len()), (2, 1));
}

/// OPL-0004: after every attach the row's stored payer transaction is the one over the row's calldata: the first, one after an
/// expired verdict, a path change; a row moved to the gateways whose verdict is attached again keeps no transaction.
#[tokio::test(flavor = "multi_thread")]
async fn stored_payer_tx_calldata_equals_the_rows_after_each_attach() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    let own = || scaas_sdk::op::SubmitPath::SelfRelay {
        payer: payer_of(&seed),
    };
    let holds = |r: &Value| {
        let data = r["calldata"].as_str().unwrap().trim_start_matches("0x");
        r["raw"].as_str().unwrap().contains(data)
    };
    let gas = c.lock().unwrap().gas;
    c.lock().unwrap().gas = 1 << 40;
    // the quotes of a debit on a lane of its own
    let quote = |path| {
        let (s, seed) = (s.clone(), seed.clone());
        async move {
            let p = on_lane(&s, &seed, &a, "8").await.unwrap();
            s.op().quote(p, path).await.unwrap()
        }
    };
    let (again, to_gateway) = (quote(own()).await, quote(GATEWAY).await);
    let op = sent_on(&s, &seed, &a, "0", own()).await.unwrap();
    let first = row_at(&store, &op, "signed", "SimRefused").await;
    assert!(holds(&first), "the first attach");
    let chain_time = now() + 700;
    {
        let mut cc = c.lock().unwrap();
        cc.timestamp = chain_time;
        cc.verdict_fn = Some(|b| answers_until(b, now() + 1000));
        cc.gas = gas;
    }
    s.op().resend(op.clone(), again).await.unwrap();
    let second = row_of(&store, &op).await.unwrap();
    assert_ne!(second["calldata"], first["calldata"], "attached again");
    assert!(holds(&second), "after an expired verdict");
    // to the gateways, the verdict expired again: the calldata is new, the old transaction is not kept
    c.lock().unwrap().timestamp = chain_time + 400;
    c.lock().unwrap().verdict_fn = Some(long_answers);
    s.op().resend(op.clone(), to_gateway).await.unwrap();
    let third = row_of(&store, &op).await.unwrap();
    assert_ne!(third["calldata"], second["calldata"], "attached again");
    assert!(third["raw"].is_null() && third["tx_id"].is_null());
    // a gateway row moved to a payer, once the first passed
    c.lock().unwrap().nonces.insert(TOKEN.into(), 1);
    let moved = sent_on(&s, &seed, &a, "1", GATEWAY).await.unwrap();
    row_at(&store, &moved, "sent", "Queued").await;
    let q = resend_quote(&s, &seed, &a, own()).await;
    c.lock().unwrap().gas = 1 << 40;
    s.op().resend(moved.clone(), q).await.unwrap();
    // refused: its transaction never left, so it is not `sent` as its job was, and the payer's next one takes its nonce
    let fourth = row_at(&store, &moved, "signed", "SimRefused").await;
    assert!(holds(&fourth), "path change");
    let next = resend_quote(&s, &seed, &a, own()).await.tx_nonce;
    assert_eq!(fourth["tx_nonce"], next, "its nonce goes back");
    // sent again and cut at its broadcast: the refusal says nothing of this send
    let q = resend_quote(&s, &seed, &a, own()).await;
    let (ops, id) = (s.op(), moved.clone());
    {
        let mut cc = c.lock().unwrap();
        cc.gas = gas;
        cc.on_rpc = Some(Arc::new(|c, q| {
            c.stall |= q["method"] == "eth_estimateGas";
            None
        }));
    }
    let cut = tokio::spawn(async move { ops.resend(id, q).await });
    row_at(&store, &moved, "signed", "Signed").await;
    cut.abort();
}

/// OPL-0005 (a): B on the lane and nonce of the Pending row A removes A in the write that stores B; A is never sent. The
/// control: a Pending row of another lane is kept.
#[tokio::test(flavor = "multi_thread")]
async fn submit_removes_the_pending_row_of_its_lane_and_nonce() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    no_verifier(&c);
    let first = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    let other = sent_on(&s, &seed, &a, "1", GATEWAY).await.unwrap();
    let second = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    assert!(row_of(&store, &first).await.is_none(), "A removed");
    assert_eq!(code(s.op().state(first).await), "Argument");
    for op in [&other, &second] {
        assert_eq!(s.op().state(op.clone()).await.unwrap(), verdict_pending());
    }
    c.lock().unwrap().verdict_fn = Some(verifier_answers);
    assert_eq!(s.op().resume().await.unwrap(), 2, "the lane's one row each");
    assert!(until(&c, |c| c.bodies.len() == 2).await, "sent");
}

/// OPL-0005 (a): a `resume` that holds a Pending row while its verdict is asked neither writes nor sends it once a
/// `drop_unsent` removed it, and a self-relay's payer nonce it took is given back.
#[tokio::test(flavor = "multi_thread")]
async fn resume_holding_a_removed_row_neither_writes_nor_sends() {
    static ASKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    fn slow(b: &Value) -> (u16, Value) {
        ASKED.store(true, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(700));
        verifier_answers(b)
    }
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    let own = || scaas_sdk::op::SubmitPath::SelfRelay {
        payer: payer_of(&seed),
    };
    no_verifier(&c);
    let op = sent_on(&s, &seed, &a, "0", own()).await.unwrap();
    c.lock().unwrap().verdict_fn = Some(slow);
    let s2 = s.clone();
    let resumed = tokio::spawn(async move { s2.op().resume().await });
    while !ASKED.load(std::sync::atomic::Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    s.op().drop_unsent(op.clone()).await.unwrap();
    assert_eq!(resumed.await.unwrap().unwrap(), 0, "nothing sent");
    assert!(row_of(&store, &op).await.is_none(), "not written again");
    assert!(c.lock().unwrap().sent.is_empty());
    // the control, and the payer's nonce: the next debit takes nonce 0, no gap behind the row that was dropped
    c.lock().unwrap().verdict_fn = Some(verifier_answers);
    sent_on(&s, &seed, &a, "0", own()).await.unwrap();
    assert!(until(&c, |c| c.sent.len() == 1).await, "the control sent");
    assert_eq!(tx_nonces(&c), vec![0]);
}

/// [`debit_setup`] of an `OFFCHAIN` token whose verifier is a server of its own, so that one of its answers holds up nothing else.
async fn slow_verifier(
    answers: fake_chain::VerdictFn,
) -> (Arc<Sdk>, String, Fake, W, Arc<MemoryStore>) {
    let (c, mut pr) = debit_chain(true, None).await;
    let v = fake();
    v.lock().unwrap().verdict_fn = Some(answers);
    pr.verifiers = vec![endpoint(&serve(v).await)];
    let (s, seed, c, a, _, store) = debit_on(c, pr, true).await;
    (s, seed, c, a, store)
}

async fn asked(n: &std::sync::atomic::AtomicUsize, times: usize) {
    while n.load(std::sync::atomic::Ordering::SeqCst) < times {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// OPL-0005 (a), OPL-0008: `submit` and a `resume` ask over the same Pending row; the first answer attaches and is sent, and the
/// second's refusal, which comes later, does not write the row back as one that nothing left for.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_refusal_never_covers_a_sent_row() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    fn answers(b: &Value) -> (u16, Value) {
        let first = N.fetch_add(1, Ordering::SeqCst) == 0;
        std::thread::sleep(std::time::Duration::from_millis(if first {
            600
        } else {
            1_500
        }));
        if first {
            verifier_answers(b)
        } else {
            fake_chain::fake_verifier::error("RATE_LIMITED")
        }
    }
    let (s, seed, c, a, store) = slow_verifier(answers).await;
    let p = on_lane(&s, &seed, &a, "0").await.unwrap();
    let q = s.op().quote(p.clone(), GATEWAY).await.unwrap();
    let s2 = s.clone();
    let submitted = tokio::spawn(async move { s2.op().submit(p, q).await });
    asked(&N, 1).await;
    assert_eq!(s.op().resume().await.unwrap(), 0, "refused");
    assert_eq!(N.load(Ordering::SeqCst), 2, "both asked");
    let op = submitted.await.unwrap().unwrap();
    row_at(&store, &op, "sent", "Queued").await;
    assert_eq!(code(s.op().drop_unsent(op).await), "Argument");
    assert_eq!(c.lock().unwrap().bodies.len(), 1);
}

/// OPL-0005 (a): a `resume` whose ask is refused after another operation's `submit` removed the row does not bring it back. The
/// refusal is held back until the row is gone, however long that `submit` takes.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_refusal_never_brings_a_removed_row_back() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    static GONE: AtomicBool = AtomicBool::new(false);
    fn answers(b: &Value) -> (u16, Value) {
        match N.fetch_add(1, Ordering::SeqCst) {
            0 => fake_chain::fake_verifier::error("BUSY"),
            1 => {
                // off the runtime's workers, which run the SDK too
                tokio::task::block_in_place(|| {
                    for _ in 0..2_500 {
                        if GONE.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                });
                fake_chain::fake_verifier::error("RATE_LIMITED")
            }
            _ => verifier_answers(b),
        }
    }
    let (s, seed, _, a, store) = slow_verifier(answers).await;
    let first = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    assert_eq!(
        s.op().state(first.clone()).await.unwrap(),
        verdict_pending()
    );
    let p = on_lane(&s, &seed, &a, "0").await.unwrap();
    let q = s.op().quote(p.clone(), GATEWAY).await.unwrap();
    let s2 = s.clone();
    let resumed = tokio::spawn(async move { s2.op().resume().await });
    asked(&N, 2).await;
    let s3 = s.clone();
    // it removes the row before it asks, and its own ask is answered after the refusal
    let submitted = tokio::spawn(async move { s3.op().submit(p, q).await });
    for _ in 0..2_000 {
        if row_of(&store, &first).await.is_none() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(row_of(&store, &first).await.is_none(), "removed");
    assert!(!resumed.is_finished(), "the refusal comes after");
    GONE.store(true, Ordering::SeqCst);
    resumed.await.unwrap().unwrap();
    assert!(row_of(&store, &first).await.is_none(), "not written again");
    let second = submitted.await.unwrap().unwrap();
    row_at(&store, &second, "sent", "Queued").await;
}

/// Every lane's nonce of [`TOKEN`] in the pending block alone: `n`, what waits in the pool counted.
fn pooled(c: &Fake, n: u64) {
    let sel = |s: &str| fake_chain::keccak_hex(s.as_bytes())[..10].to_string();
    c.lock().unwrap().pending_answers = ["mtxNonce(bytes32,uint256)", "mtxNonce(address,uint256)"]
        .map(|s| (TOKEN.into(), sel(s), hx(&be(n))))
        .to_vec();
}

/// The final block holds every lane of [`TOKEN`] at `n`.
fn landed(c: &Fake, n: u64) {
    let mut c = c.lock().unwrap();
    c.pending_answers.clear();
    c.nonces.insert(TOKEN.into(), n);
    c.nonces_from = 0;
}

/// `UAPrepareAcc` and the roll-over of `ua`'s account, by `signer` on its lane `batch`.
fn account_op(
    signer: KeyRef,
    batch: &str,
    ua: &W,
    value: &str,
) -> scaas_sdk::confidential::PqzAccountOp {
    scaas_sdk::confidential::PqzAccountOp {
        signer,
        chain: "local".into(),
        token: TOKEN.into(),
        batch: batch.into(),
        ua: hx(ua),
        key_version: 0,
        value: value.into(),
        envelope: env(),
    }
}

fn evm_signer(seed: &str) -> KeyRef {
    KeyRef::Native {
        seed: seed.into(),
        network: "evm".into(),
        index: 0,
    }
}

async fn queued(s: &Arc<Sdk>, p: Arc<scaas_sdk::op::Prepared>) {
    let q = s.op().quote(p.clone(), GATEWAY).await.unwrap();
    s.op().submit(p, q).await.unwrap();
}

/// OPL-0005: from its commitment point until the final block holds its end, a debit keeps back every other of its account, on a
/// `PRECOMPILE` and an `OFFCHAIN` token. In the pool, the lane's nonce past it: `LaneCommitted` before the decryption, which would
/// refuse an amount the account does not hold by another name.
#[tokio::test(flavor = "multi_thread")]
async fn a_pooled_confidential_operation_holds_its_account() {
    for offchain in [false, true] {
        let (s, seed, c, a, _, store) = debit_setup(offchain).await;
        let cf = s.confidential();
        let above = || cf.prepare_pqz_transfer(transfer(&seed, &a, "258"));
        assert_eq!(code(above().await), "Argument", "control: {offchain}");
        let op = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
        row_at(&store, &op, "sent", "Queued").await;
        assert_eq!(code(above().await), "LaneCommitted", "queued: {offchain}");
        pooled(&c, 1);
        assert_eq!(code(above().await), "LaneCommitted", "pooled: {offchain}");
    }
}

/// Mined above the final block it still holds: the words are the final block's. Once that block has it, the next is built at the
/// next nonce.
#[tokio::test(flavor = "multi_thread")]
async fn a_mined_operation_holds_until_the_final_block() {
    let (s, seed, c, a, _, _) = debit_setup(false).await;
    sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    {
        let mut c = c.lock().unwrap();
        c.nonces.insert(TOKEN.into(), 1);
        c.head = c.finalized + 1;
        c.nonces_from = c.head;
    }
    assert_eq!(code(on_lane(&s, &seed, &a, "0").await), "LaneCommitted");
    landed(&c, 1);
    let p = on_lane(&s, &seed, &a, "0").await.unwrap();
    assert!(p
        .review()
        .iter()
        .any(|f| f.name == "nonce" && f.value == "1"));
}

/// The proof is over the account's own words, which no batch divides.
#[tokio::test(flavor = "multi_thread")]
async fn an_operation_in_another_batch_holds_the_account() {
    let (s, seed, _, a, _, _) = debit_setup(false).await;
    assert_eq!(code(on_lane(&s, &seed, &a, "1").await), "Ok", "control");
    sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    assert_eq!(code(on_lane(&s, &seed, &a, "1").await), "LaneCommitted");
}

/// A debit's window ends at its `p`, which one roll-over may pass by more than the contract takes inline: the pair holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_roll_over_holds_a_debit() {
    let (s, seed, c, a, b, _) = debit_setup(false).await;
    let cf = s.confidential();
    let roll = account_op(evm_signer(&seed), "0", &b, "3");
    queued(&s, cf.prepare_pqz_roll_over(roll).await.unwrap()).await;
    pooled(&c, 1);
    assert_eq!(code(on_lane(&s, &seed, &a, "0").await), "LaneCommitted");
    landed(&c, 1);
    assert_eq!(code(on_lane(&s, &seed, &a, "0").await), "Ok");
}

/// On the debit's own lane a public roll-over lands after it; on another it could land first, under the debit's proof.
#[tokio::test(flavor = "multi_thread")]
async fn a_roll_over_is_held_from_another_lane_only() {
    let (s, seed, c, a, b, _) = debit_setup(false).await;
    sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    pooled(&c, 1);
    for (by, batch, want) in [
        (signer(&seed, 1), "0", "Ok"),
        (signer(&seed, 1), "1", "LaneCommitted"),
        (evm_signer(&seed), "0", "LaneCommitted"),
    ] {
        let r = account_op(by, batch, &b, "3");
        let r = s.confidential().prepare_pqz_roll_over(r).await;
        assert_eq!(code(r), want, "{batch}");
    }
}

/// A roll-over's account is the UA it rolls, not its sender.
#[tokio::test(flavor = "multi_thread")]
async fn a_roll_over_holds_the_account_it_rolls() {
    let (s, seed, c, a, _, _) = debit_setup(false).await;
    let roll = account_op(signer(&seed, 1), "0", &a, "3");
    let p = s.confidential().prepare_pqz_roll_over(roll).await;
    queued(&s, p.unwrap()).await;
    pooled(&c, 1);
    assert_eq!(code(on_lane(&s, &seed, &a, "0").await), "Ok");
}

/// `mtxPrepareAcc` and a shield to the account's own UA prove nothing over its words: each is built beside a debit in flight, and
/// a debit beside each.
#[tokio::test(flavor = "multi_thread")]
async fn a_public_operation_is_built_beside_a_held_one() {
    use scaas_sdk::confidential::PqzShield;
    let (s, seed, c, a, b, _) = debit_setup(false).await;
    let cf = s.confidential();
    let both = |batch: &'static str| {
        let (cf, seed) = (s.confidential(), seed.clone());
        async move {
            let first = account_op(evm_signer(&seed), batch, &b, "1");
            let shield = PqzShield {
                signer: evm_signer(&seed),
                chain: "local".into(),
                token: TOKEN.into(),
                batch: batch.into(),
                to_ua: hx(&b),
                amount: "4".into(),
                envelope: env(),
            };
            [
                cf.prepare_pqz_prepare_acc(first).await.unwrap(),
                cf.prepare_pqz_shield(shield).await.unwrap(),
            ]
        }
    };
    for p in both("0").await {
        queued(&s, p).await;
    }
    let debit = cf.prepare_pqz_transfer(transfer(&seed, &a, "100")).await;
    queued(&s, debit.unwrap()).await;
    pooled(&c, 1);
    assert_eq!(code(on_lane(&s, &seed, &a, "0").await), "LaneCommitted");
    both("0").await;
}

/// The hold is the account's on its contract: a debit in flight keeps back a roll-over of its own account alone, and one on
/// another contract keeps back nothing here.
#[tokio::test(flavor = "multi_thread")]
async fn another_account_or_contract_is_not_held() {
    let there = "0x5ca00000000000000000000000000000000000c3";
    let (s, seed, c, a, b, _) = debit_setup(false).await;
    let cf = s.confidential();
    let domain = ("SCaaS PqzToken".into(), uid());
    c.lock().unwrap().domains.insert(there.into(), domain);
    let mut roll = account_op(evm_signer(&seed), "0", &b, "3");
    roll.token = there.into();
    queued(&s, cf.prepare_pqz_roll_over(roll).await.unwrap()).await;
    sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    for (ua, want) in [(&b, "LaneCommitted"), (&a, "Ok")] {
        let roll = account_op(evm_signer(&seed), "0", ua, "3");
        assert_eq!(code(cf.prepare_pqz_roll_over(roll).await), want);
    }
}

/// An operation's own retry (the same message) and a cancel are built beside it; a payment's rebuild has its own
/// tests below.
#[tokio::test(flavor = "multi_thread")]
async fn a_retry_a_rebuild_and_a_cancel_pass_the_hold() {
    let (s, seed, _, a, b, _) = debit_setup(false).await;
    let cf = s.confidential();
    let roll = account_op(evm_signer(&seed), "0", &b, "3");
    let p = cf.prepare_pqz_roll_over(roll.clone()).await.unwrap();
    queued(&s, p).await;
    let same = cf.prepare_pqz_roll_over(roll.clone()).await;
    assert_eq!(code(same), "Ok", "the same message");
    let other = scaas_sdk::confidential::PqzAccountOp {
        value: "2".into(),
        ..roll
    };
    let other = cf.prepare_pqz_roll_over(other).await;
    assert_eq!(code(other), "LaneCommitted", "another");

    let (s, seed, _, _, _, _) = debit_setup(false).await;
    sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    assert_eq!(code(on_lane(&s, &seed, &a, "0").await), "LaneCommitted");
    let cancel = scaas_sdk::wallet::CancelNonce {
        signer: signer(&seed, 1),
        chain: "local".into(),
        contract: TOKEN.into(),
        batch: "0".into(),
        lane: "0".into(),
        envelope: env(),
    };
    let cancel = s.wallet().prepare_cancel_nonce(cancel).await;
    assert_eq!(code(cancel), "Ok", "a cancel");
}

/// Of two debits prepared before either is submitted, the second is refused at its own `submit`, before it is signed; a shield,
/// which proves nothing over the account's words, is sent.
#[tokio::test(flavor = "multi_thread")]
async fn two_prepared_before_either_is_submitted() {
    let (s, seed, c, a, b, _) = debit_setup(false).await;
    let shield = scaas_sdk::confidential::PqzShield {
        signer: evm_signer(&seed),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "2".into(),
        to_ua: hx(&b),
        amount: "4".into(),
        envelope: env(),
    };
    let first = on_lane(&s, &seed, &a, "0").await.unwrap();
    let second = on_lane(&s, &seed, &a, "1").await.unwrap();
    let shield = s.confidential().prepare_pqz_shield(shield).await.unwrap();
    let q = s.op().quote(second.clone(), GATEWAY).await.unwrap();
    queued(&s, first).await;
    for _ in 0..2 {
        let late = s.op().submit(second.clone(), q.clone()).await;
        assert_eq!(code(late), "PreparedStale");
    }
    queued(&s, shield).await;
    let two = until(&c, |c| c.bodies.len() == 2).await;
    assert!(two, "the first and the shield alone");
}

/// A store over `inner` whose writes of `sdk.state` that would hold `cut` fail: the SDK stopped before that write. Once `stall` is
/// set, the next lock of `sdk.state` clears it and is given two seconds late.
struct Cut {
    inner: Arc<MemoryStore>,
    cut: &'static str,
    stall: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl scaas_sdk::vault::SecureStore for Cut {
    async fn get(
        &self,
        n: String,
        r: String,
    ) -> Result<Option<scaas_sdk::vault::StoredItem>, scaas_sdk::vault::StoreError> {
        self.inner.get(n, r).await
    }
    async fn put_if(
        &self,
        n: String,
        prev: Option<u64>,
        b: Vec<u8>,
        p: scaas_sdk::vault::StorePolicy,
    ) -> Result<(), scaas_sdk::vault::StoreError> {
        if n == "sdk.state" && String::from_utf8_lossy(&b).contains(self.cut) {
            return Err(scaas_sdk::vault::StoreError::Io);
        }
        self.inner.put_if(n, prev, b, p).await
    }
    async fn delete(&self, n: String) -> Result<(), scaas_sdk::vault::StoreError> {
        self.inner.delete(n).await
    }
    async fn lock(
        &self,
        n: String,
    ) -> Result<Arc<scaas_sdk::vault::StoreLock>, scaas_sdk::vault::StoreError> {
        if n == "sdk.state" && self.stall.swap(false, std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        self.inner.lock(n).await
    }
}

/// [`debit_setup`] of an `OFFCHAIN` token with a second `Sdk` over its store, whose writes of `sdk.state` that would hold `cut`
/// fail: `(the first, the second, the seed, the fake, A, the store)`.
async fn cut_setup(cut: &'static str) -> (Arc<Sdk>, Arc<Sdk>, String, Fake, W, Arc<MemoryStore>) {
    stalled_setup(cut, Arc::default()).await
}

/// [`cut_setup`], the second `Sdk`'s store with this `stall`.
async fn stalled_setup(
    cut: &'static str,
    stall: Arc<std::sync::atomic::AtomicBool>,
) -> (Arc<Sdk>, Arc<Sdk>, String, Fake, W, Arc<MemoryStore>) {
    let (c, pr) = debit_chain(true, None).await;
    let (s, seed, c, a, _, store) = debit_on(c, pr.clone(), true).await;
    let second = Sdk::open(SdkConfig {
        chain_profiles: vec![pr],
        store: Arc::new(Cut {
            inner: store.clone(),
            cut,
            stall,
        }),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let pass = SecretBytes::from_zeroizing(Zeroizing::new(PASS.as_bytes().to_vec())).unwrap();
    second
        .vault()
        .unlock(
            seed.clone(),
            scaas_sdk::vault::Unlock::Passphrase(Arc::new(pass)),
        )
        .await
        .unwrap();
    (s, second, seed, c, a, store)
}

/// OPL-0004: two calls attach the verdict of one Pending self-relay at once, the first of them slow to write the row. One payer
/// transaction is signed, at the payer's next nonce, so nothing of that payer waits behind a nonce no transaction has.
#[tokio::test(flavor = "multi_thread")]
async fn two_attaches_of_one_row_take_one_payer_nonce() {
    let stall: Arc<std::sync::atomic::AtomicBool> = Arc::default();
    let (_first, s, seed, c, a, _) = stalled_setup("no such text", stall.clone()).await;
    let own = || scaas_sdk::op::SubmitPath::SelfRelay {
        payer: payer_of(&seed),
    };
    no_verifier(&c);
    sent_on(&s, &seed, &a, "0", own()).await.unwrap();
    c.lock().unwrap().verdict_fn = Some(verifier_answers);
    stall.store(true, std::sync::atomic::Ordering::SeqCst);
    let s2 = s.clone();
    let slow = tokio::spawn(async move { s2.op().resume().await });
    while stall.load(std::sync::atomic::Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let sent = s.op().resume().await.unwrap() + slow.await.unwrap().unwrap();
    assert_eq!(sent, 1, "one of the two sends it");
    assert_eq!(tx_nonces(&c), vec![0], "the payer's next nonce");
    // the payer's next operation follows it, once the account's first passed
    c.lock().unwrap().nonces.insert(TOKEN.into(), 1);
    sent_on(&s, &seed, &a, "1", own()).await.unwrap();
    assert!(until(&c, |c| c.sent.len() == 2).await, "sent");
    assert_eq!(tx_nonces(&c), vec![0, 1]);
}

/// OPL-0006, the crash table's row "before the write ahead": nothing on disk, nothing left the SDK, nothing to resume.
#[tokio::test(flavor = "multi_thread")]
async fn stop_before_the_write_ahead() {
    let (s, cut, seed, c, a, store) = cut_setup("\"signed\"").await;
    assert_eq!(
        code(sent_on(&cut, &seed, &a, "0", GATEWAY).await),
        "VaultIo"
    );
    assert!(rows(&store).await.is_empty());
    assert_eq!(s.op().resume().await.unwrap(), 0);
    let cc = c.lock().unwrap();
    assert_eq!((cc.verdict_bodies.len(), cc.bodies.len()), (0, 0));
}

/// OPL-0006, the row "after the attach in memory, before the row is written again": Pending on disk, nothing sent, the id
/// answered; the next `resume` asks the same request again, attaches and sends.
#[tokio::test(flavor = "multi_thread")]
async fn stop_after_the_attach_in_memory() {
    let (s, cut, seed, c, a, store) = cut_setup("\"attached\"").await;
    let op = sent_on(&cut, &seed, &a, "0", GATEWAY).await.unwrap();
    assert_eq!(cut.op().state(op.clone()).await.unwrap(), verdict_pending());
    let row = row_of(&store, &op).await.unwrap();
    assert!(row["verdict"].get("attached").is_none(), "Pending on disk");
    assert_eq!(c.lock().unwrap().bodies.len(), 0, "nothing sent");
    drop(cut);
    assert_eq!(s.op().resume().await.unwrap(), 1);
    row_at(&store, &op, "sent", "Queued").await;
    let cc = c.lock().unwrap();
    assert_eq!(cc.verdict_bodies.len(), 2);
    assert_eq!(cc.verdict_bodies[0], cc.verdict_bodies[1], "the same ask");
    assert_eq!(cc.bodies.len(), 1);
}

/// OPL-0006, the rows "after a send, before the row is written `sent`" (Ready on disk: the next `resume` sends the same bytes
/// once more, no verdict asked) and "after the row is written `sent`" (the `resume` after it sends nothing).
#[tokio::test(flavor = "multi_thread")]
async fn stop_after_a_send_before_the_sent_write() {
    let (s, cut, seed, c, a, store) = cut_setup("\"state\":\"sent\"").await;
    let op = sent_on(&cut, &seed, &a, "0", GATEWAY).await.unwrap();
    assert!(until(&c, |c| c.bodies.len() == 1).await, "sent once");
    let row = row_of(&store, &op).await.unwrap();
    assert_eq!(row["state"], "signed", "Ready on disk");
    assert!(row["verdict"].get("attached").is_some());
    drop(cut);
    assert_eq!(s.op().resume().await.unwrap(), 1);
    row_at(&store, &op, "sent", "Queued").await;
    assert_eq!(s.op().resume().await.unwrap(), 0, "sent: not again");
    let cc = c.lock().unwrap();
    assert_eq!(cc.verdict_bodies.len(), 1);
    assert_eq!(cc.bodies.len(), 2);
    assert_eq!(cc.bodies[0], cc.bodies[1], "the same bytes");
}

/// OPL-0008: `resume` records why a Ready row's expired verdict was not renewed; the row stays Ready, nothing is sent; the
/// reason goes once a verdict is attached again.
#[tokio::test(flavor = "multi_thread")]
async fn ready_row_refused_renewal_records_its_reason() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    c.lock().unwrap().gw = fake_chain::Gw::Down;
    let op = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    assert!(until(&c, |c| c.bodies.len() == 1).await, "the first tried");
    assert_eq!(s.op().refusal(op.clone()).await.unwrap(), None);
    no_verifier(&c);
    c.lock().unwrap().timestamp = now() + 700;
    assert_eq!(s.op().resume().await.unwrap(), 0, "not sent");
    let row = row_of(&store, &op).await.unwrap();
    assert_eq!(
        (&row["state"], &row["detail"]),
        (&"signed".into(), &"Signed".into())
    );
    assert!(row["verdict"].get("attached").is_some(), "still Ready");
    let why = s.op().refusal(op.clone()).await.unwrap();
    assert_eq!(why.as_deref(), Some("VerdictRefused"));
    {
        let mut cc = c.lock().unwrap();
        cc.verdict_fn = Some(long_answers);
        cc.gw = fake_chain::Gw::Queue;
    }
    assert_eq!(s.op().resume().await.unwrap(), 1);
    row_at(&store, &op, "sent", "Queued").await;
    assert_eq!(s.op().refusal(op).await.unwrap(), None, "no stale reason");
}

/// OPL-0008: a Pending row's public state: `VerdictPending` (nothing that can land it left) from its first write on, the
/// reason, the deadline, and `drop_unsent` ends it.
#[tokio::test(flavor = "multi_thread")]
async fn pending_state_names_drop_unsent_and_deadline() {
    let (s, seed, c, a, _, store) = debit_setup(true).await;
    no_verifier(&c);
    let mut t = transfer(&seed, &a, "100");
    let deadline = t.envelope.valid_until - 7;
    t.envelope.valid_until = deadline;
    let p = s.confidential().prepare_pqz_transfer(t).await.unwrap();
    let q = s.op().quote(p.clone(), GATEWAY).await.unwrap();
    let op = s.op().submit(p, q).await.unwrap();
    assert_eq!(s.op().state(op.clone()).await.unwrap(), verdict_pending());
    let why = s.op().refusal(op.clone()).await.unwrap();
    assert_eq!(why.as_deref(), Some("VerdictRefused"));
    assert_eq!(s.op().deadline(op.clone()).await.unwrap(), Some(deadline));
    s.op().drop_unsent(op.clone()).await.unwrap();
    assert!(row_of(&store, &op).await.is_none());
    assert_eq!(code(s.op().deadline(op).await), "Argument");
}

/// The multi transfer's row of the two tests below: with one leg, no byte and no margin counted, `GAS` whole and `REG` regular.
fn leg_row(b: &mut scaas_sdk::GasBase) {
    if b.entry == "mtxConfidentialTransfer" {
        b.regular = Some(50_000);
        b.per_item = Some(scaas_sdk::GasPerItem {
            item: "legs".into(),
            gas: 1_000_000,
            regular: Some(400_000),
            measured_max: None,
        });
    }
}
const GAS: u64 = 100_000 + 1_000_000 + 21_000;
const REG: u64 = 50_000 + 400_000 + 21_000;

/// [`debit_setup`] on [`leg_row`]'s table, the chain profile edited by `edit`, the block's limit out of the way.
async fn capped_setup(
    edit: impl FnOnce(&mut ChainProfile),
) -> (Arc<Sdk>, String, Fake, W, Arc<MemoryStore>) {
    let (c, mut pr) = debit_chain(false, None).await;
    pr.tx_gas_cap = None;
    pr.gas.base.iter_mut().for_each(leg_row);
    edit(&mut pr);
    let (s, seed, c, a, _, store) = debit_on(c, pr, false).await;
    c.lock().unwrap().block_gas_limit = 200_000_000;
    // the pool's first contact (its chain pin) is a session's, not an operation's
    let _ = debit(&s, &seed, &a, 2, "258").await;
    (s, seed, c, a, store)
}

/// CLI-SDK-0042: a PQZ multi transfer whose row is above the chain's regular cap or its block gas limit is refused in `prepare`,
/// with gateways and without. Nothing was decrypted or proved: an amount the holder has not (258 of 257) gets the same
/// answer, where the facade says `Argument`. Nothing is kept, and the requests are those of a `prepare` that proves. At the
/// limit itself the proof is made; the bytes built then carry it above, which the self-relay's quote says by the same name.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_multi_above_a_cap_refused_before_the_proof() {
    let relay = |seed: &str| scaas_sdk::op::SubmitPath::SelfRelay {
        payer: payer_of(seed),
    };
    for gateways in [true, false] {
        let doors = |pr: &mut ChainProfile| {
            if !gateways {
                pr.gateways.clear();
            }
        };
        // the regular cap
        let below = |pr: &mut ChainProfile| {
            doors(pr);
            pr.tx_gas_cap = Some(REG - 1);
        };
        let (s, seed, c, a, store) = capped_setup(below).await;
        for amount in ["100", "258"] {
            let (e, _, _) = traced(&c, debit(&s, &seed, &a, 7, amount)).await;
            assert_eq!(e, "GasAboveTxCap", "regular, {amount}, {gateways}");
        }
        assert!(rows(&store).await.is_empty());
        // the block's limit, regular and state together
        let (s, seed, c, a, store) = capped_setup(doors).await;
        let block = |n| c.lock().unwrap().block_gas_limit = n;
        block(GAS - 1);
        let mut refused = vec![];
        for amount in ["100", "258"] {
            let (e, t, _) = traced(&c, debit(&s, &seed, &a, 7, amount)).await;
            assert_eq!(e, "GasAboveTxCap", "block, {amount}, {gateways}");
            refused.push(t);
        }
        assert!(rows(&store).await.is_empty());
        block(GAS);
        let (e, proved, _) = traced(&c, debit(&s, &seed, &a, 7, "100")).await;
        assert_eq!(e, "Ok", "at the limit");
        assert!(refused.iter().all(|t| *t == proved), "the same requests");
        let (e, _, _) = traced(&c, debit(&s, &seed, &a, 7, "258")).await;
        assert_eq!(e, "Argument", "control: the facade is asked");
        let p = debit(&s, &seed, &a, 7, "100").await.unwrap();
        let q = s.op().quote(p, relay(&seed)).await;
        assert_eq!(code(q), "GasAboveTxCap", "its built bytes");
        // what `prepare` compares is never above the quote's own figures
        block(200_000_000);
        let p = debit(&s, &seed, &a, 7, "100").await.unwrap();
        let q = s.op().quote(p, relay(&seed)).await.unwrap();
        assert!(q.gas_limit > GAS && q.regular_gas > REG, "{q:?}");
    }
    let at = |pr: &mut ChainProfile| pr.tx_gas_cap = Some(REG);
    let (s, seed, _, a, _) = capped_setup(at).await;
    assert_eq!(code(debit(&s, &seed, &a, 7, "100").await), "Ok");
}

/// Every PQZ debit's quote counts the entries its window folds (the holder has two): each is one more of the credit's row, and the block's limit
/// holds them before the proof. A chain whose table has the debit's row and none of the credit's builds it and gives no figure.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_debit_quote_counts_its_waiting_entries() {
    const EACH: u64 = 1_000_000;
    let part = |gas: u64| {
        move |pr: &mut ChainProfile| {
            for b in pr.gas.base.iter_mut().filter(|b| b.kind == "pqz.credit") {
                (b.gas, b.regular) = (gas, Some(1));
            }
        }
    };
    let (s0, seed0, _, a0, _) = capped_setup(part(1)).await;
    let (s, seed, c, a, _) = capped_setup(part(EACH)).await;
    let gas = |s: Arc<Sdk>, seed: String, a: W, op: u8| async move {
        let p = debit(&s, &seed, &a, op, "100").await.unwrap();
        let payer = payer_of(&seed);
        let path = scaas_sdk::op::SubmitPath::SelfRelay { payer };
        s.op().quote(p, path).await.unwrap().gas.unwrap()
    };
    for op in [1, 11, 7, 17, 2, 3] {
        let none = gas(s0.clone(), seed0.clone(), a0, op).await;
        let two = gas(s.clone(), seed.clone(), a, op).await;
        // the limit asked is the figure and its half; two proofs differ by some words of calldata, one entry by 1.5 `EACH`
        let over = two.abs_diff(none + 3 * EACH);
        assert!(over < EACH / 2, "op {op}: {none} {two}");
    }
    // the two entries alone are what puts it over
    c.lock().unwrap().block_gas_limit = GAS + 2 * EACH - 1;
    assert_eq!(code(debit(&s, &seed, &a, 7, "100").await), "GasAboveTxCap");
    c.lock().unwrap().block_gas_limit = GAS + 2 * EACH;
    assert_eq!(code(debit(&s, &seed, &a, 7, "100").await), "Ok");
    let none = |pr: &mut ChainProfile| pr.gas.base.retain(|b| b.kind != "pqz.credit");
    let (s, seed, _, a, _) = capped_setup(none).await;
    let p = debit(&s, &seed, &a, 7, "100").await.expect("built");
    let payer = payer_of(&seed);
    let path = scaas_sdk::op::SubmitPath::SelfRelay { payer };
    assert_eq!(code(s.op().quote(p, path).await), "GasUnquoted");
}

/// A debit of an `OFFCHAIN` token is its path's row, what its account's state adds and its verifier's check, each of them; where the chain
/// has no row of that path it is built and has no figure, whatever a `PRECOMPILE` token's row says (CLI-SDK-0009).
#[tokio::test(flavor = "multi_thread")]
async fn an_offchain_debit_is_its_paths_row_and_its_accounts_state() {
    const EACH: u64 = 1_000_000;
    const PLAIN: u64 = 50_000_000;
    // the gas of a waiting entry, of the verifier's check, and whether the path has its rows; the plain ones are there always
    let quote = |op: u8, each: u64, check: u64, own: bool| async move {
        let (c, mut pr) = debit_chain(true, None).await;
        pr.tx_gas_cap = None;
        for b in &mut pr.gas.base {
            if b.kind == "pqz.credit" {
                (b.gas, b.regular) = (each, Some(each));
            }
        }
        let rows = pr.gas.base.clone();
        let of_path = |b: &scaas_sdk::GasBase| b.variant.is_some();
        for mut b in rows.into_iter().filter(of_path) {
            (b.variant, b.gas) = (None, PLAIN);
            pr.gas.base.push(b);
        }
        pr.gas.base.retain(|b| own || !of_path(b));
        for v in pr.gas.verify.iter_mut().filter(|v| v.signer == 0x0108) {
            v.gas = check;
        }
        let (s, seed, c, a, _, _) = debit_on(c, pr, true).await;
        c.lock().unwrap().block_gas_limit = 200_000_000;
        let p = debit(&s, &seed, &a, op, "100").await.expect("built");
        let payer = payer_of(&seed);
        let path = scaas_sdk::op::SubmitPath::SelfRelay { payer };
        s.op().quote(p, path).await.map(|q| q.gas.unwrap())
    };
    for op in [1, 11, 2] {
        let none = quote(op, 0, 0, true).await.unwrap();
        assert!(none < PLAIN, "op {op}: {none}");
        let all = quote(op, EACH, EACH, true).await.unwrap();
        // the limit asked is the figure and its half: the holder's two entries and the check
        let over = all.abs_diff(none + 3 * EACH * 3 / 2);
        assert!(over < EACH / 2, "op {op}: {none} {all}");
        assert_eq!(code(quote(op, EACH, EACH, false).await), "GasUnquoted");
    }
}

/// A debit's quote reads the token's settings: the proof a token logs (`proofStore` 1) on every debit; on a token whose every transfer is
/// compact (`disclosureMode` 1) the compact entry's row for the inline one; and a `decoyFee` above 0 for each leg paid and the ledger's
/// pool, no figure where the row has none of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_quote_reads_the_tokens_settings() {
    use scaas_sdk::confidential::{PqzLeg, PqzTransferMulti};
    const LOG: u64 = 1_000_000;
    const COMPACT: u64 = 9_000_000;
    let edit = |paid: Option<u64>| {
        move |pr: &mut ChainProfile| {
            for b in pr.gas.base.iter_mut() {
                match (b.entry.as_str(), b.kind.as_str()) {
                    (_, "pqz.log") => (b.gas, b.regular) = (LOG, Some(LOG)),
                    (e, "pqz") if e.ends_with("Compact") => b.gas = COMPACT,
                    ("mtxConfidentialTransfer", _) => {
                        b.per_item_also = paid.map(|gas| scaas_sdk::GasPerItem {
                            item: "paid_legs".into(),
                            gas,
                            regular: Some(1),
                            measured_max: None,
                        });
                    }
                    _ => {}
                }
            }
        }
    };
    let (s, seed, c, a, _) = capped_setup(edit(Some(1_000_000))).await;
    let own = |seed: &str| scaas_sdk::op::SubmitPath::SelfRelay {
        payer: payer_of(seed),
    };
    let set = |byte: usize, on: u8| {
        let mut slot0 = [0u8; 32];
        slot0[31 - byte] = on;
        put(&c, TOKEN, &root(), &slot0);
    };
    let (s, seed) = (&s, seed.as_str());
    let gas = |op: u8| async move {
        let p = debit(s, seed, &a, op, "100").await.unwrap();
        s.op().quote(p, own(seed)).await.unwrap().gas.unwrap()
    };
    // the limit asked is the figure and its half; two proofs and a memo differ by some words of calldata
    let near = |a: u64, b: u64| assert!(a.abs_diff(b) < 100_000, "{a} {b}");
    for op in [1, 11, 7, 17, 2, 3] {
        set(23, 0);
        let none = gas(op).await;
        set(23, 1);
        near(gas(op).await, none + LOG * 3 / 2);
    }
    for (inline, compact) in [(1, 11), (7, 17)] {
        set(20, 0);
        assert!(gas(inline).await < COMPACT);
        set(20, 1);
        near(gas(inline).await, gas(compact).await);
    }
    set(20, 0);
    let pay = |fee: &str| PqzTransferMulti {
        accept_token_key_exposure: accepted(TOKEN),
        signer: signer(seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        key_version: 0,
        legs: vec![PqzLeg {
            to_ua: hx(&a),
            amount: "100".into(),
        }],
        decoys: 0,
        decoy_fee: fee.into(),
        valid_until_block: 1000,
        envelope: env(),
        rebuilds: None,
        second_auditor: None,
    };
    let multi = |fee: &'static str| async move {
        let p = s.confidential().prepare_pqz_transfer_multi(pay(fee)).await;
        s.op().quote(p.unwrap(), own(seed)).await
    };
    // one leg and the pool
    let (free, paid) = (multi("0").await.unwrap(), multi("1").await.unwrap());
    near(paid.gas.unwrap(), free.gas.unwrap() + 2 * 1_500_000);
    let (s, seed, _, a, _) = capped_setup(edit(None)).await;
    let r = PqzTransferMulti {
        signer: signer(&seed, 1),
        legs: vec![PqzLeg {
            to_ua: hx(&a),
            amount: "100".into(),
        }],
        ..pay("1")
    };
    let p = s
        .confidential()
        .prepare_pqz_transfer_multi(r)
        .await
        .unwrap();
    assert_eq!(code(s.op().quote(p, own(&seed)).await), "GasCountUnknown");
}

/// CLI-SDK-0042: without a row of the shape nothing is refused before the proof, whatever the limits; the quote decides as before.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_multi_without_a_row_goes_on_to_its_quote() {
    for (what, want) in [("no row", "GasUnquoted"), ("count", "GasCountUnknown")] {
        let edit = |pr: &mut ChainProfile| {
            pr.tx_gas_cap = Some(1);
            let multi = |b: &scaas_sdk::GasBase| b.entry == "mtxConfidentialTransfer";
            if what == "no row" {
                pr.gas.base.retain(|b| !multi(b));
            }
            for b in pr.gas.base.iter_mut().filter(|b| multi(b)) {
                b.per_item.as_mut().unwrap().measured_max = Some(0);
            }
        };
        let (s, seed, _, a, _) = capped_setup(edit).await;
        let p = debit(&s, &seed, &a, 7, "100").await.expect(what);
        let path = scaas_sdk::op::SubmitPath::SelfRelay {
            payer: payer_of(&seed),
        };
        assert_eq!(code(s.op().quote(p, path).await), want, "{what}");
        // control: the row of another entry still refuses
        assert_eq!(
            code(debit(&s, &seed, &a, 2, "100").await),
            "GasAboveTxCap",
            "{what}"
        );
    }
}

// --- OPL-0005's Change with ABS-0007: a payment built again on its nonce after a refusal the token names ---

/// Every gateway refuses with the token's error `name`.
fn refuse(c: &Fake, name: &str) {
    let mut c = c.lock().unwrap();
    c.gw = fake_chain::Gw::Refuse;
    let detail = format!("execution reverted: {name}");
    c.gw_refusal = (
        422,
        serde_json::json!({"code": "SIMULATION_REVERT", "detail": detail}),
    );
}

/// Waits until the operation's kept refusal names `why`.
async fn refused(s: &Arc<Sdk>, op: &str, why: &str) {
    for _ in 0..200 {
        let r = s.op().refusal(op.into()).await.unwrap();
        if r.is_some_and(|r| r.contains(why)) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no refusal {why}");
}

/// The value of the review field `name`.
fn shown(p: &scaas_sdk::op::Prepared, name: &str) -> Option<String> {
    let r = p.review();
    r.iter().find(|f| f.name == name).map(|f| f.value.clone())
}

/// The nonce a payment holds opens to its rebuild alone, and only once its last send was refused by a name that spends nothing: on a
/// `PRECOMPILE` and an `OFFCHAIN` token. Another amount, payee or lane is another payment; the form, the deadlines and the fee
/// may change.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_rebuild_is_the_refused_payment_only() {
    use scaas_sdk::confidential::{PqzLeg, PqzTransferMulti};
    for offchain in [false, true] {
        let (s, seed, c, a, b, store) = debit_setup(offchain).await;
        let (cf, ops) = (s.confidential(), s.op());
        let first = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
        row_at(&store, &first, "sent", "Queued").await;
        let again = |edit: &dyn Fn(&mut scaas_sdk::confidential::PqzTransfer)| {
            let mut t = transfer(&seed, &a, "100");
            t.rebuilds = Some(first.clone());
            edit(&mut t);
            cf.prepare_pqz_transfer(t)
        };
        assert_eq!(code(again(&|_| {}).await), "LaneCommitted", "queued");
        let q = resend_quote(&s, &seed, &a, GATEWAY).await;
        for (name, want) in [
            ("Paused()", "LaneCommitted"),
            ("ProofRejected()", "LaneCommitted"),
            ("AuditorNotListed(bytes32)", "Ok"),
            ("AuditorNotAssigned(bytes32,bytes32)", "Ok"),
            ("AuditorKeyMoved(bytes32,uint64,uint64)", "Ok"),
        ] {
            refuse(&c, name);
            ops.resend(first.clone(), q.clone()).await.unwrap();
            refused(&s, &first, name).await;
            assert_eq!(code(again(&|_| {}).await), want, "{name}");
        }
        assert_eq!(code(again(&|t| t.rebuilds = None).await), "LaneCommitted");
        type Edit<'a> = &'a dyn Fn(&mut scaas_sdk::confidential::PqzTransfer);
        let edits: [(Edit<'_>, &str); 6] = [
            (&|t| t.amount = "99".into(), "LaneCommitted"),
            (&|t| t.to_ua = hx(&b), "LaneCommitted"),
            (&|t| t.batch = "1".into(), "Argument"),
            (&|t| t.rebuilds = Some("none".into()), "Argument"),
            (&|t| t.valid_until_block += 7, "Ok"),
            (&|t| t.envelope.valid_until += 7, "Ok"),
        ];
        for (i, (edit, want)) in edits.into_iter().enumerate() {
            // to oneself is refused before the lane is read, whatever holds it
            let r = again(edit).await;
            assert!(r.is_err() == (want != "Ok"), "edit {i}");
            if i != 1 {
                assert_eq!(code(r), want, "edit {i}");
            }
        }
        // as one leg of an op 7, of the same amount and of another
        for (amount, want) in [("100", "Ok"), ("99", "LaneCommitted")] {
            let leg = PqzLeg {
                to_ua: hx(&a),
                amount: amount.into(),
            };
            let m = PqzTransferMulti {
                accept_token_key_exposure: accepted(TOKEN),
                signer: signer(&seed, 1),
                chain: "local".into(),
                token: TOKEN.into(),
                batch: "0".into(),
                key_version: 0,
                legs: vec![leg],
                decoys: 0,
                decoy_fee: "0".into(),
                valid_until_block: 1000,
                envelope: env(),
                rebuilds: Some(first.clone()),
                second_auditor: None,
            };
            let r = cf.prepare_pqz_transfer_multi(m).await;
            assert_eq!(code(r), want, "op 7 of {amount}");
        }
    }
}

/// OPL-0005: what opens the nonce is asked again as the rebuild is submitted, by the same rule: a payment resent since and refused for its
/// proof holds its nonce, and nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_rebuild_is_held_by_a_proof_refused_since() {
    let (s, seed, c, a, _, store) = debit_setup(false).await;
    let first = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    row_at(&store, &first, "sent", "Queued").await;
    let q = resend_quote(&s, &seed, &a, GATEWAY).await;
    let again = async |name: &str| {
        refuse(&c, name);
        s.op().resend(first.clone(), q.clone()).await.unwrap();
        refused(&s, &first, name).await;
    };
    again("AuditorNotListed(bytes32)").await;
    let mut t = transfer(&seed, &a, "100");
    t.rebuilds = Some(first.clone());
    let p = s.confidential().prepare_pqz_transfer(t).await.unwrap();
    let of = s.op().quote(p.clone(), GATEWAY).await.unwrap();
    again("ProofRejected()").await;
    let sent = c.lock().unwrap().bodies.len();
    let submit = async || s.op().submit(p.clone(), of.clone()).await;
    assert_eq!(code(submit().await), "LaneCommitted");
    assert_eq!(c.lock().unwrap().bodies.len(), sent, "nothing sent");
    again("AuditorNotAssigned(bytes32,bytes32)").await;
    assert_eq!(code(submit().await), "Ok", "the control");
}

/// CTR-PQZ-0019: both attempts of a payment prove at the lane holder's one send counter; a debit that landed on another batch in between
/// moves it, and the rebuild proves at the counter of now.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_rebuild_proves_at_the_counter_of_now() {
    for between in [0, 1] {
        let (s, seed, c, a, _, store) = debit_setup(true).await;
        let first = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
        row_at(&store, &first, "sent", "Queued").await;
        refuse(&c, "AuditorNotListed(bytes32)");
        let q = resend_quote(&s, &seed, &a, GATEWAY).await;
        s.op().resend(first.clone(), q).await.unwrap();
        refused(&s, &first, "AuditorNotListed").await;
        let from = row_of(&store, &first).await.unwrap()["from"].clone();
        let slot = map(&w(&from), &add(&root(), 12));
        let debits = {
            let mut c = c.lock().unwrap();
            let word = c.storage.get_mut(&(TOKEN.into(), hx(&slot))).unwrap();
            let was = u64::from_str_radix(&word[50..], 16).unwrap();
            *word = hx(&be(was + between));
            was
        };
        let mut t = transfer(&seed, &a, "100");
        t.rebuilds = Some(first.clone());
        let p = s.confidential().prepare_pqz_transfer(t).await.unwrap();
        c.lock().unwrap().gw = fake_chain::Gw::Queue;
        let q = s.op().quote(p.clone(), GATEWAY).await.unwrap();
        let second = s.op().submit(p, q).await.unwrap();
        row_at(&store, &second, "sent", "Queued").await;
        let bodies = c.lock().unwrap().verdict_bodies.clone();
        let counter = |b: &String| {
            let b: Value = serde_json::from_str(b).unwrap();
            unhex(b["statement"].as_str().unwrap())[11 * 32..12 * 32].to_vec()
        };
        let (one, two) = (bodies.first().unwrap(), bodies.last().unwrap());
        assert!(bodies.len() >= 2);
        assert_eq!(counter(one), be(debits));
        assert_eq!(counter(two), be(debits + between), "{between} between");
    }
}

/// The token's auditor rotated its key, then was replaced, between the signing and the landing: the payment is built again on the
/// same nonce with the auditor and the version read then, a changed auditor shown beside the old one, nothing sent in between. Both
/// attempts are followed; which one landed is what the chain says, and a nonce another operation took is no landing.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_payment_rebuilt_for_the_auditor_of_now() {
    use scaas_sdk::op::OpState;
    let (s, seed, c, a, _, store) = debit_setup(false).await;
    let (old, new) = (ua_of(&s, &seed, 2).await, ua_of(&s, &seed, 3).await);
    audited(&c, &old, 2);
    let first = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    row_at(&store, &first, "sent", "Queued").await;
    let cf = s.confidential();
    let again = |op: &str| {
        let mut t = transfer(&seed, &a, "100");
        t.rebuilds = Some(op.into());
        cf.prepare_pqz_transfer(t)
    };
    refuse(&c, "AuditorKeyMoved(bytes32,uint64,uint64)");
    let q = resend_quote(&s, &seed, &a, GATEWAY).await;
    s.op().resend(first.clone(), q).await.unwrap();
    refused(&s, &first, "AuditorKeyMoved").await;
    let sent = c.lock().unwrap().bodies.len();
    audited(&c, &old, 3);
    let p = again(&first).await.unwrap();
    let (auth, _) = auth_of(&p);
    named_auditor(&auth, &auth, &old, 3);
    assert_eq!(shown(&p, "auditor.was"), None, "the same auditor");
    audited(&c, &new, 1);
    let p = again(&first).await.unwrap();
    let (auth, _) = auth_of(&p);
    named_auditor(&auth, &auth, &new, 1);
    assert_eq!(shown(&p, "auditor.was"), Some(hx(&old)));
    assert_eq!(shown(&p, "nonce"), Some("0".into()), "the same nonce");
    let other = again(&first).await.unwrap();
    assert_eq!(c.lock().unwrap().bodies.len(), sent, "nothing sent");
    // two rows of one group, two tags with no tie
    c.lock().unwrap().gw = fake_chain::Gw::Queue;
    let (id, q) = (p.id(), s.op().quote(p.clone(), GATEWAY).await.unwrap());
    let second = s.op().submit(p, q).await.unwrap();
    row_at(&store, &second, "sent", "Queued").await;
    let (r1, r2) = (
        row_of(&store, &first).await.unwrap(),
        row_of(&store, &second).await.unwrap(),
    );
    assert_eq!(r1["attempt"]["group"], r2["attempt"]["group"]);
    assert_ne!(r1["attempt"]["tag"], r2["attempt"]["tag"]);
    // CTR-PQZ-0019: the two attempts share the counter, so only a salt of its own keeps the second's randomness apart
    let args = |i: usize| -> Value {
        let b: Value = serde_json::from_str(&c.lock().unwrap().bodies[i]).unwrap();
        b["op"]["args"]["args"].clone()
    };
    let (one, two) = (args(0), args(sent));
    for k in ["salt", "u", "vTo"] {
        assert!(one[k].as_str().unwrap().len() > 2, "{k}");
        assert_ne!(one[k], two[k], "{k}");
    }
    // one open at a time
    let q = s.op().quote(other.clone(), GATEWAY).await.unwrap();
    assert_eq!(code(s.op().submit(other, q).await), "LaneCommitted");
    {
        let mut c = c.lock().unwrap();
        let n = c.finalized;
        c.logs.push(fake_chain::executed_log(TOKEN, &id, n, false));
        c.nonces.insert(TOKEN.into(), 1);
    }
    for op in [&first, &second] {
        assert_eq!(code(again(op).await), "PaymentLanded");
        let landed = matches!(
            s.op().state(op.clone()).await.unwrap(),
            OpState::Landed { .. }
        );
        assert_eq!(landed, *op == second);
    }
    // the next payment, its nonce taken by a cancel
    let third = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    row_at(&store, &third, "sent", "Queued").await;
    c.lock().unwrap().nonces.insert(TOKEN.into(), 2);
    assert_eq!(code(again(&third).await), "PaymentNonceSpent");
}

/// The operations' item with its rows and cursors edited by `f`.
async fn edit(store: &Arc<MemoryStore>, f: impl FnOnce(&mut Value)) {
    use scaas_sdk::vault::{SecureStore, StorePolicy};
    let name = || "sdk.state".to_owned();
    // no write of the SDK's own between the read and this one
    let _held = store.lock(name()).await.unwrap();
    let i = store.get(name(), "test".into()).await.unwrap().unwrap();
    let mut v: Value = serde_json::from_slice(&i.bytes).unwrap();
    f(&mut v);
    v["rev"] = serde_json::json!(i.rev + 1);
    let b = serde_json::to_vec(&v).unwrap();
    let put = store.put_if(name(), Some(i.rev), b, StorePolicy::default());
    put.await.unwrap();
}

/// CLI-SDK-0030: as many debits as fill the operations' item keep nothing back once the chain decided them; those it did not keep
/// every byte, and the next debit is `StateFull` before its proof: an amount the holder has not (258 of 257) gets the same
/// answer, after the requests of a debit that proves.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_store_refuses_a_debit_before_its_proof() {
    const ITEM: usize = 16 << 20;
    for offchain in [false, true] {
        let (s, seed, c, a, _, store) = debit_setup(offchain).await;
        for op in [1, 7] {
            let p = debit(&s, &seed, &a, op, "100").await.unwrap();
            relay(&s, &c, &store, p).await;
        }
        let all = rows(&store).await;
        let len = |r: &Value| r.to_string().len();
        for r in &all {
            // the room asked is at least what a row takes for its calldata
            let calldata = r["calldata"].as_str().unwrap().len() / 2;
            assert!(len(r) <= 12 * calldata + 65_536, "{} {calldata}", len(r));
        }
        let one = all[0].clone();
        let fill = async |state: &str| {
            let of = |i: usize| {
                let mut r = one.clone();
                (r["op"], r["state"]) = (format!("{i}").into(), state.into());
                // another token's: it holds nothing of this one's back
                r["contract"] = format!("0x{}", "0b".repeat(20)).into();
                if state == "landed" {
                    r["ended_at"] = now().into();
                }
                r
            };
            let n = (ITEM - 200_000) / len(&one);
            assert!(n > 12, "{n}");
            edit(&store, |v| v["ops"] = (0..n).map(of).collect()).await;
            n
        };
        let n = fill("landed").await;
        let (e, made, _) = traced(&c, debit(&s, &seed, &a, 1, "100")).await;
        assert_eq!(e, "Ok", "decided ones hold no room");
        let p = debit(&s, &seed, &a, 1, "100").await.unwrap();
        relay(&s, &c, &store, p).await;
        let kept = rows(&store).await;
        assert_eq!(kept.len(), n + 1);
        assert!(kept[..n].iter().all(|r| len(r) < 8_192), "their proofs");
        let live = kept[n]["calldata"].as_str().unwrap().len();
        assert!(live > 100_000, "what may still land keeps its own: {live}");
        for state in ["sent", "reverted"] {
            fill(state).await;
            let before = rows(&store).await;
            for amount in ["100", "258"] {
                let (e, asked, _) = traced(&c, debit(&s, &seed, &a, 1, amount)).await;
                assert_eq!(e, "StateFull", "{state}, {amount}, {offchain}");
                assert_eq!(asked, made, "the same requests");
            }
            assert_eq!(rows(&store).await, before, "{state}: every byte");
        }
        // control: with room the facade is asked
        edit(&store, |v| v["ops"] = serde_json::json!([])).await;
        assert_eq!(code(debit(&s, &seed, &a, 1, "258").await), "Argument");
    }
}

/// OPL-0005 with CLI-SDK-0042: the rebuild of a refused payment that no block takes any more is refused before the decryption and the
/// proof. A balance that fell below the amount since gets the same answer, where the facade says `Argument`.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_rebuild_above_a_cap_refused_before_the_proof() {
    use scaas_sdk::confidential::{PqzLeg, PqzTransferMulti};
    let (s, seed, c, a, store) = capped_setup(|_| {}).await;
    let first = sent_on(&s, &seed, &a, "0", GATEWAY).await.unwrap();
    row_at(&store, &first, "sent", "Queued").await;
    let q = resend_quote(&s, &seed, &a, GATEWAY).await;
    refuse(&c, "AuditorNotListed(bytes32)");
    s.op().resend(first.clone(), q).await.unwrap();
    refused(&s, &first, "AuditorNotListed").await;
    let again = async |block: u64| {
        c.lock().unwrap().block_gas_limit = block;
        let leg = PqzLeg {
            to_ua: hx(&a),
            amount: "100".into(),
        };
        let m = PqzTransferMulti {
            accept_token_key_exposure: accepted(TOKEN),
            signer: signer(&seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            key_version: 0,
            legs: vec![leg],
            decoys: 0,
            decoy_fee: "0".into(),
            valid_until_block: 1000,
            envelope: env(),
            rebuilds: Some(first.clone()),
            second_auditor: None,
        };
        code(s.confidential().prepare_pqz_transfer_multi(m).await)
    };
    assert_eq!(again(GAS).await, "Ok", "control: the nonce is open to it");
    assert_eq!(again(GAS - 1).await, "GasAboveTxCap");
    // the credit of 250 is one of 7 now, beside the other of 7
    let r = row("B:");
    let (q, b) = (&r["request"], ua_of(&s, &seed, 1).await);
    let v = q["keyVersion"].as_u64().unwrap();
    let pending = add(&map(&be(v), &map(&b, &add(&root(), 8))), 4);
    put(
        &c,
        TOKEN,
        &map(&be(0), &pending),
        &w(&q["pending"][1]["word"]),
    );
    assert_eq!(again(GAS - 1).await, "GasAboveTxCap", "nothing decrypted");
    assert_eq!(again(GAS).await, "Argument", "control: the facade is asked");
}

/// The place, the bound of the payers and the token of a `pqz_received` call.
fn from(
    seed: &str,
    index: u32,
    (key_version, handled): (u64, u64),
    payers: u32,
) -> PqzReceivedRequest {
    PqzReceivedRequest {
        accept_token_key_exposure: None,
        signer: signer(seed, index),
        chain: "local".into(),
        token: TOKEN.into(),
        key_version,
        handled,
        payers,
    }
}

/// The blob of the credit `row` holds first, its receiver `ua` (the rows' own are stand-ins): its address and its code, stored.
fn sent_to(c: &Fake, row: &Value, ua: &W) -> (String, Vec<u8>) {
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    let q = &row["request"];
    let at = hx(&w(&q["pending"][0]["word"])[..20]);
    let blobs = q["blobs"].as_array().unwrap();
    let b = blobs.iter().find(|b| b["address"] == at.as_str()).unwrap();
    let mut code = unhex(b["code"].as_str().unwrap());
    let to = 1 + 16 + PKP + VP;
    assert_eq!(code[to..to + 32], w(&q["ua"]), "one leg, no auditor");
    code[to..to + 32].copy_from_slice(ua);
    c.lock().unwrap().code.insert(at.clone(), hx(&code));
    (at, code)
}

/// PFS-0005, PFS-0009 on PQZ: the credits of a UA from its pending slots alone, a shield with its payers up to the caller's bound,
/// a transfer with its sender, a pool payout with its nullifier; a resumed walk repeats none; what does not open is named.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_received_from_state_alone() {
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    alloy::sol! {
        function pqzShieldPayers(bytes32 ua, uint64 keyVersion, uint64 index, uint256 from, uint256 max) external view returns (bytes32);
    }
    let (s, seed, c, r) = one("B:", 1).await;
    let ua = ua_of(&s, &seed, 1).await;
    let api = s.confidential();
    let get = |at, payers| api.pqz_received(from(&seed, 1, at, payers));
    let payers = |rows: &[(W, u64)], max: u64| {
        let call = pqzShieldPayersCall {
            ua: ua.into(),
            keyVersion: 0,
            index: 1,
            from: alloy::primitives::U256::ZERO,
            max: alloy::primitives::U256::from(max),
        };
        let mut ret = [be(32), be(rows.len() as u64)].concat();
        for (payer, n) in rows {
            ret.extend([*payer, be(*n)].concat());
        }
        let data = hx(&alloy::sol_types::SolCall::abi_encode(&call));
        c.lock()
            .unwrap()
            .answers
            .push((TOKEN.into(), data, hx(&ret)));
    };
    payers(&[([5; 32], 7)], 4);
    // the row's receiver is another UA: named by its blob, never opened
    let got = get((0, 0), 4).await.unwrap();
    assert!(matches!(
        got.credits[0].from,
        PqzReceivedFrom::Unresolved { .. }
    ));
    assert_eq!(
        (&got.credits[0].amount, got.credits[0].unread),
        (&None, Some(PqzUnread::NotOpened))
    );
    let (at, blob) = sent_to(&c, &r, &ua);
    c.lock().unwrap().requests.clear();
    let got = get((0, 0), 4).await.unwrap();
    assert_eq!((got.key_version, got.handled, got.complete), (0, 2, true));
    assert_eq!((got.credits.len(), got.sources.len()), (2, 1));
    let id: W = unhex(&uid()).try_into().unwrap();
    let entry = scaas_ua::facade::pqz_path::entry_ref(CHAIN_ID, &id, &a20(TOKEN), &[0xA1; 32], 0);
    let x = &got.credits[0];
    assert_eq!(
        (x.index, x.block, x.amount.as_deref()),
        (0, 0x66, Some("250"))
    );
    assert!(
        x.from
            == PqzReceivedFrom::Transfer {
                entry_ref: hx(&entry),
                from_ua: hx(&[0xA1; 32]),
                send_counter: 0,
                leg: 0,
                tax: None,
            }
    );
    let x = &got.credits[1];
    assert_eq!(
        (x.index, x.block, x.amount.as_deref()),
        (1, 0x67, Some("7"))
    );
    let payer = |p: u8, n: u64| PqzShieldPayer {
        payer: hx(&[p; 32]),
        amount: n.to_string(),
    };
    assert!(
        x.from
            == PqzReceivedFrom::Shield {
                payers: vec![payer(5, 7)],
                total: 1,
            }
    );
    // no log and no transaction is asked for
    for m in log(&c) {
        let m = m["method"].as_str().unwrap();
        assert!(
            !m.contains("getLogs") && !m.contains("getTransaction"),
            "{m}"
        );
    }
    // a resumed walk: the rest, none twice; a place past the end is none
    let rest = get((0, 1), 4).await.unwrap();
    assert!(rest.credits == got.credits[1..] && rest.complete);
    assert!(get((0, 2), 4).await.unwrap().credits.is_empty());
    for past in [(0, 3), (1, 0)] {
        assert_eq!(code(get(past, 4).await), "Argument", "{past:?}");
    }
    assert_eq!(code(get((0, 0), 257).await), "Argument");

    // a slot of three shields: two payers asked for and two read, the third told by the length; none asked, none read
    let base = map(&be(0), &map(&ua, &add(&root(), 8)));
    let slot = |i: u64| map(&be(i), &add(&base, 4));
    let mut merged = w(&r["request"]["pending"][1]["word"]);
    merged[21] = 2;
    put(&c, TOKEN, &slot(1), &merged);
    payers(&[([5; 32], 4), ([6; 32], 2)], 2);
    let more = |v: PqzReceivedPage| match &v.credits[0].from {
        PqzReceivedFrom::Shield { payers, total } => (payers.len(), *total),
        _ => panic!("a shield"),
    };
    assert_eq!(more(get((0, 1), 2).await.unwrap()), (2, 3));
    let calls = |c: &Fake| count(c, "eth_call");
    c.lock().unwrap().requests.clear();
    get((0, 1), 2).await.unwrap();
    let with = calls(&c);
    c.lock().unwrap().requests.clear();
    assert_eq!(more(get((0, 1), 0).await.unwrap()), (0, 3));
    assert_eq!(calls(&c) + 1, with, "no payer read");

    // a payout of the pool: `salt ‖ P(u) ‖ P(v) ‖ to ‖ ownTag 0 ‖ kv ‖ nullifier ‖ 2 ‖ n`
    let to = 1 + 16 + PKP + VP;
    let nf = [0x4e; 64];
    let paid = [&blob[..to + 32], &[0; 32], &[0; 8], &nf, &[2, 1]].concat();
    c.lock().unwrap().code.insert(at.clone(), hx(&paid));
    let got = get((0, 0), 0).await.unwrap();
    assert_eq!(got.credits[0].amount.as_deref(), Some("250"));
    let PqzReceivedFrom::Pool { nullifier, tax, .. } = &got.credits[0].from else {
        panic!("a payout")
    };
    assert_eq!((nullifier, tax), (&hx(&nf), &None));
    // the layout before the origin names nothing
    let bare = [&blob[..blob.len() - 42], &[1]].concat();
    c.lock().unwrap().code.insert(at.clone(), hx(&bare));
    let got = get((0, 0), 0).await.unwrap();
    assert!(matches!(
        got.credits[0].from,
        PqzReceivedFrom::Unresolved { .. }
    ));

    // a credit sealed to another key does not open: told with its place, and the walk goes on
    let other = row("A v1");
    let (theirs, _) = sent_to(&c, &other, &ua);
    let mut e = w(&r["request"]["pending"][0]["word"]);
    e[..20].copy_from_slice(&a20(&theirs));
    put(&c, TOKEN, &slot(0), &e);
    let got = get((0, 0), 0).await.unwrap();
    assert_eq!(
        (&got.credits[0].amount, got.credits[0].unread),
        (&None, Some(PqzUnread::NotOpened))
    );
    assert!(matches!(
        got.credits[0].from,
        PqzReceivedFrom::Transfer { .. }
    ));
    assert_eq!(got.credits[1].amount.as_deref(), Some("7"));

    // a token with the sealed opening: the same list, no amount of a transfer
    let mut modes = [0u8; 32];
    modes[31 - 25] = 1;
    put(&c, TOKEN, &root(), &modes);
    let got = get((0, 0), 0).await.unwrap();
    assert_eq!(got.credits[0].unread, Some(PqzUnread::NoReader));
    assert_eq!(got.credits[1].amount.as_deref(), Some("7"));
}

/// PFS-0005 on every other form of a blob: a leg of a transfer after the first and one with the auditor's copy beside it, and a taxed
/// payment by the role this UA has in it, its fee leg in a blob of its own or, from the pool, in the main one. Each opens to its amount.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_received_names_the_leg_and_the_role() {
    use alloy::sol_types::{SolCall, SolValue};
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    alloy::sol! {
        function taxedBlob(address blob) external view returns (uint8);
    }
    let (s, seed, c, r) = one("B:", 1).await;
    let ua = ua_of(&s, &seed, 1).await;
    let (_, blob) = sent_to(&c, &r, &ua);
    let [salt, u] = [&blob[1..17], &blob[17..17 + PKP]];
    let v = &blob[17 + PKP..17 + PKP + VP];
    let (x, copy) = ([0xEE; 32], [0u8; VP]);
    // `ownTag ‖ versions ‖ origin ‖ count`, after what a debit keeps of the sender's own
    let tail = |n: u8, origin: &[u8]| {
        let kv = vec![0; 8 * usize::from(n)];
        [&[0; 32][..], &kv, origin, &[n]].concat()
    };
    let sent = [&[0xA1; 32][..], &be(5)[24..], &[1]].concat();
    let paid = [&[0x4e; 64][..], &[2]].concat();
    let base = map(&be(0), &map(&ua, &add(&root(), 8)));
    let place = |at: [u8; 20], code: &[u8], (u_off, v_off): (usize, usize)| {
        c.lock().unwrap().code.insert(hx(&at), hx(code));
        let mut e = w(&r["request"]["pending"][0]["word"]);
        e[..20].copy_from_slice(&at);
        e[20..22].copy_from_slice(&(u_off as u16).to_be_bytes());
        e[22..24].copy_from_slice(&(v_off as u16).to_be_bytes());
        put(&c, TOKEN, &map(&be(0), &add(&base, 4)), &e);
    };
    let read = || async {
        let p = from(&seed, 1, (0, 0), 0);
        let mut v = s.confidential().pqz_received(p).await.unwrap().credits;
        let x = v.swap_remove(0);
        let got = (x.amount.as_deref(), x.unread);
        assert_eq!(got, (Some("250"), None), "{:?}", x.from);
        x.from
    };

    let head = [&[0][..], salt, u].concat();
    let first = 16 + PKP;
    for (what, legs, n, v_off, want) in [
        (
            "the second of two",
            [&copy[..], &x, v, &ua].concat(),
            2,
            first + VP + 32,
            1,
        ),
        ("an audited one", [v, &copy, &ua].concat(), 2, first, 0),
        (
            "the second of two audited",
            [&copy[..], &copy, &x, v, &copy, &ua].concat(),
            3,
            first + 2 * VP + 32,
            1,
        ),
    ] {
        let code = [&head[..], &legs, &copy, &tail(n, &sent)].concat();
        place([0xB1; 20], &code, (16, v_off));
        let PqzReceivedFrom::Transfer {
            from_ua,
            send_counter,
            leg,
            tax,
            ..
        } = read().await
        else {
            panic!("{what}")
        };
        assert_eq!((leg, send_counter), (want, 5), "{what}");
        assert_eq!((from_ua, tax), (hx(&[0xA1; 32]), None), "{what}");
    }

    // a kind with taxed payments: the main blob at B1, the fee blob at B2
    let mut token = [0u8; 32];
    token[12..].copy_from_slice(&a20(TOKEN));
    let rec = add(&map(&token, &be(8)), 1);
    let mut kind = [0u8; 32];
    (kind[29], kind[31]) = (12, 1);
    put(&c, FACTORY, &rec, &kind);
    let word = |v: u8| alloy::primitives::B256::with_last_byte(v);
    // part, fee leg, class 3, other, pool, fee shared
    let record = |at: u8, part, fee, other: u8, pool: u8| {
        let mut v = [0; 15].map(word);
        (v[0], v[3], v[7], v[11], v[12]) = (word(part), word(fee), word(3), word(pool), word(pool));
        v[10] = alloy::primitives::Address::from([other; 20]).into_word();
        let blob = alloy::primitives::Address::from([at; 20]);
        let data = hx(&taxedBlobCall { blob }.abi_encode());
        let mut c = c.lock().unwrap();
        c.answers.retain(|a| a.1 != data);
        c.answers
            .insert(0, (TOKEN.into(), data, hx(&v.abi_encode())));
    };
    let pay_id = [0x77; 32];
    let role = |from: PqzReceivedFrom| {
        let (leg, tax) = match from {
            PqzReceivedFrom::Transfer { leg, tax, .. } => (Some(leg), tax),
            PqzReceivedFrom::Pool { nullifier, tax, .. } => {
                assert_eq!(nullifier, hx(&[0x4e; 64]));
                (None, tax)
            }
            _ => panic!("a taxed payment"),
        };
        let t = tax.unwrap();
        assert_eq!((t.tax_class, t.pay_id), (3, hx(&pay_id)));
        (t.role, leg)
    };
    let main = |payee: &W, account: &W| {
        let legs = [v, &payee[..], v, account].concat();
        [&head[..], &legs, &pay_id, &copy, &tail(2, &sent)].concat()
    };
    use PqzTaxRole::{FeePayee, Payee, TaxAccount};
    record(0xB1, 1, 0, 0, 0);
    place([0xB1; 20], &main(&ua, &x), (16, first));
    assert_eq!(role(read().await), (Payee, Some(0)));
    place([0xB1; 20], &main(&x, &ua), (16, first + VP + 32));
    assert_eq!(role(read().await), (TaxAccount, Some(1)));
    // the fee leg in a blob of its own, which names the main one
    record(0xB1, 1, 1, 0xB2, 0);
    record(0xB2, 2, 1, 0xB1, 0);
    place([0xB1; 20], &main(&x, &x), (16, first));
    let fee = |origin: &[u8]| [&[0][..], u, v, &ua, &[0; 8], origin, &[1]].concat();
    place([0xB2; 20], &fee(&sent), (0, PKP));
    assert_eq!(role(read().await), (FeePayee, Some(2)));
    // a fee blob beside a payment of another origin is told, never guessed
    let mut other = sent.clone();
    other[39] = 6;
    place([0xB2; 20], &fee(&other), (0, PKP));
    let api = s.confidential();
    let got = api.pqz_received(from(&seed, 1, (0, 0), 0)).await.unwrap();
    assert!(matches!(
        got.credits[0].from,
        PqzReceivedFrom::Unresolved { .. }
    ));
    // a payout of the pool, all three legs and the terms in one blob
    record(0xB1, 1, 1, 0, 1);
    let legs = [v, &x, v, &x, v, &ua].concat();
    let code = [&head[..], &legs, &pay_id, &[0; 44], &tail(3, &paid)].concat();
    place([0xB1; 20], &code, (16, first + 2 * (VP + 32)));
    assert_eq!(role(read().await), (FeePayee, None));
}

/// SAU-0070: a payment with a second auditor is read by whom it pays, from state alone: its leg, its amount, whom it names, whether the
/// state's auditor has its copy and the reference. A blob whose entry is not there, or is another blob's, is told and never guessed.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_received_names_the_second_auditor() {
    use alloy::primitives::{Address, B256, U256};
    use alloy::sol_types::{SolCall, SolValue};
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    use scaas_ua::pqz3k::Origin;
    alloy::sol! {
        struct Entry {
            bytes32 secondAuditorUA; uint64 index; bool stateCopy; bool pool; uint8 legs; uint8 form; uint64 landedBlock;
            bytes32 payId; uint64 keyVersion; address blob; bool split; address other;
        }
        function secondAuditorOf(bytes32 ref) external view returns (Entry);
        function secondAuditorTaxedEntry(bytes32 ref) external view returns (bytes32);
        function auditorUAOf(bytes32 entryRef) external view returns (bytes32);
    }
    let (s, seed, c, r) = one("B:", 1).await;
    let ua = ua_of(&s, &seed, 1).await;
    let (_, blob) = sent_to(&c, &r, &ua);
    let v = &blob[17 + PKP..17 + PKP + VP];
    /// `entrySecondAuditor`'s place in the token's state; `entrySecondAuditorMeta` is the next one.
    const SECOND_WORDS: u64 = 38;
    let (x, copy, named, pay_id) = ([0xEE; 32], [0u8; VP], [0xC5; 32], [0x77; 32]);
    let head = [&blob[..1], &blob[1..17 + PKP]].concat();
    let first = 16 + PKP;
    let base = map(&be(0), &map(&ua, &add(&root(), 8)));
    let uid: W = unhex(&uid()).try_into().unwrap();
    let sent = Origin::Balance {
        from_ua: [0xA1; 32],
        send_counter: 5,
    };
    let paid = Origin::Pool {
        nullifier: [0x4e4e_4e4e_4e4e_4e4e; 8],
    };
    // `ownTag ‖ versions ‖ origin ‖ count`, the count marked
    let tail = |n: u8, of: &Origin| {
        let of = match of {
            Origin::Balance { .. } => [&[0xA1; 32][..], &be(5)[24..], &[1]].concat(),
            Origin::Pool { .. } => [&[0x4e; 64][..], &[2]].concat(),
        };
        [&[0; 32][..], &vec![0; 8 * usize::from(n)], &of, &[0x80 | n]].concat()
    };
    let ask = |data: Vec<u8>, ret: Vec<u8>| {
        let mut c = c.lock().unwrap();
        c.answers.retain(|a| a.1 != hx(&data));
        c.answers.insert(0, (TOKEN.into(), hx(&data), hx(&ret)));
    };
    // form, legs, the state's copy, the payment's origin, and the blob its entry names
    let entry = |(form, legs, audited): (u8, u8, bool), of: &Origin, at: u8| {
        let entry_ref = of.entry_ref(CHAIN_ID, &uid, &a20(TOKEN));
        let pool = form > 3;
        let e = Entry {
            secondAuditorUA: named.into(),
            index: 0,
            stateCopy: audited,
            pool,
            legs,
            form,
            landedBlock: 7,
            payId: pay_id.into(),
            keyVersion: 1,
            blob: Address::from([at; 20]),
            split: false,
            other: Address::ZERO,
        };
        let r#ref = B256::from(entry_ref);
        ask(secondAuditorOfCall { r#ref }.abi_encode(), e.abi_encode());
        ask(
            auditorUAOfCall { entryRef: r#ref }.abi_encode(),
            vec![0xA4; 32],
        );
        let word = |bit: bool, n: usize| -> U256 { U256::from(u8::from(bit)) << n };
        let meta: U256 = word(audited, 64)
            | word(pool, 65)
            | U256::from(legs) << 66
            | U256::from(form) << 74
            | U256::from(7) << 82;
        for (n, x) in [
            (SECOND_WORDS, named),
            (SECOND_WORDS + 1, meta.to_be_bytes()),
        ] {
            put(&c, TOKEN, &map(&entry_ref, &add(&root(), n)), &x);
        }
        entry_ref
    };
    let place = |code: &[u8], v_off: usize| {
        c.lock().unwrap().code.insert(hx(&[0xB1; 20]), hx(code));
        let mut e = w(&r["request"]["pending"][0]["word"]);
        e[..20].copy_from_slice(&[0xB1; 20]);
        e[20..22].copy_from_slice(&16u16.to_be_bytes());
        e[22..24].copy_from_slice(&(v_off as u16).to_be_bytes());
        put(&c, TOKEN, &map(&be(0), &add(&base, 4)), &e);
    };
    let read = || async {
        let p = from(&seed, 1, (0, 0), 0);
        let mut v = s.confidential().pqz_received(p).await.unwrap().credits;
        v.swap_remove(0)
    };
    let second = |x: &PqzReceived, audited: bool| {
        let n = x.second_auditor.as_ref().unwrap();
        assert_eq!((&n.ua, &n.pay_id), (&hx(&named), &hx(&pay_id)));
        assert_eq!(n.state_copy, audited);
        assert_eq!((x.amount.as_deref(), x.unread), (Some("250"), None));
    };

    // the second payee of a transfer with both auditors' copies
    let legs = [&copy[..], &copy, &copy, &x, v, &copy, &copy, &ua].concat();
    let code = [&head[..], &legs, &copy, &tail(4, &sent)].concat();
    place(&code, first + 3 * VP + 32);
    let none = read().await;
    assert!(matches!(none.from, PqzReceivedFrom::Unresolved { .. }));
    assert_eq!((none.amount, none.second_auditor), (None, None), "no entry");
    entry((1, 2, true), &sent, 0xB2);
    let other = read().await;
    assert!(matches!(other.from, PqzReceivedFrom::Unresolved { .. }));
    assert_eq!(other.second_auditor, None, "another blob's entry");
    let entry_ref = entry((1, 2, true), &sent, 0xB1);
    let got = read().await;
    second(&got, true);
    let want = PqzReceivedFrom::Transfer {
        entry_ref: hx(&entry_ref),
        from_ua: hx(&[0xA1; 32]),
        send_counter: 5,
        leg: 1,
        tax: None,
    };
    assert_eq!(got.from, want);

    // a hidden payout of the pool, its second auditor alone
    let code = [&head[..], v, &copy, &ua, &copy, &tail(2, &paid)].concat();
    place(&code, first);
    let entry_ref = entry((4, 1, false), &paid, 0xB1);
    let got = read().await;
    second(&got, false);
    let want = PqzReceivedFrom::Pool {
        entry_ref: hx(&entry_ref),
        nullifier: hx(&[0x4e; 64]),
        tax: None,
    };
    assert_eq!(got.from, want);

    // a taxed payment, read by its payee and by its tax account
    for (role, payee, account, v_off) in [
        (PqzTaxRole::Payee, ua, x, first),
        (PqzTaxRole::TaxAccount, x, ua, first + 2 * VP + 32),
    ] {
        let legs = [v, &copy, &payee, v, &account, &pay_id].concat();
        let code = [&head[..], &legs, &copy, &tail(3, &sent)].concat();
        place(&code, v_off);
        let entry_ref = entry((3, 2, false), &sent, 0xB1);
        // the blob, not split, then the record: part 1, class 3
        let mut t = [[0; 32]; 22];
        t[0][12..].copy_from_slice(&[0xB1; 20]);
        (t[2], t[9]) = (be(1), be(3));
        let r#ref = B256::from(entry_ref);
        ask(
            secondAuditorTaxedEntryCall { r#ref }.abi_encode(),
            t.concat(),
        );
        let got = read().await;
        second(&got, false);
        let PqzReceivedFrom::Transfer { tax: Some(t), .. } = got.from else {
            panic!("a taxed payment")
        };
        assert_eq!((t.role, t.tax_class, t.pay_id), (role, 3, hx(&pay_id)));
    }

    // a token with the sealed opening: the list is read, the payment's second auditor is told and its amount is not
    let mut modes = [0u8; 32];
    modes[31 - 25] = 1;
    put(&c, TOKEN, &root(), &modes);
    let sealed = vec![0; 2 * scaas_ua::pqz3k::OPENING];
    let code = [
        &head[..],
        v,
        &copy,
        &ua,
        &blob[17..17 + PKP],
        &copy,
        &sealed,
        &tail(2, &sent),
    ]
    .concat();
    place(&code, first);
    entry((2, 1, false), &sent, 0xB1);
    let got = read().await;
    assert_eq!((got.amount, got.unread), (None, Some(PqzUnread::NoReader)));
    assert_eq!(got.second_auditor.unwrap().ua, hx(&named));
    assert!(matches!(got.from, PqzReceivedFrom::Transfer { leg: 0, .. }));
}

/// PFS-0005: a place past the credits of a node is no `Argument` while another node may be ahead: the next one is asked. With none
/// ahead the refusal says that a node is behind, and `Argument` that both ended below it at one block.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_received_asks_past_a_node_behind() {
    let nodes = [fake(), fake()];
    let mut urls = vec![];
    for c in &nodes {
        urls.push(endpoint(&serve(c.clone()).await));
    }
    let (s, seed) = sdk(chain_profile(urls)).await;
    let ua = ua_of(&s, &seed, 1).await;
    let api = s.confidential();
    let get = |at| api.pqz_received(from(&seed, 1, at, 0));
    let r = row("B:");
    for c in &nodes {
        pqz_state(c, &ua, &r);
        c.lock().unwrap().head = 0x40;
    }
    // the first node has one credit, the second two
    let mut one = w(&r["request"]["account"][0]);
    assert_eq!(one[31], 2);
    one[31] = 1;
    let base = map(&be(0), &map(&ua, &add(&root(), 8)));
    put(&nodes[0], TOKEN, &base, &one);
    let first = get((0, 1)).await.unwrap();
    assert_eq!((first.handled, first.complete), (1, true), "behind");
    let got = get((0, 2)).await.unwrap();
    assert_eq!((got.handled, got.complete), (2, true));
    assert_ne!(got.sources, first.sources);
    // the same at a later final block of the second node; then past both, a count or a key version, at one block and at two
    nodes[1].lock().unwrap().finalized += 1;
    let later = get((0, 2)).await.unwrap();
    assert_eq!((later.block, later.sources), (got.block + 1, got.sources));
    nodes[1].lock().unwrap().finalized -= 1;
    for at in [(0, 3), (1, 0)] {
        assert_eq!(code(get(at).await), "Argument", "{at:?}");
    }
    nodes[1].lock().unwrap().finalized += 1;
    for at in [(0, 3), (1, 0)] {
        let Err(SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed { last: Some(e), .. })) =
            get(at).await
        else {
            panic!("a node behind")
        };
        assert_eq!(e.kind, scaas_rpc::FailureKind::BehindHead, "{at:?}");
    }
}

/// The read feeds a decryption: a discovered node alone may not serve it, and one lying node of three does not change the answer
/// under the strict majority.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_received_reads_as_a_decryption_does() {
    for class in [scaas_rpc::Class::Named, scaas_rpc::Class::Discovered] {
        let c = fake();
        let mut e = endpoint(&serve(c.clone()).await);
        e.class = class;
        let (s, seed) = sdk(chain_profile(vec![e])).await;
        pqz_state(&c, &ua_of(&s, &seed, 1).await, &row("B:"));
        let got = s
            .confidential()
            .pqz_received(from(&seed, 1, (0, 0), 0))
            .await;
        assert_eq!(got.is_ok(), class == scaas_rpc::Class::Named, "{class:?}");
    }
    let nodes = [fake(), fake(), fake()];
    let mut urls = vec![];
    for c in &nodes {
        urls.push(endpoint(&serve(c.clone()).await));
    }
    let mut p = chain_profile(urls);
    p.rpc_policy = scaas_rpc::Policy::StrictMajority;
    let (s, seed) = sdk(p).await;
    let ua = ua_of(&s, &seed, 1).await;
    for c in &nodes {
        pqz_state(c, &ua, &row("B:"));
        sent_to(c, &row("B:"), &ua);
    }
    let base = map(&be(0), &map(&ua, &add(&root(), 8)));
    let mut lie = w(&row("B:")["request"]["pending"][1]["word"]);
    lie[19] = 9;
    put(&nodes[0], TOKEN, &map(&be(1), &add(&base, 4)), &lie);
    let got = s
        .confidential()
        .pqz_received(from(&seed, 1, (0, 0), 0))
        .await
        .unwrap();
    let amounts: Vec<_> = got.credits.iter().map(|x| x.amount.as_deref()).collect();
    assert_eq!(
        (amounts, got.sources.len()),
        (vec![Some("250"), Some("7")], 2)
    );
}
