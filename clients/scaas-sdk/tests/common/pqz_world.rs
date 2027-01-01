// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A PQZ token and its holders on the fake chain of `fake_chain.rs` (declared `mod fake_chain` by the suite), written from the
//! shared rows of `wallet_state.json`, and an SDK over it: what the PQZ suites share.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use crate::fake_chain::{self, fake_verifier, uid, Fake, CHAIN_ID};
use scaas_sdk::confidential::{AcceptPqzTokenKeyExposure, PqzBalanceRequest};
use scaas_sdk::op::KeyRef;
use scaas_sdk::vault::{ImportWords, MemoryStore};
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, Sdk, SdkConfig, SdkError,
};
use scaas_ua::factory::{clone_runtime, ChainEnv};
use scaas_ua::keccak256;
use scaas_ua::wallet::SecretBytes;
use serde_json::Value;
use std::sync::Arc;
use zeroize::Zeroizing;

pub const PASS: &str = "river-otter-7 ünï";
pub const PQ_KAT: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
pub const TOKEN: &str = "0x5ca00000000000000000000000000000000000c2";
pub const FACTORY: &str = "0x5ca00000000000000000000000000000000000f0";
pub const REGISTRY: &str = "0x5ca00000000000000000000000000000000000e0";
pub const IMPL: &str = "0x5ca00000000000000000000000000000000000d0";
/// ML-DSA-44, a PQZ-capable UA kind
pub const KIND: u16 = 0x0130;

pub type W = [u8; 32];

pub fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "Ok")
}

pub fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn hx(b: &[u8]) -> String {
    format!(
        "0x{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

pub fn w(s: &Value) -> W {
    unhex(s.as_str().unwrap()).try_into().unwrap()
}

pub fn a20(s: &str) -> [u8; 20] {
    unhex(s).try_into().unwrap()
}

pub fn add(a: &W, i: u64) -> W {
    let mut o = *a;
    let mut carry = u128::from(i);
    for b in o.iter_mut().rev() {
        let t = u128::from(*b) + (carry & 0xff);
        *b = t as u8;
        carry = (carry >> 8) + (t >> 8);
    }
    o
}

pub fn be(n: u64) -> W {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

pub fn map(key: &W, base: &W) -> W {
    keccak256(&[key.as_slice(), base.as_slice()].concat())
}

/// The ERC-7201 root of `scaas.pqz` (`STATE_LAYOUT`'s namespace).
pub fn root() -> W {
    let mut m = keccak256(b"scaas.pqz");
    for b in m.iter_mut().rev() {
        let borrow = *b == 0;
        *b = b.wrapping_sub(1);
        if !borrow {
            break;
        }
    }
    let mut r = keccak256(&m);
    r[31] = 0;
    r
}

pub fn endpoint(url: &str) -> EndpointConfig {
    EndpointConfig {
        url: url.into(),
        class: scaas_rpc::Class::Named,
        label: None,
        auth: None,
    }
}

pub fn chain_profile(rpc: Vec<EndpointConfig>) -> ChainProfile {
    ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: uid(),
        rpc,
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: Some(REGISTRY.into()),
        factory: Some(FACTORY.into()),
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: Some(1 << 24),
        gas: Default::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        tokens: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    }
}

pub async fn sdk(p: ChainProfile) -> (Arc<Sdk>, String) {
    let (s, seed, _) = sdk_with(p).await;
    (s, seed)
}

/// [`sdk`] with its store (the operations' rows).
pub async fn sdk_with(p: ChainProfile) -> (Arc<Sdk>, String, Arc<MemoryStore>) {
    sdk_on(vec![p]).await
}

/// [`sdk_with`] on several chains.
pub async fn sdk_on(chain_profiles: Vec<ChainProfile>) -> (Arc<Sdk>, String, Arc<MemoryStore>) {
    let store = MemoryStore::new();
    let s = Sdk::open(SdkConfig {
        chain_profiles,
        store: store.clone(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let sec = |t: &str| {
        Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(t.as_bytes().to_vec())).unwrap())
    };
    let seed = s
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(PQ_KAT),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    (s, seed, store)
}

pub fn put(c: &Fake, who: &str, slot: &W, word: &W) {
    c.lock()
        .unwrap()
        .storage
        .insert((who.to_ascii_lowercase(), hx(slot)), hx(word));
}

/// The shared row `name` of `wallet_state.json` at this build's set.
pub fn row(name: &str) -> Value {
    let set = scaas_ua::facade::pqz::pqz_set().name;
    let p = format!(
        "{}/../../smartcontracts/vectors/pqz/{set}/wallet_state.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"].as_str().unwrap().starts_with(name))
        .unwrap()
        .clone()
}

pub fn signer(seed: &str, index: u32) -> KeyRef {
    KeyRef::Ua {
        seed: seed.into(),
        kind: KIND,
        account: 0,
        index,
    }
}

pub fn req(seed: &str, index: u32, version: u64) -> PqzBalanceRequest {
    PqzBalanceRequest {
        accept_token_key_exposure: None,
        signer: signer(seed, index),
        chain: "local".into(),
        token: TOKEN.into(),
        key_version: version,
    }
}

/// The token's state on fake `c` for the UA `ua`: the factory record (class TOKEN, kind NORMAL_PQZ), the clone's code with
/// its `ChainEnv`, and the row's words at their slots (the account of `(ua, keyVersion)`, `sendCounter[ua]`, the window, the
/// registry's `pqzKey[ua][v]` and `pqzVersions[ua]`, every blob's code).
pub fn pqz_state(c: &Fake, ua: &W, r: &Value) {
    let q = &r["request"];
    let v = q["keyVersion"].as_u64().unwrap();
    let mut rec = [0u8; 32];
    rec[29] = 4;
    rec[31] = 1;
    let t = a20(TOKEN);
    let mut tw = [0u8; 32];
    tw[12..].copy_from_slice(&t);
    put(c, FACTORY, &add(&map(&tw, &be(8)), 1), &rec);
    let env = ChainEnv {
        chain_uid: unhex(&uid()).try_into().unwrap(),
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
    let root = root();
    put(c, TOKEN, &add(&root, 2), &w(&q["psid"]));
    put(
        c,
        REGISTRY,
        &map(&be(v), &map(ua, &be(2))),
        &w(&q["keyRecord"]),
    );
    put(c, REGISTRY, &map(ua, &be(17)), &w(&q["keyVersions"]));
    let base = map(&be(v), &map(ua, &add(&root, 8)));
    for (i, a) in q["account"].as_array().unwrap().iter().enumerate() {
        put(c, TOKEN, &add(&base, i as u64), &w(a));
    }
    put(
        c,
        TOKEN,
        &map(ua, &add(&root, 12)),
        &w(&q["sendCounterWord"]),
    );
    for e in q["pending"].as_array().unwrap() {
        put(
            c,
            TOKEN,
            &map(&be(e["index"].as_u64().unwrap()), &add(&base, 4)),
            &w(&e["word"]),
        );
    }
    for (i, a) in q["accWords"].as_array().unwrap().iter().enumerate() {
        put(c, TOKEN, &add(&add(&base, 5), i as u64), &w(a));
    }
    for b in q["blobs"].as_array().unwrap() {
        c.lock().unwrap().code.insert(
            b["address"].as_str().unwrap().to_ascii_lowercase(),
            b["code"].as_str().unwrap().into(),
        );
    }
}

/// The holder's word on the exposure of its key of `token` on the world's chain.
pub fn accepted(token: &str) -> Option<AcceptPqzTokenKeyExposure> {
    Some(AcceptPqzTokenKeyExposure {
        chain_uid: uid(),
        token: token.into(),
    })
}

/// The registry's slot of `ua`'s key of version `v` at [`TOKEN`]'s own scope (CTR-PQZ-0037), and that of its versions there.
pub fn scoped(ua: &W, v: u64) -> (W, W) {
    let mut scope = [0u8; 32];
    scope[12..].copy_from_slice(&a20(TOKEN));
    let of = |at: u64| map(&scope, &map(ua, &be(at)));
    (map(&be(v), &of(20)), of(24))
}

/// The token verifies off chain and reads each UA's key of the token's own scope, without the opening: slot 0 of such a token.
pub fn own_key_token(c: &Fake) {
    let mut slot0 = [0u8; 32];
    slot0[32 - 22 - 1] = 1;
    slot0[32 - 24 - 1] = 1;
    put(c, TOKEN, &root(), &slot0);
}

/// [`own_key_token`] that takes a proof by its hash (CTR-PQZ-0082).
pub fn hash_token(c: &Fake) {
    own_key_token(c);
    let mut c = c.lock().unwrap();
    let at = (TOKEN.to_ascii_lowercase(), hx(&root()));
    let slot0 = c.storage.get_mut(&at).unwrap();
    *slot0 = slot0.replacen("0x00", "0x01", 1);
}

/// Holder `index` of the shared row `name` on such a token: its record at the token's scope holds the key its wallet derives for that
/// token (CTR-PQZ-0037), never its registry key, and the row's first credit is one of `credit` under that key. The key.
pub fn own_key(c: &Fake, index: u32, name: &str, credit: u64) -> Vec<u8> {
    use scaas_ua::facade::{pqz, pqz_pack::pack};
    let words = scaas_ua::wallet::Wallet::from_mnemonic(PQ_KAT, "").unwrap();
    let ua = words.ua_key(KIND, 0, index).unwrap().ua().unwrap();
    let r = row(name);
    pqz_state(c, &ua, &r);
    let q = &r["request"];
    let v = q["keyVersion"].as_u64().unwrap();
    let own = words
        .pqz_token_key_without_opening(0, index, &unhex(&uid()).try_into().unwrap(), &a20(TOKEN), v)
        .unwrap()
        .pk();
    scoped_key(c, &ua, v, &own, [0xd6 + index as u8; 20]);
    put(c, REGISTRY, &scoped(&ua, v).1, &w(&q["keyVersions"]));
    // the credit's word: its blob, then where `u` and `v` start in it
    let at = w(&q["pending"][0]["word"]);
    let off = |i: usize| 1 + usize::from(u16::from_be_bytes([at[i], at[i + 1]]));
    let mut c = c.lock().unwrap();
    let blob = c.code.get_mut(&hx(&at[..20])).unwrap();
    let mut code = unhex(blob);
    let (u, vs) = pqz::enc(std::slice::from_ref(&own), &[credit]).unwrap();
    for (from, part) in [(off(20), &u), (off(22), &vs[0])] {
        let part = pack(part).unwrap();
        code[from..from + part.len()].copy_from_slice(&part);
    }
    // the rows' receivers are stand-ins
    let (theirs, mut i) = (w(&q["ua"]), 0);
    while i + 32 <= code.len() {
        if code[i..i + 32] == theirs {
            code[i..i + 32].copy_from_slice(&ua);
        }
        i += 1;
    }
    *blob = hx(&code);
    own
}

/// `ua`'s record of version `v` at the token's scope holds `pk`, its code at `at`.
pub fn scoped_key(c: &Fake, ua: &W, v: u64, pk: &[u8], at: [u8; 20]) {
    let mut record = [0u8; 32];
    record[11] = 1;
    record[12..].copy_from_slice(&at);
    put(c, REGISTRY, &scoped(ua, v).0, &record);
    let code = hx(&[&[0u8][..], pk].concat());
    c.lock().unwrap().code.insert(hx(&at), code);
}

/// The holder's UA (the signing key's of the `pq_kat` seed, `account` 0, `index`).
pub async fn ua_of(_: &Arc<Sdk>, _: &str, index: u32) -> W {
    scaas_ua::wallet::Wallet::from_mnemonic(PQ_KAT, "")
        .unwrap()
        .ua_key(KIND, 0, index)
        .unwrap()
        .ua()
        .unwrap()
}

pub fn log(c: &Fake) -> Vec<Value> {
    c.lock()
        .unwrap()
        .requests
        .iter()
        .flat_map(|r| match serde_json::from_str::<Value>(r).unwrap() {
            Value::Array(a) => a,
            v => vec![v],
        })
        .collect()
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn env() -> scaas_sdk::wallet::Envelope {
    scaas_sdk::wallet::Envelope {
        valid_until: now() + 3600,
        mode: 0,
        relayer: None,
        fee: "0".into(),
        fee_recipient: None,
    }
}

pub fn count(c: &Fake, method: &str) -> usize {
    log(c).iter().filter(|r| r["method"] == method).count()
}

/// The verifier's UA key (secp256k1 UA, `pq_kat` account 0, `index`), beside its wallet (a dropped wallet revokes it).
pub fn verifier_key(index: u32) -> (scaas_ua::wallet::Wallet, scaas_ua::wallet::UaKey) {
    let w = scaas_ua::wallet::Wallet::from_mnemonic(PQ_KAT, "").unwrap();
    let k = w.ua_key(0x0108, 0, index).unwrap();
    (w, k)
}

pub const VKEYPTR: &str = "0x5ca00000000000000000000000000000000000b9";
pub const EPOCH: u64 = 3;

/// The token names the verifier of `index` at epoch 3; the registry holds its record (kind 0x0108) and key.
pub fn name_verifier(c: &Fake, index: u32) {
    let (_w, k) = verifier_key(index);
    let ua = k.ua().unwrap();
    let root = root();
    put(c, TOKEN, &add(&root, 13), &ua);
    put(c, TOKEN, &add(&root, 15), &be(EPOCH));
    let mut r = [0u8; 32];
    r[5..25].copy_from_slice(&a20(VKEYPTR));
    r[30] = 0x01;
    r[31] = 0x08;
    put(c, REGISTRY, &map(&ua, &be(0)), &r);
    let mut code = vec![0u8];
    code.extend(k.key_data());
    c.lock().unwrap().code.insert(VKEYPTR.into(), hx(&code));
}

/// The verifier's answer: `m` signed by the key of `index` under `pqz-verdict`.
pub fn verdict_answer(m: &Value, index: u32) -> Value {
    let (key_data, signature) = verdict_sig(m, index);
    fake_verifier::answer(&with_chain(m), &key_data, &signature)
}

fn with_chain(m: &Value) -> Value {
    let mut m = m.clone();
    m["chainId"] = m["chainId"].as_u64().unwrap_or(CHAIN_ID).into();
    m
}

/// `keyData` and `signature` of [`verdict_answer`].
fn verdict_sig(m: &Value, index: u32) -> (String, String) {
    let uid: W = unhex(&uid()).try_into().unwrap();
    // the verdict's own token and chain (a verdict of another token or chain is signed as such: T3)
    let token = a20(m["token"].as_str().unwrap_or(TOKEN));
    let m = with_chain(m);
    let chain = m["chainId"].as_u64().unwrap();
    let d = scaas_ua::wallet::pqz_verdict_typed_data(&token, chain, &uid, &m)
        .unwrap()
        .digest()
        .unwrap();
    let (_w, k) = verifier_key(index);
    let s = scaas_ua::wallet::ua_sig(&k, None, &scaas_ua::purpose_tag("pqz-verdict").unwrap(), &d)
        .unwrap();
    (hx(&s.key_data), hx(&s.signature))
}

/// The verifier of index 7 answering a request of the lean route: its row, signed over exactly what it was sent.
pub fn verify_answers(body: &Value) -> (u16, Value) {
    let st = unhex(body["statement"].as_str().unwrap());
    verify_answers_by(body, &hx(&st[32..64]))
}

/// [`verify_answers`] whose verdict names the proof system `psid`.
pub fn verify_answers_by(body: &Value, psid: &str) -> (u16, Value) {
    let hash = |k: &str| hx(&keccak256(&unhex(body[k].as_str().unwrap())));
    let until: u64 = body["verdictValidUntil"].as_str().unwrap().parse().unwrap();
    let m = serde_json::json!({"token": TOKEN, "chainId": CHAIN_ID, "proofSystemId": psid,
        "statementHash": hash("statement"), "proofHash": hash("proof"), "pqzVerifierEpoch": EPOCH, "validUntil": until});
    let (key_data, signature) = verdict_sig(&m, 7);
    let row = fake_verifier::lean()["answers"][0]["text"].clone();
    let mut a: Value = serde_json::from_str(row.as_str().unwrap()).unwrap();
    let id = scaas_ua::facade::pqz_pool::pqz_request_id(body).unwrap();
    (a["requestId"], a["writer"]) = (hx(&id).into(), body["verifier"].clone());
    a["pqzVerdict"] = m;
    a["pqzVerdict"]["validUntil"] = until.to_string().into();
    a["pqzVerdictSig"] =
        serde_json::json!({"keyData": key_data, "signature": signature, "members": []});
    (200, a)
}

/// The verifier of index 7 answering from the statement and proof it was sent (a verdict over exactly those).
pub fn verifier_answers(body: &Value) -> (u16, Value) {
    let (st, pr) = (
        unhex(body["statement"].as_str().unwrap()),
        unhex(body["proof"].as_str().unwrap()),
    );
    let m = serde_json::json!({"token": TOKEN, "chainId": CHAIN_ID, "proofSystemId": hx(&st[32..64]),
        "statementHash": hx(&keccak256(&st)), "proofHash": hx(&keccak256(&pr)), "pqzVerifierEpoch": EPOCH,
        "validUntil": now() + 600});
    (200, verdict_answer(&m, 7))
}

/// The registry's record of the verifier `k` beside its key, and the pool's proof system id: what an authenticated request reads.
pub fn verifier_read(c: &Fake, k: &scaas_ua::wallet::UaKey) {
    use alloy::sol_types::SolValue;
    let sel = |s: &str| fake_chain::keccak_hex(s.as_bytes())[..10].to_owned();
    let key = alloy::primitives::Bytes::from(k.key_data());
    let ua = k.ua().unwrap();
    let call = format!("{}{}", sel("registrationOf(bytes32)"), &hx(&ua)[2..]);
    let mut c = c.lock().unwrap();
    c.answers
        .push((TOKEN.into(), sel("poolPsid()"), hx(&[0x1a; 32])));
    let rec = (0x0108u16, key).abi_encode_params();
    c.answers.push((REGISTRY.into(), call, hx(&rec)));
}

/// The wallet's key with the opening at version 0 of the holder of `index`: of the token's own scope (`own`), or of the shared one.
pub fn opening_key(
    words: &scaas_ua::wallet::Wallet,
    index: u32,
    own: bool,
) -> scaas_ua::pqz3k::PqzKeyHandle {
    let ua = words.ua_key(KIND, 0, index).unwrap().ua().unwrap();
    words
        .pqz_scoped_key(&scaas_ua::pqz3k::Scope {
            account: 0,
            index,
            ua,
            kind: KIND,
            chain_uid: unhex(&uid()).try_into().unwrap(),
            token: own.then(|| a20(TOKEN)),
            version: 0,
        })
        .unwrap()
}

/// What the registry holds of `ua` at the scope: `pk` and its opening KEM key, version 0 the current one.
pub fn opening_record(c: &Fake, own: bool, ua: &W, (pk, kem): (&[u8], &[u8]), at: u8) {
    let mut scope = [0u8; 32];
    if own {
        scope[12..].copy_from_slice(&a20(TOKEN));
    }
    let of = |slot: u64| map(&scope, &map(ua, &be(slot)));
    let ptr = |n: u8| {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(&[n; 20]);
        w
    };
    let mut record = ptr(at);
    record[11] = 1;
    put(c, REGISTRY, &map(&be(0), &of(20)), &record);
    put(c, REGISTRY, &of(24), &[0; 32]);
    put(c, REGISTRY, &map(&be(0), &of(OPEN_KEM_SLOT)), &ptr(at + 1));
    let mut c = c.lock().unwrap();
    for (n, k) in [(at, pk), (at + 1, kem)] {
        c.code.insert(hx(&[n; 20]), hx(&[&[0u8][..], k].concat()));
    }
}

/// `UAStore.Layout.pqzScopedOpenKem`.
const OPEN_KEM_SLOT: u64 = 23;

/// The token `c` holds verifies off chain and keeps sealed openings, its holders' keys the token's own (`own`) or the shared ones.
pub fn opening_token(c: &Fake, own: bool) {
    let mut slot0 = [0u8; 32];
    for byte in [Some(22), own.then_some(24), Some(25)]
        .into_iter()
        .flatten()
    {
        slot0[32 - byte - 1] = 1;
    }
    put(c, TOKEN, &root(), &slot0);
    put(
        c,
        TOKEN,
        &add(&root(), 2),
        &scaas_ua::facade::pqz::PQZL_SPLIT_ID,
    );
}

/// `ua` never debited there and has one public deposit of `amount` pending.
pub fn one_shield(c: &Fake, ua: &W, amount: u8) {
    let base = map(&be(0), &map(ua, &add(&root(), 8)));
    for i in 0..7 {
        put(c, TOKEN, &add(&base, i), &[0; 32]);
    }
    put(c, TOKEN, &map(ua, &add(&root(), 12)), &[0; 32]);
    let mut shield = [0u8; 32];
    (shield[19], shield[31]) = (amount, 1);
    put(c, TOKEN, &map(&be(0), &add(&base, 4)), &shield);
    put(c, TOKEN, &base, &be(1));
}
