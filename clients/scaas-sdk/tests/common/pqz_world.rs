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

use crate::fake_chain::{uid, Fake, CHAIN_ID};
use scaas_sdk::confidential::PqzBalanceRequest;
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
