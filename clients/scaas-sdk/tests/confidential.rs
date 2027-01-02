// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T15: the SDK's reading layer (spec §9.4, requirements 1 to 7) and the Zether operations (spec §9.1), against the fake
//! chain of `tests/common/fake_chain.rs` (local only) holding a Zether token's storage: the factory record, the clone's code,
//! the account words, the registry record and the key pointer's code. Every refusal beside its control.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[path = "common/fake_chain.rs"]
mod fake_chain;

use fake_chain::{fake, hash_of, serve, uid, Fake, CHAIN_ID};
use scaas_sdk::confidential::{ZetherBalanceRequest, ZetherKeyInfo};
use scaas_sdk::vault::{ImportWords, MemoryStore};
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, Sdk, SdkConfig, SdkError,
};
use scaas_ua::factory::{clone_runtime, ChainEnv};
use scaas_ua::keccak256;
use scaas_ua::wallet::SecretBytes;
use serde_json::{json, Value};
use std::sync::Arc;
use zeroize::Zeroizing;
use zether_prover::state::ROOT;

const PASS: &str = "river-otter-7 ünï";
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
pub const TOKEN: &str = "0x5ca00000000000000000000000000000000000c1";
const FACTORY: &str = "0x5ca00000000000000000000000000000000000f0";
const REGISTRY: &str = "0x5ca00000000000000000000000000000000000e0";
const IMPL: &str = "0x5ca00000000000000000000000000000000000d0";
const KEYPTR: &str = "0x5ca00000000000000000000000000000000000b0";

type W = [u8; 32];

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "Ok")
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hx(b: &[u8]) -> String {
    format!(
        "0x{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

fn a20(s: &str) -> [u8; 20] {
    unhex(s).try_into().unwrap()
}

fn add(a: &W, i: u64) -> W {
    let mut o = *a;
    let mut carry = u128::from(i);
    for b in o.iter_mut().rev() {
        let t = u128::from(*b) + (carry & 0xff);
        *b = t as u8;
        carry = (carry >> 8) + (t >> 8);
    }
    o
}

fn be(n: u64) -> W {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn pad(a: &[u8; 20]) -> W {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn map(key: &W, base: &W) -> W {
    keccak256(&[key.as_slice(), base.as_slice()].concat())
}

fn endpoint(url: &str, class: scaas_rpc::Class) -> EndpointConfig {
    EndpointConfig {
        url: url.into(),
        class,
        label: None,
        auth: None,
    }
}

pub fn chain_profile(
    rpc: Vec<EndpointConfig>,
    policy: scaas_rpc::Policy,
    finality: Finality,
) -> ChainProfile {
    ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: uid(),
        rpc,
        rpc_policy: policy,
        gateways: vec![],
        registry: Some(REGISTRY.into()),
        factory: Some(FACTORY.into()),
        router: None,
        finality,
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

async fn open(p: ChainProfile, store: Arc<MemoryStore>) -> Arc<Sdk> {
    Sdk::open(SdkConfig {
        chain_profiles: vec![p],
        store,
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap()
}

fn sec(t: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(t.as_bytes().to_vec())).unwrap())
}

async fn sdk(p: ChainProfile) -> (Arc<Sdk>, String) {
    sdk_on(p, MemoryStore::new()).await
}

async fn sdk_on(p: ChainProfile, store: Arc<MemoryStore>) -> (Arc<Sdk>, String) {
    let s = open(p, store).await;
    let seed = s
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    (s, seed)
}

fn put(c: &Fake, who: &str, slot: &W, word: &W) {
    c.lock()
        .unwrap()
        .storage
        .insert((who.to_ascii_lowercase(), hx(slot)), hx(word));
}

/// A stored point (`bytes` of 128) at slot `s`: the length word `2·128 + 1`, the data at `keccak256(s) + i`.
fn put_point(c: &Fake, who: &str, s: &W, p: &[u8]) {
    put(c, who, s, &be(257));
    let d = keccak256(s);
    for (i, chunk) in p.chunks(32).enumerate() {
        put(c, who, &add(&d, i as u64), &chunk.try_into().unwrap());
    }
}

/// The Zether token's state on fake `c` for the holder `k` holding `amount` (its `acc` an encryption to its `Y`, `accSeq`
/// 1): the factory record (class TOKEN, kind NORMAL_ZETHER), the clone's code with its `ChainEnv`, `psid`, the account, the
/// registry record of kind 0x0141 and its key pointer's code `0x00 ‖ Y`.
pub fn zether_state(c: &Fake, k: &ZetherKeyInfo, amount: u64) {
    let (y, ua): (Vec<u8>, W) = (unhex(&k.y), unhex(&k.ua).try_into().unwrap());
    let mut rec = [0u8; 32];
    rec[29] = 2;
    rec[31] = 1;
    put(c, FACTORY, &add(&map(&pad(&a20(TOKEN)), &be(8)), 1), &rec);
    let env = ChainEnv {
        chain_uid: unhex(&uid()).try_into().unwrap(),
        registry: a20(REGISTRY),
        gov_router: [0; 20],
        smart_key_account_impl: [0; 20],
        hedera: false,
        deps: vec![],
        params: vec![],
    };
    let mut cc = c.lock().unwrap();
    cc.code
        .insert(TOKEN.into(), hx(&clone_runtime(&a20(IMPL), &env)));
    let mut code = vec![0u8];
    code.extend_from_slice(&y);
    cc.code.insert(KEYPTR.into(), hx(&code));
    drop(cc);
    put(
        c,
        TOKEN,
        &add(&ROOT, 6),
        &zether_prover::curve::proof_system_id::<zether_prover::curve::Bls12381>(),
    );
    set_amount(c, k, amount);
    let mut r = [0u8; 32];
    r[5..25].copy_from_slice(&a20(KEYPTR));
    r[30] = 0x01;
    r[31] = 0x41;
    put(c, REGISTRY, &map(&ua, &be(0)), &r);
}

/// The holder's `acc` set to a fresh encryption of `amount` (`accSeq` 1).
pub fn set_amount(c: &Fake, k: &ZetherKeyInfo, amount: u64) {
    let ua: W = unhex(&k.ua).try_into().unwrap();
    let ct: Value = serde_json::from_str(
        &zether_prover::api::call(
            "encrypt",
            &json!({"curve": "bls12381", "Y": k.y, "amount": amount}).to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    let base = map(&ua, &add(&ROOT, 8));
    put_point(c, TOKEN, &base, &unhex(ct["C"].as_str().unwrap()));
    put_point(c, TOKEN, &add(&base, 1), &unhex(ct["D"].as_str().unwrap()));
    put(c, TOKEN, &add(&base, 4), &be(1));
}

fn req(seed: &str) -> ZetherBalanceRequest {
    ZetherBalanceRequest {
        seed: seed.into(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        pending: false,
        table_bits: Some(18),
        bound_bits: Some(18),
    }
}

/// One fake with a holder of `amount`, its SDK under `p`'s other fields.
async fn one(amount: u64, finality: Finality) -> (Arc<Sdk>, String, Fake) {
    let c = fake();
    let url = serve(c.clone()).await;
    let (s, seed) = sdk(chain_profile(
        vec![endpoint(&url, scaas_rpc::Class::Named)],
        scaas_rpc::Policy::Failover,
        finality,
    ))
    .await;
    let k = s.confidential().zether_key(seed.clone(), 0).await.unwrap();
    zether_state(&c, &k, amount);
    (s, seed, c)
}

/// The JSON-RPC requests a fake received, their ids removed.
fn log(c: &Fake) -> Vec<Value> {
    c.lock()
        .unwrap()
        .requests
        .iter()
        .flat_map(|r| {
            let v: Value = serde_json::from_str(r).unwrap();
            match v {
                Value::Array(a) => a,
                v => vec![v],
            }
        })
        .map(|mut v| {
            v.as_object_mut().unwrap().remove("id");
            v
        })
        .collect()
}

/// The word and code reads of a fake's log.
fn reads(c: &Fake) -> Vec<Value> {
    log(c)
        .into_iter()
        .filter(|r| r["method"] == "eth_getStorageAt" || r["method"] == "eth_getCode")
        .collect()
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

fn count(c: &Fake, method: &str) -> usize {
    log(c).iter().filter(|r| r["method"] == method).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn decryption_reads_skip_discovered() {
    // control: a named endpoint
    let (s, seed, _c) = one(5, Finality::Finalized).await;
    assert_eq!(
        s.confidential()
            .zether_balance(req(&seed))
            .await
            .unwrap()
            .amount,
        "5"
    );
    // only a discovered endpoint: refused, nothing read
    let c = fake();
    let url = serve(c.clone()).await;
    let (s, seed) = sdk(chain_profile(
        vec![endpoint(&url, scaas_rpc::Class::Discovered)],
        scaas_rpc::Policy::Failover,
        Finality::Finalized,
    ))
    .await;
    let k = s.confidential().zether_key(seed.clone(), 0).await.unwrap();
    zether_state(&c, &k, 5);
    assert_eq!(
        code(s.confidential().zether_balance(req(&seed)).await),
        "NoTrustedEndpoint"
    );
    assert_eq!(count(&c, "eth_getStorageAt"), 0);
    // strict_majority over two, one discovered: AgreementNeedsThree
    let (c1, c2) = (fake(), fake());
    let (u1, u2) = (serve(c1.clone()).await, serve(c2.clone()).await);
    let (s, seed) = sdk(chain_profile(
        vec![
            endpoint(&u1, scaas_rpc::Class::Named),
            endpoint(&u2, scaas_rpc::Class::Discovered),
        ],
        scaas_rpc::Policy::StrictMajority,
        Finality::Finalized,
    ))
    .await;
    let k = s.confidential().zether_key(seed.clone(), 0).await.unwrap();
    zether_state(&c1, &k, 5);
    zether_state(&c2, &k, 5);
    assert_eq!(
        code(s.confidential().zether_balance(req(&seed)).await),
        "AgreementNeedsThree"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn another_chain_pair_dropped() {
    let (other, right) = (fake(), fake());
    other.lock().unwrap().genesis = hash_of(5);
    let (u1, u2) = (serve(other.clone()).await, serve(right.clone()).await);
    let (s, seed) = sdk(chain_profile(
        vec![
            endpoint(&u1, scaas_rpc::Class::Named),
            endpoint(&u2, scaas_rpc::Class::Named),
        ],
        scaas_rpc::Policy::Failover,
        Finality::Finalized,
    ))
    .await;
    let k = s.confidential().zether_key(seed.clone(), 0).await.unwrap();
    zether_state(&other, &k, 7);
    zether_state(&right, &k, 5);
    assert_eq!(
        s.confidential()
            .zether_balance(req(&seed))
            .await
            .unwrap()
            .amount,
        "5"
    );
    assert_eq!(count(&other, "eth_getStorageAt"), 0);
    assert!(count(&right, "eth_getStorageAt") > 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn words_at_one_final_block() {
    for (fin, block) in [(Finality::Finalized, 0x10u64), (Finality::Depth(3), 0x1d)] {
        let (s, seed, c) = one(5, fin).await;
        {
            let mut cc = c.lock().unwrap();
            cc.head = 0x20;
            cc.finalized = 0x10;
        }
        let b = s.confidential().zether_balance(req(&seed)).await.unwrap();
        assert_eq!(
            b.block, block,
            "the chain chain_profile's final block, never Depth(1)"
        );
        let rs = reads(&c);
        assert!(!rs.is_empty());
        for r in rs {
            let at = r["params"].as_array().unwrap().last().unwrap().clone();
            assert_eq!(
                at["blockHash"],
                json!(hash_of(block)),
                "every word by the block's hash: {r}"
            );
            assert_eq!(at["requireCanonical"], json!(true));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn view_never_serves_a_word() {
    // the fake's views answer nothing of the token's; the words come from storage alone
    let (s, seed, c) = one(5, Finality::Finalized).await;
    c.lock().unwrap().call_revert = true;
    assert_eq!(
        s.confidential()
            .zether_balance(req(&seed))
            .await
            .unwrap()
            .amount,
        "5"
    );
    only_line_calls(&c);
    // the module reaches no view: no call of the pool's that runs `eth_call` (the line's address reads: `words.rs`, review F2)
    let src = include_str!("../src/confidential/read.rs");
    for v in ["call_at(", "call_tx(", "raw_read", "simulate"] {
        assert!(!src.contains(v), "read.rs uses {v}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn code_hash_checked() {
    // control
    let (s, seed, c) = one(5, Finality::Finalized).await;
    assert_eq!(
        s.confidential()
            .zether_balance(req(&seed))
            .await
            .unwrap()
            .amount,
        "5"
    );
    // the token's code not a clone of a release
    let good = c.lock().unwrap().code.get(TOKEN).cloned().unwrap();
    c.lock()
        .unwrap()
        .code
        .insert(TOKEN.into(), format!("{good}00"));
    assert_eq!(
        code(s.confidential().zether_balance(req(&seed)).await),
        "TokenUncatalogued"
    );
    // a clone of another chain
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
        code(s.confidential().zether_balance(req(&seed)).await),
        "ChainProfileMismatch"
    );
    c.lock().unwrap().code.insert(TOKEN.into(), good);
    // the key pointer's code holds another key
    let other = s.confidential().zether_key(seed.clone(), 1).await.unwrap();
    let mut k = vec![0u8];
    k.extend(unhex(&other.y));
    c.lock().unwrap().code.insert(KEYPTR.into(), hx(&k));
    assert_eq!(
        code(s.confidential().zether_balance(req(&seed)).await),
        "LegKeyMismatch"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn uncatalogued_token_refused() {
    let (s, seed, c) = one(5, Finality::Finalized).await;
    assert_eq!(
        s.confidential()
            .zether_balance(req(&seed))
            .await
            .unwrap()
            .amount,
        "5"
    );
    let slot = add(&map(&pad(&a20(TOKEN)), &be(8)), 1);
    for (class, kind) in [(0u8, 2u8), (1, 1), (1, 6)] {
        let mut rec = [0u8; 32];
        rec[29] = kind;
        rec[31] = class;
        put(&c, FACTORY, &slot, &rec);
        assert_eq!(
            code(s.confidential().zether_balance(req(&seed)).await),
            "TokenUncatalogued",
            "class {class} kind {kind}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn leg_of_another_key_refused() {
    let (s, seed, c) = one(5, Finality::Finalized).await;
    assert_eq!(
        s.confidential()
            .zether_balance(req(&seed))
            .await
            .unwrap()
            .amount,
        "5"
    );
    let k = s.confidential().zether_key(seed.clone(), 0).await.unwrap();
    let ua: W = unhex(&k.ua).try_into().unwrap();
    let slot = map(&ua, &be(0));
    let good = c
        .lock()
        .unwrap()
        .storage
        .get(&(REGISTRY.into(), hx(&slot)))
        .cloned()
        .unwrap();
    // no record, a record of another kind
    put(&c, REGISTRY, &slot, &[0; 32]);
    assert_eq!(
        code(s.confidential().zether_balance(req(&seed)).await),
        "LegKeyMismatch"
    );
    let mut r: W = unhex(&good).try_into().unwrap();
    r[31] = 0x40;
    put(&c, REGISTRY, &slot, &r);
    assert_eq!(
        code(s.confidential().zether_balance(req(&seed)).await),
        "LegKeyMismatch"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_back_to_the_source() {
    let (s1, seed1, c1) = one(5, Finality::Finalized).await;
    let (s2, seed2, c2) = one(9, Finality::Finalized).await;
    c1.lock().unwrap().requests.clear();
    c2.lock().unwrap().requests.clear();
    assert_eq!(
        s1.confidential()
            .zether_balance(req(&seed1))
            .await
            .unwrap()
            .amount,
        "5"
    );
    assert_eq!(
        s2.confidential()
            .zether_balance(req(&seed2))
            .await
            .unwrap()
            .amount,
        "9"
    );
    assert_eq!(
        log(&c1),
        log(&c2),
        "the requests do not depend on the decrypted value"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn decryption_failure_never_fails_over() {
    // control: one read's requests
    let (s, seed, c) = one(5, Finality::Finalized).await;
    c.lock().unwrap().requests.clear();
    s.confidential().zether_balance(req(&seed)).await.unwrap();
    let words = count(&c, "eth_getStorageAt");
    // the first endpoint's words do not decrypt within the bound; the second is never asked
    let (a, b) = (fake(), fake());
    let (ua, ub) = (serve(a.clone()).await, serve(b.clone()).await);
    let (s, seed) = sdk(chain_profile(
        vec![
            endpoint(&ua, scaas_rpc::Class::Named),
            endpoint(&ub, scaas_rpc::Class::Named),
        ],
        scaas_rpc::Policy::Failover,
        Finality::Finalized,
    ))
    .await;
    let k = s.confidential().zether_key(seed.clone(), 0).await.unwrap();
    zether_state(&a, &k, 1 << 19);
    zether_state(&b, &k, 5);
    a.lock().unwrap().requests.clear();
    assert_eq!(
        code(s.confidential().zether_balance(req(&seed)).await),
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

#[tokio::test(flavor = "multi_thread")]
async fn watch_reads_are_fixed() {
    let (s, seed, c) = one(5, Finality::Finalized).await;
    let k = s.confidential().zether_key(seed.clone(), 0).await.unwrap();
    c.lock().unwrap().requests.clear();
    assert_eq!(
        s.confidential()
            .zether_balance(req(&seed))
            .await
            .unwrap()
            .amount,
        "5"
    );
    let first = reads(&c);
    set_amount(&c, &k, 77);
    c.lock().unwrap().requests.clear();
    assert_eq!(
        s.confidential()
            .zether_balance(req(&seed))
            .await
            .unwrap()
            .amount,
        "77"
    );
    assert_eq!(reads(&c), first, "a changed balance changes no read");
}

// --- the Zether pairs (spec §9.1, §21) ---

const KEYPTR2: &str = "0x5ca00000000000000000000000000000000000b2";
const UNDERLYING: &str = "0x5ca00000000000000000000000000000000000a1";

/// `k`'s registry record of kind 0x0141 and its key pointer at `ptr`.
fn register(c: &Fake, k: &ZetherKeyInfo, ptr: &str) {
    let ua: W = unhex(&k.ua).try_into().unwrap();
    let mut r = [0u8; 32];
    r[5..25].copy_from_slice(&a20(ptr));
    r[30] = 0x01;
    r[31] = 0x41;
    put(c, REGISTRY, &map(&ua, &be(0)), &r);
    let mut code = vec![0u8];
    code.extend(unhex(&k.y));
    c.lock().unwrap().code.insert(ptr.into(), hx(&code));
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn env() -> scaas_sdk::wallet::Envelope {
    scaas_sdk::wallet::Envelope {
        valid_until: now() + 3600,
        mode: 0,
        relayer: None,
        fee: "0".into(),
        fee_recipient: None,
    }
}

/// A fake with the holder (account 0, 5 units) and a registered recipient (account 1), a gateway, the Zether token's domain
/// and gas rows for the Zether entries signed by a Zether UA or a native key.
async fn pairs_setup() -> (Arc<Sdk>, String, Fake, ZetherKeyInfo, ZetherKeyInfo) {
    pairs_setup_verify(&[0, 0x0141]).await
}

/// [`pairs_setup`] with verify rows (gas 0) for the signer kinds `verify` only.
async fn pairs_setup_verify(
    verify: &[u16],
) -> (Arc<Sdk>, String, Fake, ZetherKeyInfo, ZetherKeyInfo) {
    let (s, seed, c, k, k2, _) = pairs_on(verify, MemoryStore::new()).await;
    (s, seed, c, k, k2)
}

/// [`pairs_setup_verify`] on `store`, with the chain profile, to open the SDK again on both.
async fn pairs_on(
    verify: &[u16],
    store: Arc<MemoryStore>,
) -> (
    Arc<Sdk>,
    String,
    Fake,
    ZetherKeyInfo,
    ZetherKeyInfo,
    ChainProfile,
) {
    pairs_edited(verify, store, |_| {}).await
}

/// [`pairs_on`] with its chain profile edited.
async fn pairs_edited(
    verify: &[u16],
    store: Arc<MemoryStore>,
    edit: impl FnOnce(&mut ChainProfile),
) -> (
    Arc<Sdk>,
    String,
    Fake,
    ZetherKeyInfo,
    ZetherKeyInfo,
    ChainProfile,
) {
    let c = fake();
    let url = serve(c.clone()).await;
    let gw = serve(c.clone()).await;
    let mut p = chain_profile(
        vec![endpoint(&url, scaas_rpc::Class::Named)],
        scaas_rpc::Policy::Failover,
        Finality::Finalized,
    );
    p.gateways = vec![endpoint(&gw, scaas_rpc::Class::Named)];
    let entries = [
        "mtxShield",
        "mtxWrapShield",
        "mtxRollOver",
        "mtxRollOverBatch",
        "mtxConfidentialTransferSingle",
        "mtxUnshield",
    ];
    p.gas = with_tx(scaas_sdk::GasRows {
        base: entries
            .iter()
            .flat_map(|e| {
                [true, false].map(|fresh| scaas_sdk::GasBase {
                    variant: None,
                    per_item_also: None,
                    entry: (*e).into(),
                    kind: "zether".into(),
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
        verify: verify
            .iter()
            .map(|&signer| scaas_sdk::GasVerify {
                line: Default::default(),
                signer,
                gas: 0,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            })
            .collect(),
    });
    edit(&mut p);
    let (s, seed) = sdk_on(p.clone(), store).await;
    let k = s.confidential().zether_key(seed.clone(), 0).await.unwrap();
    let k2 = s.confidential().zether_key(seed.clone(), 1).await.unwrap();
    zether_state(&c, &k, 5);
    register(&c, &k2, KEYPTR2);
    // `holderOf` names the kind of the two records (the fake's own answer is a p256 UA): what a shield's receiver check asks
    for ua in [&k.ua, &k2.ua] {
        fake_chain::holds(&c, REGISTRY, ua, Some(0x0141));
    }
    {
        let mut cc = c.lock().unwrap();
        cc.timestamp = now();
        cc.domains
            .insert(TOKEN.into(), ("SCaaS ZetherToken".into(), uid()));
    }
    (s, seed, c, k, k2, p)
}

/// The UA signature of the gateway body `n`'s operation verifies under the Zether key over `uaMessage(0x0141, metatx, id)`.
async fn signed_by_zether(c: &Fake, n: usize, id: &str, k: &ZetherKeyInfo) -> Value {
    let mut body = Value::Null;
    for _ in 0..100 {
        if let Some(b) = c.lock().unwrap().bodies.get(n) {
            body = serde_json::from_str(b).unwrap();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let op = &body["op"];
    let sig = op["auth"]["signature"]
        .as_str()
        .or(op["signature"]["signature"].as_str())
        .unwrap_or_else(|| panic!("{op}"));
    let d: W = unhex(id).try_into().unwrap();
    let m = scaas_ua::ua_message(0x0141, &scaas_ua::purpose_tag("metatx").unwrap(), &d).unwrap();
    assert!(
        scaas_ua::verify::verify(0x0141, &unhex(&k.y), &m, &unhex(sig), false, false),
        "the Zether UA's signature"
    );
    body
}

fn zether_signer(seed: &str) -> scaas_sdk::op::KeyRef {
    scaas_sdk::op::KeyRef::Ua {
        seed: seed.into(),
        kind: 0x0141,
        account: 0,
        index: 0,
    }
}

async fn send(s: &Arc<Sdk>, p: Arc<scaas_sdk::op::Prepared>) {
    let q = s
        .op()
        .quote(p.clone(), scaas_sdk::op::SubmitPath::Gateway)
        .await
        .unwrap();
    s.op().submit(p, q).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn zether_transfer_single_pair() {
    use scaas_sdk::confidential::ZetherTransfer;
    let (s, seed, c, k, k2) = pairs_setup().await;
    let t = |amount: &str| ZetherTransfer {
        seed: seed.clone(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        to_ua: k2.ua.clone(),
        amount: amount.into(),
        valid_until_block: 1000,
        envelope: env(),
        table_bits: Some(18),
        bound_bits: Some(18),
        auditor: None,
        auditor_of: None,
        auditor_check: 0,
        rebuilds: None,
    };
    // a balance below the amount: refused before anything is signed
    assert_eq!(
        code(s.confidential().prepare_zether_transfer(t("6")).await),
        "Argument"
    );
    let p = s
        .confidential()
        .prepare_zether_transfer(t("3"))
        .await
        .unwrap();
    assert_eq!(p.entry(), "mtxConfidentialTransferSingle");
    let rv = p.review();
    let req = |n: &str| {
        rv.iter()
            .find(|f| f.name == n)
            .map(|f| (f.value.clone(), f.source))
    };
    assert_eq!(
        req("request.amount"),
        Some(("3".into(), scaas_sdk::op::Source::Request))
    );
    assert_eq!(
        req("request.to"),
        Some((k2.ua.clone(), scaas_sdk::op::Source::Request))
    );
    assert_eq!(req("from").map(|r| r.0), Some(k.ua.clone()));
    send(&s, p.clone()).await;
    let body = signed_by_zether(&c, 0, &p.id(), &k).await;
    assert_eq!(body["op"]["entry"], "mtxConfidentialTransferSingle");
    // the recipient's key pointer holds another key (a third one's): refused, never a proof to it
    let good = c.lock().unwrap().code.get(KEYPTR2).cloned().unwrap();
    let k3 = s.confidential().zether_key(seed.clone(), 2).await.unwrap();
    let mut other = vec![0u8];
    other.extend(unhex(&k3.y));
    c.lock().unwrap().code.insert(KEYPTR2.into(), hx(&other));
    assert_eq!(
        code(s.confidential().prepare_zether_transfer(t("3")).await),
        "LegKeyMismatch"
    );
    c.lock().unwrap().code.insert(KEYPTR2.into(), good);
    // a record of another kind: not one the entry credits (spec §7.1); no record at all: unregistered (owner 2026-11-19, P2)
    let slot = map(&unhex(&k2.ua).try_into().unwrap(), &be(0));
    let rec: W = unhex(
        &c.lock()
            .unwrap()
            .storage
            .get(&(REGISTRY.into(), hx(&slot)))
            .cloned()
            .unwrap(),
    )
    .try_into()
    .unwrap();
    let mut r = rec;
    r[31] = 0x40;
    put(&c, REGISTRY, &slot, &r);
    assert_eq!(
        code(s.confidential().prepare_zether_transfer(t("3")).await),
        "ReceiverKindNotAccepted"
    );
    put(&c, REGISTRY, &slot, &[0; 32]);
    assert_eq!(
        code(s.confidential().prepare_zether_transfer(t("3")).await),
        "ReceiverUnregistered"
    );
}

/// ZP-CZT-1 (core-l0 T5a; CLI-SDK-0010's order): `prepare` of a transfer, an unshield, an unshield-unwrap and a multi-transfer
/// with a decoy (core-l0 Fable D-8 / cx E-15: its `read::candidates` and `pickDecoys` too) of an amount the holder has (3 of
/// 5) and of one it has not (6) makes the same chain requests, every one before the facade proves; the second is the
/// facade's refusal. The multi-transfer's legs are shuffled by the facade's CSPRNG, so its requests are compared as a
/// multiset (the order of the accounts read is the draw's, never the outcome's).
#[tokio::test(flavor = "multi_thread")]
async fn zether_prepare_requests_equal_for_every_outcome() {
    use scaas_sdk::confidential::{
        ZetherLeg, ZetherTransfer, ZetherTransferMulti, ZetherUnshield, ZetherUnshieldUnwrap,
    };
    let (s, seed, c, k, k2) = pairs_setup().await;
    let k3 = s.confidential().zether_key(seed.clone(), 2).await.unwrap();
    register(&c, &k3, KEYPTR3);
    list(&c, &[&k, &k2, &k3]);
    let cf = s.confidential();
    // the pool's first contact (its chain pin) is a session's, not an operation's
    let _ = cf.zether_balance(req(&seed)).await;
    let recipient = format!("0x{}{}", "00".repeat(12), "11".repeat(20));
    for form in ["transfer", "unshield", "unwrap", "multi"] {
        let mut seen = vec![];
        for amount in ["3", "6"] {
            c.lock().unwrap().requests.clear();
            let r = match form {
                "unshield" => {
                    cf.prepare_zether_unshield(ZetherUnshield {
                        seed: seed.clone(),
                        account: 0,
                        chain: "local".into(),
                        token: TOKEN.into(),
                        batch: "0".into(),
                        recipient: recipient.clone(),
                        amount: amount.into(),
                        valid_until_block: 1000,
                        envelope: env(),
                        table_bits: Some(18),
                        bound_bits: Some(18),
                        second_auditor: None,
                    })
                    .await
                }
                "unwrap" => {
                    cf.prepare_zether_unshield_unwrap(ZetherUnshieldUnwrap {
                        seed: seed.clone(),
                        account: 0,
                        chain: "local".into(),
                        token: TOKEN.into(),
                        batch: "0".into(),
                        underlying: UNDERLYING.into(),
                        recipient: recipient.clone(),
                        amount: amount.into(),
                        min_out: "1".into(),
                        valid_until_block: 1000,
                        envelope: env(),
                        table_bits: Some(18),
                        bound_bits: Some(18),
                        second_auditor: None,
                    })
                    .await
                }
                "multi" => {
                    cf.prepare_zether_transfer_multi(ZetherTransferMulti {
                        seed: seed.clone(),
                        account: 0,
                        chain: "local".into(),
                        token: TOKEN.into(),
                        batch: "0".into(),
                        recipients: vec![ZetherLeg {
                            to_ua: k2.ua.clone(),
                            amount: amount.into(),
                        }],
                        decoys: 1,
                        decoy_fee: "0".into(),
                        ua_signer_gas: 0,
                        valid_until_block: 1000,
                        envelope: env(),
                        table_bits: Some(18),
                        bound_bits: Some(18),
                        auditor: None,
                        auditor_of: None,
                        auditor_check: 0,
                        rebuilds: None,
                        second_auditor: None,
                    })
                    .await
                }
                _ => {
                    cf.prepare_zether_transfer(ZetherTransfer {
                        seed: seed.clone(),
                        account: 0,
                        chain: "local".into(),
                        token: TOKEN.into(),
                        batch: "0".into(),
                        to_ua: k2.ua.clone(),
                        amount: amount.into(),
                        valid_until_block: 1000,
                        envelope: env(),
                        table_bits: Some(18),
                        bound_bits: Some(18),
                        auditor: None,
                        auditor_of: None,
                        auditor_check: 0,
                        rebuilds: None,
                    })
                    .await
                }
            };
            let mut t: Vec<String> = log(&c).iter().map(|r| r.to_string()).collect();
            if form == "multi" {
                t.sort();
            }
            seen.push((code(r), t));
        }
        assert_eq!((seen[0].0, seen[1].0), ("Ok", "Argument"), "{form}");
        assert!(!seen[0].1.is_empty());
        assert!(
            seen[0].1 == seen[1].1,
            "{form}: the requests of prepare are the same for both outcomes ({} and {} requests)",
            seen[0].1.len(),
            seen[1].1.len()
        );
    }
}

/// core-l0 G-1 (cx G-1 / cx D-1; ARCH-POS-0013): the Zether twin of `review_quote_requests_equal_for_every_outcome`: `prepare`
/// of an amount the holder has (3 of 5) and its review quotes, the holder leaving without confirming, make the same chain and
/// gateway requests as `prepare` of one it has not (6). A transfer and an unshield on both paths (the chain profile's gas rows),
/// an unshield-unwrap and a multi-transfer with a decoy on the gateway path; the multi-transfer's requests as a multiset.
#[tokio::test(flavor = "multi_thread")]
async fn zether_review_quote_requests_equal_for_every_outcome() {
    use scaas_sdk::confidential::{
        ZetherLeg, ZetherTransfer, ZetherTransferMulti, ZetherUnshield, ZetherUnshieldUnwrap,
    };
    use scaas_sdk::op::SubmitPath;
    let (s, seed, c, k, k2) = pairs_setup().await;
    let k3 = s.confidential().zether_key(seed.clone(), 2).await.unwrap();
    register(&c, &k3, KEYPTR3);
    list(&c, &[&k, &k2, &k3]);
    let cf = s.confidential();
    let _ = cf.zether_balance(req(&seed)).await;
    let recipient = format!("0x{}{}", "00".repeat(12), "11".repeat(20));
    let payer = scaas_sdk::op::KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    for form in ["transfer", "unshield", "unwrap", "multi"] {
        let mut seen = vec![];
        for amount in ["3", "6"] {
            {
                let mut cc = c.lock().unwrap();
                cc.requests.clear();
                cc.gateway_gets = 0;
            }
            let p = match form {
                "unshield" => {
                    cf.prepare_zether_unshield(ZetherUnshield {
                        seed: seed.clone(),
                        account: 0,
                        chain: "local".into(),
                        token: TOKEN.into(),
                        batch: "0".into(),
                        recipient: recipient.clone(),
                        amount: amount.into(),
                        valid_until_block: 1000,
                        envelope: env(),
                        table_bits: Some(18),
                        bound_bits: Some(18),
                        second_auditor: None,
                    })
                    .await
                }
                "unwrap" => {
                    cf.prepare_zether_unshield_unwrap(ZetherUnshieldUnwrap {
                        seed: seed.clone(),
                        account: 0,
                        chain: "local".into(),
                        token: TOKEN.into(),
                        batch: "0".into(),
                        underlying: UNDERLYING.into(),
                        recipient: recipient.clone(),
                        amount: amount.into(),
                        min_out: "1".into(),
                        valid_until_block: 1000,
                        envelope: env(),
                        table_bits: Some(18),
                        bound_bits: Some(18),
                        second_auditor: None,
                    })
                    .await
                }
                "multi" => {
                    cf.prepare_zether_transfer_multi(ZetherTransferMulti {
                        seed: seed.clone(),
                        account: 0,
                        chain: "local".into(),
                        token: TOKEN.into(),
                        batch: "0".into(),
                        recipients: vec![ZetherLeg {
                            to_ua: k2.ua.clone(),
                            amount: amount.into(),
                        }],
                        decoys: 1,
                        decoy_fee: "0".into(),
                        ua_signer_gas: 0,
                        valid_until_block: 1000,
                        envelope: env(),
                        table_bits: Some(18),
                        bound_bits: Some(18),
                        auditor: None,
                        auditor_of: None,
                        auditor_check: 0,
                        rebuilds: None,
                        second_auditor: None,
                    })
                    .await
                }
                _ => {
                    cf.prepare_zether_transfer(ZetherTransfer {
                        seed: seed.clone(),
                        account: 0,
                        chain: "local".into(),
                        token: TOKEN.into(),
                        batch: "0".into(),
                        to_ua: k2.ua.clone(),
                        amount: amount.into(),
                        valid_until_block: 1000,
                        envelope: env(),
                        table_bits: Some(18),
                        bound_bits: Some(18),
                        auditor: None,
                        auditor_of: None,
                        auditor_check: 0,
                        rebuilds: None,
                    })
                    .await
                }
            };
            let r = match p {
                Ok(p) => {
                    let g = s.op().quote(p.clone(), SubmitPath::Gateway).await;
                    if form == "transfer" || form == "unshield" {
                        let q = SubmitPath::SelfRelay {
                            payer: payer.clone(),
                        };
                        g.and(s.op().quote(p, q).await)
                    } else {
                        g
                    }
                }
                Err(e) => Err(e),
            };
            let mut t: Vec<String> = log(&c).iter().map(|r| r.to_string()).collect();
            if form == "multi" {
                t.sort();
            }
            let gets = c.lock().unwrap().gateway_gets;
            seen.push((code(r), t, gets));
        }
        assert_eq!((seen[0].0, seen[1].0), ("Ok", "Argument"), "{form}");
        assert_eq!(seen[0].2, seen[1].2, "{form}: the gateways' requests");
        assert!(
            seen[0].1 == seen[1].1,
            "{form}: prepare and its quotes, prepare refused: the same chain requests ({} and {})",
            seen[0].1.len(),
            seen[1].1.len()
        );
    }
}

/// docs/clients/scaas-sdk.md#linea-local-quote: a Zether debit's quote on a `Linea` chain has the chain's priority fee for its length, from
/// the header its prepare read, with no request, the same for another amount: the length counts, not the content. The control: with no
/// `l1_fee`, the chain's own fee.
#[tokio::test(flavor = "multi_thread")]
async fn linea_zether_debit_is_priced_from_the_header() {
    use scaas_sdk::confidential::ZetherUnshield;
    for l1 in [Some(scaas_sdk::L1Fee::Linea), None] {
        let edit = |p: &mut ChainProfile| p.l1_fee = l1;
        let on = pairs_edited(&[0, 0x0141], MemoryStore::new(), edit).await;
        let (s, seed, c, ..) = on;
        c.lock().unwrap().extra_data = fake_chain::linea_header();
        let mut seen = vec![];
        for amount in ["2", "3"] {
            let p = s
                .confidential()
                .prepare_zether_unshield(ZetherUnshield {
                    seed: seed.clone(),
                    account: 0,
                    chain: "local".into(),
                    token: TOKEN.into(),
                    batch: "0".into(),
                    recipient: format!("0x{}{}", "00".repeat(12), "11".repeat(20)),
                    amount: amount.into(),
                    valid_until_block: 1000,
                    envelope: env(),
                    table_bits: Some(18),
                    bound_bits: Some(18),
                    second_auditor: None,
                })
                .await
                .unwrap();
            c.lock().unwrap().requests.clear();
            let payer = scaas_sdk::op::KeyRef::Native {
                seed: seed.clone(),
                network: "evm".into(),
                index: 0,
            };
            let path = scaas_sdk::op::SubmitPath::SelfRelay { payer };
            let q = s.op().quote(p, path).await.unwrap();
            assert!(c.lock().unwrap().requests.is_empty(), "no request");
            let n = (q.regular_gas - 121_000) / 64;
            assert!(n > 1_000 && q.regular_gas == 121_000 + 64 * n, "{n}");
            let asked = fake_chain::linea_priority(n, q.regular_gas);
            let prio: u128 = q.max_priority_fee_per_gas.parse().unwrap();
            match l1 {
                Some(_) => assert_eq!(prio, asked),
                None => assert!(prio < asked, "{prio}"),
            }
            let max: u128 = q.max_fee_per_gas.parse().unwrap();
            assert_eq!(q.max_cost, (u128::from(q.gas_limit) * max).to_string());
            seen.push((n, prio));
        }
        assert_eq!(seen[0], seen[1], "another content of one length");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn zether_unshield_pair() {
    use scaas_sdk::confidential::ZetherUnshield;
    let (s, seed, c, k, _) = pairs_setup().await;
    let to = format!("0x{}{}", "00".repeat(12), "11".repeat(20));
    let p = s
        .confidential()
        .prepare_zether_unshield(ZetherUnshield {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            recipient: to.clone(),
            amount: "2".into(),
            valid_until_block: 1000,
            envelope: env(),
            table_bits: Some(18),
            bound_bits: Some(18),
            second_auditor: None,
        })
        .await
        .unwrap();
    assert_eq!(p.entry(), "mtxUnshield");
    let rv = p.review();
    assert!(rv.iter().any(|f| f.name == "amount"
        && f.value == "2"
        && f.source == scaas_sdk::op::Source::Signed));
    assert!(rv.iter().any(|f| f.name == "recipient" && f.value == to));
    send(&s, p.clone()).await;
    let body = signed_by_zether(&c, 0, &p.id(), &k).await;
    assert_eq!(body["op"]["entry"], "mtxUnshield");
}

#[tokio::test(flavor = "multi_thread")]
async fn zether_plain_pairs() {
    use scaas_sdk::confidential::{
        ZetherRollOver, ZetherRollOverBatch, ZetherShield, ZetherWrapShield,
    };
    let (s, seed, c, k, k2) = pairs_setup().await;
    let cf = s.confidential();
    let ps = [
        cf.prepare_zether_shield(ZetherShield {
            signer: zether_signer(&seed),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            to_ua: k2.ua.clone(),
            amount: "4".into(),
            envelope: env(),
        })
        .await
        .unwrap(),
        cf.prepare_zether_roll_over(ZetherRollOver {
            signer: zether_signer(&seed),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            ua: k.ua.clone(),
            n: "1".into(),
            envelope: env(),
        })
        .await
        .unwrap(),
        cf.prepare_zether_roll_over_batch(ZetherRollOverBatch {
            signer: zether_signer(&seed),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            uas: vec![k.ua.clone(), k2.ua.clone()],
            envelope: env(),
        })
        .await
        .unwrap(),
    ];
    for (n, (p, entry)) in ps
        .into_iter()
        .zip(["mtxShield", "mtxRollOver", "mtxRollOverBatch"])
        .enumerate()
    {
        assert_eq!(p.entry(), entry);
        assert!(p
            .review()
            .iter()
            .any(|f| f.name == "from" && f.value == k.ua));
        send(&s, p.clone()).await;
        assert_eq!(
            signed_by_zether(&c, n, &p.id(), &k).await["op"]["entry"],
            entry
        );
    }
    // the wrap-shield's `from` is an address: a native EVM key signs it
    let ws = |record: bool| ZetherWrapShield {
        signer: scaas_sdk::op::KeyRef::Native {
            seed: seed.clone(),
            network: "evm".into(),
            index: 0,
        },
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        underlying: UNDERLYING.into(),
        amount_in: "4".into(),
        to_ua: k.ua.clone(),
        underlying_fee_on_top: record,
        envelope: env(),
    };
    // PWR-0015: the client's fee-on-top record refuses the deposit, no request made; without it the same request is prepared
    let before = c.lock().unwrap().requests.len();
    assert_eq!(
        code(cf.prepare_zether_wrap_shield(ws(true)).await),
        "UnderlyingFeeOnTop"
    );
    assert_eq!(c.lock().unwrap().requests.len(), before, "no request made");
    let p = cf.prepare_zether_wrap_shield(ws(false)).await.unwrap();
    assert_eq!(p.entry(), "mtxWrapShield");
    // another domain (a PQZ token's) is not a Zether pair
    c.lock()
        .unwrap()
        .domains
        .insert(TOKEN.into(), ("SCaaS PqzToken".into(), uid()));
    let r = cf
        .prepare_zether_roll_over(ZetherRollOver {
            signer: zether_signer(&seed),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            ua: k.ua.clone(),
            n: "1".into(),
            envelope: env(),
        })
        .await;
    assert_eq!(code(r), "Argument");
}

/// Spec §7.1: a shield and a wrap-shield of a Zether token credit a Zether account alone. A UA of a kind that signs, which every payment
/// takes, is refused by its kind as the operation is prepared: nothing is signed or sent.
#[tokio::test(flavor = "multi_thread")]
async fn zether_shields_credit_a_zether_ua_alone() {
    use scaas_sdk::confidential::{ZetherShield, ZetherWrapShield};
    let (s, seed, c, _, _) = pairs_setup().await;
    let cf = s.confidential();
    let to = format!("0x{}", "5a".repeat(32));
    for (kind, want) in [
        (None, "ReceiverUnregistered"),
        (Some(0x0101), "ReceiverKindNotAccepted"),
        (Some(0x0120), "ReceiverKindNotAccepted"),
        (Some(0x0142), "ReceiverKindNotAccepted"),
        (Some(0x0141), "Ok"),
    ] {
        fake_chain::holds(&c, REGISTRY, &to, kind);
        let shield = ZetherShield {
            signer: zether_signer(&seed),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            to_ua: to.clone(),
            amount: "4".into(),
            envelope: env(),
        };
        let wrap = ZetherWrapShield {
            signer: scaas_sdk::op::KeyRef::Native {
                seed: seed.clone(),
                network: "evm".into(),
                index: 0,
            },
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            underlying: UNDERLYING.into(),
            amount_in: "4".into(),
            to_ua: to.clone(),
            underlying_fee_on_top: false,
            envelope: env(),
        };
        let got = [
            code(cf.prepare_zether_shield(shield).await),
            code(cf.prepare_zether_wrap_shield(wrap).await),
        ];
        assert_eq!(got, [want; 2], "{kind:?}");
    }
    let c = c.lock().unwrap();
    assert!(c.bodies.is_empty() && c.sent.is_empty(), "nothing sent");
}

// --- the rest of the Zether pairs (plan T15, second commit) ---

const KEYPTR3: &str = "0x5ca00000000000000000000000000000000000b3";
const KEYPTR4: &str = "0x5ca00000000000000000000000000000000000b4";

/// The registry's `0x0141` list (`UAStore.Layout` slots 4 and 5) holding `uas` in order.
fn list(c: &Fake, uas: &[&ZetherKeyInfo]) {
    let kind = be(0x0141);
    put(c, REGISTRY, &map(&kind, &be(4)), &be(uas.len() as u64));
    for (i, k) in uas.iter().enumerate() {
        let ua: W = unhex(&k.ua).try_into().unwrap();
        put(c, REGISTRY, &map(&be(i as u64), &map(&kind, &be(5))), &ua);
    }
}

/// The holder's counters word: `accSeq`, `pendingSeq`, `lastRolledPendingSeq` (low end first), and `modeNonce`.
fn counters(c: &Fake, k: &ZetherKeyInfo, acc: u64, pending: u64, rolled: u64, mode_nonce: u64) {
    let ua: W = unhex(&k.ua).try_into().unwrap();
    let base = map(&ua, &add(&ROOT, 8));
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&acc.to_be_bytes());
    w[16..24].copy_from_slice(&pending.to_be_bytes());
    w[8..16].copy_from_slice(&rolled.to_be_bytes());
    put(c, TOKEN, &add(&base, 4), &w);
    put(c, TOKEN, &add(&base, 5), &be(mode_nonce));
}

/// The gateway body `n` (waiting for it).
async fn body(c: &Fake, n: usize) -> Value {
    for _ in 0..100 {
        if let Some(b) = c.lock().unwrap().bodies.get(n) {
            return serde_json::from_str(b).unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no gateway body {n}");
}

/// `sig` (a `UASig` JSON) verifies under the Zether key over `uaMessage(0x0141, purpose, digest)`.
fn zether_sig_ok(k: &ZetherKeyInfo, purpose: &str, digest: &str, sig: &Value) -> bool {
    let d: W = unhex(digest).try_into().unwrap();
    let m = scaas_ua::ua_message(0x0141, &scaas_ua::purpose_tag(purpose).unwrap(), &d).unwrap();
    let s = sig["signature"]
        .as_str()
        .unwrap_or_else(|| panic!("no UASig in {sig}"));
    scaas_ua::verify::verify(0x0141, &unhex(&k.y), &m, &unhex(s), false, false)
}

fn rev(p: &scaas_sdk::op::Prepared, n: &str) -> Option<(String, scaas_sdk::op::Source)> {
    p.review()
        .into_iter()
        .find(|f| f.name == n)
        .map(|f| (f.value, f.source))
}

#[tokio::test(flavor = "multi_thread")]
async fn zether_unshield_unwrap_pair() {
    use scaas_sdk::confidential::ZetherUnshieldUnwrap;
    let (s, seed, c, k, _) = pairs_setup().await;
    let to = format!("0x{}{}", "00".repeat(12), "11".repeat(20));
    let p = s
        .confidential()
        .prepare_zether_unshield_unwrap(ZetherUnshieldUnwrap {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            underlying: UNDERLYING.into(),
            recipient: to.clone(),
            amount: "2".into(),
            min_out: "1".into(),
            valid_until_block: 1000,
            envelope: env(),
            table_bits: Some(18),
            bound_bits: Some(18),
            second_auditor: None,
        })
        .await
        .unwrap();
    assert_eq!(p.entry(), "mtxUnshieldUnwrap");
    use scaas_sdk::op::Source::{Derived, Signed};
    assert_eq!(rev(&p, "unwrap.recipient"), Some((to.clone(), Signed)));
    assert_eq!(rev(&p, "unwrap.amount"), Some(("2".into(), Signed)));
    assert_eq!(rev(&p, "unwrap.minOut"), Some(("1".into(), Signed)));
    assert!(p
        .review()
        .iter()
        .any(|f| f.name == "token" && f.value == UNDERLYING && f.source == Derived));
    send(&s, p.clone()).await;
    assert_eq!(
        signed_by_zether(&c, 0, &p.id(), &k).await["op"]["entry"],
        "mtxUnshieldUnwrap"
    );
}

/// Spec §7.1: an unshield's recipient and an unwrap leg's are under the receiver rule the token runs, checked before the balance is
/// read (an amount above it answers the same) and before the proof; a signing kind passes, a Zether UA among them.
#[tokio::test(flavor = "multi_thread")]
async fn zether_unshield_to_a_derived_recipient() {
    use scaas_sdk::confidential::{ZetherUnshield, ZetherUnshieldUnwrap};
    let (s, seed, c, _, _) = pairs_setup().await;
    let cf = s.confidential();
    let to = format!("0x{}", "5a".repeat(32));
    let codes = |amount: &'static str| {
        let burn = ZetherUnshield {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            recipient: to.clone(),
            amount: amount.into(),
            valid_until_block: 1000,
            envelope: env(),
            table_bits: Some(18),
            bound_bits: Some(18),
            second_auditor: None,
        };
        let unwrap = ZetherUnshieldUnwrap {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            underlying: UNDERLYING.into(),
            recipient: to.clone(),
            amount: amount.into(),
            min_out: "1".into(),
            valid_until_block: 1000,
            envelope: env(),
            table_bits: Some(18),
            bound_bits: Some(18),
            second_auditor: None,
        };
        let cf = &cf;
        async move {
            [
                code(cf.prepare_zether_unshield(burn).await),
                code(cf.prepare_zether_unshield_unwrap(unwrap).await),
            ]
        }
    };
    for (kind, want) in [
        (None, "ReceiverUnregistered"),
        (Some(0x0142), "ReceiverKindNotAccepted"),
        (Some(0x0140), "ReceiverKindNotAccepted"),
    ] {
        fake_chain::holds(&c, REGISTRY, &to, kind);
        for amount in ["2", "4000000"] {
            assert_eq!(codes(amount).await, [want; 2], "{kind:?} {amount}");
        }
    }
    for kind in [0x0102, 0x0141] {
        fake_chain::holds(&c, REGISTRY, &to, Some(kind));
        assert_eq!(codes("2").await, ["Ok"; 2], "{kind:#06x}");
    }
    // each is asked of the token that pays it, on that one's own registry's line (CTR-UA-0073)
    let line = ["0x5ca00000000000000000000000000000000000d3", REGISTRY];
    let late = "ReceiverUnregistered";
    for (token, underlying, want) in [(1, 2, [late, "Ok"]), (2, 1, ["Ok", late])] {
        for (contract, serves) in [(TOKEN, token), (UNDERLYING, underlying)] {
            fake_chain::serves(&c, &line, (contract, serves), (&to, 2, 0x0101));
        }
        assert_eq!(codes("2").await, want);
    }
}

/// M13 (review 2026-11-20), F19: a long `0x0141` list is sampled, not read whole: with 5,000 entries listed, a transfer of
/// two decoys reads the list's length and a sample of `decoys + excluded` (4) words, a few dozen storage reads in all
/// (whatever the draws find there); the whole list would be 5,000.
#[tokio::test(flavor = "multi_thread")]
async fn zether_decoy_list_sampled() {
    use scaas_sdk::confidential::{ZetherLeg, ZetherTransferMulti};
    let (s, seed, c, k, k2) = pairs_setup().await;
    list(&c, &[&k, &k2]);
    put(&c, REGISTRY, &map(&be(0x0141), &be(4)), &be(5_000));
    c.lock().unwrap().requests.clear();
    let _ = s
        .confidential()
        .prepare_zether_transfer_multi(ZetherTransferMulti {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            recipients: vec![ZetherLeg {
                to_ua: k2.ua.clone(),
                amount: "3".into(),
            }],
            decoys: 2,
            decoy_fee: "0".into(),
            ua_signer_gas: 0,
            valid_until_block: 1000,
            envelope: env(),
            table_bits: Some(18),
            bound_bits: Some(18),
            auditor: None,
            auditor_of: None,
            auditor_check: 0,
            rebuilds: None,
            second_auditor: None,
        })
        .await;
    let n = log(&c)
        .iter()
        .filter(|r| r["method"] == "eth_getStorageAt")
        .count();
    assert!(n > 0 && n < 100, "{n} storage reads");
}

#[tokio::test(flavor = "multi_thread")]
async fn zether_transfer_multi_pairs() {
    use scaas_sdk::confidential::{ZetherLeg, ZetherTransferMulti};
    let (s, seed, c, k, k2) = pairs_setup().await;
    let k3 = s.confidential().zether_key(seed.clone(), 2).await.unwrap();
    let k4 = s.confidential().zether_key(seed.clone(), 3).await.unwrap();
    register(&c, &k3, KEYPTR3);
    register(&c, &k4, KEYPTR4);
    list(&c, &[&k, &k2, &k3, &k4]);
    let t = |decoys: u32| ZetherTransferMulti {
        seed: seed.clone(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        recipients: vec![ZetherLeg {
            to_ua: k2.ua.clone(),
            amount: "3".into(),
        }],
        decoys,
        decoy_fee: "0".into(),
        ua_signer_gas: 0,
        valid_until_block: 1000,
        envelope: env(),
        table_bits: Some(18),
        bound_bits: Some(18),
        auditor: None,
        auditor_of: None,
        auditor_check: 0,
        rebuilds: None,
        second_auditor: None,
    };
    // more decoys than the list holds besides the holder and the recipient: refused before anything is proved
    assert_eq!(
        code(s.confidential().prepare_zether_transfer_multi(t(3)).await),
        "Argument"
    );
    // the decoys are never the holder or a real recipient: with two eligible UAs, both are drawn every time (three runs: a
    // draw that ignored the exclusions passes all three with probability (1/6)^3)
    let mut p = None;
    for _ in 0..3 {
        c.lock().unwrap().requests.clear();
        let q = s
            .confidential()
            .prepare_zether_transfer_multi(t(2))
            .await
            .unwrap();
        let slots: Vec<String> = reads(&c)
            .iter()
            .filter_map(|r| r["params"][1].as_str().map(String::from))
            .collect();
        for x in [&k3, &k4] {
            let ua: W = unhex(&x.ua).try_into().unwrap();
            assert!(
                slots.contains(&hx(&map(&ua, &be(0)))),
                "each eligible decoy's record is read"
            );
        }
        p = Some(q);
    }
    let p = p.unwrap();
    assert_eq!(p.entry(), "mtxConfidentialTransfer");
    use scaas_sdk::op::Source::{Derived, Request};
    assert_eq!(rev(&p, "request.to[0]"), Some((k2.ua.clone(), Request)));
    assert_eq!(rev(&p, "request.amount[0]"), Some(("3".into(), Request)));
    assert_eq!(rev(&p, "request.decoys"), Some(("2".into(), Derived)));
    send(&s, p.clone()).await;
    assert_eq!(
        signed_by_zether(&c, 0, &p.id(), &k).await["op"]["entry"],
        "mtxConfidentialTransfer"
    );
    c.lock().unwrap().nonces.insert(TOKEN.into(), 1); // it landed: the lane is free (OPL-0005)
    let p = s
        .confidential()
        .prepare_zether_transfer_compact(t(1))
        .await
        .unwrap();
    assert_eq!(p.entry(), "mtxConfidentialTransferCompact");
    send(&s, p.clone()).await;
    assert_eq!(
        signed_by_zether(&c, 1, &p.id(), &k).await["op"]["entry"],
        "mtxConfidentialTransferCompact"
    );
    // a listed UA whose record is gone: when it must be drawn, the key read refuses it (R6)
    put(
        &c,
        REGISTRY,
        &map(&unhex(&k4.ua).try_into().unwrap(), &be(0)),
        &[0; 32],
    );
    assert_eq!(
        code(s.confidential().prepare_zether_transfer_multi(t(2)).await),
        "ReceiverUnregistered"
    );
}

/// P1 (owner 2026-11-19): the Zether UA's verify gas the prover adds comes from the gas table's `0x0141` verify row when there
/// is one, else from the request (`ua_signer_gas`, the app's figure). A figure above the transaction cap makes the prover
/// refuse the build, so which figure was used shows; the cap is the chain profile's.
#[tokio::test(flavor = "multi_thread")]
async fn zether_ua_verify_gas_from_the_table_then_the_request() {
    use scaas_sdk::confidential::{ZetherLeg, ZetherTransferMulti};
    let eip_7825 = Some(1u64 << 24);
    for (verify, app, cap, ok) in [
        (&[0u16, 0x0141][..], 1u64 << 30, eip_7825, true), // the table's row (0) wins over an over-cap request figure
        (&[0u16][..], 1 << 30, eip_7825, false), // no row: the request's figure is used, over the cap
        (&[0u16][..], 0, eip_7825, true), // no row: the request's figure, within the cap (control)
        (&[0u16][..], 1 << 30, Some(1 << 31), true), // the same figure under a chain's higher cap
        (&[0u16][..], 1 << 30, None, true), // and on a chain without one
    ] {
        let store = MemoryStore::new();
        let (s, seed, c, k, k2, mut p) = pairs_on(verify, store.clone()).await;
        assert_eq!(p.tx_gas_cap, eip_7825);
        let s = if cap == eip_7825 {
            s
        } else {
            drop(s);
            p.tx_gas_cap = cap;
            let s = open(p, store).await;
            let pass = scaas_sdk::vault::Unlock::Passphrase(sec(PASS));
            s.vault().unlock(seed.clone(), pass).await.unwrap();
            s
        };
        let k3 = s.confidential().zether_key(seed.clone(), 2).await.unwrap();
        register(&c, &k3, KEYPTR3);
        list(&c, &[&k, &k2, &k3]);
        let r = s
            .confidential()
            .prepare_zether_transfer_multi(ZetherTransferMulti {
                seed: seed.clone(),
                account: 0,
                chain: "local".into(),
                token: TOKEN.into(),
                batch: "0".into(),
                recipients: vec![ZetherLeg {
                    to_ua: k2.ua.clone(),
                    amount: "3".into(),
                }],
                decoys: 1,
                decoy_fee: "0".into(),
                ua_signer_gas: app,
                valid_until_block: 1000,
                envelope: env(),
                table_bits: Some(18),
                bound_bits: Some(18),
                auditor: None,
                auditor_of: None,
                auditor_check: 0,
                rebuilds: None,
                second_auditor: None,
            })
            .await;
        assert_eq!(
            r.is_ok(),
            ok,
            "verify rows {verify:?}, request {app}, cap {cap:?}: {:?}",
            r.err()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn zether_owner_statements() {
    use scaas_sdk::confidential::{OwnerRelay, ZetherOwnerRollOver, ZetherOwnerSetMode};
    let (s, seed, c, k, _) = pairs_setup().await;
    let cf = s.confidential();
    let roll = || ZetherOwnerRollOver {
        seed: seed.clone(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        valid_until_block: 1000,
    };
    let mode = |m: u8| ZetherOwnerSetMode {
        seed: seed.clone(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        mode: m,
        valid_until_block: 1000,
    };
    let relay = || OwnerRelay {
        batch: "0".into(),
        envelope: env(),
    };
    // nothing pending: refused
    counters(&c, &k, 1, 2, 2, 0);
    assert_eq!(
        code(cf.prepare_zether_owner_roll_over(roll()).await),
        "Argument"
    );
    assert_eq!(
        code(cf.prepare_zether_owner_set_mode(mode(2)).await),
        "Argument"
    );
    counters(&c, &k, 1, 3, 1, 4);
    // the direct forms: the Zether UA signs the owner statement under zether-owner, never metatx
    let p = cf.prepare_zether_owner_roll_over(roll()).await.unwrap();
    assert_eq!(p.entry(), "mtxRollOverSigned");
    assert_eq!(rev(&p, "accSeq").map(|r| r.0), Some("1".into()));
    assert_eq!(rev(&p, "expectedPendingSeq").map(|r| r.0), Some("3".into()));
    send(&s, p.clone()).await;
    let b = body(&c, 0).await;
    let sig = &b["op"]["auth"];
    assert!(zether_sig_ok(&k, "zether-owner", &p.id(), sig), "{b}");
    assert!(!zether_sig_ok(&k, "metatx", &p.id(), sig));
    let p = cf.prepare_zether_owner_set_mode(mode(1)).await.unwrap();
    assert_eq!(p.entry(), "mtxSetRollOverMode");
    assert_eq!(rev(&p, "modeNonce").map(|r| r.0), Some("4".into()));
    send(&s, p.clone()).await;
    let b = body(&c, 1).await;
    let sig = &b["op"]["auth"];
    assert!(zether_sig_ok(&k, "zether-owner", &p.id(), sig), "{b}");
    // the direct roll-over landed and a credit came: until then it keeps the next one back (OPL-0005)
    counters(&c, &k, 2, 4, 3, 4);
    // the relayed forms: the envelope under metatx, the owner statement's signature (zether-owner) as `ownerSig`
    let uid: W = unhex(&uid()).try_into().unwrap();
    for (n, (p, inner)) in [
        (cf.prepare_zether_roll_over_signed(roll(), relay()).await.unwrap(),
         json!({"ua": k.ua, "accSeq": "2", "expectedPendingSeq": "4", "validUntilBlock": "1000"})),
        (cf.prepare_zether_set_roll_over_mode(mode(1), relay()).await.unwrap(),
         json!({"ua": k.ua, "mode": 1, "modeNonce": "4", "validUntilBlock": "1000"})),
    ]
    .into_iter()
    .enumerate()
    {
        let name = if n == 0 { "ZetherRollOver" } else { "ZetherSetRollOverMode" };
        let d = scaas_ua::wallet::scaas_typed_data(name, Some("SCaaS ZetherToken"), &a20(TOKEN), CHAIN_ID, &uid, &inner)
            .unwrap()
            .digest()
            .unwrap();
        assert!(p.review().iter().any(|f| f.name.starts_with("owner.")), "the owner statement is reviewed");
        send(&s, p.clone()).await;
        let b = signed_by_zether(&c, 2 + n, &p.id(), &k).await;
        assert!(zether_sig_ok(&k, "zether-owner", &hx(&d), &b["op"]["args"]["ownerSig"]), "{b}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn watch_reads_a_zether_account() {
    let c = fake();
    let url = serve(c.clone()).await;
    let mut p = chain_profile(
        vec![endpoint(&url, scaas_rpc::Class::Named)],
        scaas_rpc::Policy::Failover,
        Finality::Finalized,
    );
    p.tokens = vec![scaas_sdk::ListedToken {
        address: TOKEN.into(),
        symbol: "Z".into(),
        decimals: 0,
    }];
    let (s, seed) = sdk(p).await;
    let k = s.confidential().zether_key(seed.clone(), 0).await.unwrap();
    zether_state(&c, &k, 5);
    {
        let mut g = c.lock().unwrap();
        g.tokens
            .insert(TOKEN.into(), ("Z".into(), "Z".into(), 0, uid()));
        g.balances.insert(TOKEN.into(), 0);
    }
    // only an account a keystore row names (C2): the Zether UA's row first
    assert_eq!(
        code(s.watch(k.ua.clone(), vec!["local".into()]).await),
        "Argument"
    );
    let row = s
        .account()
        .add_ua(scaas_sdk::account::AddUa {
            seed: seed.clone(),
            name: "z".into(),
            kind: 0x0141,
            account: 0,
            index: 0,
        })
        .await
        .unwrap();
    assert_eq!(row.id_text, k.ua, "the row's UA is the Zether key's");
    let sub = s.subscribe();
    s.watch(k.ua.clone(), vec!["local".into()]).await.unwrap();
    c.lock().unwrap().requests.clear();
    s.poll().await.unwrap();
    let first = reads(&c);
    assert!(!first.is_empty(), "the Zether words are read");
    // the holder's words move: one more poll, the same reads, `BalanceChanged`
    set_amount(&c, &k, 77);
    c.lock().unwrap().requests.clear();
    s.poll().await.unwrap();
    assert_eq!(reads(&c), first, "a changed balance changes no read");
    let mut ev = vec![];
    while let Some(e) = sub.next(50).await {
        ev.push(e);
    }
    assert!(
        ev.contains(&scaas_sdk::Event::BalanceChanged {
            account: k.ua.clone(),
            chain: "local".into(),
            token: TOKEN.into()
        }),
        "{ev:?}"
    );
}

/// Plan T23 (spec §25 Q-K15, owner 2026-11-17: align with the ruling): a 12-word seed's Zether key is available and equals
/// `zether-prover`'s from the same words (`seed_from_mnemonic`, which accepts 12 to 24 words with the short-seed flag); the
/// 24-word control beside it.
#[tokio::test(flavor = "multi_thread")]
async fn short_seed_zether_key_is_the_provers() {
    use zether_prover::curve::{encode_point, Bls12381};
    use zether_prover::keys::{seed_from_mnemonic_warned, ZetherKey};
    const TWELVE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let s = Sdk::open(SdkConfig {
        chain_profiles: vec![],
        store: MemoryStore::new(),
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
    for (words, short, label) in [(TWELVE, true, "twelve"), (REPO, false, "repo")] {
        let seed = s
            .vault()
            .import_words(ImportWords {
                label: label.into(),
                words: sec(words),
                vault_passphrase: sec(PASS),
            })
            .await
            .unwrap()
            .id;
        let k = s.confidential().zether_key(seed, 0).await.unwrap();
        let (ps, warned) = seed_from_mnemonic_warned(words, "").unwrap();
        assert_eq!(warned, short);
        let pk = ZetherKey::<Bls12381>::conf(&ps[..], 60, 0).unwrap();
        assert_eq!(
            k.y,
            format!("0x{}", hex_of(&encode_point::<Bls12381>(&pk.y)))
        );
    }
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Review F2 (CTR-UA-0070): a holder whose `0x0141` record a predecessor holds, through the later generation the token binds, is
/// read where `holderOf` names it; control: with no answer the bound registry alone is read: `LegKeyMismatch`.
#[tokio::test(flavor = "multi_thread")]
async fn zether_holder_in_predecessor_read_at_holder() {
    const G1: &str = "0x5ca00000000000000000000000000000000000e1";
    let (s, seed, c) = one(5, Finality::Finalized).await;
    let k = s.confidential().zether_key(seed.clone(), 0).await.unwrap();
    let ua: W = unhex(&k.ua).try_into().unwrap();
    let slot = map(&ua, &be(0));
    let good: W = unhex(
        c.lock()
            .unwrap()
            .storage
            .get(&(REGISTRY.into(), hx(&slot)))
            .unwrap(),
    )
    .try_into()
    .unwrap();
    put(&c, G1, &slot, &good);
    put(&c, REGISTRY, &slot, &[0; 32]);
    assert_eq!(
        code(s.confidential().zether_balance(req(&seed)).await),
        "LegKeyMismatch",
        "control: the bound registry alone"
    );
    holder_answer(
        &c,
        &ua,
        G1,
        0x0141,
        "0x0000000000000000000000000000000000000000",
    );
    assert_eq!(
        s.confidential()
            .zether_balance(req(&seed))
            .await
            .unwrap()
            .amount,
        "5"
    );
    only_line_calls(&c);
}

/// The round's merge review A4 (CTR-UA-0029, CTR-UA-0070): the `0x0141` decoy list is read in the kind's home generation
/// (`kindHome(0x0141)` on the bound registry), not the bound registry's storage; control: a bound registry that is its own home
/// (the fake's default) is read itself.
#[tokio::test(flavor = "multi_thread")]
async fn zether_decoy_list_at_kind_home() {
    use scaas_sdk::confidential::{ZetherLeg, ZetherTransferMulti};
    const G1: &str = "0x5ca00000000000000000000000000000000000e1";
    let (s, seed, c, k, k2) = pairs_setup().await;
    list(&c, &[&k, &k2]);
    let t = || ZetherTransferMulti {
        seed: seed.clone(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        recipients: vec![ZetherLeg {
            to_ua: k2.ua.clone(),
            amount: "3".into(),
        }],
        decoys: 2,
        decoy_fee: "0".into(),
        ua_signer_gas: 0,
        valid_until_block: 1000,
        envelope: env(),
        table_bits: Some(18),
        bound_bits: Some(18),
        auditor: None,
        auditor_of: None,
        auditor_check: 0,
        rebuilds: None,
        second_auditor: None,
    };
    let count = map(&be(0x0141), &be(4));
    let reads_at = |c: &Fake, who: &str| {
        log(c)
            .iter()
            .filter(|r| r["method"] == "eth_getStorageAt")
            .filter(|r| {
                r["params"][0]
                    .as_str()
                    .unwrap_or_default()
                    .eq_ignore_ascii_case(who)
            })
            .filter(|r| {
                r["params"][1]
                    .as_str()
                    .unwrap_or_default()
                    .trim_start_matches("0x")
                    .trim_start_matches('0')
                    == hx(&count)[2..].trim_start_matches('0')
            })
            .count()
    };
    c.lock().unwrap().requests.clear();
    let _ = s.confidential().prepare_zether_transfer_multi(t()).await;
    assert!(
        reads_at(&c, REGISTRY) > 0 && reads_at(&c, G1) == 0,
        "control: the bound registry its own home"
    );
    c.lock()
        .unwrap()
        .kind_home
        .insert(REGISTRY.into(), G1.into());
    c.lock().unwrap().requests.clear();
    let _ = s.confidential().prepare_zether_transfer_multi(t()).await;
    assert!(
        reads_at(&c, G1) > 0 && reads_at(&c, REGISTRY) == 0,
        "the list's length read at the kind's home"
    );
}

/// `rows` with the transaction row at Ethereum's figures (T26 B2-1: the SDK carries no gas figure; a test's table does).
fn with_tx(mut rows: scaas_sdk::GasRows) -> scaas_sdk::GasRows {
    rows.base.push(scaas_sdk::GasBase {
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
    });
    rows
}

/// The token's modes word (`disclosureMode` byte 20, `auditorMode` byte 21: 0 NONE, 1 FULL, 2 OPTIONAL) and its auditor key
/// (`auditorKey`, slot 5), `None`: no key.
fn modes(c: &Fake, disclosure: u8, auditor: u8, key: Option<&ZetherKeyInfo>) {
    let mut w = [0u8; 32];
    w[32 - 20 - 1] = disclosure;
    w[32 - 21 - 1] = auditor;
    put(c, TOKEN, &ROOT, &w);
    match key {
        Some(k) => put_point(c, TOKEN, &add(&ROOT, 5), &unhex(&k.y)),
        None => put(c, TOKEN, &add(&ROOT, 5), &[0; 32]),
    }
}

/// Whether the posted single transfer's `cAud` (the gateway body `n`) is the identity `O` (every coordinate word zero).
async fn posted_c_aud_is_o(
    c: &Fake,
    n: usize,
    p: &scaas_sdk::op::Prepared,
    k: &ZetherKeyInfo,
) -> bool {
    let body = signed_by_zether(c, n, &p.id(), k).await;
    let a = body["op"]["args"]["args"]["cAud"]
        .as_object()
        .cloned()
        .unwrap_or_else(|| panic!("no cAud in {body}"));
    assert_eq!(a.len(), 4);
    a.values().all(|w| {
        w.as_str()
            .unwrap()
            .trim_start_matches("0x")
            .bytes()
            .all(|b| b == b'0')
    })
}

/// CZT-7 + ZP-CZT-2 (core-l0 T5b; CTR-ZTH-0042's SDK surface): the transfer's `auditor` field. Absent, the mode decides (FULL
/// and OPTIONAL include, NONE omits); `Omit` on FULL and `Include` on NONE are `Argument` before any proof; on OPTIONAL
/// `Omit` is followed (`C_aud = O` in the posted operation); the resolved choice is the
/// review field `auditor`. A burn never carries the auditor key, on every mode.
#[tokio::test(flavor = "multi_thread")]
async fn zether_auditor_choice() {
    use scaas_sdk::confidential::{
        ZetherAuditorChoice::{Include, Omit},
        ZetherTransfer, ZetherUnshield, ZetherUnshieldUnwrap,
    };
    use scaas_sdk::op::Source::Derived;
    let (s, seed, c, k, k2) = pairs_setup().await;
    let ka = s.confidential().zether_key(seed.clone(), 3).await.unwrap();
    let t = |auditor| ZetherTransfer {
        seed: seed.clone(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        to_ua: k2.ua.clone(),
        amount: "1".into(),
        valid_until_block: 1000,
        envelope: env(),
        table_bits: Some(18),
        bound_bits: Some(18),
        auditor,
        auditor_of: None,
        auditor_check: 0,
        rebuilds: None,
    };
    let to = format!("0x{}{}", "00".repeat(12), "11".repeat(20));
    let burn = || ZetherUnshield {
        seed: seed.clone(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        recipient: to.clone(),
        amount: "1".into(),
        valid_until_block: 1000,
        envelope: env(),
        table_bits: Some(18),
        bound_bits: Some(18),
        second_auditor: None,
    };
    let unwrap = || ZetherUnshieldUnwrap {
        seed: seed.clone(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        underlying: UNDERLYING.into(),
        recipient: to.clone(),
        amount: "1".into(),
        min_out: "1".into(),
        valid_until_block: 1000,
        envelope: env(),
        table_bits: Some(18),
        bound_bits: Some(18),
        second_auditor: None,
    };
    let cf = s.confidential();
    let mut sent = 0;
    // (auditorMode, key, the choice, the resolved choice or the refusal)
    for (mode, key, given, want) in [
        (1, true, None, "include"),
        (1, true, Some(Include), "include"),
        (1, true, Some(Omit), "Argument"),
        (2, true, None, "include"),
        (2, true, Some(Include), "include"),
        (2, true, Some(Omit), "omit"),
        (0, false, None, "omit"),
        (0, false, Some(Omit), "omit"),
        (0, false, Some(Include), "Argument"),
    ] {
        modes(&c, 0, mode, key.then_some(&ka));
        let case = format!("mode {mode}, {given:?}");
        // a burn never carries the key (`proveBurn` takes no `yAud`)
        assert_eq!(
            code(cf.prepare_zether_unshield(burn()).await),
            "Ok",
            "unshield, {case}"
        );
        assert_eq!(
            code(cf.prepare_zether_unshield_unwrap(unwrap()).await),
            "Ok",
            "unwrap, {case}"
        );
        let r = cf.prepare_zether_transfer(t(given)).await;
        if want == "Argument" {
            assert_eq!(code(r), "Argument", "{case}");
            continue;
        }
        let p = r.unwrap_or_else(|e| panic!("{case}: {e:?}"));
        assert_eq!(
            rev(&p, "auditor"),
            Some((want.to_string(), Derived)),
            "{case}"
        );
        set_amount(&c, &k, 5);
        send(&s, p.clone()).await;
        let o = posted_c_aud_is_o(&c, sent, &p, &k).await;
        sent += 1;
        c.lock().unwrap().nonces.insert(TOKEN.into(), sent as u64); // it landed: the lane is free (OPL-0005)
        assert_eq!(o, want == "omit", "{case}: C_aud = O exactly when omitted");
        // ABS-0001: the operation names the shared auditor's UA beside its copy, 0 without one
        let args = signed_by_zether(&c, sent - 1, &p.id(), &k).await["op"]["args"].clone();
        let ua = if want == "omit" {
            format!("0x{}", "00".repeat(32))
        } else {
            ka.ua.to_ascii_lowercase()
        };
        assert_eq!(args["auditorUA"], json!(ua), "{case}");
        assert_eq!(
            args["auditorCheck"].to_string().trim_matches('"'),
            "0",
            "{case}"
        );
    }
}

/// ZP-CZT-6 (core-l0 T5b): a single transfer on a COMPACT token (`mtxConfidentialTransferSingle` reverts
/// `TransferEntryDisabled` there, CTR-ZTH-0048) is refused before the proof; the multi-recipient form is the token's
/// commit-reveal.
#[tokio::test(flavor = "multi_thread")]
async fn zether_compact_token_refuses_the_single_transfer() {
    use scaas_sdk::confidential::{ZetherLeg, ZetherTransfer, ZetherTransferMulti};
    let (s, seed, c, k, k2) = pairs_setup().await;
    let k3 = s.confidential().zether_key(seed.clone(), 2).await.unwrap();
    register(&c, &k3, KEYPTR3);
    list(&c, &[&k, &k2, &k3]);
    modes(&c, 1, 0, None);
    let r = s
        .confidential()
        .prepare_zether_transfer(ZetherTransfer {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            to_ua: k2.ua.clone(),
            amount: "1".into(),
            valid_until_block: 1000,
            envelope: env(),
            table_bits: Some(18),
            bound_bits: Some(18),
            auditor: None,
            auditor_of: None,
            auditor_check: 0,
            rebuilds: None,
        })
        .await;
    assert_eq!(code(r), "Argument");
    let p = s
        .confidential()
        .prepare_zether_transfer_multi(ZetherTransferMulti {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            recipients: vec![ZetherLeg {
                to_ua: k2.ua.clone(),
                amount: "1".into(),
            }],
            decoys: 1,
            decoy_fee: "0".into(),
            ua_signer_gas: 0,
            valid_until_block: 1000,
            envelope: env(),
            table_bits: Some(18),
            bound_bits: Some(18),
            auditor: None,
            auditor_of: None,
            auditor_check: 0,
            rebuilds: None,
            second_auditor: None,
        })
        .await
        .unwrap();
    assert_eq!(p.entry(), "mtxConfidentialTransfer");
}

/// ZP-CZT-3 (core-l0 T5b): `recipients + decoys` outside `1..=16` (zether-prover `MAX_RECIPIENTS`; the sum checked) is
/// `Argument` before any request; `u32::MAX` decoys asked the pool for about 137 GB of draws before.
#[tokio::test(flavor = "multi_thread")]
async fn zether_leg_count_refused_before_any_request() {
    use scaas_sdk::confidential::{ZetherLeg, ZetherTransferMulti};
    let (s, seed, c, _, k2) = pairs_setup().await;
    let t = |decoys: u32| ZetherTransferMulti {
        seed: seed.clone(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        recipients: vec![ZetherLeg {
            to_ua: k2.ua.clone(),
            amount: "1".into(),
        }],
        decoys,
        decoy_fee: "0".into(),
        ua_signer_gas: 0,
        valid_until_block: 1000,
        envelope: env(),
        table_bits: Some(18),
        bound_bits: Some(18),
        auditor: None,
        auditor_of: None,
        auditor_check: 0,
        rebuilds: None,
        second_auditor: None,
    };
    for decoys in [16, u32::MAX] {
        c.lock().unwrap().requests.clear();
        assert_eq!(
            code(
                s.confidential()
                    .prepare_zether_transfer_multi(t(decoys))
                    .await
            ),
            "Argument",
            "{decoys}"
        );
        assert!(log(&c).is_empty(), "{decoys}: no request");
    }
    // control: 1 + 15 legs passes the count (the list is then too short: a later refusal, after the reads)
    c.lock().unwrap().requests.clear();
    let _ = s.confidential().prepare_zether_transfer_multi(t(15)).await;
    assert!(!log(&c).is_empty(), "16 legs reach the reads");
}

/// core-l0 cx F-3 (= D-8): the decoys are drawn against the auditor `read::candidates` saw; an auditor rotated before
/// `read::zether`'s read (a new final block between the two) would be a decoy the prover refuses (`AuditorKeyAsParty`).
/// The holder, the recipient, the old auditor and the new one on the list, one decoy: the draw is taken again against the
/// auditor the words show, the old auditor drawn.
#[tokio::test(flavor = "multi_thread")]
async fn zether_auditor_rotated_between_the_reads() {
    use scaas_sdk::confidential::{ZetherLeg, ZetherTransferMulti};
    let (s, seed, c, k, k2) = pairs_setup().await;
    let k3 = s.confidential().zether_key(seed.clone(), 2).await.unwrap();
    let ka = s.confidential().zether_key(seed.clone(), 3).await.unwrap();
    register(&c, &k3, KEYPTR3);
    register(&c, &ka, KEYPTR4);
    list(&c, &[&k, &k2, &ka, &k3]);
    modes(&c, 0, 1, Some(&ka));
    // after its first read, each word of the auditor's key reads as k3's
    let d = keccak256(&add(&ROOT, 5));
    for (i, chunk) in unhex(&k3.y).chunks(32).enumerate() {
        c.lock().unwrap().storage_after.push((
            (TOKEN.to_ascii_lowercase(), hx(&add(&d, i as u64))),
            1,
            hx(chunk),
        ));
    }
    let r = s
        .confidential()
        .prepare_zether_transfer_multi(ZetherTransferMulti {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            recipients: vec![ZetherLeg {
                to_ua: k2.ua.clone(),
                amount: "1".into(),
            }],
            decoys: 1,
            decoy_fee: "0".into(),
            ua_signer_gas: 0,
            valid_until_block: 1000,
            envelope: env(),
            table_bits: Some(18),
            bound_bits: Some(18),
            auditor: None,
            auditor_of: None,
            auditor_check: 0,
            rebuilds: None,
            second_auditor: None,
        })
        .await;
    assert_eq!(
        code(r),
        "Ok",
        "the draw taken again against the rotated auditor"
    );
}

/// CZT-8 (core-l0 T5b): with the auditor on, its UA is never a decoy (the prover's `AuditorKeyAsParty`): the list holds the
/// holder, the recipient, the auditor and one other; one decoy, twenty runs, no refusal (about half refused before).
#[tokio::test(flavor = "multi_thread")]
async fn zether_auditor_never_a_decoy() {
    use scaas_sdk::confidential::{ZetherLeg, ZetherTransferMulti};
    let (s, seed, c, k, k2) = pairs_setup().await;
    let k3 = s.confidential().zether_key(seed.clone(), 2).await.unwrap();
    let ka = s.confidential().zether_key(seed.clone(), 3).await.unwrap();
    register(&c, &k3, KEYPTR3);
    register(&c, &ka, KEYPTR4);
    list(&c, &[&k, &k2, &ka, &k3]);
    modes(&c, 0, 1, Some(&ka));
    for i in 0..20 {
        let r = s
            .confidential()
            .prepare_zether_transfer_multi(ZetherTransferMulti {
                seed: seed.clone(),
                account: 0,
                chain: "local".into(),
                token: TOKEN.into(),
                batch: "0".into(),
                recipients: vec![ZetherLeg {
                    to_ua: k2.ua.clone(),
                    amount: "1".into(),
                }],
                decoys: 1,
                decoy_fee: "0".into(),
                ua_signer_gas: 0,
                valid_until_block: 1000,
                envelope: env(),
                table_bits: Some(18),
                bound_bits: Some(18),
                auditor: None,
                auditor_of: None,
                auditor_check: 0,
                rebuilds: None,
                second_auditor: None,
            })
            .await;
        assert_eq!(code(r), "Ok", "run {i}");
    }
}

// --- the auditor by sender (ABS-0002, ABS-0007, ABS-0012, ABS-0015) ---

/// The token's auditor list on `c`: created with it (`auditorList`, byte 26 of the modes word) under `FULL`, `shared` its
/// shared auditor.
fn auditor_list(c: &Fake, shared: &ZetherKeyInfo) {
    let mut w = [0u8; 32];
    w[32 - 21 - 1] = 1;
    w[32 - 26 - 1] = 1;
    put(c, TOKEN, &ROOT, &w);
    put_point(c, TOKEN, &add(&ROOT, 5), &unhex(&shared.y));
}

fn word_of(k: &ZetherKeyInfo) -> W {
    unhex(&k.ua).try_into().unwrap()
}

/// `a`'s entry of the list: `enabled`, on it from `eta` on.
fn enrol(c: &Fake, a: &ZetherKeyInfo, enabled: bool, eta: u64) {
    let e = map(&word_of(a), &add(&ROOT, 20));
    let mut w = [0u8; 32];
    w[31] = enabled.into();
    w[23..31].copy_from_slice(&eta.to_be_bytes());
    put(c, TOKEN, &e, &w);
    put_point(c, TOKEN, &add(&e, 1), &unhex(&a.y));
}

/// The accounts 3, 4 and 5 of the seed: the shared auditor, two enrolled and enabled.
async fn auditors(s: &Arc<Sdk>, seed: &str, c: &Fake) -> [ZetherKeyInfo; 3] {
    let cf = s.confidential();
    let key = |i| cf.zether_key(seed.to_string(), i);
    let (a, b, d) = (
        key(3).await.unwrap(),
        key(4).await.unwrap(),
        key(5).await.unwrap(),
    );
    auditor_list(c, &a);
    enrol(c, &b, true, 0);
    enrol(c, &d, true, 0);
    [a, b, d]
}

fn single(seed: &str, to: &ZetherKeyInfo) -> scaas_sdk::confidential::ZetherTransfer {
    scaas_sdk::confidential::ZetherTransfer {
        seed: seed.into(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        to_ua: to.ua.clone(),
        amount: "1".into(),
        valid_until_block: 1000,
        envelope: env(),
        table_bits: Some(18),
        bound_bits: Some(18),
        auditor: None,
        auditor_of: None,
        auditor_check: 0,
        rebuilds: None,
    }
}

fn shown(p: &scaas_sdk::op::Prepared, name: &str) -> String {
    rev(p, name).map(|f| f.0).unwrap_or_default()
}

/// ABS-0014 item 16, the options: the defaults are flag 0 and the sender's resolution (its own auditor, its group's, the
/// shared one, each only while enabled and past its `eta`); the recipient's; one listed UA; a flag the named auditor would not
/// pass is refused by name before anything is proven. The message names the auditor, its flag, and the review shows both.
#[tokio::test(flavor = "multi_thread")]
async fn zether_auditor_named_by_the_sender() {
    use scaas_sdk::confidential::ZetherAuditorOf::{self, Listed, Recipient, Sender};
    let (s, seed, c, k, k2) = pairs_setup().await;
    let [shared, own, group] = auditors(&s, &seed, &c).await;
    let cf = s.confidential();
    let t = |of: Option<ZetherAuditorOf>, check: u8| {
        let mut r = single(&seed, &k2);
        (r.auditor_of, r.auditor_check) = (of, check);
        cf.prepare_zether_transfer(r)
    };
    let one = |a: &ZetherKeyInfo| Some(Listed { ua: a.ua.clone() });
    // no assignment: each side resolves to the shared auditor
    let p = t(None, 0).await.unwrap();
    assert_eq!(shown(&p, "auditor.ua"), shared.ua.to_ascii_lowercase());
    assert_eq!(shown(&p, "auditor.chosen"), "sender:shared");
    assert_eq!(shown(&p, "auditor.check"), "0");
    // the sender's own auditor, the recipient's group's
    put(
        &c,
        TOKEN,
        &map(&word_of(&k), &add(&ROOT, 21)),
        &word_of(&own),
    );
    put(&c, TOKEN, &map(&word_of(&k2), &add(&ROOT, 22)), &be(7));
    put(&c, TOKEN, &map(&be(7), &add(&ROOT, 23)), &word_of(&group));
    let k3 = cf.zether_key(seed.clone(), 2).await.unwrap();
    for (of, check, want, how) in [
        (None, 0, Ok(&own), "sender:own"),
        (Some(Sender), 1, Ok(&own), "sender:own"),
        (None, 2, Err("AuditorNotAssigned"), ""),
        (Some(Recipient), 0, Ok(&group), "recipient:group"),
        (Some(Recipient), 2, Ok(&group), "recipient:group"),
        (Some(Recipient), 1, Err("AuditorNotAssigned"), ""),
        (one(&shared), 0, Ok(&shared), "listed"),
        (one(&shared), 1, Err("AuditorNotAssigned"), ""),
        (one(&group), 0, Ok(&group), "listed"),
        (one(&group), 2, Ok(&group), "listed"),
        (one(&k3), 0, Err("AuditorNotListed"), ""),
        (one(&own), 3, Err("Argument"), ""),
    ] {
        let case = format!("{of:?}, flag {check}");
        c.lock().unwrap().requests.clear();
        let r = t(of, check).await;
        let nonces = count(&c, "eth_call");
        match want {
            Err(e) => {
                assert_eq!(code(r), e, "{case}");
                // before the lane's nonce, which is read before the proof
                assert!(nonces < 5, "{case}: refused at the words ({nonces})");
            }
            Ok(a) => {
                let p = r.unwrap_or_else(|e| panic!("{case}: {e:?}"));
                assert_eq!(shown(&p, "auditor.ua"), a.ua.to_ascii_lowercase(), "{case}");
                assert_eq!(shown(&p, "auditor.chosen"), how, "{case}");
                assert_eq!(shown(&p, "auditorUA"), a.ua.to_ascii_lowercase(), "signed");
                assert_eq!(shown(&p, "auditorCheck"), check.to_string(), "signed");
            }
        }
    }
    // an entry that is off the list, or not on it yet, is skipped and cannot be named
    for (enabled, eta, how) in [
        (false, 0, "sender:shared"),
        (true, now() + 1000, "sender:shared"),
        (true, now() - 10, "sender:own"),
    ] {
        enrol(&c, &own, enabled, eta);
        let case = format!("enabled {enabled}, eta {eta}");
        let p = t(None, 1).await.unwrap();
        assert_eq!(shown(&p, "auditor.chosen"), how, "{case}");
        let r = code(t(one(&own), 0).await);
        let want = if how == "sender:own" {
            "Ok"
        } else {
            "AuditorNotListed"
        };
        assert_eq!(r, want, "{case}");
    }
    // an entry whose key is another UA's: never a copy to it
    let e = map(&word_of(&own), &add(&ROOT, 20));
    put_point(&c, TOKEN, &add(&e, 1), &unhex(&group.y));
    assert_eq!(code(t(None, 0).await), "LegKeyMismatch");
}

/// ABS-0012, ABS-0015: with the recipient's resolution a multi-recipient transfer is one transfer per resolved auditor, which
/// [`scaas_sdk::confidential::Confidential::zether_payment_auditors`] says before anything is proven; under flag 2 each decoy
/// is of the same auditor, and the named auditor is never one.
#[tokio::test(flavor = "multi_thread")]
async fn zether_multi_one_transfer_per_auditor() {
    use scaas_sdk::confidential::{
        ZetherAuditorOf::Recipient, ZetherLeg, ZetherPaymentAuditors, ZetherTransferMulti,
    };
    let (s, seed, c, k, k2) = pairs_setup().await;
    let [_, own, group] = auditors(&s, &seed, &c).await;
    let cf = s.confidential();
    let k3 = cf.zether_key(seed.clone(), 2).await.unwrap();
    register(&c, &k3, KEYPTR3);
    register(&c, &own, KEYPTR4);
    let assign = |a: &ZetherKeyInfo, b: &ZetherKeyInfo| {
        put(&c, TOKEN, &map(&word_of(a), &add(&ROOT, 21)), &word_of(b));
    };
    assign(&k2, &own);
    assign(&k3, &group);
    let ask = |check| ZetherPaymentAuditors {
        chain: "local".into(),
        token: TOKEN.into(),
        from_ua: k.ua.clone(),
        to_uas: vec![k2.ua.clone(), k3.ua.clone()],
        auditor_of: Some(Recipient),
        auditor_check: check,
    };
    let low = |k: &ZetherKeyInfo| k.ua.to_ascii_lowercase();
    let rows = cf.zether_payment_auditors(ask(2)).await.unwrap();
    let got: Vec<_> = rows
        .iter()
        .map(|r| (r.auditor_ua.clone(), r.chosen.as_str(), r.to_uas.clone()))
        .collect();
    assert_eq!(
        got,
        [
            (low(&own), "recipient:own", vec![low(&k2)]),
            (low(&group), "recipient:own", vec![low(&k3)]),
        ]
    );
    assert_eq!(
        code(cf.zether_payment_auditors(ask(1)).await),
        "AuditorNotAssigned"
    );
    let t = |to: &[&ZetherKeyInfo], decoys: u32, check: u8| {
        cf.prepare_zether_transfer_multi(ZetherTransferMulti {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            recipients: to
                .iter()
                .map(|k| ZetherLeg {
                    to_ua: k.ua.clone(),
                    amount: "1".into(),
                })
                .collect(),
            decoys,
            decoy_fee: "0".into(),
            ua_signer_gas: 0,
            valid_until_block: 1000,
            envelope: env(),
            table_bits: Some(18),
            bound_bits: Some(18),
            auditor: None,
            auditor_of: Some(Recipient),
            auditor_check: check,
            rebuilds: None,
            second_auditor: None,
        })
    };
    list(&c, &[&k, &k2, &k3, &own]);
    assert_eq!(code(t(&[&k2, &k3], 0, 0).await), "AuditorNotAssigned");
    for to in [&k2, &k3] {
        assert_eq!(code(t(&[to], 0, 2).await), "Ok", "one auditor's recipients");
    }
    // the one candidate beside the parties and the named auditor is of another auditor: a decoy under flag 0 only
    for i in 0..5 {
        assert_eq!(code(t(&[&k2], 1, 0).await), "Ok", "run {i}");
        assert_eq!(code(t(&[&k2], 1, 2).await), "Argument", "run {i}");
    }
    assign(&k3, &own);
    assert_eq!(
        code(t(&[&k2], 1, 2).await),
        "Ok",
        "a decoy of the same auditor"
    );
}

/// ABS-0007 with CTR-UA-0029 (review F-1): who saw two attempts of a payment reads no payee from what both have. A rebuild has the
/// earlier attempt's legs in their order, whatever the list holds; while the token would refuse one of them (it is the auditor; under
/// flag 2, of another auditor), the payee or a decoy, there is one refusal; another count of decoys is another payment.
#[tokio::test(flavor = "multi_thread")]
async fn zether_rebuild_keeps_its_legs_and_their_order() {
    use scaas_sdk::confidential::{ZetherLeg, ZetherTransferMulti};
    use scaas_sdk::vault::SecureStore;
    for check in [0, 2] {
        let store = MemoryStore::new();
        let (s, seed, c, k, k2, _) = pairs_on(&[0, 0x0141], store.clone()).await;
        let [_, own, _] = auditors(&s, &seed, &c).await;
        let cf = s.confidential();
        let mut all = vec![k.clone(), k2.clone()];
        for i in 6..12u32 {
            let d = cf.zether_key(seed.clone(), i).await.unwrap();
            register(
                &c,
                &d,
                &format!("0x5ca00000000000000000000000000000000001{i:02x}"),
            );
            all.push(d);
        }
        list(&c, &all.iter().collect::<Vec<_>>());
        let build = |rebuilds: Option<&str>, decoys| {
            cf.prepare_zether_transfer_multi(ZetherTransferMulti {
                seed: seed.clone(),
                account: 0,
                chain: "local".into(),
                token: TOKEN.into(),
                batch: "0".into(),
                recipients: vec![ZetherLeg {
                    to_ua: k2.ua.clone(),
                    amount: "1".into(),
                }],
                decoys,
                decoy_fee: "0".into(),
                ua_signer_gas: 0,
                valid_until_block: 1000,
                envelope: env(),
                table_bits: Some(18),
                bound_bits: Some(18),
                auditor: None,
                auditor_of: None,
                auditor_check: check,
                rebuilds: rebuilds.map(Into::into),
                second_auditor: None,
            })
        };
        refuse(&c, &by_name("AuditorNotListed(bytes32)"));
        // builds, sends and is refused: its id and whose its legs are, by their keys as signed
        let attempt = async |rebuilds: Option<&str>| {
            let op = sent_op(&s, build(rebuilds, 2).await.unwrap()).await;
            refusal(&s, &op, "AuditorNotListed").await;
            let item = store.get("sdk.state".into(), "test".into()).await;
            let v: Value = serde_json::from_slice(&item.unwrap().unwrap().bytes).unwrap();
            let rows = v["ops"].as_array().unwrap();
            let row = rows.iter().find(|r| r["op"] == json!(op)).unwrap();
            let of = |l: &Value| {
                let y = ["x0", "x1", "y0", "y1"].map(|w| unhex(l["yTo"][w].as_str().unwrap()));
                let y = y.concat();
                all.iter().position(|k| unhex(&k.y) == y).unwrap()
            };
            let legs = row["message"]["args"]["legs"].as_array().unwrap();
            (op, legs.iter().map(of).collect::<Vec<_>>())
        };
        let (mut op, legs) = attempt(None).await;
        assert!(legs.len() == 3 && legs.contains(&1) && !legs.contains(&0));
        for i in 0..4 {
            let (next, got) = attempt(Some(&op)).await;
            assert_eq!(got, legs, "flag {check}, rebuild {i}");
            op = next;
        }
        for decoys in [0, 1, 3] {
            let r = build(Some(&op), decoys).await;
            assert_eq!(code(r), "LaneCommitted", "{decoys} decoys");
        }
        // C3-1: one answer and as many requests, whichever leg cannot stand
        let mut seen = vec![];
        for (n, i) in legs.iter().enumerate() {
            let gone = &all[*i];
            let was = c.lock().unwrap().storage.clone();
            match check {
                0 => auditor_list(&c, gone),
                _ => put(
                    &c,
                    TOKEN,
                    &map(&word_of(gone), &add(&ROOT, 21)),
                    &word_of(&own),
                ),
            }
            c.lock().unwrap().requests.clear();
            let r = build(Some(&op), 2).await;
            assert_eq!(code(r), "PreparedStale", "flag {check}, leg {n}");
            let asked = std::mem::take(&mut c.lock().unwrap().requests);
            let calls = |r: &String| match serde_json::from_str(r).unwrap() {
                Value::Array(a) => a.len(),
                _ => 1,
            };
            seen.push(asked.iter().map(calls).sum::<usize>());
            c.lock().unwrap().storage = was;
        }
        assert!(
            seen[0] > 0 && seen.iter().all(|n| *n == seen[0]),
            "{seen:?}"
        );
        assert_eq!(attempt(Some(&op)).await.1, legs, "the control");
    }
}

/// The refusals that open a payment's rebuild: of its auditor (ABS-0007), of what else it was built from (ZTX-0005).
const REOPENS: [&str; 14] = [
    "AuditorNotListed(bytes32)",
    "AuditorNotAssigned(bytes32,bytes32)",
    "TaxTermsMismatch()",
    "TaxAccountMismatch(bytes32,bytes32)",
    "FeeFloorMismatch()",
    "StaleSendCounter(uint256,uint256)",
    "StaleAccSeq(uint256,uint256)",
    "TransferExpired(uint256)",
    "ConfTaxClassRetired(uint8)",
    "ConfTaxClassUnknown(uint8)",
    "ConfTaxNotConfigured()",
    "PayEnvelopeNoKey(bytes32,uint64)",
    "AccountNotRegistered(bytes32)",
    "AuditorKeyAsParty()",
];

fn by_name(e: &str) -> String {
    format!("execution reverted: {e}")
}

/// Every gateway refuses with `detail`.
fn refuse(c: &Fake, detail: &str) {
    let mut c = c.lock().unwrap();
    c.gw = fake_chain::Gw::Refuse;
    c.gw_refusal = (422, json!({"code": "SIMULATION_REVERT", "detail": detail}));
}

/// `p` submitted to the gateways: its operation id.
async fn sent_op(s: &Arc<Sdk>, p: Arc<scaas_sdk::op::Prepared>) -> String {
    let path = scaas_sdk::op::SubmitPath::Gateway;
    let q = s.op().quote(p.clone(), path).await.unwrap();
    s.op().submit(p, q).await.unwrap()
}

/// Waits until the operation's kept refusal names `why`.
async fn refusal(s: &Arc<Sdk>, op: &str, why: &str) {
    for _ in 0..1_200 {
        let r = s.op().refusal(op.into()).await.unwrap();
        if r.is_some_and(|r| r.contains(why)) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no refusal {why}");
}

/// A pair's wallet with the token's nonce at 4 and one transfer of 1 prepared on it.
async fn first_attempt() -> (
    Arc<Sdk>,
    String,
    Fake,
    [ZetherKeyInfo; 2],
    Arc<scaas_sdk::op::Prepared>,
) {
    let (s, seed, c, k, k2) = pairs_setup().await;
    let [_, own, _] = auditors(&s, &seed, &c).await;
    c.lock().unwrap().nonces.insert(TOKEN.into(), 4);
    let p = s
        .confidential()
        .prepare_zether_transfer(single(&seed, &k2))
        .await
        .unwrap();
    let _ = k;
    (s, seed, c, [k2, own], p)
}

/// OPL-0005 with ABS-0007 and ZTX-0005: the nonce a payment holds opens to its rebuild only once the last send of it was refused
/// by a name that spends nothing. In flight, lost, refused for anything else or accepted again since: `LaneCommitted`.
#[tokio::test(flavor = "multi_thread")]
async fn zether_rebuild_after_a_named_refusal_only() {
    let (s, seed, c, [k2, _], p) = first_attempt().await;
    let path = scaas_sdk::op::SubmitPath::Gateway;
    let q = s.op().quote(p.clone(), path).await.unwrap();
    let first = s.op().submit(p, q.clone()).await.unwrap();
    body(&c, 0).await;
    let (cf, ops) = (s.confidential(), s.op());
    let again = |rebuilds: Option<&str>| {
        let mut r = single(&seed, &k2);
        r.rebuilds = rebuilds.map(Into::into);
        cf.prepare_zether_transfer(r)
    };
    let resend = || ops.resend(first.clone(), q.clone());
    assert_eq!(code(again(Some(&first)).await), "LaneCommitted", "queued");
    // a transfer keeps no statement its own verifier could judge a refused proof by; a PQZ token's refusal is none of Zether's
    for other in [
        "Paused()",
        "NonceUsed()",
        "ProofRejected()",
        "AuditorKeyMoved(bytes32,uint64,uint64)",
        "0x",
    ] {
        refuse(&c, &by_name(other));
        resend().await.unwrap();
        refusal(&s, &first, other).await;
        assert_eq!(code(again(Some(&first)).await), "LaneCommitted", "{other}");
    }
    let selector = format!("0x{}", hex_of(&keccak256(REOPENS[2].as_bytes())[..4]));
    let mut opens = REOPENS.map(by_name).to_vec();
    opens.push("TX_EXCEEDS_CHAIN_LIMIT".into());
    opens.push(format!("execution reverted, data: \"{selector}\""));
    for why in opens {
        refuse(&c, &why);
        resend().await.unwrap();
        refusal(&s, &first, &why).await;
        assert_eq!(code(again(Some(&first)).await), "Ok", "{why}");
        assert_eq!(code(again(None).await), "LaneCommitted", "not named");
        // sent again since, without an answer, then taken
        for gw in [fake_chain::Gw::Down, fake_chain::Gw::Queue] {
            c.lock().unwrap().gw = gw;
            let _ = resend().await;
            assert_eq!(code(again(Some(&first)).await), "LaneCommitted", "{why}");
        }
    }
}

/// The rebuild is the refused payment: owing another amount or another payee is another operation, which the held nonce refuses,
/// and one of another token, sender or lane names no attempt of it. The auditor, the flag, the fee, the relayer, the form and the
/// deadlines may change, and the review shows them.
#[tokio::test(flavor = "multi_thread")]
async fn zether_rebuild_is_the_same_payment() {
    use scaas_sdk::confidential::{ZetherAuditorOf, ZetherLeg, ZetherTransferMulti};
    let (s, seed, c, [k2, own], p) = first_attempt().await;
    let cf = s.confidential();
    let k3 = cf.zether_key(seed.clone(), 2).await.unwrap();
    register(&c, &k3, KEYPTR3);
    refuse(&c, &by_name(REOPENS[1]));
    let first = sent_op(&s, p).await;
    refusal(&s, &first, "AuditorNotAssigned").await;
    let same = || {
        let mut r = single(&seed, &k2);
        r.rebuilds = Some(first.clone());
        r
    };
    type Edit<'a> = Box<dyn Fn(&mut scaas_sdk::confidential::ZetherTransfer) + 'a>;
    let (relayer, payee) = (
        format!("0x{}", "a7".repeat(20)),
        format!("0x{}", "b7".repeat(20)),
    );
    let other: [(&str, Edit, &str); 5] = [
        (
            "amount",
            Box::new(|r| r.amount = "2".into()),
            "LaneCommitted",
        ),
        (
            "payee",
            Box::new(|r| r.to_ua = k3.ua.clone()),
            "LaneCommitted",
        ),
        (
            "token",
            Box::new(|r| r.token = UNDERLYING.into()),
            "Argument",
        ),
        ("sender", Box::new(|r| r.account = 2), "Argument"),
        ("batch", Box::new(|r| r.batch = "1".into()), "Argument"),
    ];
    for (what, edit, want) in other {
        let mut r = same();
        edit(&mut r);
        assert_eq!(code(cf.prepare_zether_transfer(r).await), want, "{what}");
    }
    let multi = |to: Vec<(&ZetherKeyInfo, &str)>| ZetherTransferMulti {
        seed: seed.clone(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        recipients: to
            .into_iter()
            .map(|(k, a)| ZetherLeg {
                to_ua: k.ua.clone(),
                amount: a.into(),
            })
            .collect(),
        decoys: 0,
        decoy_fee: "0".into(),
        ua_signer_gas: 0,
        valid_until_block: 1000,
        envelope: env(),
        table_bits: Some(18),
        bound_bits: Some(18),
        auditor: None,
        auditor_of: None,
        auditor_check: 0,
        rebuilds: Some(first.clone()),
        second_auditor: None,
    };
    for (to, want) in [
        (vec![(&k2, "1"), (&k3, "1")], "LaneCommitted"),
        (vec![(&k2, "1")], "Ok"),
    ] {
        let r = cf.prepare_zether_transfer_multi(multi(to)).await;
        assert_eq!(code(r), want, "the form");
    }
    let changes: [(&str, Edit); 5] = [
        ("nothing", Box::new(|_| {})),
        (
            "the auditor",
            Box::new(|r| {
                r.auditor_of = Some(ZetherAuditorOf::Listed { ua: own.ua.clone() });
            }),
        ),
        ("the flag", Box::new(|r| r.auditor_check = 1)),
        (
            "the deadlines",
            Box::new(|r| {
                r.valid_until_block += 7;
                r.envelope.valid_until += 7;
            }),
        ),
        (
            "the fee",
            Box::new(|r| {
                r.envelope = scaas_sdk::wallet::Envelope {
                    mode: 0x23,
                    relayer: Some(relayer.clone()),
                    fee: "1".into(),
                    fee_recipient: Some(payee.clone()),
                    ..env()
                };
            }),
        ),
    ];
    for (what, edit) in changes {
        let mut r = same();
        edit(&mut r);
        let paid = r.envelope.fee.clone();
        let p = cf.prepare_zether_transfer(r).await;
        let p = p.unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert_eq!(shown(&p, "fee"), paid, "{what}");
        if paid != "0" {
            assert_eq!(shown(&p, "relayer"), relayer);
            assert_eq!(shown(&p, "feeRecipient"), payee);
        }
    }
}

/// The operation named is the payment even where nothing holds the nonce any more: past its deadline another amount is no attempt of
/// it, and the same payment is built again.
#[tokio::test(flavor = "multi_thread")]
async fn zether_rebuild_of_an_expired_one_is_the_same_payment() {
    use scaas_sdk::op::OpState;
    let (s, seed, c, [k2, _], p) = first_attempt().await;
    refuse(&c, &by_name(REOPENS[0]));
    let first = sent_op(&s, p).await;
    refusal(&s, &first, "AuditorNotListed").await;
    c.lock().unwrap().timestamp = now() + 7_200;
    let ended = s.op().state(first.clone()).await.unwrap();
    assert!(matches!(ended, OpState::Expired { .. }), "{ended:?}");
    for (amount, want) in [("2", "Argument"), ("1", "Ok")] {
        let mut r = single(&seed, &k2);
        r.rebuilds = Some(first.clone());
        r.amount = amount.into();
        r.envelope.valid_until += 14_400;
        let r = s.confidential().prepare_zether_transfer(r).await;
        assert_eq!(code(r), want, "{amount}");
    }
}

/// A cancel of the nonce, sent since, holds it as `submit` counts it: the rebuild is refused before its proof and not after it.
#[tokio::test(flavor = "multi_thread")]
async fn zether_rebuild_beside_a_live_cancel() {
    let (s, seed, c, [k2, _], p) = first_attempt().await;
    refuse(&c, &by_name(REOPENS[0]));
    let first = sent_op(&s, p).await;
    refusal(&s, &first, "AuditorNotListed").await;
    c.lock().unwrap().gw = fake_chain::Gw::Queue;
    let cf = s.confidential();
    let again = || {
        let mut r = single(&seed, &k2);
        r.rebuilds = Some(first.clone());
        cf.prepare_zether_transfer(r)
    };
    assert_eq!(code(again().await), "Ok", "control");
    let cancel = scaas_sdk::wallet::CancelNonce {
        signer: zether_signer(&seed),
        chain: "local".into(),
        contract: TOKEN.into(),
        batch: "0".into(),
        lane: "0".into(),
        envelope: env(),
    };
    let p = s.wallet().prepare_cancel_nonce(cancel).await.unwrap();
    assert_eq!(shown(&p, "nonce"), "4");
    sent_op(&s, p).await;
    assert_eq!(code(again().await), "LaneCommitted");
}

/// Both attempts are followed by their own ids: the refused one is in flight while its bytes may land, and which of the two landed
/// is what the chain says. One rebuild is open at a time: of two prepared, the second submitted is `LaneCommitted` and sends
/// nothing. A nonce spent by neither, as a cancel does, is `PaymentNonceSpent` and not a landing.
#[tokio::test(flavor = "multi_thread")]
async fn zether_rebuild_followed_beside_the_first() {
    use scaas_sdk::op::OpState;
    for lands in [Some(1), Some(0), None] {
        let (s, seed, c, [k2, _], p) = first_attempt().await;
        refuse(&c, &by_name(REOPENS[0]));
        let mut ids = vec![p.id()];
        let first = sent_op(&s, p).await;
        refusal(&s, &first, "AuditorNotListed").await;
        c.lock().unwrap().gw = fake_chain::Gw::Queue;
        let (cf, ops) = (s.confidential(), s.op());
        let again = |op: &str, until: u64| {
            let mut r = single(&seed, &k2);
            (r.rebuilds, r.valid_until_block) = (Some(op.into()), until);
            cf.prepare_zether_transfer(r)
        };
        let p2 = again(&first, 1001).await.unwrap();
        let p3 = again(&first, 1002).await.unwrap();
        ids.push(p2.id());
        assert_ne!(ids[0], ids[1]);
        let q3 = ops.quote(p3.clone(), scaas_sdk::op::SubmitPath::Gateway);
        let q3 = q3.await.unwrap();
        let second = sent_op(&s, p2).await;
        body(&c, 1).await;
        let r = s.op().submit(p3.clone(), q3.clone()).await;
        assert_eq!(code(r), "LaneCommitted", "one open at a time");
        for op in [&first, &second] {
            assert_eq!(code(again(op, 1003).await), "LaneCommitted");
        }
        assert_eq!(c.lock().unwrap().bodies.len(), 2, "nothing sent");
        for op in [&first, &second] {
            let now = s.op().state(op.clone()).await.unwrap();
            assert!(matches!(now, OpState::InFlight { .. }), "{now:?}");
        }
        {
            let mut c = c.lock().unwrap();
            let n = c.finalized;
            if let Some(i) = lands {
                let log = fake_chain::executed_log(TOKEN, &ids[i], n, false);
                c.logs.push(log);
            }
            c.nonces.insert(TOKEN.into(), 5);
        }
        let want = match lands {
            Some(_) => "PaymentLanded",
            None => "PaymentNonceSpent",
        };
        for (i, op) in [&first, &second].into_iter().enumerate() {
            // before the row says so and after
            assert_eq!(code(again(op, 1004).await), want);
            let now = s.op().state(op.clone()).await.unwrap();
            let landed = matches!(now, OpState::Landed { .. });
            assert_eq!(landed, Some(i) == lands, "{now:?}");
            assert!(landed || matches!(now, OpState::Consumed { .. }), "{now:?}");
            assert_eq!(code(again(op, 1004).await), want);
        }
    }
}

/// ABS-0007, ABS-0014 item 16: a payment refused because its auditor left the list is built again on its own nonce with
/// nothing sent in between, the changed auditor shown; once that nonce is spent the payment is reported as landed and never
/// built on a fresh one, after a restart too.
#[tokio::test(flavor = "multi_thread")]
async fn zether_payment_rebuilt_on_its_nonce_only() {
    use scaas_sdk::op::OpState;
    let store = MemoryStore::new();
    let (s, seed, c, k, k2, chain_profile) = pairs_on(&[0, 0x0141], store.clone()).await;
    let [shared, own, _] = auditors(&s, &seed, &c).await;
    put(
        &c,
        TOKEN,
        &map(&word_of(&k), &add(&ROOT, 21)),
        &word_of(&own),
    );
    c.lock().unwrap().nonces.insert(TOKEN.into(), 4);
    let p = s
        .confidential()
        .prepare_zether_transfer(single(&seed, &k2))
        .await
        .unwrap();
    refuse(&c, &by_name(REOPENS[0]));
    let first = sent_op(&s, p).await;
    // the token refused it: the auditor left the list. A restart, then the new build
    refusal(&s, &first, "AuditorNotListed").await;
    c.lock().unwrap().gw = fake_chain::Gw::Queue;
    enrol(&c, &own, false, 0);
    drop(s);
    let s = open(chain_profile, store).await;
    let pass = scaas_sdk::vault::Unlock::Passphrase(sec(PASS));
    s.vault().unlock(seed.clone(), pass).await.unwrap();
    let cf = s.confidential();
    let again = |rebuilds: Option<&str>| {
        let mut r = single(&seed, &k2);
        r.rebuilds = rebuilds.map(Into::into);
        cf.prepare_zether_transfer(r)
    };
    let p = again(Some(&first)).await.unwrap();
    assert_eq!(shown(&p, "nonce"), "4", "the same nonce");
    assert_eq!(shown(&p, "auditor.ua"), shared.ua.to_ascii_lowercase());
    assert_eq!(shown(&p, "auditor.was"), own.ua.to_ascii_lowercase());
    assert_eq!(c.lock().unwrap().bodies.len(), 1, "nothing sent in between");
    let digest = p.id();
    let second = sent_op(&s, p).await;
    body(&c, 1).await;
    // its send is over: the row holds the gateway's answer, and no write of it is to come
    let detail = scaas_sdk::op::InFlight::Queued;
    let queued = OpState::InFlight { detail };
    for _ in 0..3_000 {
        if s.op().state(second.clone()).await.unwrap() == queued {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(s.op().state(second.clone()).await.unwrap(), queued);
    // another lane, another operation: not that payment
    let mut r = single(&seed, &k2);
    (r.batch, r.rebuilds) = ("1".into(), Some(first.clone()));
    assert_eq!(
        code(s.confidential().prepare_zether_transfer(r).await),
        "Argument"
    );
    assert_eq!(code(again(Some("none")).await), "Argument");
    // the nonce spent: one of the two landed, whichever is named
    {
        let mut c = c.lock().unwrap();
        let n = c.finalized;
        c.logs
            .push(fake_chain::executed_log(TOKEN, &digest, n, false));
        c.nonces.insert(TOKEN.into(), 5);
    }
    for op in [&first, &second] {
        assert_eq!(code(again(Some(op)).await), "PaymentLanded");
    }
    // the control: a payment that builds none again takes the fresh nonce
    assert_eq!(shown(&again(None).await.unwrap(), "nonce"), "5");
    // a prepare writes no row (OPL-0010): while the row of the attempt that landed does not say so, the chain is asked
    let ended = s.op().state(first.clone()).await.unwrap();
    assert!(matches!(ended, OpState::Consumed { .. }), "{ended:?}");
    c.lock().unwrap().requests.clear();
    assert_eq!(code(again(Some(&first)).await), "PaymentLanded");
    assert!(!log(&c).is_empty(), "the control: the chain is asked");
    // and once it says so, before any request, whichever is named
    let ended = s.op().state(second.clone()).await.unwrap();
    assert!(matches!(ended, OpState::Landed { .. }), "{ended:?}");
    for op in [&first, &second] {
        c.lock().unwrap().requests.clear();
        assert_eq!(code(again(Some(op)).await), "PaymentLanded");
        assert!(log(&c).is_empty(), "no request");
    }
}

/// CLI-SDK-0042: a Zether multi transfer to one recipient and one decoy whose row is above the chain's regular cap or its block gas
/// limit is refused in `prepare`, with gateways and without, for an amount the holder has (3 of 5) and one it has not (6): the
/// facade, which says `Argument` of the second, was not asked. At the limit itself the proof is made, and its built bytes are the
/// self-relay quote's to refuse. Without the row nothing is refused before the quote.
#[tokio::test(flavor = "multi_thread")]
async fn zether_multi_above_a_cap_refused_before_the_proof() {
    use scaas_sdk::confidential::{ZetherLeg, ZetherTransferMulti};
    // two legs, no byte and no margin counted
    const GAS: u64 = 100_000 + 2 * 1_000_000 + 21_000;
    const REG: u64 = 50_000 + 2 * 400_000 + 21_000;
    let (s, seed, c, k, k2, mut base) = pairs_on(&[0x0141], MemoryStore::new()).await;
    let auditors = seed.clone();
    let k3 = s.confidential().zether_key(seed, 2).await.unwrap();
    register(&c, &k3, KEYPTR3);
    list(&c, &[&k, &k2, &k3]);
    base.tx_gas_cap = None;
    let rows: Vec<_> = (base.gas.base.iter())
        .filter(|b| b.entry == "mtxUnshield")
        .map(|b| scaas_sdk::GasBase {
            entry: "mtxConfidentialTransfer".into(),
            regular: Some(50_000),
            per_item: Some(scaas_sdk::GasPerItem {
                item: "legs".into(),
                gas: 1_000_000,
                regular: Some(400_000),
                measured_max: None,
            }),
            ..b.clone()
        })
        .collect();
    let block = |n| c.lock().unwrap().block_gas_limit = n;
    // one case: the code, the chain's requests as a multiset (the draw orders the legs), what was kept
    let case = |p: ChainProfile, amount: &'static str| {
        let (c, to) = (c.clone(), k2.ua.clone());
        async move {
            let store = MemoryStore::new();
            let (s, seed) = sdk_on(p, store.clone()).await;
            let cf = s.confidential();
            // the pool's first contact (its chain pin) is a session's, not an operation's
            let _ = cf.zether_balance(req(&seed)).await;
            c.lock().unwrap().requests.clear();
            let r = cf
                .prepare_zether_transfer_multi(ZetherTransferMulti {
                    seed: seed.clone(),
                    account: 0,
                    chain: "local".into(),
                    token: TOKEN.into(),
                    batch: "0".into(),
                    recipients: vec![ZetherLeg {
                        to_ua: to,
                        amount: amount.into(),
                    }],
                    decoys: 1,
                    decoy_fee: "0".into(),
                    ua_signer_gas: 0,
                    valid_until_block: 1000,
                    envelope: env(),
                    table_bits: Some(18),
                    bound_bits: Some(18),
                    auditor: None,
                    auditor_of: None,
                    auditor_check: 0,
                    rebuilds: None,
                    second_auditor: None,
                })
                .await;
            let mut t: Vec<String> = log(&c).iter().map(|r| r.to_string()).collect();
            t.sort();
            let payer = scaas_sdk::op::KeyRef::Native {
                seed,
                network: "evm".into(),
                index: 0,
            };
            let path = scaas_sdk::op::SubmitPath::SelfRelay { payer };
            let quote = match &r {
                Ok(p) => Some(s.op().quote(p.clone(), path).await),
                Err(_) => None,
            };
            let kept = {
                use scaas_sdk::vault::SecureStore;
                store.get("sdk.state".into(), "test".into()).await.unwrap()
            };
            (code(r), t, quote, kept.is_some())
        }
    };
    for gateways in [true, false] {
        let mut p = base.clone();
        p.gas.base.extend(rows.clone());
        if !gateways {
            p.gateways.clear();
        }
        let capped = |n| ChainProfile {
            tx_gas_cap: Some(n),
            ..p.clone()
        };
        block(200_000_000);
        for amount in ["3", "6"] {
            let (e, _, _, kept) = case(capped(REG - 1), amount).await;
            assert_eq!((e, kept), ("GasAboveTxCap", false), "regular, {amount}");
        }
        assert_eq!(case(capped(REG), "3").await.0, "Ok", "at the regular cap");
        block(GAS - 1);
        let (few, many) = (case(p.clone(), "3").await, case(p.clone(), "6").await);
        assert_eq!((few.0, few.3), ("GasAboveTxCap", false), "block");
        assert_eq!((many.0, many.3), ("GasAboveTxCap", false), "block");
        block(GAS);
        let made = case(p.clone(), "3").await;
        assert_eq!(made.0, "Ok", "at the block's limit");
        assert!(few.1 == made.1 && many.1 == made.1, "the same requests");
        assert_eq!(code(made.2.unwrap()), "GasAboveTxCap", "its built bytes");
        assert_eq!(case(p.clone(), "6").await.0, "Argument", "control");
        block(200_000_000);
        let q = case(p.clone(), "3").await.2.unwrap().unwrap();
        assert!(q.gas_limit > GAS && q.regular_gas > REG, "{q:?}");
    }
    let none = ChainProfile {
        tx_gas_cap: Some(1),
        ..base.clone()
    };
    let (e, _, q, _) = case(none, "3").await;
    assert_eq!((e, code(q.unwrap())), ("Ok", "GasUnquoted"), "no row");
    // a token whose every transfer is compact, with an auditor: the inline entry's audited row says nothing of what it stores
    let k4 = s.confidential().zether_key(auditors, 3).await.unwrap();
    register(&c, &k4, "0x00000000000000000000000000000000000a4d17");
    modes(&c, 1, 1, Some(&k4));
    let mut audited = base.clone();
    let of = |entry: &str| {
        let row = rows.iter().cloned().map(|b| scaas_sdk::GasBase {
            entry: entry.into(),
            variant: Some("audited".into()),
            ..b
        });
        row.collect::<Vec<_>>()
    };
    audited.gas.base.extend(of("mtxConfidentialTransfer"));
    let q = case(audited.clone(), "3").await.2.unwrap();
    assert_eq!(code(q), "GasUnquoted", "the inline row alone");
    audited
        .gas
        .base
        .extend(of("mtxConfidentialTransferCompact"));
    let q = case(audited, "3").await.2.unwrap();
    assert!(q.unwrap().regular_gas > REG, "control");
}

/// CLI-SDK-0042 over the reference rows, a block of 60,000,000 gas: sixteen payees fit inline without an auditor, thirteen with one;
/// above that the inline entry is refused before the proof and names the compact one, which takes the sixteen. The form stays the
/// caller's. One that fits goes on to the facade, which says `Argument`: the holder has 5.
#[tokio::test(flavor = "multi_thread")]
async fn zether_audited_payees_above_the_block_are_offered_the_compact_entry() {
    use scaas_sdk::confidential::{ZetherLeg, ZetherTransferMulti};
    use scaas_sdk::tax::fit::TaxFitOffer;
    let (s, seed, c, k, _, mut p) = pairs_on(&[0x0141], MemoryStore::new()).await;
    p.gas = scaas_sdk::GasRows::default();
    p.gas_opt_in = vec!["reference".into()];
    p.tx_gas_cap = Some(1 << 25);
    let mut keys = vec![];
    for i in 1..=17 {
        let x = s.confidential().zether_key(seed.clone(), i).await.unwrap();
        register(&c, &x, &format!("0x{:040x}", 0xA000 + i));
        keys.push(x);
    }
    let auditor = keys.pop().unwrap();
    list(&c, &keys.iter().chain([&k]).collect::<Vec<_>>());
    let (s, seed) = sdk_on(p, MemoryStore::new()).await;
    let pay_with = |n: usize, compact: bool, fee: &str| {
        let recipients = keys[..n].iter().map(|x| ZetherLeg {
            to_ua: x.ua.clone(),
            amount: "1".into(),
        });
        let r = ZetherTransferMulti {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            recipients: recipients.collect(),
            decoys: 0,
            decoy_fee: fee.into(),
            ua_signer_gas: 0,
            valid_until_block: 1000,
            envelope: env(),
            table_bits: Some(18),
            bound_bits: Some(18),
            auditor: None,
            auditor_of: None,
            auditor_check: 0,
            rebuilds: None,
            second_auditor: None,
        };
        let cf = s.confidential();
        async move {
            match compact {
                true => cf.prepare_zether_transfer_compact(r).await,
                false => cf.prepare_zether_transfer_multi(r).await,
            }
        }
    };
    let pay = |n, compact| pay_with(n, compact, "0");
    let block = |n| c.lock().unwrap().block_gas_limit = n;
    block(60_000_000);
    modes(&c, 0, 0, None);
    assert_eq!(code(pay(16, false).await), "Argument", "no auditor");
    modes(&c, 0, 1, Some(&auditor));
    assert_eq!(code(pay(13, false).await), "Argument", "thirteen fit");
    assert_eq!(code(pay(16, true).await), "Argument", "the compact entry");
    for n in [14, 16] {
        let Err(SdkError::TxExceedsChainLimit(f)) = pay(n, false).await else {
            panic!("{n} payees")
        };
        assert_eq!(f.fits, [TaxFitOffer::Compact]);
        assert!(f.total_gas > 60_000_000 && f.regular_gas < 1 << 25);
        assert_eq!(
            (f.block_gas_limit, f.regular_cap),
            (60_000_000, Some(1 << 25))
        );
    }
    // a fee paid to every leg is in the figure: thirteen are over a block that takes them without one
    block(57_500_000);
    assert_eq!(code(pay(13, false).await), "Argument", "no fee to a leg");
    let Err(SdkError::TxExceedsChainLimit(f)) = pay_with(13, false, "1").await else {
        panic!("thirteen paid legs")
    };
    assert_eq!(f.fits, [TaxFitOffer::Compact]);
    // a token whose every transfer is compact takes the sixteen by either entry
    block(60_000_000);
    modes(&c, 1, 1, Some(&auditor));
    assert_eq!(code(pay(16, false).await), "Argument", "a compact token");
    modes(&c, 0, 1, Some(&auditor));
    // a block neither form fits offers none
    block(40_000_000);
    assert_eq!(code(pay(16, false).await), "GasAboveTxCap");
    assert_eq!(code(pay(16, true).await), "GasAboveTxCap");
}

// --- OPL-0005, Change of 2026-12-27: what keeps an operation of the account back ---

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

/// A roll-over of `uas` signed by `signer` on its lane `batch`.
fn rolled(
    signer: scaas_sdk::op::KeyRef,
    batch: &str,
    uas: &[&ZetherKeyInfo],
) -> scaas_sdk::confidential::ZetherRollOverBatch {
    scaas_sdk::confidential::ZetherRollOverBatch {
        signer,
        chain: "local".into(),
        token: TOKEN.into(),
        batch: batch.into(),
        uas: uas.iter().map(|k| k.ua.clone()).collect(),
        envelope: env(),
    }
}

fn evm_signer(seed: &str) -> scaas_sdk::op::KeyRef {
    scaas_sdk::op::KeyRef::Native {
        seed: seed.into(),
        network: "evm".into(),
        index: 0,
    }
}

/// The first waits in the pool, the lane's nonce past it: the second is `LaneCommitted`, before the decryption, which would
/// refuse an account that holds nothing by another name.
#[tokio::test(flavor = "multi_thread")]
async fn a_pooled_confidential_operation_holds_its_account() {
    let (s, seed, c, k, k2) = pairs_setup().await;
    let cf = s.confidential();
    let next = || cf.prepare_zether_transfer(single(&seed, &k2));
    let first = next().await.unwrap();
    set_amount(&c, &k, 0);
    assert_eq!(code(next().await), "Argument", "control: nothing in flight");
    sent_op(&s, first).await;
    pooled(&c, 1);
    assert_eq!(code(next().await), "LaneCommitted");
}

/// Mined above the final block it still holds: the words are the final block's. Once that block has it, the next is built at the
/// next nonce.
#[tokio::test(flavor = "multi_thread")]
async fn a_mined_operation_holds_until_the_final_block() {
    let (s, seed, c, k, k2) = pairs_setup().await;
    let cf = s.confidential();
    let next = || cf.prepare_zether_transfer(single(&seed, &k2));
    sent_op(&s, next().await.unwrap()).await;
    {
        let mut c = c.lock().unwrap();
        c.nonces.insert(TOKEN.into(), 1);
        c.head = c.finalized + 1;
        c.nonces_from = c.head;
    }
    assert_eq!(code(next().await), "LaneCommitted");
    landed(&c, 1);
    set_amount(&c, &k, 4);
    assert_eq!(shown(&next().await.unwrap(), "nonce"), "1");
}

/// What landed above the final block that the words are read at is not in them: an endpoint may be behind the one that showed the
/// landing.
#[tokio::test(flavor = "multi_thread")]
async fn what_landed_above_the_words_still_holds() {
    let (s, seed, c, k, k2) = pairs_setup().await;
    let cf = s.confidential();
    let next = || cf.prepare_zether_transfer(single(&seed, &k2));
    let p = next().await.unwrap();
    let digest = p.id();
    let op = sent_op(&s, p).await;
    let n = {
        let mut c = c.lock().unwrap();
        let n = c.finalized;
        c.logs
            .push(fake_chain::executed_log(TOKEN, &digest, n, false));
        c.nonces.insert(TOKEN.into(), 1);
        c.nonces_from = n;
        n
    };
    let now = s.op().state(op).await.unwrap();
    assert!(
        matches!(now, scaas_sdk::op::OpState::Landed { block, .. } if block == n),
        "{now:?}"
    );
    set_amount(&c, &k, 4);
    c.lock().unwrap().finalized = n - 1;
    assert_eq!(code(next().await), "LaneCommitted");
    c.lock().unwrap().finalized = n;
    assert_eq!(code(next().await), "Ok");
}

/// The proof is over the account's own words, which no batch divides.
#[tokio::test(flavor = "multi_thread")]
async fn an_operation_in_another_batch_holds_the_account() {
    let (s, seed, _, _, k2) = pairs_setup().await;
    let cf = s.confidential();
    let on = |batch: &str| {
        let mut r = single(&seed, &k2);
        r.batch = batch.into();
        cf.prepare_zether_transfer(r)
    };
    assert_eq!(code(on("1").await), "Ok", "control");
    sent_op(&s, on("0").await.unwrap()).await;
    assert_eq!(code(on("1").await), "LaneCommitted");
}

#[tokio::test(flavor = "multi_thread")]
async fn another_account_or_contract_is_not_held() {
    let (s, seed, c, k, k2) = pairs_setup().await;
    let cf = s.confidential();
    set_amount(&c, &k2, 5);
    let by = |account: u32| {
        let mut r = single(&seed, [&k2, &k][account as usize]);
        r.account = account;
        cf.prepare_zether_transfer(r)
    };
    // the account rolled on another contract
    c.lock()
        .unwrap()
        .domains
        .insert(UNDERLYING.into(), ("SCaaS ZetherToken".into(), uid()));
    let mut there = rolled(evm_signer(&seed), "0", &[&k]);
    there.token = UNDERLYING.into();
    let p = cf.prepare_zether_roll_over_batch(there).await.unwrap();
    sent_op(&s, p).await;
    let p = by(0).await.unwrap();
    sent_op(&s, p).await;
    pooled(&c, 1);
    assert_eq!(code(by(0).await), "LaneCommitted", "control");
    assert_eq!(code(by(1).await), "Ok");
}

/// Its own retry, a rebuild that names it and a cancel are built beside it.
#[tokio::test(flavor = "multi_thread")]
async fn a_retry_a_rebuild_and_a_cancel_pass_the_hold() {
    use scaas_sdk::confidential::{OwnerRelay, ZetherOwnerRollOver};
    let (s, seed, c, k, _) = pairs_setup().await;
    counters(&c, &k, 1, 3, 1, 4);
    let cf = s.confidential();
    let roll = |until| {
        let r = ZetherOwnerRollOver {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            valid_until_block: until,
        };
        let relay = OwnerRelay {
            batch: "0".into(),
            envelope: env(),
        };
        cf.prepare_zether_roll_over_signed(r, relay)
    };
    sent_op(&s, roll(1000).await.unwrap()).await;
    assert_eq!(code(roll(1000).await), "Ok", "the same message");
    assert_eq!(code(roll(1001).await), "LaneCommitted", "another");

    let (s, seed, c, [k2, _], p) = first_attempt().await;
    refuse(&c, &by_name(REOPENS[1]));
    let first = sent_op(&s, p).await;
    refusal(&s, &first, "AuditorNotAssigned").await;
    let mut r = single(&seed, &k2);
    assert_eq!(
        code(s.confidential().prepare_zether_transfer(r.clone()).await),
        "LaneCommitted"
    );
    r.rebuilds = Some(first);
    assert_eq!(
        code(s.confidential().prepare_zether_transfer(r).await),
        "Ok"
    );
    let cancel = scaas_sdk::wallet::CancelNonce {
        signer: zether_signer(&seed),
        chain: "local".into(),
        contract: TOKEN.into(),
        batch: "0".into(),
        lane: "0".into(),
        envelope: env(),
    };
    let p = s.wallet().prepare_cancel_nonce(cancel).await;
    assert_eq!(code(p), "Ok");
}

/// What proves nothing over the account's words is built beside a debit in flight, at the next nonce.
#[tokio::test(flavor = "multi_thread")]
async fn a_public_operation_is_built_beside_a_held_one() {
    use scaas_sdk::confidential::{OwnerRelay, ZetherOwnerSetMode, ZetherShield};
    let (s, seed, c, k, k2) = pairs_setup().await;
    let cf = s.confidential();
    let p = cf.prepare_zether_transfer(single(&seed, &k2)).await;
    sent_op(&s, p.unwrap()).await;
    pooled(&c, 1);
    let mode = cf.prepare_zether_set_roll_over_mode(
        ZetherOwnerSetMode {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            mode: 1,
            valid_until_block: 1000,
        },
        OwnerRelay {
            batch: "0".into(),
            envelope: env(),
        },
    );
    assert_eq!(shown(&mode.await.unwrap(), "nonce"), "1");
    for (signer, batch) in [
        (zether_signer(&seed), "0"),
        (zether_signer(&seed), "1"),
        (evm_signer(&seed), "0"),
    ] {
        let shield = cf.prepare_zether_shield(ZetherShield {
            signer,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: batch.into(),
            to_ua: k.ua.clone(),
            amount: "4".into(),
            envelope: env(),
        });
        let p = shield.await.unwrap();
        assert_eq!(shown(&p, "nonce"), "1", "{batch}");
        // and holds nothing back itself
        sent_op(&s, p).await;
    }
    landed(&c, 1);
    let next = cf.prepare_zether_transfer(single(&seed, &k2)).await;
    assert_eq!(code(next), "LaneCommitted", "the shield's own nonce");
    pooled(&c, 2);
    let next = cf.prepare_zether_transfer(single(&seed, &k2)).await;
    assert_eq!(code(next), "Ok");
}

/// Landed, a roll-over moves `accSeq`, which the debit's proof is over.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_roll_over_holds_a_debit() {
    let (s, seed, c, k, k2) = pairs_setup().await;
    let cf = s.confidential();
    let p = cf.prepare_zether_roll_over_batch(rolled(evm_signer(&seed), "0", &[&k]));
    sent_op(&s, p.await.unwrap()).await;
    pooled(&c, 1);
    let next = || cf.prepare_zether_transfer(single(&seed, &k2));
    assert_eq!(code(next().await), "LaneCommitted");
    landed(&c, 1);
    assert_eq!(code(next().await), "Ok");
}

/// On the debit's own lane a roll-over lands after it; on another it could land first, under the debit's proof.
#[tokio::test(flavor = "multi_thread")]
async fn a_roll_over_is_held_from_another_lane_only() {
    use scaas_sdk::confidential::{OwnerRelay, ZetherOwnerRollOver};
    let (s, seed, c, k, k2) = pairs_setup().await;
    let cf = s.confidential();
    counters(&c, &k, 1, 3, 1, 4);
    let p = cf.prepare_zether_transfer(single(&seed, &k2)).await;
    sent_op(&s, p.unwrap()).await;
    pooled(&c, 1);
    let own = || ZetherOwnerRollOver {
        seed: seed.clone(),
        account: 0,
        chain: "local".into(),
        token: TOKEN.into(),
        valid_until_block: 1000,
    };
    for (batch, want) in [("0", "Ok"), ("1", "LaneCommitted")] {
        let r = rolled(zether_signer(&seed), batch, &[&k]);
        assert_eq!(
            code(cf.prepare_zether_roll_over_batch(r).await),
            want,
            "{batch}"
        );
        let relay = OwnerRelay {
            batch: batch.into(),
            envelope: env(),
        };
        let r = cf.prepare_zether_roll_over_signed(own(), relay).await;
        assert_eq!(code(r), want, "the owner's, {batch}");
    }
    let r = rolled(evm_signer(&seed), "0", &[&k]);
    let r = cf.prepare_zether_roll_over_batch(r).await;
    assert_eq!(code(r), "LaneCommitted", "another sender's lane");
    let r = cf.prepare_zether_owner_roll_over(own()).await;
    assert_eq!(code(r), "LaneCommitted", "no lane");
}

/// A roll-over's account is the UA it rolls, not its sender.
#[tokio::test(flavor = "multi_thread")]
async fn a_roll_over_holds_the_account_it_rolls() {
    let (s, seed, c, k, k2) = pairs_setup().await;
    let cf = s.confidential();
    set_amount(&c, &k2, 5);
    let p = cf.prepare_zether_roll_over_batch(rolled(zether_signer(&seed), "0", &[&k2]));
    sent_op(&s, p.await.unwrap()).await;
    pooled(&c, 1);
    let mut theirs = single(&seed, &k);
    theirs.account = 1;
    assert_eq!(
        code(cf.prepare_zether_transfer(theirs).await),
        "LaneCommitted"
    );
    let own = cf.prepare_zether_transfer(single(&seed, &k2)).await;
    assert_eq!(code(own), "Ok");
}

/// Of two debits prepared before either is submitted, the second is refused at its own `submit`, before it is signed; one that
/// proves nothing over the account's words is sent.
#[tokio::test(flavor = "multi_thread")]
async fn two_prepared_before_either_is_submitted() {
    use scaas_sdk::confidential::ZetherShield;
    let (s, seed, c, k, k2) = pairs_setup().await;
    let cf = s.confidential();
    let on = |batch: &str| {
        let mut r = single(&seed, &k2);
        r.batch = batch.into();
        cf.prepare_zether_transfer(r)
    };
    let shield = cf.prepare_zether_shield(ZetherShield {
        signer: zether_signer(&seed),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "2".into(),
        to_ua: k.ua.clone(),
        amount: "4".into(),
        envelope: env(),
    });
    let (first, second, shield) = (
        on("0").await.unwrap(),
        on("1").await.unwrap(),
        shield.await.unwrap(),
    );
    let path = scaas_sdk::op::SubmitPath::Gateway;
    let q = s.op().quote(second.clone(), path).await.unwrap();
    sent_op(&s, first).await;
    for _ in 0..2 {
        let late = s.op().submit(second.clone(), q.clone()).await;
        assert_eq!(code(late), "PreparedStale");
    }
    let shield = sent_op(&s, shield).await;
    for _ in 0..200 {
        if c.lock().unwrap().bodies.len() == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(c.lock().unwrap().bodies.len(), 2, "the first and {shield}");
}

/// The owner's roll-over sent directly has no nonce of the token and no event. Its own transaction ends it, final or replaced,
/// where the row keeps one, whatever moved `accSeq`; else `accSeq`; and its last block always.
#[tokio::test(flavor = "multi_thread")]
async fn a_direct_roll_over_holds_until_its_own_end() {
    use scaas_sdk::confidential::ZetherOwnerRollOver;
    use scaas_sdk::op::SubmitPath;
    for (own, end) in [
        (true, "final"),
        (true, "replaced"),
        (true, "block"),
        (false, "accSeq"),
        (false, "block"),
    ] {
        let (s, seed, c, k, k2) = pairs_setup().await;
        let cf = s.confidential();
        counters(&c, &k, 1, 3, 1, 4);
        let last = c.lock().unwrap().finalized + 5;
        let p = cf.prepare_zether_owner_roll_over(ZetherOwnerRollOver {
            seed: seed.clone(),
            account: 0,
            chain: "local".into(),
            token: TOKEN.into(),
            valid_until_block: last,
        });
        let path = match own {
            true => SubmitPath::SelfRelay {
                payer: evm_signer(&seed),
            },
            false => SubmitPath::Gateway,
        };
        let p = p.await.unwrap();
        let q = s
            .op()
            .quote_with_gas(p.clone(), path, 1_000_000)
            .await
            .unwrap();
        s.op().submit(p, q).await.unwrap();
        let next = || {
            let mut r = single(&seed, &k2);
            r.valid_until_block = last + 1000;
            cf.prepare_zether_transfer(r)
        };
        let to = |n: u64| {
            let mut c = c.lock().unwrap();
            (c.finalized, c.head) = (n, n.max(c.head));
        };
        to(last);
        assert_eq!(code(next().await), "LaneCommitted", "{own} {end}");
        if own {
            counters(&c, &k, 2, 3, 3, 4);
            let held = code(next().await);
            assert_eq!(held, "LaneCommitted", "another's moved it: {end}");
        }
        match end {
            "final" => {
                let raw = loop {
                    if let Some(raw) = c.lock().unwrap().sent.first() {
                        break raw.clone();
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                };
                let raw = unhex(&raw);
                let id = fake_chain::keccak_hex(&raw);
                c.lock().unwrap().receipts.insert(id, true);
            }
            "replaced" => c.lock().unwrap().tx_count = 1,
            "accSeq" => counters(&c, &k, 2, 3, 3, 4),
            _ => to(last + 1),
        }
        assert_eq!(code(next().await), "Ok", "{own} {end}");
    }
}

/// CLI-SDK-0030, the twin of `a_full_store_refuses_a_debit_before_its_proof`: a Zether debit whose row has no room is `StateFull`
/// before its proof, for an amount the holder has not (6 of 5) too, and nothing kept gives way to it.
#[tokio::test(flavor = "multi_thread")]
async fn zether_full_store_refuses_a_debit_before_its_proof() {
    use scaas_sdk::vault::{SecureStore, StorePolicy};
    let store = MemoryStore::new();
    let (s, seed, _, _, k2, _) = pairs_on(&[0x0141], store.clone()).await;
    let debit = async |amount: &str| {
        let mut t = single(&seed, &k2);
        t.amount = amount.into();
        s.confidential().prepare_zether_transfer(t).await
    };
    send(&s, debit("3").await.unwrap()).await;
    let item = async || {
        let i = store.get("sdk.state".into(), "test".into()).await.unwrap();
        let i = i.unwrap();
        let v: Value = serde_json::from_slice(&i.bytes).unwrap();
        (i.rev, v)
    };
    // a cursor of the length that leaves `left` bytes; the row is another operation's on another token, so it holds
    // nothing of this one's back and no watch writes it over
    let leave = async |left: usize| {
        // no write of the SDK's own between the read and this one
        let _held = store.lock("sdk.state".into()).await.unwrap();
        let (rev, mut v) = item().await;
        v["cursors"] = serde_json::json!({});
        // landed: the watch of it writes nothing back over it
        let row = &mut v["ops"][0];
        (row["state"], row["ended_at"]) = ("landed".into(), now().into());
        row["contract"] = format!("0x{}", "0b".repeat(20)).into();
        row["calldata"] = "".into();
        for k in ["raw", "op_json", "message", "extra"] {
            row[k] = Value::Null;
        }
        let long = "x".repeat((16 << 20) - v.to_string().len() - left);
        v["cursors"] = serde_json::json!({long: 1});
        v["rev"] = (rev + 1).into();
        let b = serde_json::to_vec(&v).unwrap();
        let put = store.put_if("sdk.state".into(), Some(rev), b, StorePolicy::default());
        put.await.unwrap();
        v["ops"].clone()
    };
    let (_, v) = item().await;
    let (row, calldata) = (&v["ops"][0], v["ops"][0]["calldata"].as_str().unwrap());
    assert!(row.to_string().len() <= 12 * (calldata.len() / 2) + 65_536);
    assert!(calldata.len() / 2 < 40 * 1024, "one leg's");
    let before = leave(100_000).await;
    for amount in ["3", "6"] {
        assert_eq!(code(debit(amount).await), "StateFull", "{amount}");
    }
    assert_eq!(item().await.1["ops"], before, "every byte");
    leave(1 << 20).await;
    assert_eq!(code(debit("6").await), "Argument", "the facade is asked");
    assert_eq!(code(debit("3").await), "Ok");
}
