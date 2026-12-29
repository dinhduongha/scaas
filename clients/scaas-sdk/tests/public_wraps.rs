// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Public wraps plan A8 (PWR-0015, PWR-0013, PWR-0005): the read `public_wraps` and the action `create_public_wraps` on the fake
//! chain of `tests/common/fake_chain.rs`, its answers the stub release's revert data (local only). Every refusal beside its
//! control. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[path = "common/fake_chain.rs"]
mod fake_chain;

use fake_chain::{fake, keccak_hex, number_of_hash, rlp_uint_at, serve, uid, Chain, Fake};
use scaas_sdk::op::KeyRef;
use scaas_sdk::vault::{ImportWords, MemoryStore};
use scaas_sdk::wallet::{
    CreatePublicWraps, NotNow, NotPossible, PublicWrapResult, PublicWrapWarning, PublicWraps,
    PublicWrapsCreated, WrapKind,
};
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, Sdk, SdkConfig, SdkError,
};
use scaas_ua::wallet::{Network, SecretBytes, Wallet};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const PASS: &str = "river-otter-7 ünï";
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const FACTORY: &str = "0x5ca00000000000000000000000000000000000f0";
const U: &str = "0x5ca00000000000000000000000000000000000b1";
const REGISTRY: &str = "0x5ca00000000000000000000000000000000000e0";
const IMPL: &str = "0x5ca00000000000000000000000000000000000c5";
const VERIFIER: &str = "0x5ca00000000000000000000000000000000000d4";
const VAULT: &str = "0x5ca00000000000000000000000000000000000a9";
/// A later registry generation an env may name (CTR-UA-0067), beside the chain profile's `REGISTRY`
const REGISTRY2: &str = "0x5ca00000000000000000000000000000000000e2";
/// The native coin (PWR-0010: `D` = 18, no `decimals()` call)
const NATIVE: &str = "0x0000000000000000000000000000000000000000";
const PQZ: &str = "0x000000000000000000000000000000005caa0f01";
/// the stub release's `PUBLIC_WRAP_GAS`
const RESERVE: u64 = 4_000_000;
/// 2^24: EIP-7825's cap, the direct-send limit of PWR-0013 rule 1 on the fake (its `tx_gas_cap` and block limit above it)
const CAP: u64 = 1 << 24;
/// the build's set (`n2304-kmax4096`, the default): `PqzSet.SELFTEST` and `PqzSet.PQZL_ID`
const SELFTEST: &str = "d6c01fbcda23be8d8dc72d0b245be63713bd37a5ffa58c4093b39c83d6c4f68d";
const PQZL_ID: &str = "9c2af7b34ebe5caa56fdfc4b1e520a53aa2d23bcea20e94119c8ab15b0f1e0e2";

// ------------------------------------------------------------------------------------------------------------ the fixture

fn a20(s: &str) -> [u8; 20] {
    alloy::hex::decode(s.trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap()
}

fn hex20(a: &[u8; 20]) -> String {
    format!("0x{}", alloy::hex::encode(a))
}

/// PWR-0004's address of `(U, kind, d)`; `kind` 0 Zether, 1 PQZ.
fn place(kind: u8, d: u8) -> [u8; 20] {
    place_of(U, kind, d)
}

/// PWR-0004's address of `(u, kind, d)`.
fn place_of(u: &str, kind: u8, d: u8) -> [u8; 20] {
    let k = if kind == 0 {
        scaas_ua::factory::WrapKind::Zether
    } else {
        scaas_ua::factory::WrapKind::Pqz
    };
    scaas_ua::factory::public_wrap_address(&a20(FACTORY), &a20(u), k, d).unwrap()
}

/// The index 0..6 of `(kind, d)` in `publicWraps`' answer.
fn at(kind: u8, d: u8) -> usize {
    kind as usize * 3
        + match d {
            0 => 0,
            2 => 1,
            _ => 2,
        }
}

const DS: [u8; 3] = [0, 2, 6];

fn sel(sig: &str) -> String {
    keccak_hex(sig.as_bytes())[..10].to_string()
}

fn w(n: u128) -> String {
    format!("{n:064x}")
}

fn wa(a: &[u8; 20]) -> String {
    format!("{:0>64}", alloy::hex::encode(a))
}

fn ok(hex: String) -> Option<Value> {
    Some(json!({ "result": hex }))
}

fn revert(data: String) -> Option<Value> {
    Some(json!({"error": {"code": 3, "message": "execution reverted", "data": data}}))
}

fn oog() -> Option<Value> {
    Some(json!({"error": {"code": -32000, "message": "out of gas"}}))
}

/// The stub release's revert data: `sig`'s selector and its words.
fn err(sig: &str, words: &[String]) -> String {
    format!("{}{}", sel(sig), words.concat())
}

fn complete() -> String {
    err("PublicWrapsComplete()", &[])
}

/// What a simulation of `createPublicWraps` answers.
#[derive(Clone)]
enum Sim {
    /// the places it would create, in the order d = 0, 2, 6 of the kind called
    Creates,
    Revert(String),
    Oog,
    /// a revert with no data
    Empty,
    /// a success answering these bytes (`0x` + hex), whatever they are
    Raw(String),
}

type SimFn = fn(&S, u8, u64, u64) -> Sim;
/// A creation of one send: the kind called and the wrap.
type Made = (u8, [u8; 20]);

/// One scenario's chain: the places, the underlying, the release, and what a call answers.
struct S {
    places: [[u8; 20]; 6],
    /// the places are seen at blocks from this one on, zeros below (a second read behind the simulation)
    seen_from: u64,
    decimals: Option<u8>,
    /// the decimals the wraps were made at (their legs' rate)
    leg_decimals: u8,
    /// the legs' `disableReason`, and whether they are disabled
    disabled: Option<u64>,
    /// the words of the underlying's `decimals()` answer (1: one ABI word)
    decimals_words: usize,
    /// the registry the latest release's env names (`tokenEnvOf(...).registry`)
    env_registry: String,
    /// `infoOf(wrap).creatorId`: the public creator unless set (a look-alike)
    creator: Option<String>,
    deprecated: bool,
    /// (kind, gas, block) -> the simulation's answer; the default creates every missing place that fits `gas` (one per reserve)
    sim: SimFn,
    /// each send makes the missing places of its kind that fit its gas (one per reserve); `other` makes `(kind, d)` first,
    /// as another sender
    other: Option<(u8, u8)>,
    /// the creations of each sent transaction, by its hash
    receipts: Vec<(String, Vec<Made>)>,
    /// every `eth_call` to the factory's `createPublicWraps`: (gas, from)
    sims: Vec<(Option<u64>, Option<String>)>,
    /// the PQZ precompile's answer to op 6
    selftest: String,
    /// `kindHome` of the registry by kind; absent: the registry itself
    homes: Vec<(u16, String)>,
    psid: String,
    /// the endpoint's own `eth_call` gas cap
    call_cap: u64,
    /// the deciding call alone fails in transport
    deciding_down: bool,
    /// `POOL_TOKEN`'s record on the factory (`infoOf`, also `versionOf`): (kind, version)
    token_version: (u8, u64),
    /// `poolOn()` of `POOL_TOKEN`; `None`: it reverts with no data (a release without the view)
    pool_on: Option<bool>,
    /// the `poolOn()` calls made
    pool_on_calls: usize,
    /// this endpoint refuses every send and fails every receipt read (it never sees the transaction; another endpoint does)
    deaf: bool,
    /// `infoOf(POOL_TOKEN).contractClass` (0: not a record of this factory)
    token_class: u16,
    /// review R1-3: the SDK's store, read at each `eth_sendRawTransaction` (whether a public-wraps row is written yet)
    store: Option<Arc<MemoryStore>>,
    rows_at_send: Vec<bool>,
    /// review R1-2: the receipt reads made
    receipt_reads: usize,
}

impl Default for S {
    fn default() -> Self {
        S {
            places: [[0; 20]; 6],
            seen_from: 0,
            decimals: Some(18),
            leg_decimals: 18,
            disabled: None,
            decimals_words: 1,
            env_registry: REGISTRY.into(),
            creator: None,
            deprecated: false,
            sim: default_sim,
            other: None,
            receipts: vec![],
            sims: vec![],
            selftest: SELFTEST.into(),
            homes: vec![],
            psid: PQZL_ID.into(),
            call_cap: 100_000_000,
            deciding_down: false,
            token_version: (3, 1),
            pool_on: Some(true),
            pool_on_calls: 0,
            deaf: false,
            token_class: 1,
            store: None,
            rows_at_send: vec![],
            receipt_reads: 0,
        }
    }
}

/// The missing places of `kind` an underlying of `decimals` can have (PWR-0010), in order.
fn missing(s: &S, kind: u8) -> Vec<u8> {
    let dd = s.decimals.unwrap_or(0);
    DS.iter()
        .copied()
        .filter(|d| *d <= dd && s.places[at(kind, *d)] == [0; 20])
        .collect()
}

fn default_sim(s: &S, kind: u8, gas: u64, _block: u64) -> Sim {
    let m = missing(s, kind);
    if m.is_empty() {
        Sim::Revert(complete())
    } else if gas < RESERVE {
        Sim::Revert(err("PublicWrapGasLow(uint256)", &[w(RESERVE.into())]))
    } else {
        Sim::Creates
    }
}

fn block_of(c: &Chain, t: &Value) -> u64 {
    match t {
        Value::Object(o) => o
            .get("blockHash")
            .and_then(Value::as_str)
            .and_then(number_of_hash)
            .unwrap_or(c.head),
        Value::String(s) if s == "finalized" || s == "safe" => c.finalized,
        Value::String(s) if s.starts_with("0x") => u64::from_str_radix(&s[2..], 16).unwrap(),
        _ => c.head,
    }
}

fn hook(s: Arc<Mutex<S>>) -> fake_chain::RpcHook {
    Arc::new(move |c: &mut Chain, r: &Value| {
        let mut s = s.lock().unwrap();
        let p = &r["params"];
        match r["method"].as_str().unwrap_or_default() {
            "eth_getTransactionReceipt" => s.receipt_reads += 1,
            "eth_sendRawTransaction" => {
                if let Some(st) = s.store.clone() {
                    s.rows_at_send.push(row_written(&st));
                }
            }
            _ => {}
        }
        match r["method"].as_str().unwrap_or_default() {
            // a transport failure stays the fake's own
            "eth_call" if c.sim_down => return None,
            "eth_call" => {}
            "eth_sendRawTransaction" | "eth_getTransactionReceipt" if s.deaf => {
                return Some(json!({"error": {"code": -32000, "message": "unavailable"}}));
            }
            "eth_sendRawTransaction" => {
                let raw =
                    alloy::hex::decode(p[0].as_str().unwrap().trim_start_matches("0x")).unwrap();
                let gas = rlp_uint_at(&raw[1..], 4);
                let input = alloy::hex::encode(rlp_bytes(&raw[1..], 7));
                let kind =
                    u8::try_from(u64::from_str_radix(&input[input.len() - 2..], 16).unwrap())
                        .unwrap();
                if let Some((k, d)) = s.other.take() {
                    let i = at(k, d);
                    s.places[i] = place(k, d);
                }
                let mut made = vec![];
                for d in missing(&s, kind).into_iter().take((gas / RESERVE) as usize) {
                    s.places[at(kind, d)] = place(kind, d);
                    made.push((kind, place(kind, d)));
                }
                s.receipts.push((keccak_hex(&raw), made));
                return None;
            }
            "eth_getTransactionReceipt" => {
                let id = p[0].as_str().unwrap().to_string();
                let made = s.receipts.iter().find(|(h, _)| *h == id)?.1.clone();
                let n = c.head;
                let topic = keccak_hex(
                    b"TokenCreated(address,bytes32,uint8,uint64,address,uint256,uint256,address[])",
                );
                let logs: Vec<Value> = made
                    .iter()
                    .enumerate()
                    .map(|(i, (k, a))| {
                        json!({"address": FACTORY, "topics": [topic, format!("0x{}", wa(a)), format!("0x{}", wa(&a20(FACTORY))),
                            format!("0x{}", w(if *k == 0 { 3 } else { 5 }))],
                            "data": "0x", "blockNumber": format!("{n:#x}"), "blockHash": fake_chain::hash_of(n),
                            "transactionHash": id, "transactionIndex": "0x0", "logIndex": format!("{i:#x}"), "removed": false})
                    })
                    .collect();
                return Some(
                    json!({"result": {"transactionHash": id, "transactionIndex": "0x0",
                    "blockHash": fake_chain::hash_of(n), "blockNumber": format!("{n:#x}"),
                    "from": format!("0x{}", "11".repeat(20)), "to": FACTORY, "cumulativeGasUsed": "0x5208",
                    "gasUsed": "0x5208", "contractAddress": null, "logs": logs, "logsBloom": format!("0x{}", "00".repeat(256)),
                    "type": "0x2", "status": "0x1", "effectiveGasPrice": "0x8"}}),
                );
            }
            _ => return None,
        }
        let to = p[0]["to"].as_str().unwrap_or_default().to_ascii_lowercase();
        let data = p[0]["input"]
            .as_str()
            .or(p[0]["data"].as_str())
            .unwrap_or_default()
            .to_string();
        let gas = p[0]["gas"]
            .as_str()
            .map(|g| u64::from_str_radix(g.trim_start_matches("0x"), 16).unwrap());
        let from = p[0]["from"].as_str().map(str::to_ascii_lowercase);
        let block = block_of(c, &p[1]);
        let seen = |s: &S, i: usize| {
            if block >= s.seen_from {
                s.places[i]
            } else {
                [0; 20]
            }
        };
        if to == FACTORY {
            if data.starts_with(&sel("publicWraps(address)")) {
                let out: String = (0..6).map(|i| wa(&seen(&s, i))).collect();
                return ok(format!("0x{out}"));
            }
            if data.starts_with(&sel("createPublicWraps(address,uint8)")) {
                if s.deciding_down {
                    return Some(
                        json!({"error": {"code": -32000, "message": "eth_call request was canceled due to enabled timeout."}}),
                    );
                }
                s.sims.push((gas, from));
                let kind = u8::try_from(u64::from_str_radix(&data[data.len() - 2..], 16).unwrap())
                    .unwrap();
                let effective = gas.unwrap_or(s.call_cap).min(s.call_cap);
                return match (s.sim)(&s, kind, effective, block) {
                    Sim::Creates => {
                        let mut out = [[0u8; 20]; 3];
                        for (j, d) in DS.iter().enumerate() {
                            if s.places[at(kind, *d)] != [0; 20] {
                                out[j] = s.places[at(kind, *d)];
                            }
                        }
                        for d in missing(&s, kind)
                            .into_iter()
                            .take((effective / RESERVE) as usize)
                        {
                            out[DS.iter().position(|x| *x == d).unwrap()] = place(kind, d);
                        }
                        ok(format!("0x{}", out.iter().map(wa).collect::<String>()))
                    }
                    Sim::Revert(d) => revert(d),
                    Sim::Oog => oog(),
                    Sim::Empty => revert("0x".into()),
                    Sim::Raw(b) => ok(b),
                };
            }
            if data.starts_with(&sel("infoOf(address)")) {
                let wrap = a20(&format!("0x{}", &data[34..74]));
                if wrap == a20(POOL_TOKEN) {
                    let (k, v) = s.token_version;
                    let class = u128::from(s.token_class);
                    return ok(format!(
                        "0x{}{}{}{}{}{}{}",
                        wa(&wrap),
                        w(0),
                        w(class),
                        w(k.into()),
                        w(v.into()),
                        w(7),
                        w(1)
                    ));
                }
                let i = (0..6).find(|i| s.places[*i] == wrap)?;
                let creator = s.creator.clone().unwrap_or_else(|| wa(&a20(FACTORY)));
                return ok(format!(
                    "0x{}{}{}{}{}{}{}",
                    wa(&wrap),
                    creator,
                    w(1),
                    w(if i < 3 { 3 } else { 5 }),
                    w(1),
                    w(7),
                    w(1_800_000_000)
                ));
            }
            if data.starts_with(&sel("isTokenDeprecated(uint8,uint64)")) {
                return ok(format!("0x{}", w(u128::from(s.deprecated))));
            }
            if data.starts_with(&sel("latestVersion(uint8)")) {
                return ok(format!("0x{}", w(1)));
            }
            if data.starts_with(&sel("versionOf(address)")) {
                let (k, v) = s.token_version;
                return ok(format!("0x{}{}", w(k.into()), w(v.into())));
            }
            if data.starts_with(&sel("tokenEnvOf(uint8,uint16)")) {
                // `IFactoryToken.Env` (registry, smartKeyAccountImpl, hedera, four empty arrays), ABI-encoded as one tuple
                let arrays: String = [0xe0u128, 0x100, 0x120, 0x140].map(w).concat();
                return ok(format!(
                    "0x{}{}{}{}{arrays}{}",
                    w(0x20),
                    wa(&a20(&s.env_registry)),
                    w(0),
                    w(0),
                    w(0).repeat(4)
                ));
            }
            if data.starts_with(&sel("releaseOf(uint8,uint64)")) {
                return ok(format!(
                    "0x{}{}{}{}{}",
                    wa(&a20(IMPL)),
                    w(1),
                    w(0),
                    w(0),
                    w(0)
                ));
            }
            return None;
        }
        if to == POOL_TOKEN && data == sel("poolOn()") {
            s.pool_on_calls += 1;
            return match s.pool_on {
                Some(b) => ok(format!("0x{}", w(b.into()))),
                None => revert("0x".into()),
            };
        }
        if to == IMPL && data == sel("publicWrapGas()") {
            return ok(format!("0x{}", w(RESERVE.into())));
        }
        if to == U && data == sel("decimals()") {
            return match s.decimals {
                Some(d) => ok(format!("0x{}", w(d.into()).repeat(s.decimals_words))),
                None => revert("0x".into()),
            };
        }
        // the native coin has no code: a call answers no data
        if to == NATIVE && data == sel("decimals()") {
            return ok("0x".into());
        }
        if to == PQZ && data == "0x0600000000" {
            return ok(format!("0x{}", s.selftest));
        }
        // `homes` overrides the chain profile's registry only; any other registry is its own home for every kind
        if (to == REGISTRY || to == REGISTRY2) && data.starts_with(&sel("kindHome(uint16)")) {
            let k = u16::from_str_radix(&data[data.len() - 4..], 16).unwrap();
            let home = s
                .homes
                .iter()
                .find(|(x, _)| *x == k && to == REGISTRY)
                .map_or(to.clone(), |(_, h)| h.clone());
            return ok(format!("0x{}", wa(&a20(&home))));
        }
        if (to == REGISTRY || to == REGISTRY2) && data.starts_with(&sel("verifierOf(uint16)")) {
            return ok(format!("0x{}", wa(&a20(VERIFIER))));
        }
        if to == VERIFIER && data == sel("PROOF_SYSTEM_ID()") {
            return ok(format!("0x{}", s.psid));
        }
        // a wrap's own views (PWR-0009's config)
        let i = (0..6).find(|i| hex20(&s.places[*i]) == to)?;
        let d = DS[i % 3];
        if data == sel("admin()") {
            return ok(format!("0x{}", w(0)));
        }
        if data == sel("features()") {
            return ok(format!("0x{}", w(0x20001)));
        }
        if data == sel("rescueTo()") {
            return ok(format!("0x{}", wa(&a20(VAULT))));
        }
        if data == sel("poolOn()") {
            return ok(format!("0x{}", w(1)));
        }
        if data.starts_with(&sel("legOf(address)")) {
            let den = 10u128.pow(u32::from(s.leg_decimals.saturating_sub(d)));
            return ok(format!(
                "0x{}{}{}{}{}{}",
                w(1),
                w(den),
                w(0),
                w(s.leg_decimals.into()),
                w(s.disabled.is_none().into()),
                w(s.disabled.unwrap_or(0).into())
            ));
        }
        None
    })
}

/// The bytes of field `n` of the RLP list `raw` (a string item).
fn rlp_bytes(raw: &[u8], n: usize) -> Vec<u8> {
    let head = |b: &[u8], i: usize| -> (usize, usize) {
        let p = b[i];
        let long = |l: usize| {
            b[i + 1..i + 1 + l]
                .iter()
                .fold(0usize, |a, x| a << 8 | *x as usize)
        };
        match p {
            0..=0x7f => (i, 1),
            0x80..=0xb7 => (i + 1, (p - 0x80) as usize),
            0xb8..=0xbf => (i + 1 + (p - 0xb7) as usize, long((p - 0xb7) as usize)),
            0xc0..=0xf7 => (i + 1, (p - 0xc0) as usize),
            _ => (i + 1 + (p - 0xf7) as usize, long((p - 0xf7) as usize)),
        }
    };
    let (mut i, _) = head(raw, 0);
    for _ in 0..n {
        let (s, l) = head(raw, i);
        i = s + l;
    }
    let (s, l) = head(raw, i);
    raw[s..s + l].to_vec()
}

fn endpoint(url: &str) -> EndpointConfig {
    EndpointConfig {
        url: url.into(),
        class: scaas_rpc::Class::Named,
        label: None,
        auth: None,
    }
}

fn chain_profile(rpc: Vec<String>, policy: scaas_rpc::Policy) -> ChainProfile {
    ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(fake_chain::CHAIN_ID),
        chain_uid: uid(),
        rpc: rpc.iter().map(|u| endpoint(u)).collect(),
        rpc_policy: policy,
        gateways: vec![],
        registry: Some(REGISTRY.into()),
        factory: Some(FACTORY.into()),
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: Some(CAP),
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

/// Whether the SDK's operation state in `st` holds a public-wraps row (read without awaiting: the memory store answers at once).
fn row_written(st: &Arc<MemoryStore>) -> bool {
    use scaas_sdk::vault::SecureStore;
    use std::future::Future;
    let mut f = std::pin::pin!(st.get("sdk.state".into(), String::new()));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(Ok(Some(i))) => {
            String::from_utf8_lossy(&i.bytes).contains("createPublicWraps")
        }
        _ => false,
    }
}

async fn open_sdk(p: ChainProfile) -> (Arc<Sdk>, String) {
    open_sdk_with(p, MemoryStore::new()).await
}

async fn open_sdk_with(p: ChainProfile, store: Arc<MemoryStore>) -> (Arc<Sdk>, String) {
    let s = Sdk::open(SdkConfig {
        chain_profiles: vec![p],
        store,
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits {
            watch_poll_ms: 5,
            ..Limits::default()
        },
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
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    (s, seed)
}

/// One endpoint serving scenario `s`.
async fn chain(s: S) -> (Fake, Arc<Mutex<S>>, String) {
    let c = fake();
    let s = Arc::new(Mutex::new(s));
    {
        let mut g = c.lock().unwrap();
        g.on_rpc = Some(hook(s.clone()));
        g.native_balance = 1_000_000_000_000_000_000;
    }
    let url = serve(c.clone()).await;
    (c, s, url)
}

async fn one(s: S) -> (Arc<Sdk>, String, Fake, Arc<Mutex<S>>) {
    let (c, s, url) = chain(s).await;
    let (sdk, seed) = open_sdk(chain_profile(vec![url], scaas_rpc::Policy::Failover)).await;
    (sdk, seed, c, s)
}

fn payer() -> String {
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    w.native_key(Network::Evm, 0, None)
        .unwrap()
        .address()
        .unwrap()
        .to_ascii_lowercase()
}

fn create(seed: &str, kind: WrapKind) -> CreatePublicWraps {
    CreatePublicWraps {
        chain: "local".into(),
        underlying: U.into(),
        wrap_kind: kind,
        payer: KeyRef::Native {
            seed: seed.into(),
            network: "evm".into(),
            index: 0,
        },
        underlying_fee_on_top: false,
    }
}

async fn read(sdk: &Arc<Sdk>) -> Result<PublicWraps, SdkError> {
    sdk.wallet().public_wraps("local".into(), U.into()).await
}

fn code<T>(r: Result<T, SdkError>) -> String {
    r.map_or_else(|e| e.code().to_string(), |_| "Ok".into())
}

fn set(s: &mut S, kind: u8, ds: &[u8]) {
    for d in ds {
        s.places[at(kind, *d)] = place(kind, *d);
    }
}

fn results(r: &PublicWrapsCreated) -> [PublicWrapResult; 3] {
    [r.d0.clone(), r.d2.clone(), r.d6.clone()]
}

fn exists(kind: u8, d: u8) -> PublicWrapResult {
    PublicWrapResult::Exists {
        address: hex20(&place(kind, d)),
    }
}

fn created(kind: u8, d: u8) -> PublicWrapResult {
    PublicWrapResult::Created {
        address: hex20(&place(kind, d)),
    }
}

// ------------------------------------------------------------------------------------------------------------ the read

/// `public_wraps` answers the six places by name (Zether d = 0, 2, 6, then PQZ), each checked against PWR-0004's address.
#[tokio::test(flavor = "multi_thread")]
async fn public_wraps_returns_the_named_places() {
    let mut s = S::default();
    set(&mut s, 0, &[0, 6]);
    set(&mut s, 1, &[2]);
    let (sdk, _, _, _) = one(s).await;
    let r = read(&sdk).await.unwrap();
    assert_eq!(r.zether.d0, Some(hex20(&place(0, 0))));
    assert_eq!(r.zether.d2, None);
    assert_eq!(r.zether.d6, Some(hex20(&place(0, 6))));
    assert_eq!(r.pqz.d0, None);
    assert_eq!(r.pqz.d2, Some(hex20(&place(1, 2))));
    assert_eq!(r.pqz.d6, None);
    assert_eq!(r.decimals, Some(18));
}

/// An RPC node that answers another address than PWR-0004's is refused; another node of the list answers rightly (failover).
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_is_not_the_public_address_is_refused() {
    let mut liar = S::default();
    liar.places[at(1, 6)] = a20("0x00000000000000000000000000000000000000ee");
    let (_, _, bad) = chain(liar).await;
    let (sdk, _) = open_sdk(chain_profile(
        vec![bad.clone()],
        scaas_rpc::Policy::Failover,
    ))
    .await;
    assert_eq!(code(read(&sdk).await), "EndpointAllFailed");
    // control: an honest node after it answers
    let mut honest = S::default();
    set(&mut honest, 1, &[6]);
    let (_, _, good) = chain(honest).await;
    let (sdk, _) = open_sdk(chain_profile(vec![bad, good], scaas_rpc::Policy::Failover)).await;
    let r = read(&sdk).await.unwrap();
    assert_eq!(r.pqz.d6, Some(hex20(&place(1, 6))));
}

/// The default `d` is 6, else the largest of 0, 2, 6 not above the underlying's decimals.
#[tokio::test(flavor = "multi_thread")]
async fn the_default_d_is_6_else_2_or_0() {
    for (dec, want) in [(18u8, 6u8), (6, 6), (4, 2), (2, 2), (1, 0), (0, 0)] {
        let (sdk, _, _, _) = one(S {
            decimals: Some(dec),
            ..S::default()
        })
        .await;
        assert_eq!(read(&sdk).await.unwrap().default_d, want, "{dec} decimals");
    }
}

/// The default kind is `pqz` where the PQZ wrap of the default `d` exists or a PQZ creation is possible now, and the kind and
/// its reason are returned.
#[tokio::test(flavor = "multi_thread")]
async fn the_default_kind_is_pqz_where_its_wrap_of_d_exists_or_can_be_made() {
    let mut s = S::default();
    set(&mut s, 1, &[6]);
    s.sim = |_, _, _, _| Sim::Revert(err("KindDisabled(uint8)", &[w(5)]));
    let (sdk, _, _, _) = one(s).await;
    let r = read(&sdk).await.unwrap();
    assert_eq!((r.default_kind, r.default_d), (WrapKind::Pqz, 6));
    assert!(!r.default_reason.is_empty());
    // missing, and the call ends in a creation
    let (sdk, _, _, _) = one(S::default()).await;
    let r = read(&sdk).await.unwrap();
    assert_eq!((r.default_kind, r.default_d), (WrapKind::Pqz, 6));
    assert_ne!(r.default_reason, "");
}

/// Every other answer of the chain to the deciding call gives `zether`: `kind_disabled`, `deprecated`, `not_yet`, a named
/// revert returned as an error.
#[tokio::test(flavor = "multi_thread")]
async fn the_default_kind_is_zether_on_every_other_answer() {
    let answers: [SimFn; 5] = [
        |_, _, _, _| Sim::Revert(err("KindDisabled(uint8)", &[w(5)])),
        |_, _, _, _| Sim::Revert(err("VersionDeprecated(uint8,uint64)", &[w(5), w(2)])),
        |_, _, _, _| {
            Sim::Revert(err(
                "VersionNotYetUsable(uint8,uint64,uint64)",
                &[w(5), w(2), w(1_900_000_000)],
            ))
        },
        |_, _, _, _| {
            Sim::Revert(err(
                "PublicWrapConfigFailed(uint8,uint64,uint8)",
                &[w(5), w(1), w(6)],
            ))
        },
        |_, _, _, _| Sim::Revert(err("SelfTestFailed(address)", &[w(0)])),
    ];
    for f in answers {
        let (sdk, _, _, _) = one(S {
            sim: f,
            ..S::default()
        })
        .await;
        let r = read(&sdk).await.unwrap();
        assert_eq!(r.default_kind, WrapKind::Zether, "{}", r.default_reason);
        assert!(!r.default_reason.is_empty());
    }
}

/// The pair: only the PQZ `d = 0` wrap made, a newer kind 5 release inside its notice, an 18-decimal underlying: `(zether, 6)`;
/// a PQZ wrap of another `d` decides nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_pair_is_zether_6_when_only_pqz_d0_exists_and_a_release_waits() {
    let mut s = S::default();
    set(&mut s, 1, &[0]);
    s.sim = |_, _, _, _| {
        Sim::Revert(err(
            "VersionNotYetUsable(uint8,uint64,uint64)",
            &[w(5), w(2), w(1_900_000_000)],
        ))
    };
    let (sdk, _, _, _) = one(s).await;
    let r = read(&sdk).await.unwrap();
    assert_eq!((r.default_kind, r.default_d), (WrapKind::Zether, 6));
}

/// A read with no answer of the chain decides nothing: a transport failure under failover is its error, no default kind.
#[tokio::test(flavor = "multi_thread")]
async fn a_transport_failure_gives_no_default_kind() {
    let (sdk, _, c, _) = one(S::default()).await;
    c.lock().unwrap().sim_down = true;
    let r = read(&sdk).await;
    assert!(r.is_err(), "an error, never zether");
    assert_eq!(code(r), "EndpointAllFailed");
    // control
    c.lock().unwrap().sim_down = false;
    assert_eq!(read(&sdk).await.unwrap().default_kind, WrapKind::Pqz);
    // the deciding call alone
    let (sdk, _, _, _) = one(S {
        deciding_down: true,
        ..S::default()
    })
    .await;
    assert_eq!(code(read(&sdk).await), "EndpointAllFailed");
}

async fn two(a: S, b: S) -> (Arc<Sdk>, Fake, Fake, Arc<Mutex<S>>, Arc<Mutex<S>>) {
    let (ca, sa, ua) = chain(a).await;
    let (cb, sb, ub) = chain(b).await;
    let (sdk, _) = open_sdk(chain_profile(
        vec![ua, ub],
        scaas_rpc::Policy::StrictMajority,
    ))
    .await;
    (sdk, ca, cb, sa, sb)
}

/// Under the majority option the two deciding reads are agreed reads at one block: with two endpoints, one that fails or one
/// that answers `SelfTestFailed` against the other's creation gives `EndpointNoMajority` and no default kind, never `zether`.
#[tokio::test(flavor = "multi_thread")]
async fn under_majority_one_node_does_not_turn_the_default() {
    let (sdk, ca, _, _, _) = two(S::default(), S::default()).await;
    ca.lock().unwrap().sim_down = true;
    assert_eq!(code(read(&sdk).await), "EndpointNoMajority");
    let liar = S {
        sim: |_, _, _, _| Sim::Revert(err("SelfTestFailed(address)", &[wa(&a20(PQZ))])),
        ..S::default()
    };
    let (sdk, _, _, _, _) = two(liar, S::default()).await;
    assert_eq!(code(read(&sdk).await), "EndpointNoMajority");
    // control: two honest endpoints agree
    let (sdk, _, _, _, _) = two(S::default(), S::default()).await;
    assert_eq!(read(&sdk).await.unwrap().default_kind, WrapKind::Pqz);
}

/// Two honest endpoints with different `eth_call` gas caps, each holding one creation, agree: the request names one gas limit
/// (2^24 here) and one sender (the zero address), and only "success, or the revert's data" is compared.
#[tokio::test(flavor = "multi_thread")]
async fn two_honest_endpoints_with_different_caps_agree() {
    let a = S {
        call_cap: 30_000_000,
        ..S::default()
    };
    let b = S {
        call_cap: 2 * RESERVE,
        ..S::default()
    };
    let (sdk, _, _, sa, sb) = two(a, b).await;
    let r = read(&sdk).await.unwrap();
    assert_eq!(r.default_kind, WrapKind::Pqz);
    for s in [sa, sb] {
        let s = s.lock().unwrap();
        assert!(!s.sims.is_empty());
        for (gas, from) in &s.sims {
            assert_eq!(*gas, Some(CAP), "one explicit gas limit");
            assert_eq!(
                from.as_deref(),
                Some("0x0000000000000000000000000000000000000000"),
                "the zero sender"
            );
        }
    }
}

/// The facts a wallet shows; `RELEASE_DEPRECATED` on a wrap of a deprecated release, `RATE_MISMATCH` on a wrap whose leg is not
/// `10^(D_now − d)` (the uninitialized proxy: made at 0 decimals, 18 now); neither on a sound wrap.
#[tokio::test(flavor = "multi_thread")]
async fn release_deprecated_and_rate_mismatch_are_warned() {
    let mut s = S::default();
    set(&mut s, 0, &[0]);
    set(&mut s, 1, &[6]);
    let (sdk, _, _, st) = one(s).await;
    let r = read(&sdk).await.unwrap();
    assert_eq!(r.facts.len(), 2);
    for f in &r.facts {
        assert!(f.warnings.is_empty(), "control: a sound wrap");
        assert_eq!(f.label.as_deref(), Some("public wrap"));
        assert!(f.admin_zero);
        assert_eq!(f.features, "0x20001");
        assert_eq!((f.wrap_enabled, &f.disable_reason), (true, &None));
        assert_eq!(f.rescue_to, VAULT);
        assert_eq!(f.underlying, U);
        assert_eq!(f.classical, f.wrap_kind == WrapKind::Zether);
        assert!(
            f.pool_on,
            "review C-2 / E-4: `poolOn()` is a fact the wallet shows"
        );
    }
    st.lock().unwrap().deprecated = true;
    let r = read(&sdk).await.unwrap();
    for f in &r.facts {
        assert_eq!(f.warnings, vec![PublicWrapWarning::ReleaseDeprecated]);
    }
    // PFS-0024: a disabled leg with its reason, or with none given: never a zero hash
    for (reason, shown) in [(9, Some(format!("0x{}", w(9)))), (0, None)] {
        st.lock().unwrap().disabled = Some(reason);
        let f = read(&sdk).await.unwrap().facts.remove(0);
        assert_eq!((f.wrap_enabled, f.disable_reason), (false, shown));
    }
    {
        let mut g = st.lock().unwrap();
        g.disabled = None;
        g.deprecated = false;
        g.leg_decimals = 0;
    }
    let r = read(&sdk).await.unwrap();
    let z0 = r
        .facts
        .iter()
        .find(|f| f.wrap_kind == WrapKind::Zether)
        .unwrap();
    assert_eq!(z0.warnings, vec![PublicWrapWarning::RateMismatch]);
}

/// Review F-1 / G-1 (Codex F-4, G-6; PWR-0010): the native coin's `D` is 18 with no `decimals()` call, as the hook takes it, so
/// its sound public wraps carry no `RATE_MISMATCH`; a wrong leg still warns (the control). Review F-3: an underlying whose
/// `decimals()` answers two words is unreadable, as `_addLeg` and the hook refuse it.
#[tokio::test(flavor = "multi_thread")]
async fn the_native_coin_reads_18_decimals_and_one_word_is_required() {
    let mut s = S::default();
    for (k, d) in [(0u8, 0u8), (0, 2), (1, 6)] {
        s.places[at(k, d)] = place_of(NATIVE, k, d);
    }
    let (sdk, _, _, st) = one(s).await;
    let w = sdk.wallet();
    let native = || w.public_wraps("local".into(), NATIVE.into());
    let r = native().await.unwrap();
    assert_eq!(r.decimals, Some(18));
    assert_eq!(r.facts.len(), 3);
    for f in &r.facts {
        assert!(f.warnings.is_empty(), "d {}: {:?}", f.d, f.warnings);
    }
    st.lock().unwrap().leg_decimals = 8;
    let r = native().await.unwrap();
    assert!(r
        .facts
        .iter()
        .all(|f| f.warnings == vec![PublicWrapWarning::RateMismatch]));
    let (sdk, _, _, _) = one(S {
        decimals_words: 2,
        ..S::default()
    })
    .await;
    assert_eq!(read(&sdk).await.unwrap().decimals, None, "two words");
    let (sdk, _, _, _) = one(S::default()).await;
    assert_eq!(
        read(&sdk).await.unwrap().decimals,
        Some(18),
        "control: one word"
    );
}

async fn three(a: S, b: S, c: S) -> (Arc<Sdk>, [Fake; 3]) {
    let (ca, _, ua) = chain(a).await;
    let (cb, _, ub) = chain(b).await;
    let (cc, _, uc) = chain(c).await;
    let (sdk, _) = open_sdk(chain_profile(
        vec![ua, ub, uc],
        scaas_rpc::Policy::StrictMajority,
    ))
    .await;
    (sdk, [ca, cb, cc])
}

/// Review C-1 (Codex G-1; PWR-0015, CLI-RPC-0005): under the majority option the deciding call's gas is part of the agreed
/// read: an endpoint answering a block gas limit under one reserve turns no default; two honest ones of three agree on `pqz`.
#[tokio::test(flavor = "multi_thread")]
async fn under_majority_a_lying_block_gas_limit_does_not_turn_the_default() {
    let (sdk, [liar, _, _]) = three(S::default(), S::default(), S::default()).await;
    liar.lock().unwrap().block_gas_limit = 1_000_000;
    let r = read(&sdk).await.unwrap();
    assert_eq!(r.default_kind, WrapKind::Pqz, "{}", r.default_reason);
    // control: all three at that limit agree on the refusal
    let (sdk, cs) = three(S::default(), S::default(), S::default()).await;
    for c in &cs {
        c.lock().unwrap().block_gas_limit = 1_000_000;
    }
    assert_eq!(read(&sdk).await.unwrap().default_kind, WrapKind::Zether);
}

/// The label comes from `infoOf(wrap).creatorId` on the chain profile's factory, never from a name: a look-alike whose creator is
/// not the public creator is not labelled "public wrap".
#[tokio::test(flavor = "multi_thread")]
async fn a_look_alike_is_not_labelled_public_wrap() {
    let mut s = S::default();
    set(&mut s, 0, &[6]);
    s.creator = Some(wa(&a20(&payer())));
    let (sdk, _, _, st) = one(s).await;
    let r = read(&sdk).await.unwrap();
    assert_eq!(r.facts[0].label, None);
    st.lock().unwrap().creator = None;
    assert_eq!(
        read(&sdk).await.unwrap().facts[0].label.as_deref(),
        Some("public wrap")
    );
}

// ------------------------------------------------------------------------------------------------------------ the action

async fn go(sdk: &Arc<Sdk>, seed: &str, kind: WrapKind) -> Result<PublicWrapsCreated, SdkError> {
    sdk.wallet().create_public_wraps(create(seed, kind)).await
}

fn sent(c: &Fake) -> Vec<Vec<u8>> {
    c.lock()
        .unwrap()
        .sent
        .iter()
        .map(|h| alloy::hex::decode(h.trim_start_matches("0x")).unwrap())
        .collect()
}

/// Nothing is sent when the simulation reverts `PublicWrapsComplete`: the three exist; and 2 decimals with two (the third
/// stays zero for ever, `not_possible(decimals)`).
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_sent_when_the_simulation_is_complete() {
    let mut s = S::default();
    set(&mut s, 0, &[0, 2, 6]);
    let (sdk, seed, c, _) = one(s).await;
    let r = go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(results(&r), [exists(0, 0), exists(0, 2), exists(0, 6)]);
    assert!(sent(&c).is_empty() && r.sends.is_empty());
    let mut s = S {
        decimals: Some(2),
        ..S::default()
    };
    set(&mut s, 0, &[0, 2]);
    let (sdk, seed, c, _) = one(s).await;
    let r = go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(
        results(&r),
        [
            exists(0, 0),
            exists(0, 2),
            PublicWrapResult::NotPossible {
                reason: NotPossible::Decimals
            }
        ]
    );
    assert!(sent(&c).is_empty());
}

/// The second read: three zeros read first (at the final block), the wraps completed by another sender before the simulation
/// (at the head): the places of the read made after the simulation, three `exists`, no `not_possible(decimals)`.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_read_returns_wraps_completed_before_the_simulation() {
    let mut s = S::default();
    set(&mut s, 1, &[0, 2, 6]);
    s.seen_from = 0x20;
    let (sdk, seed, c, _) = one(s).await;
    c.lock().unwrap().finalized = 0x1f;
    let r = go(&sdk, &seed, WrapKind::Pqz).await.unwrap();
    assert_eq!(results(&r), [exists(1, 0), exists(1, 2), exists(1, 6)]);
    assert!(sent(&c).is_empty());
}

/// The second read is on the simulation's endpoint and block: a read answered one block behind the simulation would be three
/// zeros, and is not what is returned.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_read_is_at_the_simulations_block() {
    let mut s = S::default();
    set(&mut s, 0, &[0, 2, 6]);
    s.seen_from = 0x21;
    let (sdk, seed, c, _) = one(s).await;
    {
        let mut g = c.lock().unwrap();
        g.head = 0x21;
        g.finalized = 0x20;
    }
    let r = go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(results(&r), [exists(0, 0), exists(0, 2), exists(0, 6)]);
}

/// Ample limit: the three in one send, at the direct-send limit of PWR-0013 (2^24 here), never an `eth_estimateGas` figure.
#[tokio::test(flavor = "multi_thread")]
async fn three_in_one_send_at_the_direct_send_limit() {
    let (sdk, seed, c, _) = one(S::default()).await;
    let r = go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(results(&r), [created(0, 0), created(0, 2), created(0, 6)]);
    let tx = sent(&c);
    assert_eq!(tx.len(), 1);
    assert_eq!(r.sends.len(), 1);
    assert_eq!(rlp_uint_at(&tx[0][1..], 4), CAP, "the direct-send limit");
    // review Codex C-3 (CLI-SDK-0009): each send is an operation written ahead, followed by `Op::state`
    assert_eq!(r.ops.len(), 1);
    let st = sdk.op().state(r.ops[0].clone()).await.unwrap();
    assert!(
        matches!(
            st,
            scaas_sdk::OpState::InFlight { .. } | scaas_sdk::OpState::Landed { .. }
        ),
        "{st:?}"
    );
    assert!(
        !c.lock()
            .unwrap()
            .requests
            .iter()
            .any(|q| q.contains("eth_estimateGas")),
        "no eth_estimateGas"
    );
}

/// A balance that covers less than the limit lowers it to what it covers.
#[tokio::test(flavor = "multi_thread")]
async fn a_balance_covering_less_lowers_the_limit() {
    let (sdk, seed, c, _) = one(S::default()).await;
    let fee = {
        let g = c.lock().unwrap();
        2 * g.base_fee + g.prio
    };
    c.lock().unwrap().native_balance = fee * 3 * RESERVE;
    let r = go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(results(&r), [created(0, 0), created(0, 2), created(0, 6)]);
    let tx = sent(&c);
    let (gas, max_fee) = (rlp_uint_at(&tx[0][1..], 4), rlp_uint_at(&tx[0][1..], 3));
    // the fake's `eth_getBalance` answers `native_balance` plus the block number
    let head = c.lock().unwrap().head;
    assert!(gas < CAP);
    assert_eq!(
        gas,
        (fee * 3 * RESERVE + head) / max_fee,
        "what the balance covers"
    );
}

/// A limit holding one creation (a balance for one reserve and a little more): three sends, each place `created`.
#[tokio::test(flavor = "multi_thread")]
async fn a_limited_gas_repeats_to_completion() {
    let (sdk, seed, c, _) = one(S::default()).await;
    let fee = {
        let g = c.lock().unwrap();
        2 * g.base_fee + g.prio
    };
    c.lock().unwrap().native_balance = fee * (RESERVE + RESERVE / 2);
    let r = go(&sdk, &seed, WrapKind::Pqz).await.unwrap();
    assert_eq!(results(&r), [created(1, 0), created(1, 2), created(1, 6)]);
    assert_eq!(sent(&c).len(), 3);
    assert_eq!(r.sends.len(), 3);
}

/// A place another sender made meanwhile is `exists`; this call's are `created`.
#[tokio::test(flavor = "multi_thread")]
async fn a_place_another_sender_made_is_exists() {
    let (sdk, seed, c, st) = one(S::default()).await;
    let fee = {
        let g = c.lock().unwrap();
        2 * g.base_fee + g.prio
    };
    c.lock().unwrap().native_balance = fee * (RESERVE + RESERVE / 2);
    st.lock().unwrap().other = Some((0, 2));
    let r = go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(results(&r), [created(0, 0), exists(0, 2), created(0, 6)]);
    assert_eq!(sent(&c).len(), 2);
}

/// Review Codex F-1 / G-5 (PWR-0015): a successful simulation is taken only when it returns three address words
/// (`decode_created_public_wraps`): an empty answer, six words or a dirty address word is that endpoint's failure, nothing
/// signed or sent; the three words are the control.
#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_successful_simulation_sends_nothing() {
    let bad: [SimFn; 3] = [
        |_, _, _, _| Sim::Raw("0x".into()),
        |_, _, _, _| Sim::Raw(format!("0x{}", w(0).repeat(6))),
        |_, _, _, _| Sim::Raw(format!("0x{}{}", "ff".repeat(32), w(0).repeat(2))),
    ];
    for f in bad {
        let (sdk, seed, c, _) = one(S {
            sim: f,
            ..S::default()
        })
        .await;
        assert_eq!(
            code(go(&sdk, &seed, WrapKind::Zether).await),
            "EndpointAllFailed"
        );
        assert!(sent(&c).is_empty(), "nothing sent");
    }
    let (sdk, seed, c, _) = one(S::default()).await;
    go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(sent(&c).len(), 1, "control");
    // review Codex C-4: the deciding call of the read, the same; never `pqz` from an empty success
    let (sdk, _, _, _) = one(S {
        sim: |_, _, _, _| Sim::Raw("0x".into()),
        ..S::default()
    })
    .await;
    assert_eq!(code(read(&sdk).await), "EndpointAllFailed");
}

/// Review C-4 (Codex C-6; PWR-0005): after a receipt at block N the next round reads no block below N: the failover order's
/// first endpoint, one block behind and blind to the send, is passed over (`BehindHead`) and the second, which holds the
/// receipt, answers `PublicWrapsComplete`: one send, the three `created`.
#[tokio::test(flavor = "multi_thread")]
async fn after_a_receipt_no_round_reads_a_block_below_it() {
    let (ca, _, ua) = chain(S {
        deaf: true,
        ..S::default()
    })
    .await;
    let (cb, _, ub) = chain(S::default()).await;
    let head = cb.lock().unwrap().head;
    ca.lock().unwrap().head = head - 1;
    let (sdk, seed) = open_sdk(chain_profile(vec![ua, ub], scaas_rpc::Policy::Failover)).await;
    let r = go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(results(&r), [created(0, 0), created(0, 2), created(0, 6)]);
    assert_eq!((sent(&ca).len(), sent(&cb).len()), (0, 1), "one send");
}

/// Review C-3 (Codex G-4; PWR-0015 "or the sticky read"): on a chain whose pinned reads are not trusted the action runs by
/// the sticky read and makes the three; the read at the final block there stays `PinnedReadsUntrusted` (the SDK's rule for a
/// non-latest read on such a chain, `line::read_one`).
#[tokio::test(flavor = "multi_thread")]
async fn the_action_runs_by_the_sticky_read_where_pinned_reads_are_not_trusted() {
    let (c, _, url) = chain(S::default()).await;
    let mut p = chain_profile(vec![url], scaas_rpc::Policy::Failover);
    p.pinned_reads = false;
    let (sdk, seed) = open_sdk(p).await;
    let r = go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(results(&r), [created(0, 0), created(0, 2), created(0, 6)]);
    assert_eq!(sent(&c).len(), 1);
    assert_eq!(code(read(&sdk).await), "PinnedReadsUntrusted");
}

/// The step-down (a client's own direct transaction): an out-of-gas simulation and an empty revert each lower the limit by one
/// reserve; the send goes at the first limit that succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn the_step_down_lowers_by_one_reserve_on_out_of_gas_or_an_empty_revert() {
    let s = S {
        sim: |s, kind, gas, _| {
            if missing(s, kind).is_empty() {
                Sim::Revert(complete())
            } else if gas == CAP {
                Sim::Oog
            } else if gas == CAP - RESERVE {
                Sim::Empty
            } else {
                Sim::Creates
            }
        },
        ..S::default()
    };
    let (sdk, seed, c, _) = one(s).await;
    let r = go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(results(&r), [created(0, 0), created(0, 2), created(0, 6)]);
    assert_eq!(rlp_uint_at(&sent(&c)[0][1..], 4), CAP - 2 * RESERVE);
}

/// The step-down is bounded (at most 3 steps), and a named revert is the answer, not a step.
#[tokio::test(flavor = "multi_thread")]
async fn the_step_down_is_bounded_and_a_named_revert_takes_no_step() {
    let (sdk, seed, c, st) = one(S {
        sim: |_, _, _, _| Sim::Oog,
        ..S::default()
    })
    .await;
    assert!(go(&sdk, &seed, WrapKind::Zether).await.is_err());
    assert_eq!(
        st.lock().unwrap().sims.len(),
        4,
        "the first and three steps"
    );
    assert!(sent(&c).is_empty());
    let (sdk, seed, c, st) = one(S {
        sim: |_, _, _, _| {
            Sim::Revert(err(
                "PublicWrapConfigFailed(uint8,uint64,uint8)",
                &[w(3), w(1), w(0)],
            ))
        },
        ..S::default()
    })
    .await;
    let e = go(&sdk, &seed, WrapKind::Zether).await.unwrap_err();
    assert_eq!(e.code(), "Revert", "returned verbatim");
    assert_eq!(st.lock().unwrap().sims.len(), 1, "no step");
    assert!(sent(&c).is_empty());
}

fn not_possible(r: &PublicWrapsCreated) -> NotPossible {
    match &r.d6 {
        PublicWrapResult::NotPossible { reason } => reason.clone(),
        x => panic!("{x:?}"),
    }
}

/// Each named refusal maps to PWR-0015's result for the places still missing (the existing ones stay `exists`).
#[tokio::test(flavor = "multi_thread")]
async fn each_named_refusal_maps_to_its_result() {
    let cases: [(SimFn, NotPossible); 9] = [
        (
            |_, _, _, _| Sim::Revert(err("VersionUnknown(uint8,uint64)", &[w(5), w(0)])),
            NotPossible::NoRelease,
        ),
        (
            |_, _, _, _| Sim::Revert(err("PublicWrapUnsupported(uint8,uint64)", &[w(5), w(1)])),
            NotPossible::NoHook,
        ),
        (
            |_, _, _, _| Sim::Revert(err("SelfTestFailed(address)", &[w(0)])),
            NotPossible::NoPrecompile,
        ),
        (
            |_, _, _, _| Sim::Revert(err("NotPqz(address,bytes32)", &[wa(&a20(PQZ)), w(9)])),
            NotPossible::NoPrecompile,
        ),
        (
            |_, _, _, _| Sim::Revert(err("PublicWrapNeedsPool()", &[])),
            NotPossible::NoPool,
        ),
        (
            |_, _, _, _| Sim::Revert(err("PublicWrapNeedsPqzl()", &[])),
            NotPossible::NotPqzl,
        ),
        (
            |_, _, _, _| Sim::Revert(err("PqzhValueUnsupported()", &[])),
            NotPossible::NotPqzl,
        ),
        (
            |_, _, _, _| Sim::Revert(err("UnderlyingConfidential(address)", &[wa(&a20(U))])),
            NotPossible::UnderlyingRefused {
                error: "UnderlyingConfidential".into(),
            },
        ),
        // review G-2 / C-6: `_addLeg`'s refusal in `initialize` (a code-less or delegated EOA past the hook, a registered leg
        // with FORCE or MODERATE), bubbled through the factory
        (
            |_, _, _, _| Sim::Revert(err("UnderlyingInvalid(address)", &[wa(&a20(U))])),
            NotPossible::UnderlyingRefused {
                error: "UnderlyingInvalid".into(),
            },
        ),
    ];
    for (f, want) in cases {
        let mut s = S {
            sim: f,
            ..S::default()
        };
        set(&mut s, 1, &[0]);
        let (sdk, seed, c, st) = one(s).await;
        let r = go(&sdk, &seed, WrapKind::Pqz).await.unwrap();
        assert_eq!(r.d0, exists(1, 0));
        assert_eq!(r.d2, r.d6);
        assert_eq!(not_possible(&r), want);
        assert!(sent(&c).is_empty());
        // `SelfTestFailed(address(0))` is an env read: no confirmation
        assert!(!c
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|q| q.contains("0x0600000000")));
        drop(st);
    }
    let not_now: [(SimFn, NotNow); 3] = [
        (
            |_, _, _, _| {
                Sim::Revert(err(
                    "VersionNotYetUsable(uint8,uint64,uint64)",
                    &[w(5), w(2), w(1_900_000_000)],
                ))
            },
            NotNow::NotYet {
                public_from: 1_900_000_000,
            },
        ),
        (
            |_, _, _, _| Sim::Revert(err("VersionDeprecated(uint8,uint64)", &[w(5), w(2)])),
            NotNow::Deprecated,
        ),
        (
            |_, _, _, _| Sim::Revert(err("KindDisabled(uint8)", &[w(5)])),
            NotNow::KindDisabled,
        ),
    ];
    for (f, want) in not_now {
        let (sdk, seed, _, _) = one(S {
            sim: f,
            ..S::default()
        })
        .await;
        let r = go(&sdk, &seed, WrapKind::Pqz).await.unwrap();
        assert_eq!(r.d6, PublicWrapResult::NotNow { reason: want });
    }
    // an error: everything else, verbatim
    let errors: [SimFn; 2] = [
        |_, _, _, _| Sim::Revert(err("ProbeGasLow(uint256)", &[w(9)])),
        |_, _, _, _| Sim::Revert(err("PublicWrapGasLow(uint256)", &[w(RESERVE.into())])),
    ];
    for f in errors {
        let (sdk, seed, _, _) = one(S {
            sim: f,
            ..S::default()
        })
        .await;
        assert_eq!(code(go(&sdk, &seed, WrapKind::Pqz).await), "Revert");
    }
}

/// `no_precompile` from `SelfTestFailed(PQZ)` is confirmed, not inferred: op 6 at ample gas answering the set's word makes it a
/// gas error, returned verbatim; another word confirms it.
#[tokio::test(flavor = "multi_thread")]
async fn self_test_failed_pqz_is_confirmed_at_ample_gas() {
    let starved: SimFn = |_, _, _, _| Sim::Revert(err("SelfTestFailed(address)", &[wa(&a20(PQZ))]));
    let (sdk, seed, c, _) = one(S {
        sim: starved,
        ..S::default()
    })
    .await;
    assert_eq!(code(go(&sdk, &seed, WrapKind::Pqz).await), "Revert");
    assert!(c
        .lock()
        .unwrap()
        .requests
        .iter()
        .any(|q| q.contains("0x0600000000")));
    let (sdk, seed, _, _) = one(S {
        sim: starved,
        selftest: w(7),
        ..S::default()
    })
    .await;
    let r = go(&sdk, &seed, WrapKind::Pqz).await.unwrap();
    assert_eq!(not_possible(&r), NotPossible::NoPrecompile);
}

/// `no_key_kind` is confirmed by the registry at ample gas: Zether's `kindHome(0x0141)`; PQZ's `kindHome(0x0142)`, its
/// `verifierOf(0x0142)` and that verifier's `PROOF_SYSTEM_ID()`. A starved read is a gas error.
#[tokio::test(flavor = "multi_thread")]
async fn no_key_kind_is_confirmed_by_the_registry() {
    let zether: SimFn =
        |_, _, _, _| Sim::Revert(err("PublicWrapNeedsKeyKind(uint16)", &[w(0x0141)]));
    let pqz: SimFn = |_, _, _, _| Sim::Revert(err("PublicWrapNeedsKeyKind(uint16)", &[w(0x0142)]));
    let zero = "0x0000000000000000000000000000000000000000".to_string();
    // starved: the registry has the kind
    let (sdk, seed, _, _) = one(S {
        sim: zether,
        ..S::default()
    })
    .await;
    assert_eq!(code(go(&sdk, &seed, WrapKind::Zether).await), "Revert");
    let (sdk, seed, _, _) = one(S {
        sim: zether,
        homes: vec![(0x0141, zero.clone())],
        ..S::default()
    })
    .await;
    assert_eq!(
        not_possible(&go(&sdk, &seed, WrapKind::Zether).await.unwrap()),
        NotPossible::NoKeyKind
    );
    // PQZ: a home whose verifier is of the set is a gas error; no home, or another set's verifier, confirms it
    let (sdk, seed, _, _) = one(S {
        sim: pqz,
        ..S::default()
    })
    .await;
    assert_eq!(code(go(&sdk, &seed, WrapKind::Pqz).await), "Revert");
    let (sdk, seed, _, _) = one(S {
        sim: pqz,
        homes: vec![(0x0142, zero)],
        ..S::default()
    })
    .await;
    assert_eq!(
        not_possible(&go(&sdk, &seed, WrapKind::Pqz).await.unwrap()),
        NotPossible::NoKeyKind
    );
    let (sdk, seed, _, _) = one(S {
        sim: pqz,
        psid: w(1),
        ..S::default()
    })
    .await;
    assert_eq!(
        not_possible(&go(&sdk, &seed, WrapKind::Pqz).await.unwrap()),
        NotPossible::NoKeyKind
    );
}

/// Review Codex F-3 / F-2 (PWR-0011): a verifier answering the set's PQZL id and one more word is refused by the release
/// (`r.length == 32`), so `no_key_kind` is confirmed; and the confirmation reads the registry the latest release's env names,
/// not the chain profile's: the chain profile's registry without the home and the env's later generation with it is a gas error
/// (returned verbatim), the env's registry without it confirms.
#[tokio::test(flavor = "multi_thread")]
async fn no_key_kind_reads_one_word_on_the_release_envs_registry() {
    let pqz: SimFn = |_, _, _, _| Sim::Revert(err("PublicWrapNeedsKeyKind(uint16)", &[w(0x0142)]));
    let zether: SimFn =
        |_, _, _, _| Sim::Revert(err("PublicWrapNeedsKeyKind(uint16)", &[w(0x0141)]));
    let zero = "0x0000000000000000000000000000000000000000".to_string();
    let (sdk, seed, _, _) = one(S {
        sim: pqz,
        psid: format!("{PQZL_ID}{}", w(0)),
        ..S::default()
    })
    .await;
    assert_eq!(
        not_possible(&go(&sdk, &seed, WrapKind::Pqz).await.unwrap()),
        NotPossible::NoKeyKind,
        "two words"
    );
    for (sim, k, kind) in [
        (pqz, 0x0142u16, WrapKind::Pqz),
        (zether, 0x0141, WrapKind::Zether),
    ] {
        let (sdk, seed, _, _) = one(S {
            sim,
            homes: vec![(k, zero.clone())],
            env_registry: REGISTRY2.into(),
            ..S::default()
        })
        .await;
        assert_eq!(
            code(go(&sdk, &seed, kind).await),
            "Revert",
            "{k:#x}: the env's registry has it"
        );
        let (sdk, seed, _, _) = one(S {
            sim,
            homes: vec![(k, zero.clone())],
            ..S::default()
        })
        .await;
        assert_eq!(
            not_possible(&go(&sdk, &seed, kind).await.unwrap()),
            NotPossible::NoKeyKind,
            "{k:#x}: control, the env names the chain profile's registry"
        );
    }
}

/// An underlying the client records as charging a fee on top is refused `UNDERLYING_FEE_ON_TOP` with nothing built or read;
/// the same underlying without that record proceeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_fee_on_top_is_refused_and_nothing_is_built() {
    let (sdk, seed, c, _) = one(S::default()).await;
    c.lock().unwrap().requests.clear();
    let mut req = create(&seed, WrapKind::Zether);
    req.underlying_fee_on_top = true;
    let e = sdk.wallet().create_public_wraps(req).await.unwrap_err();
    assert_eq!(e.code(), "UnderlyingFeeOnTop");
    assert!(c.lock().unwrap().requests.is_empty() && sent(&c).is_empty());
    let r = go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(results(&r), [created(0, 0), created(0, 2), created(0, 6)]);
}

// ------------------------------------------------------------------------------------------------------------ the wording

const REFUSED: [&str; 4] = ["official", "safe", "verified", "default token of"];

/// A line that says "public wrap" beside one of the refused words (PWR-0015's wording: the factory vouches for no underlying).
fn refused(line: &str) -> bool {
    let l = line.to_lowercase();
    let word = |w: &str| {
        l.match_indices(w).any(|(i, _)| {
            let before = l[..i].chars().next_back();
            let after = l[i + w.len()..].chars().next();
            !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
        })
    };
    l.contains("public wrap") && REFUSED.iter().any(|w| word(w))
}

fn texts() -> Vec<(String, String)> {
    let mut out = vec![];
    let mut stack = vec![
        std::path::PathBuf::from("src"),
        std::path::PathBuf::from("../scaas-cli/src"),
    ];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push((
                    p.display().to_string(),
                    std::fs::read_to_string(&p).unwrap(),
                ));
            }
        }
    }
    out
}

/// The SDK's and the CLI's text never says "official", "safe", "verified" or "default token of" beside "public wrap"; a
/// planted line is found (the positive control).
#[test]
fn the_wording_never_vouches_for_a_public_wrap() {
    let all = texts();
    assert!(
        all.iter().any(|(_, t)| t.contains("public wrap")),
        "control: the SDK's text says public wrap"
    );
    let bad: Vec<String> = all
        .iter()
        .flat_map(|(f, t)| {
            t.lines()
                .filter(|l| refused(l))
                .map(move |l| format!("{f}: {l}"))
        })
        .collect();
    assert!(bad.is_empty(), "{bad:?}");
    let planted = format!(
        "{}\n    /// the official public wrap of the asset\n",
        all[0].1
    );
    assert_eq!(
        planted.lines().filter(|l| refused(l)).count(),
        1,
        "the planted line"
    );
    assert!(refused("a safe public wrap") && !refused("an unsafe-free public wrap list"));
}

/// A token the pool read asks.
const POOL_TOKEN: &str = "0x5ca00000000000000000000000000000000000c7";

/// `pool_on` of `POOL_TOKEN`, and the `poolOn()` calls made.
async fn pool_read(s: S) -> (Result<Option<bool>, String>, usize) {
    let (_, st, url) = chain(s).await;
    let (sdk, _) = open_sdk(chain_profile(vec![url], scaas_rpc::Policy::Failover)).await;
    let r = sdk
        .wallet()
        .pool_on("local".into(), POOL_TOKEN.into())
        .await
        .map_err(|e| e.code().to_string());
    let n = st.lock().unwrap().pool_on_calls;
    (r, n)
}

/// PWR-0002 (owner 2026-12-20: no pre-pool release is considered): a token of kind 2, 3, 4 or 5 is always asked `poolOn()`;
/// a true read shows the pool, a false read none, and a reverting read is an error, never "off". A kind with no pool is not
/// asked.
#[tokio::test(flavor = "multi_thread")]
async fn pool_read_always_on_a_pool_kind() {
    for k in [2u8, 3, 4, 5] {
        let on = S {
            token_version: (k, 1),
            ..S::default()
        };
        assert_eq!(
            pool_read(on).await,
            (Ok(Some(true)), 1),
            "kind {k}: a true read"
        );
        let off = S {
            token_version: (k, 1),
            pool_on: Some(false),
            ..S::default()
        };
        assert_eq!(
            pool_read(off).await,
            (Ok(Some(false)), 1),
            "kind {k}: a false read"
        );
        let rev = S {
            token_version: (k, 1),
            pool_on: None,
            ..S::default()
        };
        let (r, n) = pool_read(rev).await;
        assert!(
            n >= 1 && r.is_err(),
            "kind {k}: a reverting read is an error: {r:?}"
        );
    }
    let plain = S {
        token_version: (0, 1),
        pool_on: None,
        ..S::default()
    };
    assert_eq!(
        pool_read(plain).await,
        (Ok(None), 0),
        "kind 0: no pool, no call"
    );
}

/// Review E-2 / C-8 (PWR-0001, ARCH-POS-0038): the regulated confidential kinds 10–13 declare `poolOn()` (`CUSTOM` turns the
/// pool on) and are asked it; a token the chain profile's factory did not make (`versionOf` answers version 0) is `Argument`,
/// never "no pool".
#[tokio::test(flavor = "multi_thread")]
async fn pool_read_on_the_regulated_kinds_and_refused_for_a_foreign_token() {
    for k in [10u8, 11, 12, 13] {
        let on = S {
            token_version: (k, 1),
            ..S::default()
        };
        assert_eq!(pool_read(on).await, (Ok(Some(true)), 1), "kind {k}");
    }
    let foreign = S {
        token_version: (0, 0),
        token_class: 0,
        ..S::default()
    };
    assert_eq!(pool_read(foreign).await, (Err("Argument".into()), 0));
    // review R1-1: a plain wrap made by `createTokenUnregistered` is this factory's record at version 0: no pool, no call
    let plain = S {
        token_version: (1, 0),
        ..S::default()
    };
    assert_eq!(pool_read(plain).await, (Ok(None), 0));
    // review R2-4: the kind is the record's only for the token class; a DEX record has no pool, no call
    let dex = S {
        token_version: (3, 1),
        token_class: 2,
        ..S::default()
    };
    assert_eq!(pool_read(dex).await, (Ok(None), 0));
}

/// Review R1-3 (CLI-SDK-0009): each send's operation row is in the SDK's store before its transaction is broadcast; R1-2: a
/// broadcast every endpoint refuses is `PublicWrapsUnfinished` at once, with no receipt read.
#[tokio::test(flavor = "multi_thread")]
async fn the_row_is_written_before_the_broadcast_and_a_refused_one_waits_for_no_receipt() {
    let (c, s, u) = chain(S::default()).await;
    let store = MemoryStore::new();
    s.lock().unwrap().store = Some(store.clone());
    let (sdk, seed) =
        open_sdk_with(chain_profile(vec![u], scaas_rpc::Policy::Failover), store).await;
    go(&sdk, &seed, WrapKind::Zether).await.unwrap();
    assert_eq!(s.lock().unwrap().rows_at_send, [true], "written ahead");
    assert_eq!(sent(&c).len(), 1);
    let (_, s, u) = chain(S {
        deaf: true,
        ..S::default()
    })
    .await;
    let (sdk, seed) = open_sdk(chain_profile(vec![u], scaas_rpc::Policy::Failover)).await;
    assert_eq!(
        code(go(&sdk, &seed, WrapKind::Zether).await),
        "PublicWrapsUnfinished"
    );
    assert_eq!(
        s.lock().unwrap().receipt_reads,
        0,
        "no receipt wait after a refused broadcast"
    );
}
