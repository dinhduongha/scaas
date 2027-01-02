// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T10: operations against the fake chain and gateway of `tests/common/fake_chain.rs` (local only). Unit tests: the generic
//! prepare is crate-internal until the modules' `prepare_<op>` (plan T12), so these drive it with a [`Draft`] as a module does.
//! Every refusal beside its control.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[path = "../../tests/common/fake_chain.rs"]
mod fake_chain;

use super::*;
use crate::vault::{
    ImportWords, MemoryStore, SecureStore, StoreError, StoreLock, StorePolicy, StoredItem,
};
use crate::{
    ChainProfile, EndpointConfig, Event, Family, Finality, Limits, ListedToken, RuntimeChoice,
    SdkConfig,
};
use fake_chain::{executed_log, fake, serve, Fake, Gw, CHAIN_ID};
use scaas_ua::wallet::{SecretBytes, Wallet};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;
use zeroize::Zeroizing;

const PASS: &str = "river-otter-7 ünï";
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const TOKEN: &str = "0x5ca00000000000000000000000000000000000a1";
const OTHER: &str = "0x5ca00000000000000000000000000000000000b2";
const ZERO: &str = "0x0000000000000000000000000000000000000000";
/// The fake chain's `chain_uid`: the word its block 0 and chain id derive (NET-ALL-0022), what its gateway announces.
fn uid() -> String {
    fake_chain::uid()
}

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "Ok")
}

/// A store whose `sdk.state` writes fail on demand: all of them, or those that mark a row `sent`; and one that another process writes
/// just after its next read, `late` its bytes.
#[derive(Default)]
struct Flaky {
    inner: MemoryStore,
    fail_state: AtomicBool,
    fail_sent: AtomicBool,
    late: std::sync::Mutex<Option<Vec<u8>>>,
    /// every `sdk.state` written, in their order
    puts: std::sync::Mutex<Vec<Vec<u8>>>,
}

#[async_trait::async_trait]
impl SecureStore for Flaky {
    async fn get(&self, n: String, r: String) -> Result<Option<StoredItem>, StoreError> {
        let read = self.inner.get(n.clone(), r).await?;
        let late = match n == "sdk.state" {
            true => self.late.lock().unwrap().take(),
            false => None,
        };
        if let Some(b) = late {
            let rev = read.as_ref().map(|i| i.rev);
            let put = self.inner.put_if(n, rev, b, StorePolicy::default());
            put.await?;
        }
        Ok(read)
    }
    async fn put_if(
        &self,
        n: String,
        prev: Option<u64>,
        b: Vec<u8>,
        p: StorePolicy,
    ) -> Result<(), StoreError> {
        let sent = String::from_utf8_lossy(&b).contains("\"state\":\"sent\"");
        if n == "sdk.state"
            && (self.fail_state.load(SeqCst) || (self.fail_sent.load(SeqCst) && sent))
        {
            return Err(StoreError::Io);
        }
        let kept = (n == "sdk.state").then(|| b.clone());
        self.inner.put_if(n, prev, b, p).await?;
        self.puts.lock().unwrap().extend(kept);
        Ok(())
    }
    async fn delete(&self, n: String) -> Result<(), StoreError> {
        self.inner.delete(n).await
    }
    async fn lock(&self, n: String) -> Result<Arc<StoreLock>, StoreError> {
        self.inner.lock(n).await
    }
}

struct T {
    sdk: Arc<Sdk>,
    store: Arc<Flaky>,
    chain: Fake,
    seed: String,
    chain_profile: ChainProfile,
}

fn endpoint(url: &str) -> EndpointConfig {
    EndpointConfig {
        url: url.into(),
        class: scaas_rpc::Class::Named,
        label: None,
        auth: None,
    }
}

async fn open(store: Arc<Flaky>, chain_profile: ChainProfile, limits: Limits) -> Arc<Sdk> {
    open_at(store, chain_profile, limits, 1_800_000_000, None).await
}

/// `open` on a clock fixed at `now`.
async fn open_at(
    store: Arc<Flaky>,
    chain_profile: ChainProfile,
    limits: Limits,
    now: u64,
    auth: Option<Arc<dyn crate::platform::Authenticator>>,
) -> Arc<Sdk> {
    Sdk::open(SdkConfig {
        chain_profiles: vec![chain_profile],
        store,
        rp_id: auth.as_ref().map(|_| RP_ID.to_string()),
        authenticator: auth,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits,
        clock: Some(std::sync::Arc::new(move || now)),
        // a module table every test SDK holds; read only by a chain profile that opts in to `vault`
        gas_tables: vec![crate::GasTable {
            name: "vault".into(),
            family: "evm".into(),
            rows: gas_rows(200_000),
        }],
    })
    .await
    .unwrap()
}

/// A seed on a fresh SDK over a fake chain with `gateways` gateways (each a server of the same fake).
async fn setup(gateways: usize, edit: impl FnOnce(&mut ChainProfile, &mut Limits)) -> T {
    setup_with(gateways, edit, None).await
}

/// `setup` with the platform authenticator `auth` (its RP ID [`RP_ID`]).
async fn setup_with(
    gateways: usize,
    edit: impl FnOnce(&mut ChainProfile, &mut Limits),
    auth: Option<Arc<dyn crate::platform::Authenticator>>,
) -> T {
    let chain = fake();
    let url = serve(chain.clone()).await;
    let mut gws = vec![];
    for _ in 0..gateways {
        gws.push(endpoint(&serve(chain.clone()).await));
    }
    let mut chain_profile = ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: uid(),
        rpc: vec![endpoint(&url)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: gws,
        registry: None,
        factory: None,
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: Some(1 << 24),
        tokens: vec![ListedToken {
            address: TOKEN.into(),
            symbol: "VND".into(),
            decimals: 0,
        }],
        gas: gas_rows(100_000),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let mut limits = Limits::default();
    edit(&mut chain_profile, &mut limits);
    let store = Arc::new(Flaky::default());
    let sdk = open_at(
        store.clone(),
        chain_profile.clone(),
        limits,
        1_800_000_000,
        auth,
    )
    .await;
    let words =
        Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(REPO.as_bytes().to_vec())).unwrap());
    let pass =
        Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(PASS.as_bytes().to_vec())).unwrap());
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words,
            vault_passphrase: pass,
        })
        .await
        .unwrap()
        .id;
    T {
        sdk,
        store,
        chain,
        seed,
        chain_profile,
    }
}

/// A base row of `g` for every entry and domain kind, fresh lane or not, and a verify row of 0 for the tests' UA (0x0101) and a
/// native EVM key: the figure is `g`.
fn gas_rows(g: u64) -> crate::GasRows {
    let mut base = vec![];
    for r in scaas_ua::wallet::entries::entry_rows() {
        for k in r.kinds {
            for fresh in [true, false] {
                base.push(crate::GasBase {
                    variant: None,
                    per_item_also: None,
                    entry: r.entry.into(),
                    kind: (*k).into(),
                    fresh,
                    gas: g,
                    per_byte: None,
                    save: None,
                    fee_extra: None,
                    ua_extra: None,
                    per_item: None,
                    regular: None,
                });
            }
        }
    }
    let verify = [0x0101, gas::NATIVE_EVM]
        .map(|signer| crate::GasVerify {
            line: Default::default(),
            signer,
            gas: 0,
            sig_bytes: 0,
            margin: 0,
            per_item: None,
        })
        .to_vec();
    crate::op::gas::with_tx(crate::GasRows { base, verify })
}

fn ua() -> String {
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    hex(&w.ua_key(0x0101, 0, 0).unwrap().ua().unwrap())
}

fn evm_address() -> String {
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    w.native_key(Network::Evm, 0, None)
        .unwrap()
        .address()
        .unwrap()
        .to_ascii_lowercase()
}

fn ua_key(t: &T) -> KeyRef {
    KeyRef::Ua {
        seed: t.seed.clone(),
        kind: 0x0101,
        account: 0,
        index: 0,
    }
}

fn payer(t: &T) -> KeyRef {
    KeyRef::Native {
        seed: t.seed.clone(),
        network: "evm".into(),
        index: 0,
    }
}

/// A `UACancelNonce` (or `CancelNonce` on `account`) on `contract`, lane `lane`, envelope batch 7, nonce read from the lane.
fn cancel(t: &T, kind: &'static str, contract: &str, lane: &str, fee: &str) -> Draft {
    let (name, from, signer) = if kind == "account" {
        ("CancelNonce", evm_address(), payer(t))
    } else {
        ("UACancelNonce", ua(), ua_key(t))
    };
    let until = t.chain.lock().unwrap().timestamp + 3600;
    Draft {
        chain: "local".into(),
        name,
        kind,
        contract: addr20(contract).unwrap(),
        message: json!({"from": from, "lane": lane, "batch": "7", "validUntil": until.to_string(), "mode": 0,
            "relayer": ZERO, "fee": fee, "feeRecipient": ZERO}),
        extra: json!({}),
        signer,
        expect: None,
        review: vec![],
        touched: vec![],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: None,
        key_index: alloy::primitives::U256::ZERO,
        target: None,
    }
}

async fn prepare(t: &T, d: Draft) -> Arc<Prepared> {
    Op::prepare(&t.sdk, d).await.unwrap()
}

async fn gateway_quote(t: &T, p: &Arc<Prepared>) -> SubmitQuote {
    t.sdk
        .op()
        .quote(p.clone(), SubmitPath::Gateway)
        .await
        .unwrap()
}

/// The next `OpState` event of `op` within 5 s.
async fn event(sub: &crate::Subscription, op: &str) -> OpState {
    for _ in 0..50 {
        if let Some(Event::OpState { op: o, state }) = sub.next(100).await {
            if o == op {
                return state;
            }
        }
    }
    panic!("no OpState event for {op}");
}

/// Waits (≤ 5 s) until the fake holds `n` gateway bodies.
async fn bodies(t: &T, n: usize) -> Vec<String> {
    for _ in 0..100 {
        let b = t.chain.lock().unwrap().bodies.clone();
        if b.len() >= n {
            return b;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the gateway got fewer than {n} bodies");
}

async fn sent_txs(t: &T, n: usize) -> Vec<String> {
    for _ in 0..100 {
        let s = t.chain.lock().unwrap().sent.clone();
        if s.len() >= n {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("fewer than {n} transactions sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn review_lists_every_named_field_with_its_source() {
    let t = setup(1, |_, _| {}).await;
    let until = t.chain.lock().unwrap().timestamp + 3600;
    let entry_ref = format!("0x{}", "e1".repeat(32));
    let d = Draft {
        chain: "local".into(),
        name: "UAMetaTransfer",
        kind: "token",
        contract: addr20(TOKEN).unwrap(),
        message: json!({"from": ua(), "to": format!("0x{}{}", "00".repeat(12), "0b".repeat(20)), "value": "250", "entryRef": entry_ref,
            "batch": "9", "nonce": "0", "validUntil": until.to_string(), "mode": 1, "relayer": "0x00000000000000000000000000000000000000ee",
            "fee": "0", "feeRecipient": ZERO}),
        extra: json!({}),
        signer: ua_key(&t),
        expect: None,
        // what the wallet's pay adds (plan T12): the `PayMeta` it commits to, decoded
        review: vec![
            prepared::field(
                "payNo",
                "0x00000000000000000000000000000000018f0e3d6a7b7c8d9e0f112233445566",
                "018f0e3d-6a7b-7c8d-9e0f-112233445566",
                Source::Signed,
            ),
            prepared::field("save", "true", "true", Source::Signed),
        ],
        touched: vec![addr20(OTHER).unwrap()],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: None,
        key_index: alloy::primitives::U256::ZERO,
        target: None,
    };
    let p = prepare(&t, d).await;
    let r = p.review();
    let find = |n: &str| {
        r.iter()
            .find(|f| f.name == n)
            .unwrap_or_else(|| panic!("{n} not reviewed"))
            .clone()
    };
    for n in [
        "from",
        "to",
        "value",
        "entryRef",
        "batch",
        "nonce",
        "validUntil",
        "mode",
        "relayer",
        "fee",
        "feeRecipient",
    ] {
        assert_eq!(find(n).source, Source::Signed, "{n}");
    }
    assert_eq!(find("fee").value, "0");
    assert_eq!(
        find("relayer").value,
        "0x00000000000000000000000000000000000000ee",
        "a bound relayer as signed"
    );
    assert_eq!(
        find("payNo").display,
        "018f0e3d-6a7b-7c8d-9e0f-112233445566"
    );
    assert_eq!(find("save").source, Source::Signed);
    let tokens: Vec<_> = r.iter().filter(|f| f.name == "token").cloned().collect();
    assert_eq!(
        tokens.len(),
        2,
        "every token touched: the domain's own and the other"
    );
    assert!(tokens.iter().all(|f| f.source == Source::Derived));
    assert_eq!(
        tokens.iter().find(|f| f.value == TOKEN).unwrap().display,
        "listed VND"
    );
    assert_eq!(
        tokens.iter().find(|f| f.value == OTHER).unwrap().display,
        "unlisted",
        "an unlisted token is marked"
    );
    assert_eq!(p.entry(), "mtxPay");
    assert_eq!(
        p.id(),
        hex(&p.t.td.digest().unwrap()),
        "the id is the typed digest"
    );
    // ponytail: the PQZ half (the plaintext amount and recipient as `Request`) comes with the PQZ entries, plan T16
}

/// T5a property 2 (CLI-SDK-0010's order; core-l0 X-PQZ-1): the read half then the offline build is `prepare`: for the same
/// chain time and lane nonce it gives the same `Prepared` (id, review, check, lane, expiry), and the build makes no request.
#[tokio::test(flavor = "multi_thread")]
async fn read_half_then_build_is_prepare() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let d = cancel(&t, "token", TOKEN, "5", "0");
    let from = super::unhex(d.message["from"].as_str().unwrap()).unwrap();
    let lane = (
        d.contract,
        from.as_slice(),
        alloy::primitives::U256::from(7),
        None,
    );
    let r = Op::reads(&t.sdk, "local", "token", &d.signer, Some(lane))
        .await
        .unwrap();
    let before = t.chain.lock().unwrap().requests.len();
    let q = Op::build(&t.sdk, d, None, r, None).unwrap();
    assert_eq!(t.chain.lock().unwrap().requests.len(), before, "no request");
    assert_eq!(q.id(), p.id());
    assert_eq!(q.review(), p.review());
    assert_eq!(q.t.expect, p.t.expect);
    assert_eq!(q.t.lane, p.t.lane);
    assert_eq!(q.expires_at(), p.expires_at());
    assert!(q.t.verdict.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn prepared_is_opaque() {
    let a = setup(1, |_, _| {}).await;
    let b = setup(1, |_, _| {}).await;
    let p = prepare(&a, cancel(&a, "token", TOKEN, "5", "0")).await;
    assert_eq!(
        code(b.sdk.op().quote(p.clone(), SubmitPath::Gateway).await),
        "PreparedUnknown",
        "another SDK's value"
    );
    let q = gateway_quote(&a, &p).await;
    assert_eq!(
        code(b.sdk.op().submit(p.clone(), q.clone()).await),
        "PreparedUnknown"
    );
    assert_eq!(
        code(a.sdk.op().submit(p.clone(), q.clone()).await),
        "Ok",
        "control: its own SDK"
    );
    assert_eq!(
        code(a.sdk.op().submit(p, q).await),
        "PreparedUnknown",
        "submitted once: no longer in the table"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn submit_signs_what_was_reviewed() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = gateway_quote(&t, &p).await;
    let op = t.sdk.op().submit(p.clone(), q).await.unwrap();
    let row = state::row(&t.sdk, &op).await.unwrap();
    assert_eq!(row.digest, p.id(), "the row's digest is the reviewed one");
    let body: Value = serde_json::from_str(&bodies(&t, 1).await[0]).unwrap();
    assert_eq!(body["op"], row.op_json, "the gateway got the row's op");
    // the signed values are the reviewed ones, read back from what was posted (closing review P3: not from the message the
    // review was built from)
    let text = |v: &Value| {
        v.as_str()
            .map(String::from)
            .unwrap_or(v.to_string())
            .to_ascii_lowercase()
    };
    for f in p.review().iter().filter(|f| f.source == Source::Signed) {
        let posted = [&body["op"]["args"], &body["op"]["envelope"], &body["op"]]
            .into_iter()
            .find_map(|o| o.get(&f.name))
            .unwrap_or_else(|| panic!("{} not posted", f.name));
        assert_eq!(text(posted), f.value.to_ascii_lowercase(), "{}", f.name);
    }
    // the signature is the key's over that digest under the entry's check (scaas-ua's `sign_scaas`)
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    let k = w.ua_key(0x0101, 0, 0).unwrap();
    let s = scaas_ua::wallet::sign_scaas(&k, &p.t.td, p.t.expect.clone()).unwrap();
    assert!(
        row.op_json.to_string().contains(&hex(&s.signature)),
        "the posted signature is over the reviewed digest"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn prepared_stale_on_nonce_move() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = gateway_quote(&t, &p).await; // control: fresh
    t.chain.lock().unwrap().nonces.insert(TOKEN.into(), 1);
    assert_eq!(
        code(t.sdk.op().quote(p.clone(), SubmitPath::Gateway).await),
        "PreparedStale"
    );
    assert_eq!(
        code(t.sdk.op().submit(p.clone(), q.clone()).await),
        "PreparedStale",
        "nothing signed"
    );
    t.chain.lock().unwrap().nonces.insert(TOKEN.into(), 0);
    t.chain.lock().unwrap().timestamp += 7200;
    assert_eq!(
        code(t.sdk.op().submit(p.clone(), q.clone()).await),
        "PreparedStale",
        "past validUntil"
    );
    t.chain.lock().unwrap().timestamp -= 7200;
    assert_eq!(code(t.sdk.op().submit(p, q).await), "Ok", "control");
    assert!(t.chain.lock().unwrap().sent.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn fee_zero_is_kept() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    assert_eq!(
        p.review().iter().find(|f| f.name == "fee").unwrap().value,
        "0"
    );
    let q = gateway_quote(&t, &p).await;
    assert_eq!(q.fee_to_relayer, "0");
    let op = t.sdk.op().submit(p, q).await.unwrap();
    let row = state::row(&t.sdk, &op).await.unwrap();
    assert!(
        row.op_json.to_string().contains("\"fee\":\"0\"")
            || row.op_json.to_string().contains("\"fee\":0"),
        "{}",
        row.op_json
    );
}

/// T26 B2-1: on an `InEstimate` chain (Arbitrum) a table-quoted self-relay's gas limit is its figure (`gas`) plus
/// `NodeInterface.gasEstimateL1Component` over its calldata, with the margin, and `max_cost` counts it; without the model no
/// read and the gas limit is the figure (the control).
#[tokio::test(flavor = "multi_thread")]
async fn in_estimate_adds_the_l1_component() {
    for model in [None, Some(crate::L1Fee::InEstimate)] {
        let t = setup(0, |pr, _| pr.l1_fee = model).await;
        t.chain.lock().unwrap().answers.push((
            "0x00000000000000000000000000000000000000c8".into(),
            "0x77d488a2".into(),
            format!("0x{:064x}{:064x}{:064x}", 7_000, 1, 1),
        ));
        let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
        let path = SubmitPath::SelfRelay { payer: payer(&t) };
        let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
        let len = submit::unsigned(&p).unwrap().calldata.len() as u64;
        let own = gas::with_margin(100_000 + 21_000 + 64 * len);
        assert_eq!(q.gas, Some(own), "{model:?}");
        let l1 = model.map_or(0, |_| gas::with_margin(7_000));
        assert_eq!(q.gas_limit, own + l1, "{model:?}");
        let fee: u128 = q.max_fee_per_gas.parse().unwrap();
        assert_eq!(q.max_cost, (u128::from(q.gas_limit) * fee).to_string());
        let reads = t
            .chain
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|r| r.contains("0x77d488a2"))
            .count();
        assert_eq!(reads > 0, model.is_some(), "{model:?}");
    }
}

/// T26 B2-1: the transaction's own gas is table data: a chain profile whose tables carry no transaction row quotes nothing
/// (`GasUnquoted`; a gateway quote `gas: None`), the control with it quotes.
#[tokio::test(flavor = "multi_thread")]
async fn no_transaction_row_no_figure() {
    let t = setup(0, |pr, _| pr.gas.base.retain(|b| b.entry != gas::TX_ENTRY)).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    assert_eq!(code(t.sdk.op().quote(p, path.clone()).await), "GasUnquoted");
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    assert!(t.sdk.op().quote(p, path).await.is_ok(), "control");
    // an app's own figure (an operation with no row of its own) without the transaction row: no figure either, never one on a
    // made-up transaction cost; the control with the row
    let key = ("mtxPay", "token", 0x0101, false);
    let plain = &gas::OpGas::PLAIN;
    let none = crate::GasRows::default();
    assert_eq!(
        gas::quoted(
            &none,
            &[],
            &[],
            Some(9),
            key,
            gas::Calldata::Unsigned(10),
            plain
        )
        .unwrap(),
        None
    );
    let with = gas::with_tx(crate::GasRows::default());
    assert!(gas::quoted(
        &with,
        &[],
        &[],
        Some(9),
        key,
        gas::Calldata::Unsigned(10),
        plain
    )
    .unwrap()
    .is_some());
    // a gateway quote too: the operation's row alone gives no figure (`gas: None`), never one on a made-up transaction cost
    let t = setup(1, |pr, _| pr.gas.base.retain(|b| b.entry != gas::TX_ENTRY)).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    assert_eq!(gateway_quote(&t, &p).await.gas, None, "no transaction row");
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    assert!(
        gateway_quote(&t, &p).await.gas.is_some(),
        "control: with it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn quote_shows_and_caps() {
    let t = setup(0, |_, l| l.max_fee_per_gas = "1000".into()).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let q = t.sdk.op().quote(p.clone(), path.clone()).await.unwrap();
    let fee: u128 = q.max_fee_per_gas.parse().unwrap();
    let len = submit::unsigned(&p).unwrap().calldata.len() as u64;
    assert_eq!(
        q.gas_limit,
        gas::with_margin(100_000 + 21_000 + 64 * len),
        "the gas row's figure, the intrinsic cost and the calldata, plus the margin"
    );
    assert_eq!(
        q.max_cost,
        (u128::from(q.gas_limit) * fee).to_string(),
        "max cost = gas x max fee"
    );
    assert_eq!(q.payer.as_deref(), Some(evm_address().as_str()));
    t.chain.lock().unwrap().prio = 1_000_000; // a failover endpoint answering a huge fee
    assert_eq!(
        code(t.sdk.op().quote(p.clone(), path.clone()).await),
        "FeeAboveCap",
        "the cap is the SDK's"
    );
    t.chain.lock().unwrap().prio = 1;
    let t2 = setup(0, |p, l| {
        l.max_gas = Some(1_000_000);
        p.gas = gas_rows(2_000_000);
    })
    .await;
    let p2 = prepare(&t2, cancel(&t2, "token", TOKEN, "5", "0")).await;
    assert_eq!(
        code(
            t2.sdk
                .op()
                .quote(p2, SubmitPath::SelfRelay { payer: payer(&t2) })
                .await
        ),
        "GasAboveTxCap",
        "a huge gas figure above the app's total cap (ARCH-POS-33)"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn gas_above_tx_cap() {
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let len = submit::unsigned(&p).unwrap().calldata.len() as u64;
    // the figure (row + intrinsic + calldata) at the cap and one above it, the limit above it in both
    let row = |total: u64| gas_rows(total - 21_000 - 64 * len);
    // (each SDK kept alive: a dropped wallet revokes the handles of the same seed's wallet)
    let t1 = setup(0, |p, _| p.gas = row((1 << 24) + 1)).await;
    let p = prepare(&t1, cancel(&t1, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t1) };
    assert_eq!(
        code(t1.sdk.op().quote(p.clone(), path.clone()).await),
        "GasAboveTxCap"
    );
    let t = setup(0, |p, _| p.gas = row(1 << 24)).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let q = t.sdk.op().quote(p.clone(), path).await.unwrap(); // control: at the cap
    assert_eq!((q.regular_gas, q.gas_limit), (1 << 24, 3 << 23));
    assert!(t.chain.lock().unwrap().sent.is_empty());
}

/// EIP-8037 (controller call, owner auto-run 2026-11-19): the per-transaction cap (EIP-7825) holds a quote's regular bound, not
/// its gas limit. Rows of 17,000,000 gas, `regular` set: the regular bound at the cap quotes a gas limit above 2^24 (regular +
/// state, within the block limit); one more regular gas is `GasAboveTxCap`; the block gas limit still holds the whole figure.
#[tokio::test(flavor = "multi_thread")]
async fn tx_cap_holds_the_regular_part() {
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let len = submit::unsigned(&p).unwrap().calldata.len() as u64;
    // with the intrinsic cost and the calldata: 2^24
    let at = (1 << 24) - 21_000 - 64 * len;
    let split = |regular: u64| {
        move |p: &mut ChainProfile, l: &mut Limits| {
            p.gas = gas_rows(17_000_000);
            for b in &mut p.gas.base {
                b.regular = Some(regular);
            }
            l.max_gas = Some(1 << 26);
        }
    };
    let t = setup(0, split(at)).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let q = t.sdk.op().quote(p.clone(), path.clone()).await.unwrap();
    assert_eq!(q.regular_gas, 1 << 24, "the regular bound at the cap");
    assert_eq!(
        q.gas_limit,
        gas::with_margin(17_000_000 + 21_000 + 64 * len)
    );
    assert!(q.gas_limit > 1 << 24, "a gas limit above the cap");
    // the block gas limit holds the whole figure
    t.chain.lock().unwrap().block_gas_limit = 17_000_000 + 21_000 + 64 * len - 1;
    assert_eq!(
        code(t.sdk.op().quote(p, path).await),
        "GasAboveTxCap",
        "above the block gas limit"
    );
    let t = setup(0, split(at + 1)).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    assert_eq!(
        code(t.sdk.op().quote(p, path).await),
        "GasAboveTxCap",
        "the regular bound one above the cap"
    );
}

/// ARCH-POS-0033: the default `Limits` hold the regular bound to the chain's per-transaction cap and the whole figure
/// (regular + state) to the block gas limit, never the whole to 2^24; the maximum cost counts the gas limit. A row of 15 M with
/// 1 M regular quotes (its gas limit above 2^24); the block gas limit one below the whole figure is `GasAboveTxCap`.
#[tokio::test(flavor = "multi_thread")]
async fn default_limits_hold_the_whole_to_the_block_only() {
    let split = |p: &mut ChainProfile, _: &mut Limits| {
        p.gas = gas_rows(15_000_000);
        for b in &mut p.gas.base {
            b.regular = Some(1_000_000);
        }
    };
    let t = setup(0, split).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let q = t.sdk.op().quote(p.clone(), path.clone()).await.unwrap();
    assert!(q.gas_limit > 1 << 24 && q.regular_gas < 1 << 24, "{q:?}");
    let fee: u128 = q.max_fee_per_gas.parse().unwrap();
    assert_eq!(q.max_cost, (u128::from(q.gas_limit) * fee).to_string());
    let whole = gas::without_margin(q.gas.unwrap());
    t.chain.lock().unwrap().block_gas_limit = whole - 1;
    assert_eq!(code(t.sdk.op().quote(p, path).await), "GasAboveTxCap");
}

/// ARCH-POS-0033: `Limits::max_regular_gas` and `Limits::max_gas` lower the regular and the total cap, on a chain profile with a
/// per-transaction cap and on one without; each one below the quote's figure is `GasAboveTxCap`, at it the quote stands; a
/// regular cap above the chain's never raises it.
#[tokio::test(flavor = "multi_thread")]
async fn limits_lower_the_regular_and_the_total_cap() {
    let rows = |p: &mut ChainProfile| {
        p.gas = gas_rows(15_000_000);
        for b in &mut p.gas.base {
            b.regular = Some(1_000_000);
        }
    };
    let t = setup(0, |p, _| rows(p)).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let q = t.sdk.op().quote(p, path).await.unwrap();
    let (regular, whole) = (q.regular_gas, gas::without_margin(q.gas.unwrap()));
    for tx_cap in [Some(1u64 << 24), None] {
        for (d, want) in [(1, "GasAboveTxCap"), (0, "Ok")] {
            for total in [false, true] {
                let t = setup(0, |p, l| {
                    rows(p);
                    p.tx_gas_cap = tx_cap;
                    if total {
                        l.max_gas = Some(whole - d);
                    } else {
                        l.max_regular_gas = Some(regular - d);
                    }
                })
                .await;
                let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
                let path = SubmitPath::SelfRelay { payer: payer(&t) };
                assert_eq!(
                    code(t.sdk.op().quote(p, path).await),
                    want,
                    "{tx_cap:?} {d} total {total}"
                );
            }
        }
    }
    // a higher `max_regular_gas` never raises the chain's cap
    let t = setup(0, |p, l| {
        rows(p);
        p.tx_gas_cap = Some(regular - 1);
        l.max_regular_gas = Some(regular);
    })
    .await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    assert_eq!(code(t.sdk.op().quote(p, path).await), "GasAboveTxCap");
}

/// EIP-8037: `submit`'s re-quote after signing (G3) adds the signature's growth to the regular bound (calldata is regular gas)
/// and holds it to the cap: a quote whose regular bound sits within the growth of the cap is `GasAboveTxCap` once signed,
/// nothing sent; one gas lower, sent.
#[tokio::test(flavor = "multi_thread")]
async fn signed_gas_regular_is_held_to_the_cap() {
    // the tests' UA (0x0101) signs 128 bytes beyond the empty `UASig`, the rows count none
    let more = 64 * 128;
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let len = submit::unsigned(&p).unwrap().calldata.len() as u64;
    for over in [true, false] {
        // a regular row whose quote is 2^24 - more (+ 1 when over)
        let x = (1u64 << 24) - more + u64::from(over);
        let t = setup(0, |p, l| {
            p.gas = gas_rows(17_000_000);
            for b in &mut p.gas.base {
                b.regular = Some(x - 21_000 - 64 * len);
            }
            l.max_gas = Some(1 << 26);
        })
        .await;
        let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
        let q = t
            .sdk
            .op()
            .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        assert_eq!(q.regular_gas + more > 1 << 24, over, "{}", q.regular_gas);
        let got = t.sdk.op().submit(p.clone(), q).await;
        if over {
            assert_eq!(code(got), "GasAboveTxCap");
            assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
        } else {
            got.unwrap();
            sent_txs(&t, 1).await; // a gas limit above 2^24, within the block gas limit: sent
        }
    }
}

/// M8 (review 2026-11-20): the fake chain holds a transaction's regular gas to 2^24 itself (EIP-7825 under EIP-8037), an
/// independent control of the SDK's bound: a call executing 2^24 + 1 regular gas is refused at the send although the SDK's
/// own rows let it through; at 2^24 it is sent (the control).
#[tokio::test(flavor = "multi_thread")]
async fn the_fake_chain_holds_the_regular_gas_to_the_cap() {
    for over in [false, true] {
        let t = setup(0, |_, _| {}).await;
        t.chain.lock().unwrap().regular_of =
            Some(if over { |_| (1 << 24) + 1 } else { |_| 1 << 24 });
        let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
        let q = t
            .sdk
            .op()
            .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        let op = t.sdk.op().submit(p, q).await.unwrap();
        if over {
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(
                t.chain.lock().unwrap().sent.is_empty(),
                "the node refused it"
            );
            assert!(!matches!(
                t.sdk.op().state(op).await.unwrap(),
                OpState::Landed { .. }
            ));
        } else {
            sent_txs(&t, 1).await;
        }
    }
}

/// M17 (review 2026-11-20): a quote never lowers the regular bound. `signed_quote` takes the operation's own regular bound
/// as the floor (`resend`'s recomputed figure) and reads a quote naming no regular part (0) as whole; the caps are held even
/// when nothing grew. Each row one change from the control.
#[tokio::test(flavor = "multi_thread")]
async fn signed_quote_never_lowers_the_regular_bound() {
    let t = setup(0, |_, l| l.max_gas = Some(1 << 26)).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let mut q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    (q.gas_limit, q.regular_gas, q.gas) = (27_000_000, 1_000_000, Some(27_000_000));
    let own = |regular: u64| {
        Some(gas::Figure {
            gas: 27_000_000,
            whole: 18_000_000,
            regular,
            bytes: 0,
            from: gas::GasSources::both(gas::GasFrom::App),
        })
    };
    let at = |q: SubmitQuote, own: Option<gas::Figure>| {
        let t = &t;
        async move {
            code(
                super::quote::signed_quote(
                    &t.sdk,
                    "local",
                    (gas::NATIVE_EVM, None, gas::Check::None),
                    &[],
                    100,
                    &q,
                    alloy::primitives::Address::ZERO,
                    &[0u8; 100],
                    own,
                )
                .await,
            )
        }
    };
    // the control: both bounds within 2^24
    assert_eq!(at(q.clone(), own(1_000_000)).await, "Ok");
    assert_eq!(at(q.clone(), None).await, "Ok");
    // the row's own regular bound above the cap, the caller's quote below it: refused
    assert_eq!(at(q.clone(), own(17_000_000)).await, "GasAboveTxCap");
    // a quote naming no regular part is whole (18 M above the cap): refused, though nothing grew
    let mut zero = q.clone();
    zero.regular_gas = 0;
    assert_eq!(at(zero, None).await, "GasAboveTxCap");
    // the caller's own regular bound above the cap, nothing grew: refused (the caps held without growth)
    let mut high = q.clone();
    high.regular_gas = 17_000_000;
    assert_eq!(at(high, None).await, "GasAboveTxCap");
    assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn payer_delegated() {
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    t.chain
        .lock()
        .unwrap()
        .code
        .insert(evm_address(), format!("0xef0100{}", "33".repeat(20)));
    assert_eq!(
        code(t.sdk.op().quote(p.clone(), path.clone()).await),
        "PayerDelegated"
    );
    t.chain
        .lock()
        .unwrap()
        .code
        .insert(evm_address(), "0x6001".into());
    assert_eq!(
        code(t.sdk.op().quote(p, path).await),
        "Ok",
        "control: other code"
    );
    assert!(
        t.chain.lock().unwrap().sent.is_empty(),
        "no transaction signed or sent"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn gateway_path_posts_the_same_bytes() {
    let t = setup(2, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::Auto { payer: None })
        .await
        .unwrap();
    assert_eq!(
        (q.path.clone(), q.gateways.clone()),
        (SubmitPath::Gateway, vec![0, 1]),
        "Auto: door A with gateways"
    );
    t.sdk.op().submit(p, q).await.unwrap();
    let b = bodies(&t, 2).await;
    assert_eq!(b.len(), 2);
    assert_eq!(b[0], b[1], "the same body to every gateway (Fanout::All)");
}

#[tokio::test(flavor = "multi_thread")]
async fn submit_path_none() {
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    assert_eq!(
        code(
            t.sdk
                .op()
                .quote(p.clone(), SubmitPath::Auto { payer: None })
                .await
        ),
        "SubmitPathNone"
    );
    assert_eq!(
        code(t.sdk.op().quote(p.clone(), SubmitPath::Gateway).await),
        "SubmitPathNone"
    );
    let q = t
        .sdk
        .op()
        .quote(
            p,
            SubmitPath::Auto {
                payer: Some(payer(&t)),
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(q.path, SubmitPath::SelfRelay { .. }),
        "control: a payer"
    );
    // a non-door-A entry (the mandate wallet's) with gateways: Auto never picks a gateway
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "wallet", OTHER, "5", "0")).await;
    assert_eq!(
        code(
            t.sdk
                .op()
                .quote(p.clone(), SubmitPath::Auto { payer: None })
                .await
        ),
        "SubmitPathNone"
    );
    let q = t
        .sdk
        .op()
        .quote(
            p,
            SubmitPath::Auto {
                payer: Some(payer(&t)),
            },
        )
        .await
        .unwrap();
    assert!(matches!(q.path, SubmitPath::SelfRelay { .. }));
}

#[tokio::test(flavor = "multi_thread")]
async fn submit_returns_after_the_row_write() {
    let t = setup(1, |_, _| {}).await;
    t.chain.lock().unwrap().gw = Gw::Refuse;
    let sub = t.sdk.subscribe();
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = gateway_quote(&t, &p).await;
    let op = t
        .sdk
        .op()
        .submit(p, q)
        .await
        .expect("a failed send is no error of submit");
    assert_eq!(
        event(&sub, &op).await,
        OpState::InFlight {
            detail: InFlight::GivenUpByEveryNode
        }
    );
    // the row write fails: an error, and nothing sent
    let p = prepare(&t, cancel(&t, "token", TOKEN, "6", "0")).await;
    let q = gateway_quote(&t, &p).await;
    t.store.fail_state.store(true, SeqCst);
    let before = t.chain.lock().unwrap().bodies.len();
    assert_eq!(code(t.sdk.op().submit(p, q).await), "VaultIo");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        t.chain.lock().unwrap().bodies.len(),
        before,
        "nothing is sent before its row is written"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn write_ahead_then_send() {
    // a kill between the send and its `sent` mark: the row stays `signed`; the restart sends the same bytes once
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    t.store.fail_sent.store(true, SeqCst);
    let op = t.sdk.op().submit(p, q.clone()).await.unwrap();
    let first = sent_txs(&t, 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(state::row(&t.sdk, &op).await.unwrap().state, "signed");
    t.store.fail_sent.store(false, SeqCst);
    let again = open(t.store.clone(), t.chain_profile.clone(), Limits::default()).await;
    assert_eq!(again.op().resume().await.unwrap(), 1);
    let sent = sent_txs(&t, 2).await;
    assert_eq!(sent[1], first[0], "the same bytes");
    assert_eq!(state::row(&again, &op).await.unwrap().state, "sent");
    // a row `sent` is not sent again at restart; `resend` sends the same bytes
    let third = open(t.store.clone(), t.chain_profile.clone(), Limits::default()).await;
    assert_eq!(third.op().resume().await.unwrap(), 0);
    assert_eq!(t.chain.lock().unwrap().sent.len(), 2);
    third.op().resend(op.clone(), q).await.unwrap();
    let sent = sent_txs(&t, 3).await;
    assert_eq!(sent[2], first[0], "resend: the same bytes, never re-signed");
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_future_still_completes() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = gateway_quote(&t, &p).await;
    let op = t.sdk.op();
    // the caller gives up at once; the submit runs on the SDK's runtime to `sent`
    let _ = tokio::time::timeout(Duration::from_millis(1), op.submit(p, q)).await;
    bodies(&t, 1).await;
    for _ in 0..100 {
        let rows = state::rows(&t.sdk).await.unwrap();
        if rows.first().is_some_and(|r| r.state == "sent") {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the submit did not complete to `sent`");
}

/// Submits a gateway `UACancelNonce` on `kind`'s `contract` and returns the operation and its digest.
async fn submitted(t: &T, kind: &'static str, contract: &str, lane: &str) -> (String, String) {
    let p = prepare(t, cancel(t, kind, contract, lane, "0")).await;
    let path = if kind == "token" {
        SubmitPath::Gateway
    } else {
        SubmitPath::SelfRelay { payer: payer(t) }
    };
    let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
    let op = t.sdk.op().submit(p.clone(), q).await.unwrap();
    (op, p.id())
}

#[tokio::test(flavor = "multi_thread")]
async fn all_gateways_dead_is_in_flight() {
    let t = setup(2, |_, _| {}).await;
    t.chain.lock().unwrap().gw = Gw::Refuse;
    let sub = t.sdk.subscribe();
    let (op, digest) = submitted(&t, "token", TOKEN, "5").await;
    event(&sub, &op).await;
    // every node refused: the nonce unspent, validUntil ahead: in flight, never terminal
    assert_eq!(
        t.sdk.op().state(op.clone()).await.unwrap(),
        OpState::InFlight {
            detail: InFlight::GivenUpByEveryNode
        }
    );
    // controls, each on its own operation
    let (spent, _) = submitted(&t, "token", TOKEN, "6").await;
    t.chain.lock().unwrap().nonces.insert(TOKEN.into(), 1);
    assert_eq!(
        t.sdk.op().state(spent).await.unwrap(),
        OpState::Consumed {
            basis: crate::events::Basis::OneEndpoint
        },
        "the nonce spent without the event"
    );
    t.chain.lock().unwrap().nonces.insert(TOKEN.into(), 0);
    let (late, _) = submitted(&t, "token", TOKEN, "7").await;
    t.chain.lock().unwrap().timestamp += 7200;
    assert_eq!(
        t.sdk.op().state(late).await.unwrap(),
        OpState::Expired {
            basis: crate::events::Basis::OneEndpoint
        },
        "validUntil passed, the nonce unspent"
    );
    {
        let mut c = t.chain.lock().unwrap();
        c.timestamp -= 7200;
        let n = c.finalized;
        c.logs.push(executed_log(TOKEN, &digest, n, false));
    }
    let landed = t.sdk.op().state(op.clone()).await.unwrap();
    assert!(
        matches!(landed, OpState::Landed { block: 0x20, .. }),
        "{landed:?}"
    );
    assert_eq!(event(&sub, &op).await, landed);
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_self_relay_tx_is_not_terminal() {
    let t = setup(0, |_, _| {}).await;
    let (op, _) = submitted(&t, "wallet", OTHER, "5").await;
    sent_txs(&t, 1).await;
    let id = state::row(&t.sdk, &op).await.unwrap().tx_id.unwrap();
    t.chain.lock().unwrap().receipts.insert(id, false);
    assert_eq!(
        t.sdk.op().state(op).await.unwrap(),
        OpState::InFlight {
            detail: InFlight::TxFinalFailed
        }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn executed_event_per_contract() {
    let t = setup(1, |_, _| {}).await;
    let wallet = "0x5ca00000000000000000000000000000000000c3";
    let router = "0x5ca00000000000000000000000000000000000d4";
    let account = "0x5ca00000000000000000000000000000000000e5";
    for (kind, contract, is_account) in [
        ("token", TOKEN, false),
        ("wallet", wallet, false),
        ("gov_router", router, false),
        ("account", account, true),
    ] {
        let (op, digest) = submitted(&t, kind, contract, "5").await;
        let n = t.chain.lock().unwrap().finalized;
        // the other contract kind's event for the same digest is not this operation's
        t.chain
            .lock()
            .unwrap()
            .logs
            .push(executed_log(contract, &digest, n, !is_account));
        assert!(
            matches!(
                t.sdk.op().state(op.clone()).await.unwrap(),
                OpState::InFlight { .. }
            ),
            "{kind}: the other event"
        );
        t.chain.lock().unwrap().logs.push(executed_log(
            contract,
            &format!("0x{}", "00".repeat(32)),
            n,
            is_account,
        ));
        assert!(
            matches!(
                t.sdk.op().state(op.clone()).await.unwrap(),
                OpState::InFlight { .. }
            ),
            "{kind}: another digest"
        );
        t.chain
            .lock()
            .unwrap()
            .logs
            .push(executed_log(contract, &digest, n, is_account));
        assert!(
            matches!(t.sdk.op().state(op).await.unwrap(), OpState::Landed { .. }),
            "{kind}: its event"
        );
    }
    // ponytail: a registry write (landed by its record) comes with the registry entries, plan T13
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_nonce_ends_it() {
    let t = setup(1, |_, _| {}).await;
    // the fake chain executes a `mtxCancelNonce` it receives: the lane's nonce moves
    t.chain.lock().unwrap().on_body = Some(|c, b| {
        if b["op"]["entry"] == "mtxCancelNonce" && b["op"]["args"]["lane"] == "7" {
            c.nonces.insert(TOKEN.into(), 1);
        }
    });
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await; // batch 7, nonce 0: the first operation
    let first_q = gateway_quote(&t, &p).await;
    t.chain.lock().unwrap().gw = Gw::Refuse;
    let first = t.sdk.op().submit(p, first_q).await.unwrap();
    bodies(&t, 1).await;
    assert!(matches!(
        t.sdk.op().state(first.clone()).await.unwrap(),
        OpState::InFlight { .. }
    ));
    t.chain.lock().unwrap().gw = Gw::Queue;
    // the user ends it for good: a cancel of lane 7 on its own lane (batch 7 too here; any lane of the subject)
    let mut d = cancel(&t, "token", TOKEN, "7", "0");
    d.message["batch"] = json!("8");
    let p = prepare(&t, d).await;
    let q = gateway_quote(&t, &p).await;
    t.sdk.op().submit(p, q).await.unwrap();
    bodies(&t, 2).await;
    assert!(matches!(
        t.sdk.op().state(first).await.unwrap(),
        OpState::Consumed { .. }
    ));
}

/// NODE-GW-0005: the answer of scaas-node's own router (its test `the_gateway_announces_what_it_serves` holds it to this file, with no
/// `chain_uid` configured) passes the check before every relay. Its refusals: `gateway_chain_uid_mismatch_is_refused`.
#[tokio::test(flavor = "multi_thread")]
async fn the_nodes_own_announce_passes_the_gateway_check() {
    let t = setup(1, |_, _| {}).await;
    t.chain.lock().unwrap().gw_info = serde_json::from_str(include_str!(
        "../../../../scaas-node/tests/vectors/gateway_announce.json"
    ))
    .unwrap();
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    assert_eq!(
        crate::wallet::families::check_gateways(&t.sdk, &p.chain())
            .await
            .unwrap(),
        [0]
    );
    assert_eq!(code(t.sdk.op().quote(p, SubmitPath::Gateway).await), "Ok");
}

#[tokio::test(flavor = "multi_thread")]
async fn gateway_chain_uid_mismatch_is_refused() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    assert_eq!(
        code(t.sdk.op().quote(p.clone(), SubmitPath::Gateway).await),
        "Ok",
        "control: the gateway's chain_uid is the chain profile's"
    );
    t.chain.lock().unwrap().gw_info["chains"][0]["chain_uid"] =
        format!("0x{}", "61".repeat(32)).into();
    assert_eq!(
        code(t.sdk.op().quote(p.clone(), SubmitPath::Gateway).await),
        "ChainProfileMismatch"
    );
    assert_eq!(
        code(
            t.sdk
                .op()
                .quote(p.clone(), SubmitPath::Auto { payer: None })
                .await
        ),
        "ChainProfileMismatch",
        "Auto too"
    );
    t.chain.lock().unwrap().gw_info["chains"][0]
        .as_object_mut()
        .unwrap()
        .remove("chain_uid");
    assert_eq!(
        code(t.sdk.op().quote(p, SubmitPath::Gateway).await),
        "ChainProfileMismatch",
        "none announced: refused too"
    );
    assert!(
        t.chain.lock().unwrap().bodies.is_empty(),
        "the gateway unused"
    );
}

// --- owner 2026-11-18, ruling 1: a quote never makes or sends a signature; submit signs once ---

fn signs(t: &T) -> u32 {
    t.sdk.signs.load(SeqCst)
}

/// The signature `submit` would make for `p` (deterministic): its hex without `0x`.
fn signature_of(p: &Prepared) -> String {
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    let k = w.ua_key(0x0101, 0, 0).unwrap();
    let s = scaas_ua::wallet::sign_scaas(&k, &p.t.td, p.t.expect.clone()).unwrap();
    hex(&s.signature)[2..].to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn quote_makes_no_signature() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let sig = signature_of(&p);
    t.chain.lock().unwrap().requests.clear();
    let q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    gateway_quote(&t, &p).await;
    assert_eq!(signs(&t), 0, "no signer call at quote time");
    let wire = t.chain.lock().unwrap().requests.clone();
    assert!(
        !wire.iter().any(|b| b.contains(&sig)),
        "no signature on the wire"
    );
    // control: submit signs once, and the simulation (after the write) carries that signature
    t.sdk.op().submit(p, q).await.unwrap();
    assert_eq!(signs(&t), 1, "submit: exactly one signer call");
    sent_txs(&t, 1).await;
    let wire = t.chain.lock().unwrap().requests.clone();
    assert!(
        wire.iter()
            .any(|b| b.contains("eth_estimateGas") && b.contains(&sig)),
        "submit simulates the signed calldata"
    );
}

/// A self-relay's L1 cost is asked again at the submit, before the row is written: over as many bytes as the signed calldata has,
/// and never over the signature.
#[tokio::test(flavor = "multi_thread")]
async fn no_signature_leaves_for_the_l1_fee() {
    let call = "0x00000000000000000000000000000000000000c8";
    let oracle = "0x420000000000000000000000000000000000000f";
    let words = format!("0x{:064x}{:064x}{:064x}", 7_000, 1, 1);
    for (model, to, selector, answer) in [
        (crate::L1Fee::InEstimate, call, "0x77d488a2", &words[..]),
        (crate::L1Fee::OpStack, oracle, "0x49948e0e", &words[..66]),
    ] {
        let what = format!("{model:?}");
        let t = setup(0, |pr, _| pr.l1_fee = Some(model)).await;
        let answer = (to.into(), selector.into(), answer.into());
        t.chain.lock().unwrap().answers.push(answer);
        let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
        let sig = signature_of(&p);
        let path = SubmitPath::SelfRelay { payer: payer(&t) };
        let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
        t.chain.lock().unwrap().requests.clear();
        let op = t.sdk.op().submit(p, q).await.unwrap();
        sent_txs(&t, 1).await;
        let wire = t.chain.lock().unwrap().requests.clone();
        let asked: Vec<_> = wire.iter().filter(|b| b.contains(selector)).collect();
        assert!(!asked.is_empty(), "{what}: asked at the submit");
        assert!(!asked.iter().any(|b| b.contains(&sig)), "{what}: unsigned");
        let row = state::row(&t.sdk, &op).await.unwrap();
        let size = format!("{:064x}", unhex(&row.calldata).unwrap().len());
        if what == "InEstimate" {
            assert!(asked.iter().all(|b| b.contains(&size)), "of its length");
        }
        // control: the simulation after the write carries it
        assert!(wire
            .iter()
            .any(|b| b.contains("eth_estimateGas") && b.contains(&sig)));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn submit_signs_once_on_each_path() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = gateway_quote(&t, &p).await;
    t.sdk.op().submit(p, q).await.unwrap();
    assert_eq!(signs(&t), 1, "the gateway path");
    let p = prepare(&t, cancel(&t, "token", TOKEN, "6", "0")).await;
    let q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    t.sdk.op().submit(p, q).await.unwrap();
    assert_eq!(signs(&t), 2, "the self-relay path: one more");
}

/// Ruling B (P2-6), the split table (part 3b): the quote's gas is the base row of (entry, kind, lane state) plus the verify row
/// of the signer kind; a key without either is `GasUnquoted`, nothing estimated.
#[tokio::test(flavor = "multi_thread")]
async fn an_operation_without_a_gas_row_is_gas_unquoted() {
    let only = |signer: u16, fresh: bool| {
        move |p: &mut ChainProfile, _: &mut Limits| {
            let mut g = gas_rows(100_000);
            g.base
                .retain(|r| r.fresh == fresh || r.entry == gas::TX_ENTRY);
            g.verify.retain(|r| r.signer == signer);
            p.gas = g;
        }
    };
    // verify rows for another signer kind only (an ML-DSA-65 UA's figure is not a P-256 one's)
    let t = setup(0, |p, _| {
        let mut g = gas_rows(100_000);
        g.verify = vec![crate::GasVerify {
            line: Default::default(),
            signer: 0x0131,
            gas: 0,
            sig_bytes: 0,
            margin: 0,
            per_item: None,
        }];
        p.gas = g;
    })
    .await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    t.chain.lock().unwrap().requests.clear();
    assert_eq!(
        code(t.sdk.op().quote(p, path.clone()).await),
        "GasUnquoted",
        "another signer kind's row"
    );
    assert!(
        !t.chain
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|b| b.contains("eth_estimateGas")),
        "nothing estimated"
    );
    // rows for a used lane only: the lane's nonce is 0 here (its first use); each SDK kept alive (a dropped wallet revokes the
    // handles of the same seed's wallet)
    let t1 = setup(0, only(0x0101, false)).await;
    let p = prepare(&t1, cancel(&t1, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t1) };
    assert_eq!(
        code(t1.sdk.op().quote(p, path).await),
        "GasUnquoted",
        "a used lane's row"
    );
    // control: the key's own row
    let t2 = setup(0, only(0x0101, true)).await;
    let p = prepare(&t2, cancel(&t2, "token", TOKEN, "5", "0")).await;
    assert_eq!(
        code(
            t2.sdk
                .op()
                .quote(p, SubmitPath::SelfRelay { payer: payer(&t2) })
                .await
        ),
        "Ok"
    );
    // the reference table, only on the chain profile's opt-in: the router's ordered cancel by a native EVM key on a used lane
    // (`mtxCancelNonce_router`)
    for opt_in in [false, true] {
        let t = setup(0, |p, _| {
            p.gas = Default::default();
            if opt_in {
                p.gas_opt_in = vec![gas::REFERENCE.into()];
            }
        })
        .await;
        t.chain.lock().unwrap().nonces.insert(OTHER.into(), 3);
        let mut d = cancel(&t, "gov_router", OTHER, "5", "0");
        d.signer = payer(&t);
        d.message["from"] = json!(format!("0x{}{}", "00".repeat(12), &evm_address()[2..]));
        let p = prepare(&t, d).await;
        let r = t
            .sdk
            .op()
            .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
            .await;
        if !opt_in {
            assert_eq!(
                code(r),
                "GasUnquoted",
                "the reference table is never read on its own"
            );
            continue;
        }
        let q = r.unwrap();
        let len = submit::unsigned(&p).unwrap().calldata.len() as u64;
        // the reference table's row of the router's cancel on a used lane (the generated file's figure: 55,000 for the old
        // seed pin, regular gas only; since part 3b's measurement regular + state gas)
        let rows = crate::GasTable::parse_own(gas::reference_file())
            .unwrap()
            .rows;
        let row = rows
            .base
            .iter()
            .find(|b| b.key() == ("mtxCancelNonce", "gov_router", false))
            .unwrap();
        // ruling 2 (owner 2026-11-19): the native key's signature bytes at 64 gas a byte over the unsigned calldata
        let sig = rows
            .verify
            .iter()
            .find(|v| v.signer == 0)
            .unwrap()
            .sig_bytes;
        assert_eq!(sig, 96);
        let execution = row.regular.unwrap_or(row.gas);
        let regular = (64 * (len + sig)).max(16 * (len + sig) + execution) + 21_000;
        assert_eq!(q.regular_gas, regular);
        assert_eq!(q.gas_limit, gas::with_margin(regular + row.gas - execution));
        assert_eq!(
            (q.gas, q.gas_from),
            (
                Some(q.gas_limit),
                Some(GasSources::both(GasFrom::Reference))
            )
        );
        assert_eq!(signs(&t), 0);
    }
}

/// Item 8 of the gas-table round (owner 2026-11-19): an entry formerly without a reference row (`UNMEASURED`) quotes from it
/// once measured: the account's ordered cancel by its native key on a fresh lane, `GasUnquoted` without the opt-in, the
/// reference row's figure with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_newly_measured_entry_quotes_from_the_reference_table() {
    for opt_in in [false, true] {
        let t = setup(0, |p, _| {
            p.gas = Default::default();
            if opt_in {
                p.gas_opt_in = vec![gas::REFERENCE.into()];
            }
        })
        .await;
        let p = prepare(&t, cancel(&t, "account", OTHER, "5", "0")).await;
        let r = t
            .sdk
            .op()
            .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
            .await;
        if !opt_in {
            assert_eq!(code(r), "GasUnquoted");
            continue;
        }
        let q = r.unwrap();
        let len = submit::unsigned(&p).unwrap().calldata.len() as u64;
        let rows = crate::GasTable::parse_own(gas::reference_file())
            .unwrap()
            .rows;
        let row = rows
            .base
            .iter()
            .find(|b| b.key() == ("mtxCancelNonce", "account", true))
            .unwrap();
        let sig = rows
            .verify
            .iter()
            .find(|v| v.signer == 0)
            .unwrap()
            .sig_bytes;
        let execution = row.regular.unwrap_or(row.gas);
        let regular = (64 * (len + sig)).max(16 * (len + sig) + execution) + 21_000;
        assert_eq!(q.regular_gas, regular);
        assert_eq!(q.gas_limit, gas::with_margin(regular + row.gas - execution));
        assert_eq!(q.gas_from, Some(GasSources::both(GasFrom::Reference)));
    }
}

/// Owner 2026-11-19, I1, through the quote: `mtxRollOverBatch`'s base row with a per-item part on `accounts` quotes its gas
/// plus the part times the number of `uas` the operation names, on both paths; the same part on another count (`legs`), which
/// the operation lacks, refuses it as `GasCountUnknown` on both paths, the app's figure too; without the part the quote is
/// the row's alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_counted_row_quotes_its_count_or_refuses() {
    let with = |item: Option<&'static str>| {
        move |p: &mut ChainProfile, _: &mut Limits| {
            for b in &mut p.gas.base {
                if b.entry == "mtxRollOverBatch" {
                    b.per_item = item.map(|i| crate::GasPerItem {
                        item: i.into(),
                        gas: 7_000,
                        regular: None,
                        measured_max: None,
                    });
                }
            }
        }
    };
    let batch = |t: &T| {
        let until = t.chain.lock().unwrap().timestamp + 3600;
        let uas: Vec<String> = (1..=3u8).map(|i| hex(&[i; 32])).collect();
        Draft {
            message: json!({"from": ua(), "uas": uas, "batch": "7", "validUntil": until.to_string(), "mode": 0,
                "relayer": ZERO, "fee": "0", "feeRecipient": ZERO}),
            name: "UARollOverBatch",
            kind: "zether",
            ..cancel(t, "token", TOKEN, "5", "0")
        }
    };
    let mut figures = vec![];
    for item in [None, Some("accounts"), Some("legs")] {
        let t = setup(1, with(item)).await;
        let p = prepare(&t, batch(&t)).await;
        let len = submit::unsigned(&p).unwrap().calldata.len() as u64;
        let self_relay = SubmitPath::SelfRelay { payer: payer(&t) };
        if item == Some("legs") {
            assert_eq!(
                code(t.sdk.op().quote(p.clone(), self_relay).await),
                "GasCountUnknown"
            );
            assert_eq!(
                code(t.sdk.op().quote(p.clone(), SubmitPath::Gateway).await),
                "GasCountUnknown"
            );
            let app = t
                .sdk
                .op()
                .quote_with_gas(p, SubmitPath::SelfRelay { payer: payer(&t) }, 500_000)
                .await;
            assert_eq!(
                code(app),
                "GasCountUnknown",
                "never the app's figure instead"
            );
            continue;
        }
        let q = t.sdk.op().quote(p.clone(), self_relay).await.unwrap();
        assert_eq!(
            gateway_quote(&t, &p).await.gas,
            Some(q.gas_limit),
            "the same figure on both paths"
        );
        figures.push((q.gas_limit, len));
    }
    let [(plain, len), (counted, _)] = figures[..] else {
        panic!("{figures:?}")
    };
    assert_eq!(plain, gas::with_margin(100_000 + 21_000 + 64 * len));
    assert_eq!(
        counted,
        gas::with_margin(100_000 + 3 * 7_000 + 21_000 + 64 * len)
    );
}

/// The gas-table rulings (owner 2026-11-19): each source on the self-relay path, in the lookup order chain → module (opted in)
/// → reference (opted in) → the app's figure → `GasUnquoted`; the quote names the source; an app figure above `max_gas` is
/// refused. No signature at quote time.
#[tokio::test(flavor = "multi_thread")]
async fn quote_names_its_gas_source_in_order() {
    const REG: &str = "0x00000000000000000000000000000000000000ab";
    let src = |opt: &'static [&'static str], chain: bool| {
        move |p: &mut ChainProfile, l: &mut Limits| {
            // an app's total cap below the block gas limit (ARCH-POS-0033: the default is the block's)
            l.max_gas = Some(1 << 24);
            if !chain {
                // the chain's transaction row only (T26 B2-1: the transaction's own gas is data, the app's figure its execution)
                p.gas = gas::with_tx(Default::default());
            }
            p.gas_opt_in = opt.iter().map(|s| s.to_string()).collect();
            p.registry = Some(REG.into());
        }
    };
    let len = |p: &Arc<Prepared>| submit::unsigned(p).unwrap().calldata.len() as u64;
    let quote = |t: &T, p: Arc<Prepared>, app: Option<u64>| {
        let op = t.sdk.op();
        let path = SubmitPath::SelfRelay { payer: payer(t) };
        async move {
            match app {
                Some(g) => op.quote_with_gas(p, path, g).await,
                None => op.quote(p, path).await,
            }
        }
    };
    // chain rows first, whatever is opted in and whatever the app passes
    let t = setup(0, src(&["vault", "reference"], true)).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = quote(&t, p.clone(), Some(500_000)).await.unwrap();
    assert_eq!(q.gas_from, Some(GasSources::both(GasFrom::Chain)));
    assert_eq!(
        q.gas_limit,
        gas::with_margin(100_000 + 21_000 + 64 * len(&p))
    );
    // the module table the chain profile opts in to
    let t = setup(0, src(&["vault"], false)).await;
    // a table's row of no path is the precompile's
    fake_chain::p256_by_precompile(&t.chain, REG, true);
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = quote(&t, p.clone(), Some(500_000)).await.unwrap();
    assert_eq!(
        q.gas_from,
        Some(GasSources::both(GasFrom::Module("vault".into())))
    );
    assert_eq!(
        q.gas_limit,
        gas::with_margin(200_000 + 21_000 + 64 * len(&p))
    );
    // each part on its own: the chain's base rows, the module's verify rows (gas_from names both)
    let t = setup(0, |p, _| {
        p.gas.verify.clear();
        p.gas_opt_in = vec!["vault".into()];
        p.registry = Some(REG.into());
    })
    .await;
    fake_chain::p256_by_precompile(&t.chain, REG, true);
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = quote(&t, p.clone(), None).await.unwrap();
    assert_eq!(
        q.gas_from,
        Some(GasSources {
            base: GasFrom::Chain,
            verify: GasFrom::Module("vault".into())
        })
    );
    assert_eq!(
        q.gas_limit,
        gas::with_margin(100_000 + 21_000 + 64 * len(&p))
    );
    // the app's figure: no table row (nothing opted in), named `App`
    let t = setup(0, src(&[], false)).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = quote(&t, p.clone(), Some(500_000)).await.unwrap();
    assert_eq!(q.gas_from, Some(GasSources::both(GasFrom::App)));
    assert_eq!(
        q.gas_limit,
        gas::with_margin(500_000 + 21_000 + 64 * len(&p))
    );
    assert_eq!(q.gas, Some(q.gas_limit));
    // ... refused above `max_gas` (control: at it), and without it the self-relay is unquoted
    let max = t.sdk.limits.max_gas.unwrap();
    assert_eq!(
        code(quote(&t, p.clone(), Some(max + 1)).await),
        "GasAboveTxCap"
    );
    assert_ne!(code(quote(&t, p.clone(), Some(max)).await), "GasUnquoted");
    assert_eq!(code(quote(&t, p, None).await), "GasUnquoted");
    assert_eq!(signs(&t), 0);
}

/// The gas-table rulings (owner 2026-11-19): the gateway quote carries the gas figure and its source for the user and the app
/// (`gas_limit` and `max_cost` stay 0: the holder sends no transaction), and without a figure it reports the gas as unquoted
/// (`gas: None`) and is not refused; an app's figure above `Limits::max_gas` is `GasAboveTxCap` there too.
#[tokio::test(flavor = "multi_thread")]
async fn gateway_quote_carries_gas_or_reports_it_unquoted() {
    // an app's figure above `Limits::max_gas` is refused on the gateway path too, by name (the total cap; control: at it)
    let t = setup(1, |_, l| l.max_gas = Some(1 << 24)).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let op = t.sdk.op();
    let app = |g: u64| op.quote_with_gas(p.clone(), SubmitPath::Gateway, g);
    assert_eq!(code(app((1 << 24) + 1).await), "GasAboveTxCap");
    assert_eq!(code(app(1 << 24).await), "Ok");
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = gateway_quote(&t, &p).await;
    let len = submit::unsigned(&p).unwrap().calldata.len() as u64;
    assert_eq!(q.gas, Some(gas::with_margin(100_000 + 21_000 + 64 * len)));
    assert_eq!(q.gas_from, Some(GasSources::both(GasFrom::Chain)));
    assert_eq!((q.gas_limit, q.max_cost.as_str()), (0, "0"));
    let t = setup(1, |p, _| p.gas = Default::default()).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = gateway_quote(&t, &p).await;
    assert_eq!(
        (q.gas, q.gas_from.clone()),
        (None, None),
        "unquoted, not refused"
    );
    t.sdk.op().submit(p, q).await.unwrap();
    assert_eq!(signs(&t), 1, "the relayed submit goes on");
}

/// A `Linea` chain of the fake, its signers' bytes counted, and what its node asks: `prio` as the fee a send then offers.
async fn linea(gateways: usize, prio: u128) -> T {
    let t = setup(gateways, |p, _| {
        p.l1_fee = Some(crate::L1Fee::Linea);
        p.registry = Some(REGISTRY.into());
        p.gas_opt_in = vec![gas::REFERENCE.into()];
        for v in &mut p.gas.verify {
            v.sig_bytes = 6_000;
        }
    })
    .await;
    t.chain.lock().unwrap().linea = Some(fake_chain::linea_asks(prio));
    t
}

/// docs/clients/scaas-sdk.md#linea-local-quote, points 4 and 5, of an operation that decrypts nothing: sent at the confirmed cost with the
/// chain's fees as they are, also where the quote's were higher; above it nothing leaves, the row holds the new quote, and the payer's
/// next quote takes the nonce it did not use. The new quote confirmed sends it at a nonce read then.
#[tokio::test(flavor = "multi_thread")]
async fn linea_raise_needs_the_persons_word() {
    let t = linea(0, 1_000).await;
    let quoted = async |lane: &str| {
        let p = prepare(&t, cancel(&t, "token", TOKEN, lane, "0")).await;
        let path = SubmitPath::SelfRelay { payer: payer(&t) };
        let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
        (p, q)
    };
    let ask = |n| t.chain.lock().unwrap().linea = Some(fake_chain::linea_asks(n));
    let fees = |raw: &str| {
        let raw = unhex(raw).unwrap();
        [1, 2, 3].map(|n| fake_chain::rlp_uint_at(&raw[1..], n))
    };
    // what it says is at or below the confirmed cost
    let (p, q) = quoted("5").await;
    let first = q.tx_nonce;
    ask(900);
    t.sdk.op().submit(p, q.clone()).await.unwrap();
    let sent = sent_txs(&t, 1).await;
    assert_eq!(fees(&sent[0]), [first, 900, 900]);

    ask(1_000);
    let (p, q) = quoted("6").await;
    assert_eq!(q.tx_nonce, first + 1);
    ask(1_001);
    let id = t.sdk.op().submit(p, q.clone()).await.unwrap();
    let row = state::row(&t.sdk, &id).await.unwrap();
    assert_eq!((&row.raw, row.tx_nonce), (&None, None), "nothing of it");
    assert!(row.holds_nonce(), "never told as not sent");
    let new = t.sdk.op().raised_quote(id.clone()).await.unwrap().unwrap();
    assert_eq!(new.max_cost, (q.gas_limit * 1_001).to_string());
    assert_eq!(new.gas_limit, q.gas_limit, "the control: the fee alone");
    assert_eq!(t.sdk.op().resume().await.unwrap(), 0, "nor by itself");

    // the nonce is the next one's, which is sent; the confirmed one then takes another
    ask(1_000);
    let (p, other) = quoted("7").await;
    assert_eq!(other.tx_nonce, first + 1, "not used");
    t.sdk.op().submit(p, other).await.unwrap();
    sent_txs(&t, 2).await;
    ask(1_001);
    t.sdk.op().resend(id.clone(), new).await.unwrap();
    let sent = sent_txs(&t, 3).await;
    assert_eq!(fees(&sent[2]), [first + 2, 1_001, 1_001]);
    let row = state::row(&t.sdk, &id).await.unwrap();
    assert_eq!((row.raised, row.refusal), (None, None));
}

/// Point 4 at a gateway operation's self-relay `resend`: above the confirmed cost nothing is signed or sent, and the row stays the
/// gateway's, beside the new quote.
#[tokio::test(flavor = "multi_thread")]
async fn linea_raise_at_a_resend_leaves_the_gateways_row() {
    let t = linea(1, 1_000).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let own = t.sdk.op().quote(p.clone(), path).await.unwrap();
    let id = t
        .sdk
        .op()
        .submit(p.clone(), gateway_quote(&t, &p).await)
        .await
        .unwrap();
    bodies(&t, 1).await;
    let was = state::when(&t.sdk, &id, |r| r.state == "sent").await;
    t.chain.lock().unwrap().linea = Some(fake_chain::linea_asks(1_001));
    let r = t.sdk.op().resend(id.clone(), own.clone()).await;
    let Err(SdkError::QuoteRaised(new)) = r else {
        panic!("{r:?}");
    };
    assert_eq!(new.max_fee_per_gas, "1001");
    let now = state::row(&t.sdk, &id).await.unwrap();
    assert_eq!((&now.path, &now.state), (&was.path, &was.state));
    assert!(now.raw.is_none() && t.chain.lock().unwrap().sent.is_empty());
    let kept = t.sdk.op().raised_quote(id.clone()).await.unwrap();
    assert_eq!(kept, Some(*new.clone()));
    // its gateway still takes it, and so does the payer once the new quote is confirmed
    let to_gateway = gateway_quote(&t, &p2(&t).await).await;
    t.sdk.op().resend(id.clone(), to_gateway).await.unwrap();
    bodies(&t, 2).await;
    t.sdk.op().resend(id, *new).await.unwrap();
    sent_txs(&t, 1).await;
}

/// The same new quote confirmed after the payer sent something else at the nonce it was quoted with: signed at the nonce read then, whose
/// transaction takes nobody's place.
#[tokio::test(flavor = "multi_thread")]
async fn linea_raise_of_a_gateways_row_is_signed_at_a_nonce_read_then() {
    let t = linea(1, 1_000).await;
    let path = || SubmitPath::SelfRelay { payer: payer(&t) };
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let own = t.sdk.op().quote(p.clone(), path()).await.unwrap();
    let g = gateway_quote(&t, &p).await;
    let id = t.sdk.op().submit(p, g).await.unwrap();
    bodies(&t, 1).await;
    let ask = |n| t.chain.lock().unwrap().linea = Some(fake_chain::linea_asks(n));
    ask(1_001);
    let r = t.sdk.op().resend(id.clone(), own).await;
    let Err(SdkError::QuoteRaised(new)) = r else {
        panic!("{r:?}");
    };
    ask(1_000);
    let other = p2(&t).await;
    let q = t.sdk.op().quote(other.clone(), path()).await.unwrap();
    assert_eq!(q.tx_nonce, new.tx_nonce, "nobody used it");
    t.sdk.op().submit(other, q).await.unwrap();
    sent_txs(&t, 1).await;
    ask(1_001);
    t.sdk.op().resend(id.clone(), *new.clone()).await.unwrap();
    sent_txs(&t, 2).await;
    let row = state::row(&t.sdk, &id).await.unwrap();
    assert_eq!(row.tx_nonce, Some(new.tx_nonce + 1));
}

/// Another prepared operation, for a quote of the gateway path.
async fn p2(t: &T) -> Arc<Prepared> {
    prepare(t, cancel(t, "token", TOKEN, "8", "0")).await
}

/// Point 5, the control: a call no subject signed for the lane (a group's registration, no operation row) is answered the new quote,
/// leaves no row, and its payer's nonce is the next quote's.
#[tokio::test(flavor = "multi_thread")]
async fn linea_raise_of_a_registration_leaves_no_row() {
    let t = linea(0, 1_000).await;
    let (d, _) = bls_group(&[0, 1], 2);
    let op = t.sdk.op();
    let parts = || [0, 1].map(|a| op.bls_multi_pop_part(bls_member(&t, &d, a)).unwrap());
    let ask = async || {
        let to = "local".to_owned();
        op.quote_register_bls_multi(to, d.clone(), payer(&t)).await
    };
    let q = ask().await.unwrap();
    t.chain.lock().unwrap().linea = Some(fake_chain::linea_asks(1_001));
    let send = async |q| {
        let to = "local".to_owned();
        op.register_bls_multi(to, d.clone(), parts().to_vec(), q)
            .await
    };
    let Err(SdkError::QuoteRaised(new)) = send(q.clone()).await else {
        panic!("sent above the confirmed cost");
    };
    assert!(t.chain.lock().unwrap().sent.is_empty());
    assert!(state::rows(&t.sdk).await.unwrap().is_empty());
    assert_eq!(ask().await.unwrap().tx_nonce, q.tx_nonce);
    send(*new).await.unwrap();
    sent_txs(&t, 1).await;
}

/// Ruling A (P1-1): sign → write the row → simulate → send. A simulation that reverts (or needs more gas than the confirmed
/// quote) after the endpoint saw the signed calldata leaves the operation tracked (`SimRefused`), never an error of `submit`
/// with no row; it is not sent, not sent again at restart, and another relayer landing the recorded calldata makes it
/// `Landed`.
#[tokio::test(flavor = "multi_thread")]
async fn sim_refused_is_written_and_followed() {
    for revert in [true, false] {
        let t = setup(0, |_, _| {}).await;
        let sub = t.sdk.subscribe();
        let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
        let q = t
            .sdk
            .op()
            .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        if revert {
            t.chain.lock().unwrap().call_revert = true;
        } else {
            // the signed form needs more than the limit sent (the quote's, raised by G3 for the signature's bytes, which the
            // fixture's `sig_bytes` of 0 left out: below twice the quote's, asserted below)
            t.chain.lock().unwrap().gas = q.gas_limit * 2;
        }
        let op = t
            .sdk
            .op()
            .submit(p.clone(), q.clone())
            .await
            .expect("a refused simulation is no error");
        assert_eq!(
            event(&sub, &op).await,
            OpState::InFlight {
                detail: InFlight::SimRefused
            }
        );
        let row = state::row(&t.sdk, &op).await.unwrap();
        assert_eq!(
            (row.digest.as_str(), row.state.as_str(), row.detail.as_str()),
            (p.id().as_str(), "signed", "SimRefused")
        );
        // EXTRA (i): the reason kept: the endpoint's revert text, or the gas above the signed limit
        let why = t
            .sdk
            .op()
            .refusal(op.clone())
            .await
            .unwrap()
            .expect("a reason");
        if revert {
            assert!(!why.is_empty() && !why.contains("gas limit"), "{why}");
        } else {
            assert!(why.contains("above the signed gas limit"), "{why}");
        }
        assert!(row.gas_limit < Some(q.gas_limit * 2));
        // EXTRA (l): nothing was broadcast, so the payer's next quote takes the refused nonce again (no gap)
        {
            let mut c = t.chain.lock().unwrap();
            c.call_revert = false;
            c.gas = 100_000;
        }
        let p2 = prepare(&t, cancel(&t, "token", TOKEN, "6", "0")).await;
        let q2 = t
            .sdk
            .op()
            .quote(p2, SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        assert_eq!(q2.tx_nonce, q.tx_nonce, "the refused nonce given back");
        // what the endpoint saw: the signed calldata, after the row was written
        assert!(t
            .chain
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|b| b.contains("eth_call") && b.contains(&row.calldata[2..])));
        assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
        let again = open(t.store.clone(), t.chain_profile.clone(), Limits::default()).await;
        assert_eq!(again.op().resume().await.unwrap(), 0, "not sent at restart");
        // another relayer lands the recorded calldata: the operation follows to the chain fact
        {
            let mut c = t.chain.lock().unwrap();
            let n = c.finalized;
            c.logs.push(executed_log(TOKEN, &row.digest, n, false));
            c.nonces.insert(TOKEN.into(), 1);
        }
        assert!(matches!(
            t.sdk.op().state(op).await.unwrap(),
            OpState::Landed { .. }
        ));
    }
    // the row write fails: an error, and the signed calldata never reached an endpoint (nothing signed left the SDK)
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let sig = signature_of(&p);
    let q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    t.store.fail_state.store(true, SeqCst);
    assert_eq!(code(t.sdk.op().submit(p, q).await), "VaultIo");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !t.chain
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|b| b.contains(&sig)),
        "the signature reached an endpoint before its row was written"
    );
    // control: within the quote it is sent
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    t.chain.lock().unwrap().gas = q.gas_limit;
    t.sdk.op().submit(p, q).await.unwrap();
    sent_txs(&t, 1).await;
}

/// The answer of an endpoint that knows `row`'s own transaction, not mined.
fn known_tx(row: &state::Row) -> Value {
    json!({"result": {"hash": row.tx_id, "type": "0x2", "chainId": "0x7a69", "nonce": "0x0",
        "gas": "0x5208", "maxFeePerGas": "0x8", "maxPriorityFeePerGas": "0x1", "gasPrice": "0x8", "to": TOKEN,
        "value": "0x0", "accessList": [], "input": row.calldata, "r": "0x1", "s": "0x1", "yParity": "0x0", "v": "0x0",
        "from": row.payer, "blockHash": null, "blockNumber": null, "transactionIndex": null}})
}

/// A resend looks for its own transaction first: known to an endpoint, it is not simulated over a state that holds it, and the
/// same bytes go out again. Control: unknown, the simulation refuses it and nothing goes out.
#[tokio::test(flavor = "multi_thread")]
async fn a_known_transaction_is_not_simulated_again() {
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
    let op = t.sdk.op().submit(p, q.clone()).await.unwrap();
    sent_txs(&t, 1).await;
    let row = state::when(&t.sdk, &op, |r| r.state == "sent").await;
    t.chain.lock().unwrap().call_revert = true;
    for (known, detail) in [(false, "SimRefused"), (true, "Sent")] {
        let tx = known_tx(&row);
        t.chain.lock().unwrap().on_rpc = Some(Arc::new(move |_, r| {
            (known && r["method"] == "eth_getTransactionByHash").then(|| tx.clone())
        }));
        t.sdk.op().resend(op.clone(), q.clone()).await.unwrap();
        let row = state::row(&t.sdk, &op).await.unwrap();
        assert_eq!(row.detail, detail, "{known}");
    }
    let sent = sent_txs(&t, 2).await;
    assert_eq!(sent.len(), 2, "the known one alone goes out again");
    assert_eq!(sent[0], sent[1], "the same bytes");
}

/// ARCH-POS-0015: a transaction one endpoint knows still goes to every endpoint, one that dropped it included; and whatever they
/// answer (mined already, so its nonce is too low), the row is `sent` and holds no refusal.
#[tokio::test(flavor = "multi_thread")]
async fn a_known_transaction_still_goes_to_every_endpoint() {
    let other = fake();
    let url = serve(other.clone()).await;
    let t = setup(0, |p, _| p.rpc.push(endpoint(&url))).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
    let op = t.sdk.op().submit(p, q.clone()).await.unwrap();
    let row = state::when(&t.sdk, &op, |r| r.state == "sent").await;
    let raw = std::mem::take(&mut other.lock().unwrap().sent);
    assert_eq!(raw.len(), 1, "the first send reached both");
    let tx = known_tx(&row);
    t.chain.lock().unwrap().on_rpc = Some(Arc::new(move |_, r| {
        (r["method"] == "eth_getTransactionByHash").then(|| tx.clone())
    }));
    t.sdk.op().resend(op.clone(), q.clone()).await.unwrap();
    assert_eq!(other.lock().unwrap().sent, raw, "the one that dropped it");
    let tx = known_tx(&row);
    for c in [&t.chain, &other] {
        let tx = tx.clone();
        c.lock().unwrap().on_rpc = Some(Arc::new(move |_, r| match r["method"].as_str() {
            Some("eth_getTransactionByHash") => Some(tx.clone()),
            Some("eth_sendRawTransaction") => {
                Some(json!({"error": {"code": -32000, "message": "nonce too low"}}))
            }
            _ => None,
        }));
    }
    t.sdk.op().resend(op.clone(), q).await.unwrap();
    let row = state::row(&t.sdk, &op).await.unwrap();
    let got = (row.state.as_str(), row.detail.as_str(), &row.refusal);
    assert_eq!(got, ("sent", "Sent", &None));
}

/// OPL-0005: an operation in flight without a lane, whatever its entry, holds a debit of its account until its last block has
/// passed or its own transaction is final, and never makes the debit an error. Each row is made by hand; the holder's PQZ roll-over,
/// which the SDK prepares, stops holding by its counter too (tests/confidential_pqz.rs). The word at Zether's counters is moved: read for a PQZ row, it would end it.
#[cfg(all(feature = "pqz", feature = "zether"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_row_without_a_lane_holds_until_its_last_block() {
    use super::row::{Ends, PoolRow};
    use crate::confidential::{hold, words};
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
    let op = t.sdk.op().submit(p, q).await.unwrap();
    sent_txs(&t, 1).await;
    let sent = state::when(&t.sdk, &op, |r| r.state == "sent").await;
    let ua = [0x2a; 32];
    let account = words::map_slot(&ua, &words::add(&zether_prover::state::ROOT, 8));
    let counters = (TOKEN.to_lowercase(), hex(&words::add(&account, 4)));
    t.chain
        .lock()
        .unwrap()
        .storage
        .insert(counters, hex(&[0xff; 32]));
    let last = t.chain.lock().unwrap().finalized + 5;
    let deposit = PoolRow {
        paid: None,
        ends: Ends::Deposit {
            ua: hex(&ua),
            label: hex(&[1; 32]),
            leaf: hex(&[2; 32]),
            hidden: true,
            counter: 0,
        },
        from: (0, 0),
        until: last,
        attempt: None,
        signer: None,
        variants: vec![],
    };
    let (one, until) = (hex(&ua), last.to_string());
    let roll = serde_json::json!({"ua": one, "keyVersion": "1", "n": "3"});
    let signed = serde_json::json!({"ua": one, "keyVersion": "1", "rollSeq": "0", "n": "3", "skip": [], "validUntilBlock": until});
    let batch = serde_json::json!({"uas": [one]});
    for (kind, entry, message, pool, ends) in [
        ("pqz", "mtxRollOver", &roll, None, false),
        ("pqz", "mtxRollOverSigned", &signed, None, true),
        // made by hand: the PQZ pool's own deposit has its UA's lane (tests/confidential_pqz_pool.rs)
        ("pqz", "mtxPoolDepositHidden", &batch, Some(deposit), true),
        ("zether", "mtxRollOver", &roll, None, false),
        ("zether", "mtxRollOverBatch", &batch, None, false),
    ] {
        let mut row = sent.clone();
        (row.kind, row.entry, row.message) = (kind.into(), entry.into(), message.clone());
        (row.from, row.pool, row.state) = (String::new(), pool, "imported".into());
        (row.tx_id, row.payer, row.tx_nonce) = (None, None, None);
        let held = |r: state::Row, at: u64| {
            let (sdk, chain, ua) = (t.sdk.clone(), t.chain.clone(), ua);
            async move {
                {
                    let mut c = chain.lock().unwrap();
                    (c.finalized, c.head) = (at, at.max(c.head));
                }
                state::put(&sdk, &r).await.unwrap();
                let token: [u8; 20] = unhex(TOKEN).unwrap().try_into().unwrap();
                let lane = Some(alloy::primitives::U256::ZERO);
                let held = hold::debit(&sdk, &r.chain, (&token, &r.kind), &ua, lane).await;
                held.unwrap().live().0.len() == 1
            }
        };
        assert!(held(row.clone(), last).await, "{kind} {entry}: in flight");
        let after = held(row.clone(), last + 1).await;
        assert_eq!(after, !ends, "{kind} {entry}: after its last block");
        if row.pool.is_none() {
            (row.tx_id, row.payer) = (sent.tx_id.clone(), sent.payer.clone());
            row.tx_nonce = sent.tx_nonce;
            assert!(held(row.clone(), last).await, "{kind} {entry}: sent");
            let id = sent.tx_id.clone().unwrap();
            t.chain.lock().unwrap().receipts.insert(id.clone(), true);
            let after = held(row, last).await;
            assert!(!after, "{kind} {entry}: its transaction is final");
            t.chain.lock().unwrap().receipts.remove(&id);
        }
    }
}

/// Reviews R2-B-1, R2-X-1 (EXTRA (l)'s give-back): a refused self-relay's `resend` that is broadcast holds its nonce again;
/// a broadcast row whose `resend` is refused at its simulation keeps it (it may be in a mempool); a refused row whose nonce
/// another write took since is not broadcast again (`PreparedStale`). The fake endpoint's pending nonce is always 0, so the
/// session's floor decides each quote's nonce.
#[tokio::test(flavor = "multi_thread")]
async fn a_given_back_nonce_is_held_again_once_broadcast() {
    let t = setup(0, |_, _| {}).await;
    // `submit` sends in a task of its own: each send's event is awaited before the next quote
    let sub = t.sdk.subscribe();
    let quote = |p: Arc<Prepared>| {
        let sdk = t.sdk.clone();
        let payer = payer(&t);
        async move {
            sdk.op()
                .quote(p, SubmitPath::SelfRelay { payer })
                .await
                .unwrap()
        }
    };
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = quote(p.clone()).await;
    t.chain.lock().unwrap().call_revert = true;
    let a = t.sdk.op().submit(p, q.clone()).await.unwrap();
    event(&sub, &a).await;
    let n = q.tx_nonce;
    // control: given back
    let p2 = prepare(&t, cancel(&t, "token", TOKEN, "6", "0")).await;
    assert_eq!(
        quote(p2.clone()).await.tx_nonce,
        n,
        "the refused nonce given back"
    );
    // the condition clears: its resend broadcasts the stored bytes, nonce n, and the next quote is above it
    t.chain.lock().unwrap().call_revert = false;
    t.sdk.op().resend(a.clone(), q.clone()).await.unwrap();
    sent_txs(&t, 1).await;
    assert_eq!(
        quote(p2.clone()).await.tx_nonce,
        n + 1,
        "a broadcast resend holds its nonce"
    );
    // the broadcast row resent again and refused at its simulation: its nonce stays held
    t.chain.lock().unwrap().call_revert = true;
    t.sdk.op().resend(a.clone(), q.clone()).await.unwrap();
    let row = state::row(&t.sdk, &a).await.unwrap();
    assert_eq!(
        (row.state.as_str(), row.detail.as_str()),
        ("sent", "SimRefused")
    );
    assert_eq!(
        quote(p2).await.tx_nonce,
        n + 1,
        "a sent row's refused resend gives nothing back"
    );
    // another refused row (nonce n + 1, given back), then a write that takes n + 1: the refused row is not broadcast again
    let p3 = prepare(&t, cancel(&t, "token", TOKEN, "7", "0")).await;
    let q3 = quote(p3.clone()).await;
    let b = t.sdk.op().submit(p3, q3.clone()).await.unwrap();
    event(&sub, &b).await;
    assert_eq!(q3.tx_nonce, n + 1);
    t.chain.lock().unwrap().call_revert = false;
    let p4 = prepare(&t, cancel(&t, "token", TOKEN, "8", "0")).await;
    let q4 = quote(p4.clone()).await;
    assert_eq!(q4.tx_nonce, n + 1, "given back");
    t.sdk.op().submit(p4, q4).await.unwrap();
    sent_txs(&t, 2).await;
    assert_eq!(
        code(t.sdk.op().resend(b, q3).await),
        "PreparedStale",
        "its nonce taken by a later write"
    );
    assert_eq!(t.chain.lock().unwrap().sent.len(), 2, "nothing more sent");
}

/// Reviews R3-B-1, R3-X-1: a refused row whose nonce was never given back (a later write of its payer was signed before its
/// refusal came, so the floor was above its nonce plus one) and never taken is broadcast again by its `resend`: its stored
/// transaction is the only one that can fill the gap; `PreparedStale` is for a given-back nonce a later write took.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_nonce_never_given_back_is_resent() {
    let t = setup(0, |_, _| {}).await;
    let sub = t.sdk.subscribe();
    let quote = |p: Arc<Prepared>| {
        let sdk = t.sdk.clone();
        let payer = payer(&t);
        async move {
            sdk.op()
                .quote(p, SubmitPath::SelfRelay { payer })
                .await
                .unwrap()
        }
    };
    // a first write sent: the session holds the payer's floor
    let p0 = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q0 = quote(p0.clone()).await;
    t.sdk.op().submit(p0, q0).await.unwrap();
    sent_txs(&t, 1).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "6", "0")).await;
    let q = quote(p.clone()).await;
    let n = q.tx_nonce;
    // a later write of the payer signed at n + 1 before this one's simulation answers: the floor n + 2
    {
        let mut f = t.sdk.sent_nonces.lock().unwrap();
        assert_eq!(f.len(), 1);
        for v in f.values_mut() {
            *v = n + 2;
        }
    }
    t.chain.lock().unwrap().call_revert = true;
    let a = t.sdk.op().submit(p, q.clone()).await.unwrap();
    event(&sub, &a).await;
    let row = state::row(&t.sdk, &a).await.unwrap();
    assert_eq!(
        (row.state.as_str(), row.detail.as_str()),
        ("signed", "SimRefused")
    );
    // nothing took n: the resend broadcasts the stored bytes
    t.chain.lock().unwrap().call_revert = false;
    t.sdk.op().resend(a, q).await.unwrap();
    sent_txs(&t, 2).await;
}

/// Review B-3 (2026-12-26): a payer nonce signed for a send whose row was not written goes back: the payer's next quote takes it
/// again. One whose row is written stays taken.
#[tokio::test(flavor = "multi_thread")]
async fn a_nonce_no_row_names_goes_back() {
    let t = setup(0, |_, _| {}).await;
    let send = |lane: &'static str| {
        let t = &t;
        async move {
            let p = prepare(t, cancel(t, "token", TOKEN, lane, "0")).await;
            let path = SubmitPath::SelfRelay { payer: payer(t) };
            let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
            let n = q.tx_nonce;
            (n, code(t.sdk.op().submit(p, q).await))
        }
    };
    t.store.fail_state.store(true, SeqCst);
    let (n, r) = send("5").await;
    assert_ne!(r, "Ok");
    t.store.fail_state.store(false, SeqCst);
    assert!(state::rows(&t.sdk).await.unwrap().is_empty());
    assert_eq!(send("6").await, (n, "Ok"), "given back");
    assert_eq!(send("7").await, (n + 1, "Ok"), "taken");
}

/// Reviews R2-E-1, R2-F-1: `Op::refusal` answers at most [`state::REFUSAL_MAX`] characters and no control character, whatever
/// the row holds (a row of a crafted import, a store written by another build); the control, an endpoint's plain words as kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_is_cut_and_cleaned_on_read() {
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    t.chain.lock().unwrap().call_revert = true;
    let sub = t.sdk.subscribe();
    let op = t.sdk.op().submit(p, q).await.unwrap();
    event(&sub, &op).await;
    let mut row = state::row(&t.sdk, &op).await.unwrap();
    row.refusal = Some("MissingRole(1)".into());
    state::put(&t.sdk, &row).await.unwrap();
    assert_eq!(
        t.sdk.op().refusal(op.clone()).await.unwrap().as_deref(),
        Some("MissingRole(1)"),
        "control"
    );
    // review R3-E-1: the format characters a lying endpoint may send (a right-to-left override, an isolate, zero-width)
    row.refusal = Some("send\u{202e}lla\u{2066}x\u{2069}\u{200b}y\u{feff}".into());
    state::put(&t.sdk, &row).await.unwrap();
    assert_eq!(
        t.sdk.op().refusal(op.clone()).await.unwrap().as_deref(),
        Some("sendllaxy")
    );
    // review R4-E-1: the Arabic letter mark and the line and paragraph separators (a forged second log line)
    row.refusal = Some("a\u{061c}b\u{2028}forged\u{2029}c".into());
    state::put(&t.sdk, &row).await.unwrap();
    assert_eq!(
        t.sdk.op().refusal(op.clone()).await.unwrap().as_deref(),
        Some("abforgedc")
    );
    row.refusal = Some(format!(
        "\u{1b}]52;c;x\u{7}{}",
        "a".repeat(state::REFUSAL_MAX * 4)
    ));
    state::put(&t.sdk, &row).await.unwrap();
    let why = t.sdk.op().refusal(op).await.unwrap().unwrap();
    assert!(
        why.chars().count() <= state::REFUSAL_MAX && !why.chars().any(char::is_control),
        "{} {:?}",
        why.len(),
        &why[..8]
    );
}

/// Reviews R2-B-2, R2-X-3, R2-B-3 and spec 2026-12-21-pq-kind-path KP-13: each PQ verify kind's path read at its own
/// verifier, the answer per kind (never one for the operation), the Falcon kinds read as the ML-DSA ones; without a
/// registry to read, no kind on a precompile (the safe side); a `verifierOf` or `PRECOMPILE()` read that does not decode, that
/// kind's software path only. The controls: every kind on its precompile, and another kind (nothing read). A P-256 kind's verifier
/// answers a `bool`: the word 1 alone is its precompile, and the chain's 0x100 is never asked, a verifier's path being its own.
#[tokio::test(flavor = "multi_thread")]
async fn pq_verify_path_is_read_per_kind() {
    const REG: &str = "0x00000000000000000000000000000000000000ab";
    const V44: &str = "0x00000000000000000000000000000000000000c0";
    const V65: &str = "0x00000000000000000000000000000000000000c1";
    const V87: &str = "0x00000000000000000000000000000000000000c2";
    const F512: &str = "0x00000000000000000000000000000000000000d1";
    const F1024: &str = "0x00000000000000000000000000000000000000d2";
    const WEB: &str = "0x00000000000000000000000000000000000000e1";
    const P: &str = "0x00000000000000000000000000000000000000e2";
    let t = setup(0, |p, _| p.registry = Some(REG.into())).await;
    let (_, _, pool) = evm(&t.sdk, "local").unwrap();
    let set = |to: &str, prefix: String, out: String| {
        let mut c = t.chain.lock().unwrap();
        c.answers.retain(|(a, p, _)| !(a == to && *p == prefix));
        c.answers.push((to.into(), prefix, out));
    };
    let sel = |s: &str| fake_chain::keccak_hex(s.as_bytes())[..10].to_string();
    let verifier = |kind: u16, out: String| {
        set(
            REG,
            format!("{}{kind:064x}", sel("verifierOf(uint16)")),
            out,
        )
    };
    let precompile = |v: &str, p: u64| set(v, sel("PRECOMPILE()"), format!("0x{p:064x}"));
    for (k, v, p) in [
        (0x0130, V44, 0x12),
        (0x0131, V65, 0x13),
        (0x0134, V87, 0x14),
        (0x0132, F512, 0x15),
        (0x0135, F1024, 0x16),
        (0x0100, WEB, 1),
        (0x0101, P, 1),
    ] {
        verifier(k, format!("0x{:0>64}", &v[2..]));
        precompile(v, p);
    }
    let on = |reg: Option<&'static str>, kinds: &'static [u16]| {
        let pool = pool.clone();
        async move { crate::line::precompiled(&pool, reg, kinds).await }
    };
    let all = [0x0130, 0x0131, 0x0132, 0x0134, 0x0135];
    assert_eq!(
        on(Some(REG), &[0x0135, 0x0131, 0x0134, 0x0132, 0x0130, 0x0131]).await,
        all,
        "control: every kind on its precompile"
    );
    assert!(
        on(Some(REG), &[0x0001, 0x0102]).await.is_empty(),
        "control: a kind of one path"
    );
    assert!(
        on(None, &[0x0131, 0x0132]).await.is_empty(),
        "R2-B-2 (a): no registry read"
    );
    // KP-13: mldsa65 on its precompile, mldsa44 on the cache: each its own answer, also asked together
    precompile(V44, 0);
    assert_eq!(on(Some(REG), &[0x0131, 0x0130]).await, [0x0131], "per kind");
    assert_eq!(on(Some(REG), &[0x0130]).await, [0u16; 0], "mldsa44 alone");
    assert_eq!(on(Some(REG), &[0x0131]).await, [0x0131], "mldsa65 alone");
    precompile(V44, 0x12);
    // KP-13: fndsa512 on a precompile, fndsa1024 on Solidity
    precompile(F1024, 0);
    assert_eq!(
        on(Some(REG), &[0x0132, 0x0135]).await,
        [0x0132],
        "Falcon per kind"
    );
    precompile(F1024, 0x16);
    // R2-B-3: a read that does not decode is that kind's software path only
    set(V65, sel("PRECOMPILE()"), "0x".into());
    assert_eq!(
        on(Some(REG), &[0x0131, 0x0130]).await,
        [0x0130],
        "PRECOMPILE() unreadable"
    );
    precompile(V65, 0x13);
    verifier(0x0131, "0x".into());
    assert_eq!(
        on(Some(REG), &[0x0131, 0x0130]).await,
        [0x0130],
        "verifierOf unreadable"
    );
    verifier(0x0132, "0x".into());
    assert_eq!(
        on(Some(REG), &[0x0132, 0x0135]).await,
        [0x0135],
        "a Falcon read failed: Solidity"
    );
    // the P-256 kinds, each by its own verifier: false, or a word that is no `bool`, is Solidity
    let p256 = crate::line::P256;
    assert_eq!(on(Some(REG), &[0x0101, 0x0100]).await, p256, "both");
    for no in [0, 2, 0x12] {
        precompile(P, no);
        assert_eq!(on(Some(REG), &[0x0100, 0x0101]).await, [0x0100], "{no}");
    }
    precompile(P, 1);
    set(WEB, sel("PRECOMPILE()"), "0x".into());
    assert_eq!(on(Some(REG), &[0x0100, 0x0101]).await, [0x0101], "unread");
    assert!(on(None, &[0x0100, 0x0101]).await.is_empty(), "no registry");
    let c = t.chain.lock().unwrap();
    let asked = |r: &String| r.contains("0x0000000000000000000000000000000000000100");
    assert!(!c.requests.iter().any(asked), "the chain's 0x100");
}

/// The same operation of a P-256 key on two registries whose verifiers differ in `PRECOMPILE()` alone: the quotes differ by the reference
/// table's two rows of the check, in both figures; a chain profile without a registry is quoted as Solidity.
#[tokio::test(flavor = "multi_thread")]
async fn a_p256_quote_reads_the_verifiers_own_path() {
    let quoted = async |has: Option<bool>| {
        let t = setup(0, |p, _| {
            p.gas = gas::with_tx(Default::default());
            p.gas_opt_in = vec![gas::REFERENCE.into()];
            p.registry = has.map(|_| REGISTRY.into());
        })
        .await;
        if let Some(on) = has {
            fake_chain::p256_by_precompile(&t.chain, REGISTRY, on);
        }
        let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
        let path = SubmitPath::SelfRelay { payer: payer(&t) };
        let q = t.sdk.op().quote(p, path).await.unwrap();
        (q.regular_gas, gas::without_margin(q.gas.unwrap()))
    };
    let (has, none) = (quoted(Some(true)).await, quoted(Some(false)).await);
    assert_eq!(quoted(None).await, none, "no registry");
    let rows = crate::GasTable::parse_own(gas::reference_file())
        .unwrap()
        .rows;
    let of = |pre| {
        gas::verify_row(&rows, 0x0101, None, pre, false)
            .unwrap()
            .gas
    };
    let more = of(false) - of(true);
    assert_eq!((none.0 - has.0, none.1 - has.1), (more, more));
}

/// Review S-4 (KP-13): `precompiled_for` reads the chain for the signer's kind and the attached signature's: a signer
/// kind on its precompile is named, the same kind off it is not (the chain read, never every kind assumed); a non-PQ
/// signer with nothing attached reads nothing; an attached signature of unknown kind reads every kind of two paths.
#[tokio::test(flavor = "multi_thread")]
async fn precompiled_for_reads_the_signer_and_the_attached_kind() {
    const REG: &str = "0x00000000000000000000000000000000000000ab";
    let t = setup(0, |p, _| p.registry = Some(REG.into())).await;
    let (chain_profile, _, _) = evm(&t.sdk, "local").unwrap();
    let set = |to: &str, prefix: String, out: String| {
        let mut c = t.chain.lock().unwrap();
        c.answers.retain(|(a, p, _)| !(a == to && *p == prefix));
        c.answers.push((to.into(), prefix, out));
    };
    let sel = |s: &str| fake_chain::keccak_hex(s.as_bytes())[..10].to_string();
    let all = [0x0130u16, 0x0131, 0x0132, 0x0134, 0x0135];
    for (i, k) in all.iter().enumerate() {
        let v = format!("0x{:040x}", 0xc0 + i);
        set(
            REG,
            format!("{}{k:064x}", sel("verifierOf(uint16)")),
            format!("0x{:0>64}", &v[2..]),
        );
        set(&v, sel("PRECOMPILE()"), format!("0x{:064x}", 0x12 + i));
    }
    fake_chain::p256_by_precompile(&t.chain, REG, true);
    let null = Value::Null;
    let of = |signer: u16, extra: Value| {
        let (sdk, chain_profile) = (t.sdk.clone(), chain_profile.clone());
        async move {
            super::gas::precompiled_for(&sdk, &chain_profile, signer, &[], &extra, &Value::Null)
                .await
                .unwrap()
        }
    };
    assert_eq!(
        of(0x0131, null.clone()).await,
        [0x0131],
        "the signer on its precompile"
    );
    // mldsa65's verifier names no precompile: its software path, read from the chain
    set(
        "0x00000000000000000000000000000000000000c1",
        sel("PRECOMPILE()"),
        format!("0x{:064x}", 0),
    );
    assert_eq!(
        of(0x0131, null.clone()).await,
        [0u16; 0],
        "the signer off its precompile"
    );
    assert!(
        of(0x0001, null.clone()).await.is_empty(),
        "no PQ kind: nothing read"
    );
    // an attached signature whose kind is unknown (no owner to derive it from): every PQ verify kind read
    let unknown = json!({"payerSig": {"keyData": "0x01", "signature": "0x", "members": []}});
    assert_eq!(
        of(0x0001, unknown).await,
        [0x0100, 0x0101, 0x0130, 0x0132, 0x0134, 0x0135],
        "an attached signature of unknown kind: all seven read (mldsa65 off)"
    );
}

/// P2-5: the scan starts at the final block when the operation was signed, never the head: an operation landing between
/// the two is `Landed`, not `Consumed`.
#[tokio::test(flavor = "multi_thread")]
async fn from_block_is_the_final_block_at_submit() {
    let t = setup(1, |_, _| {}).await;
    t.chain.lock().unwrap().finalized = 0x18; // the head 0x20, an endpoint ahead of the final block
    let (op, digest) = submitted(&t, "token", TOKEN, "5").await;
    assert_eq!(state::row(&t.sdk, &op).await.unwrap().from_block, 0x18);
    {
        let mut c = t.chain.lock().unwrap();
        c.logs.push(executed_log(TOKEN, &digest, 0x1c, false));
        c.nonces.insert(TOKEN.into(), 1);
        c.finalized = 0x20;
    }
    let s = t.sdk.op().state(op).await.unwrap();
    assert!(matches!(s, OpState::Landed { block: 0x1c, .. }), "{s:?}");
}

/// T26 B-13: a poll scans only the blocks after the last decisive read at the final block that found no event; the event
/// in a later block still lands the operation. Control: the first poll scans from the row's `from_block`.
#[tokio::test(flavor = "multi_thread")]
async fn a_poll_scans_only_the_blocks_after_the_last() {
    let t = setup(1, |_, _| {}).await;
    t.chain.lock().unwrap().finalized = 0x18;
    let (op, digest) = submitted(&t, "token", TOKEN, "5").await;
    let from = |c: &Fake| -> Vec<String> {
        c.lock()
            .unwrap()
            .requests
            .iter()
            .filter_map(|r| serde_json::from_str::<Value>(r).ok())
            .filter(|r| r["method"] == "eth_getLogs")
            .map(|r| {
                r["params"][0]["fromBlock"]
                    .as_str()
                    .unwrap_or("")
                    .to_string()
            })
            .collect()
    };
    t.chain.lock().unwrap().finalized = 0x20;
    t.chain.lock().unwrap().requests.clear();
    let s = t.sdk.op().state(op.clone()).await.unwrap();
    assert!(!s.is_terminal(), "{s:?}");
    assert_eq!(
        from(&t.chain),
        ["0x18"],
        "control: the first poll from the row's from_block"
    );
    {
        let mut c = t.chain.lock().unwrap();
        c.requests.clear();
        c.logs.push(executed_log(TOKEN, &digest, 0x1c, false));
        c.head = 0x30;
        c.finalized = 0x28;
    }
    let s = t.sdk.op().state(op.clone()).await.unwrap();
    assert_eq!(
        from(&t.chain),
        ["0x21"],
        "the second poll after the blocks already read"
    );
    assert!(
        !s.is_terminal(),
        "an event in a block already read is not looked for again: {s:?}"
    );
    {
        let mut c = t.chain.lock().unwrap();
        c.logs.push(executed_log(TOKEN, &digest, 0x2c, false));
        c.nonces.insert(TOKEN.into(), 1);
        c.finalized = 0x30;
    }
    let s = t.sdk.op().state(op).await.unwrap();
    assert!(
        matches!(s, OpState::Landed { block: 0x2c, .. }),
        "a later block's event: {s:?}"
    );
}

/// P3: one `Prepared`, two concurrent `submit`s: one signs and writes, the other is `PreparedUnknown`.
#[tokio::test(flavor = "multi_thread")]
async fn one_prepared_submits_once() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = gateway_quote(&t, &p).await;
    let op = t.sdk.op();
    let (a, b) = tokio::join!(
        op.submit(p.clone(), q.clone()),
        op.submit(p.clone(), q.clone())
    );
    // the second is `PreparedUnknown`, or (when the first's row is written by then) that same operation (T13b ruling 7)
    let (a, b) = (a.map_err(|e| e.code()), b.map_err(|e| e.code()));
    assert!(
        matches!((&a, &b), (Ok(x), Ok(y)) if x == y)
            || matches!(
                (&a, &b),
                (Ok(_), Err("PreparedUnknown")) | (Err("PreparedUnknown"), Ok(_))
            ),
        "{a:?} {b:?}"
    );
    assert_eq!(signs(&t), 1, "signed once");
    assert_eq!(state::rows(&t.sdk).await.unwrap().len(), 1, "one row");
}

/// P3: a hand-built gateway quote is checked as `quote` checks it: a non-door-A entry is `SubmitPathNone`, gateways that do not
/// announce the chain profile's `chain_uid` are `ChainProfileMismatch`; nothing is signed.
#[tokio::test(flavor = "multi_thread")]
async fn hand_built_gateway_quote_is_checked() {
    let t = setup(1, |_, _| {}).await;
    let by_hand = |n: u32| SubmitQuote {
        path: SubmitPath::Gateway,
        payer: None,
        gas_limit: 0,
        regular_gas: 0,
        gas: None,
        gas_from: None,
        max_fee_per_gas: "0".into(),
        max_priority_fee_per_gas: "0".into(),
        max_cost: "0".into(),
        fee_to_relayer: "0".into(),
        gateways: (0..n).collect(),
        tx_nonce: 0,
        tx_type: 0,
    };
    let p = prepare(&t, cancel(&t, "wallet", OTHER, "5", "0")).await;
    assert_eq!(
        code(t.sdk.op().submit(p, by_hand(1)).await),
        "SubmitPathNone",
        "a mandate wallet's entry"
    );
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    t.chain.lock().unwrap().gw_info["chains"][0]["chain_uid"] =
        json!(format!("0x{}", "61".repeat(32)));
    assert_eq!(
        code(t.sdk.op().submit(p.clone(), by_hand(1)).await),
        "ChainProfileMismatch"
    );
    assert_eq!(signs(&t), 0);
    assert!(t.chain.lock().unwrap().bodies.is_empty(), "nothing posted");
    t.chain.lock().unwrap().gw_info["chains"][0]["chain_uid"] = json!(uid());
    assert_eq!(
        code(t.sdk.op().submit(p, by_hand(1)).await),
        "Ok",
        "control"
    );
}

/// P2-3: one pool per chain for the session: an endpoint's identity is read once, not again by every call.
#[tokio::test(flavor = "multi_thread")]
async fn one_pool_per_chain_for_the_session() {
    let t = setup(1, |_, _| {}).await;
    let ids = |t: &T| {
        t.chain
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|b| b.contains("eth_chainId"))
            .count()
    };
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let after_prepare = ids(&t);
    assert!(after_prepare >= 1, "control: the identity was read");
    gateway_quote(&t, &p).await;
    t.sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    assert_eq!(
        ids(&t),
        after_prepare,
        "no second identity read in later calls"
    );
}

/// Closing review P2-4: the review and the check carry the fee the relayer takes, never a PERCENT envelope's rate: a struct
/// without an amount refuses PERCENT; FIXED shows its fee (the control). The PERCENT amount itself: `wallet_ops`'
/// `percent_fee_is_reviewed_as_its_amount`.
#[tokio::test(flavor = "multi_thread")]
async fn percent_fee_needs_an_amount() {
    let t = setup(1, |_, _| {}).await;
    let mut d = cancel(&t, "token", TOKEN, "5", "5000");
    d.message["mode"] = json!(0x10);
    assert_eq!(code(Op::prepare(&t.sdk, d).await), "PolicyRefused");
    let mut d = cancel(&t, "token", TOKEN, "5", "5000");
    d.message["mode"] = json!(0x20);
    let p = Op::prepare(&t.sdk, d).await.unwrap();
    let due = p
        .review()
        .into_iter()
        .find(|f| f.name == "fee.due")
        .unwrap();
    assert_eq!(
        (due.value.as_str(), due.source),
        ("5000", Source::Derived),
        "control: FIXED"
    );
}

/// Closing review P3: a read that is not decisive (the first endpoint `discovered`, under failover) never makes an operation
/// terminal, even with its executed event and its nonce spent; a named endpoint's read does (the control).
#[tokio::test(flavor = "multi_thread")]
async fn a_non_decisive_read_is_never_terminal() {
    for (class, terminal) in [
        (scaas_rpc::Class::Discovered, false),
        (scaas_rpc::Class::Named, true),
    ] {
        let t = setup(1, |p, _| p.rpc[0].class = class).await;
        let (op, digest) = submitted(&t, "token", TOKEN, "5").await;
        {
            let mut c = t.chain.lock().unwrap();
            let n = c.finalized;
            c.logs.push(executed_log(TOKEN, &digest, n, false));
            c.nonces.insert(TOKEN.into(), 1);
        }
        let s = t.sdk.op().state(op).await.unwrap();
        assert_eq!(s.is_terminal(), terminal, "{class:?}: {s:?}");
    }
}

/// Closing review P3: `resend` of a gateway operation whose `relayer` is bound is refused on a self-relay (only that relayer
/// may send it); an unbound one goes (the control).
#[tokio::test(flavor = "multi_thread")]
async fn resend_with_a_bound_relayer_is_refused() {
    let t = setup(1, |_, _| {}).await;
    for (mode, relayer, want) in [
        (1, "0x000000000000000000000000000000000000beef", "Argument"),
        (0, ZERO, "Ok"),
    ] {
        let mut d = cancel(&t, "token", TOKEN, if mode == 1 { "5" } else { "6" }, "0");
        d.message["mode"] = json!(mode);
        d.message["relayer"] = json!(relayer);
        let p = prepare(&t, d).await;
        let q = gateway_quote(&t, &p).await;
        let op = t.sdk.op().submit(p.clone(), q).await.unwrap();
        let p2 = prepare(&t, cancel(&t, "token", TOKEN, "7", "0")).await;
        let q2 = t
            .sdk
            .op()
            .quote(p2, SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        assert_eq!(code(t.sdk.op().resend(op, q2).await), want, "mode {mode}");
    }
}

/// Closing review P3: the SDK counts its own signed transactions: a second self-relay quoted before the first lands takes the
/// next nonce though every endpoint still answers the first's.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_self_relay_takes_the_next_nonce() {
    let t = setup(0, |_, _| {}).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = t.sdk.op().quote(p.clone(), path.clone()).await.unwrap();
    assert_eq!(q.tx_nonce, 0);
    t.sdk.op().submit(p, q).await.unwrap();
    let p = prepare(&t, cancel(&t, "token", TOKEN, "6", "0")).await;
    let q = t.sdk.op().quote(p, path).await.unwrap();
    assert_eq!(q.tx_nonce, 1, "the endpoints still answer 0");
}

/// Closing review P3: the prepared table drops what is past its `validUntil` on the chain's clock (it no longer grows without
/// bound); a live one stays (the control).
#[tokio::test(flavor = "multi_thread")]
async fn the_prepared_table_drops_expired_entries() {
    let t = setup(1, |_, _| {}).await;
    let old = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    t.chain.lock().unwrap().timestamp += 7200; // past the first's validUntil
    let live = prepare(&t, cancel(&t, "token", TOKEN, "6", "0")).await;
    let table = t.sdk.prepared.lock().unwrap();
    assert!(!table.contains_key(&old.id()), "expired: dropped");
    assert!(table.contains_key(&live.id()), "control: kept");
}

/// Owner 2026-11-19, T13b ruling 1, with the wave-2 round's EXTRA (k): an operation's `validUntil` already past on the chain's
/// latest block time, or further ahead than the chain's window from the earlier of that time and the SDK's clock (a fixed one
/// here), is `ValidUntilRefused`, so an endpoint whose clock runs ahead cannot stretch a signature's life and a chain behind the
/// device still signs; inside the window it prepares (the controls).
#[tokio::test(flavor = "multi_thread")]
async fn valid_until_is_held_to_the_sdk_clock() {
    const NOW: u64 = 1_800_000_000; // the tests' fixed clock
    let until = |t: &T, v: u64| {
        let mut d = cancel(t, "token", TOKEN, "5", "0");
        d.message["validUntil"] = json!(v.to_string());
        d
    };
    let t = setup(1, |_, _| {}).await;
    assert_eq!(
        code(Op::prepare(&t.sdk, until(&t, NOW)).await),
        "ValidUntilRefused",
        "already past"
    );
    assert_eq!(
        code(Op::prepare(&t.sdk, until(&t, NOW + 86_401)).await),
        "ValidUntilRefused",
        "beyond the default day"
    );
    assert_eq!(
        code(Op::prepare(&t.sdk, until(&t, NOW + 86_400)).await),
        "Ok",
        "control: the day's edge"
    );
    // an endpoint a month ahead: its own `now` would let a month-long validUntil through; the SDK's clock does not
    t.chain.lock().unwrap().timestamp = NOW + 30 * 86_400;
    assert_eq!(
        code(Op::prepare(&t.sdk, until(&t, NOW + 30 * 86_400 + 60)).await),
        "ValidUntilRefused"
    );
    // EXTRA (k): a chain a month behind the SDK's clock (anvil at its fixed genesis): a validUntil a minute after the chain's
    // time prepares (one clock, the chain's, as its signing policy); already past on the chain's time is still refused
    t.chain.lock().unwrap().timestamp = NOW - 30 * 86_400;
    assert_eq!(
        code(Op::prepare(&t.sdk, until(&t, NOW - 30 * 86_400 + 60)).await),
        "Ok",
        "a lagging chain signs"
    );
    assert_eq!(
        code(Op::prepare(&t.sdk, until(&t, NOW - 30 * 86_400)).await),
        "ValidUntilRefused",
        "past on the chain's time"
    );
    // the chain profile's own window
    let t2 = setup(1, |p, _| p.max_valid_secs = Some(600)).await;
    assert_eq!(
        code(Op::prepare(&t2.sdk, until(&t2, NOW + 601)).await),
        "ValidUntilRefused",
        "the chain profile's window"
    );
    assert_eq!(
        code(Op::prepare(&t2.sdk, until(&t2, NOW + 600)).await),
        "Ok",
        "control"
    );
}

/// Owner 2026-11-19, T13b ruling 2: a terminal row is kept `state_retention_secs` (90 days by default) after it ended, then
/// pruned by the next write; a non-terminal row is never pruned, however old (the control beside it).
#[tokio::test(flavor = "multi_thread")]
async fn terminal_rows_pruned_after_retention() {
    let t = setup(1, |_, _| {}).await;
    let (ended, digest) = submitted(&t, "token", TOKEN, "5").await;
    let (open_op, _) = submitted(&t, "token", TOKEN, "6").await;
    {
        let mut c = t.chain.lock().unwrap();
        let n = c.finalized;
        c.logs.push(executed_log(TOKEN, &digest, n, false));
    }
    assert!(t.sdk.op().state(ended.clone()).await.unwrap().is_terminal());
    assert_eq!(
        state::row(&t.sdk, &ended).await.unwrap().ended_at,
        Some(1_800_000_000)
    );
    // a decided row keeps no bytes to send, one that may land does
    for (op, empty) in [(&ended, true), (&open_op, false)] {
        let r = state::row(&t.sdk, op).await.unwrap();
        assert_eq!((r.calldata.is_empty(), r.op_json.is_null()), (empty, empty));
    }
    // 90 days less a second later: kept; 90 days later: pruned at the next write; the open row stays
    let day = 86_400;
    let soon = open_at(
        t.store.clone(),
        t.chain_profile.clone(),
        Limits::default(),
        1_800_000_000 + 90 * day - 1,
        None,
    )
    .await;
    state::put(&soon, &state::row(&soon, &open_op).await.unwrap())
        .await
        .unwrap();
    assert!(
        state::row(&soon, &ended).await.is_ok(),
        "control: inside the retention"
    );
    let late = open_at(
        t.store.clone(),
        t.chain_profile.clone(),
        Limits::default(),
        1_800_000_000 + 90 * day,
        None,
    )
    .await;
    state::put(&late, &state::row(&late, &open_op).await.unwrap())
        .await
        .unwrap();
    assert!(state::row(&late, &ended).await.is_err(), "pruned");
    let much_later = open_at(
        t.store.clone(),
        t.chain_profile.clone(),
        Limits::default(),
        1_800_000_000 + 900 * day,
        None,
    )
    .await;
    state::put(
        &much_later,
        &state::row(&much_later, &open_op).await.unwrap(),
    )
    .await
    .unwrap();
    assert!(
        state::row(&much_later, &open_op).await.is_ok(),
        "a non-terminal row is never pruned"
    );
}

/// Owner 2026-11-19, T13b ruling 7: a retry on the lane of an operation whose `validUntil` lapsed is that operation until a chain
/// fact makes it `Expired`; then the retry signs on the same lane (a new operation).
#[tokio::test(flavor = "multi_thread")]
async fn retry_on_a_lane_waits_for_expired() {
    let t = setup(1, |_, _| {}).await;
    let (first, _) = submitted(&t, "token", TOKEN, "5").await;
    let retry = |t: &T| {
        let mut d = cancel(t, "token", TOKEN, "5", "0");
        d.message["validUntil"] = json!("1800007200");
        d
    };
    let p = prepare(&t, retry(&t)).await;
    let q = gateway_quote(&t, &p).await;
    assert_eq!(
        t.sdk.op().submit(p, q).await.unwrap(),
        first,
        "the earlier operation, not yet Expired"
    );
    assert_eq!(signs(&t), 1, "nothing signed again");
    // the chain passes the first's validUntil with its nonce unspent: Expired by a chain fact; the retry signs on the lane
    t.chain.lock().unwrap().timestamp += 3_601;
    let p = prepare(&t, retry(&t)).await;
    let q = gateway_quote(&t, &p).await;
    let second = t.sdk.op().submit(p, q).await.unwrap();
    assert_ne!(second, first);
    assert!(matches!(
        t.sdk.op().state(first).await.unwrap(),
        OpState::Expired { .. }
    ));
    assert_eq!(signs(&t), 2);
}

// --- plan T13: passkey and secure-element signing (owner 2026-11-19, S1, P1) ---

const RP_ID: &str = "scaas.example";

/// A platform device over test P-256 keys: a passkey on [`RP_ID`] (assertions with UP and UV, DER signatures) and a secure
/// element signing in MESSAGE mode (`r ‖ s`); each failure mode switchable; every signing request counted.
#[derive(Default)]
struct Device {
    wrong_key: AtomicBool,
    no_uv: AtomicBool,
    digest_mode: AtomicBool,
    asked: std::sync::atomic::AtomicU32,
}

fn device_key(tag: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&scaas_ua::sha256(
        &[b"scaas-sdk.t13.device".as_slice(), &[tag]].concat(),
    ))
    .unwrap()
}

fn xy(k: &p256::ecdsa::SigningKey) -> Vec<u8> {
    k.verifying_key().to_sec1_point(false).as_bytes()[1..].to_vec()
}

fn der(sig: &p256::ecdsa::Signature) -> Vec<u8> {
    let (r, s) = sig.split_bytes();
    let int = |v: &[u8]| {
        let v = &v[v.iter().position(|b| *b != 0).unwrap_or(31)..];
        let pad = usize::from(v[0] >= 0x80);
        [&[0x02, (v.len() + pad) as u8][..], &vec![0; pad], v].concat()
    };
    let body = [int(&r), int(&s)].concat();
    [&[0x30, body.len() as u8][..], &body].concat()
}

fn b64url(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, x)| n | u32::from(*x) << (16 - 8 * i));
        (0..=c.len()).for_each(|i| out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char));
    }
    out
}

impl Device {
    /// The key that answers: the device's own (`tag`), or another one when `wrong_key` is set.
    fn key(&self, tag: u8) -> p256::ecdsa::SigningKey {
        self.asked.fetch_add(1, SeqCst);
        device_key(if self.wrong_key.load(SeqCst) { 9 } else { tag })
    }
}

#[async_trait::async_trait]
impl crate::platform::Authenticator for Device {
    async fn create_passkey(
        &self,
        rp_id: String,
        _: String,
        _: Vec<Vec<u8>>,
    ) -> Result<crate::platform::PasskeyCreated, crate::platform::AuthError> {
        Ok(crate::platform::PasskeyCreated {
            credential_id: vec![7; 16],
            key_data: [
                xy(&device_key(1)),
                scaas_ua::sha256(rp_id.as_bytes()).to_vec(),
            ]
            .concat(),
        })
    }
    async fn get_assertion(
        &self,
        req: crate::platform::AssertionRequest,
        _: Arc<SecretBytes>,
    ) -> Result<crate::platform::Assertion, crate::platform::AuthError> {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        assert_eq!(req.allow, vec![vec![7u8; 16]], "the row's credential");
        let flags = if self.no_uv.load(SeqCst) { 0x01 } else { 0x05 };
        let auth = [
            &scaas_ua::sha256(req.rp_id.as_bytes())[..],
            &[flags],
            &1u32.to_be_bytes(),
        ]
        .concat();
        let cdj = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{RP_ID}"}}"#,
            b64url(&req.challenge)
        )
        .into_bytes();
        let pre = scaas_ua::sha256(&[auth.as_slice(), &scaas_ua::sha256(&cdj)].concat());
        let sig: p256::ecdsa::Signature = self.key(1).sign_prehash(&pre).unwrap();
        Ok(crate::platform::Assertion {
            credential_id: vec![7; 16],
            authenticator_data: auth,
            client_data_json: cdj,
            signature: der(&sig),
            prf: false,
        })
    }
    async fn platform_secret(
        &self,
        _: String,
        _: Vec<u8>,
        _: String,
        _: Option<crate::platform::KeyPolicy>,
        _: Arc<SecretBytes>,
    ) -> Result<(), crate::platform::AuthError> {
        Err(crate::platform::AuthError::Unavailable)
    }
    async fn p256_generate(
        &self,
        _: crate::platform::KeyPolicy,
    ) -> Result<crate::platform::SePublic, crate::platform::AuthError> {
        Ok(crate::platform::SePublic {
            handle: "se-1".into(),
            key_data: xy(&device_key(2)),
        })
    }
    /// MESSAGE mode: ECDSA over SHA-256 of the 32 bytes given; `digest_mode`: the 32 bytes taken as the digest.
    async fn p256_sign(
        &self,
        handle: String,
        ua_msg: Vec<u8>,
        _: String,
    ) -> Result<Vec<u8>, crate::platform::AuthError> {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use p256::ecdsa::signature::Signer as _;
        assert_eq!(handle, "se-1");
        let k = self.key(2);
        let sig: p256::ecdsa::Signature = if self.digest_mode.load(SeqCst) {
            k.sign_prehash(&ua_msg).unwrap()
        } else {
            k.sign(&ua_msg)
        };
        Ok(sig.to_bytes().to_vec())
    }
}

/// An SDK over the fake chain with `dev` as its authenticator, a verify row for both device kinds; a passkey row (or a
/// secure-element row, `se`), and a `UACancelNonce` its UA signs, prepared and quoted for the gateway.
async fn device_op(dev: &Arc<Device>, se: bool) -> (T, Arc<Prepared>, SubmitQuote) {
    let auth: Arc<dyn crate::platform::Authenticator> = dev.clone();
    let t = setup_with(
        1,
        |p, _| {
            p.gas
                .verify
                .extend([0x0100, 0x0101].map(|signer| crate::GasVerify {
                    line: Default::default(),
                    signer,
                    gas: 0,
                    sig_bytes: 0,
                    margin: 0,
                    per_item: None,
                }));
        },
        Some(auth),
    )
    .await;
    let acc = t.sdk.account();
    let key = if se {
        let policy = crate::platform::KeyPolicy {
            biometry_current_set: true,
            invalidated_by_enrollment: true,
        };
        acc.create_se_key(crate::account::CreateSeKey {
            seed: t.seed.clone(),
            name: "element".into(),
            policy,
        })
        .await
        .unwrap()
    } else {
        acc.create_passkey_key(crate::account::CreatePasskeyKey {
            seed: t.seed.clone(),
            name: "phone".into(),
        })
        .await
        .unwrap()
    };
    let rows = acc.accounts(t.seed.clone()).await.unwrap();
    let ua = rows
        .iter()
        .find(|r| r.shape == "key")
        .unwrap()
        .id_text
        .clone();
    let mut d = cancel(&t, "token", TOKEN, "5", "0");
    d.signer = key;
    d.message["from"] = json!(ua);
    let p = prepare(&t, d).await;
    let q = gateway_quote(&t, &p).await;
    (t, p, q)
}

/// Plan T13 `passkey_signs_through_the_authenticator` (owner 2026-11-19, S1, P1): a passkey row signs a `UACancelNonce`
/// through the `Authenticator` (asked once: the policy's dry run asks no device), the assertion verified before use; an
/// assertion by another key, or with UV clear, is `AuthenticatorRefused` and nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn passkey_signs_through_the_authenticator() {
    let dev = Arc::new(Device::default());
    let (t, p, q) = device_op(&dev, false).await;
    t.sdk.op().submit(p, q).await.unwrap();
    assert_eq!(dev.asked.load(SeqCst), 1, "one assertion");
    for wrong_key in [true, false] {
        let dev = Arc::new(Device::default());
        let (t, p, q) = device_op(&dev, false).await;
        if wrong_key {
            dev.wrong_key.store(true, SeqCst);
        } else {
            dev.no_uv.store(true, SeqCst);
        }
        assert_eq!(
            code(t.sdk.op().submit(p, q).await),
            "AuthenticatorRefused",
            "another key: {wrong_key}"
        );
        assert!(t.chain.lock().unwrap().bodies.is_empty(), "nothing sent");
    }
}

/// Plan T13 `se_key_message_mode` (S1): a secure-element row signs the `ua_msg` in MESSAGE mode and the signature verifies; a
/// device answering in digest mode, or with another key, fails `scaas-ua`'s verification of the external answer:
/// `ExternalSignature`, nothing sent.
#[tokio::test(flavor = "multi_thread")]
async fn se_key_message_mode() {
    let dev = Arc::new(Device::default());
    let (t, p, q) = device_op(&dev, true).await;
    t.sdk.op().submit(p, q).await.unwrap();
    assert_eq!(dev.asked.load(SeqCst), 1);
    for digest in [true, false] {
        let dev = Arc::new(Device::default());
        let (t, p, q) = device_op(&dev, true).await;
        if digest {
            dev.digest_mode.store(true, SeqCst);
        } else {
            dev.wrong_key.store(true, SeqCst);
        }
        assert_eq!(
            code(t.sdk.op().submit(p, q).await),
            "ExternalSignature",
            "digest mode: {digest}"
        );
        assert!(t.chain.lock().unwrap().bodies.is_empty(), "nothing sent");
    }
}

/// Owner 2026-11-19, T2: a stored key row registers through the SDK: a passkey row as `registerWebAuthn`, a secure-element
/// row as `register` (`p256`), each PoP (`pop` v2 over the registration digest) answered by the `Authenticator` once and
/// verified by `scaas-ua`'s `check_registration`; a device answering with another key is refused before anything is kept; a
/// KEM key asked for such a row is `Argument`; a key row as the payer is `Argument` (spec §13.3: a holder with no native key
/// has no self-relay path).
#[tokio::test(flavor = "multi_thread")]
async fn key_rows_register() {
    const REGISTRY: &str = "0x5ca00000000000000000000000000000000000c3";
    for se in [false, true] {
        let dev = Arc::new(Device::default());
        let auth: Arc<dyn crate::platform::Authenticator> = dev.clone();
        let set = |p: &mut ChainProfile, _: &mut _| {
            p.registry = Some(REGISTRY.into());
            p.gas_opt_in = vec![gas::REFERENCE.into()];
        };
        let t = setup_with(0, set, Some(auth)).await;
        let acc = t.sdk.account();
        let key = if se {
            let policy = crate::platform::KeyPolicy {
                biometry_current_set: true,
                invalidated_by_enrollment: true,
            };
            acc.create_se_key(crate::account::CreateSeKey {
                seed: t.seed.clone(),
                name: "element".into(),
                policy,
            })
            .await
            .unwrap()
        } else {
            acc.create_passkey_key(crate::account::CreatePasskeyKey {
                seed: t.seed.clone(),
                name: "phone".into(),
            })
            .await
            .unwrap()
        };
        let row = acc
            .accounts(t.seed.clone())
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.shape == "key")
            .unwrap();
        let ua = row.id_text.clone();
        t.chain.lock().unwrap().answers.push((
            REGISTRY.into(),
            format!(
                "{}{}",
                &fake_chain::keccak_hex(b"isRegistered(bytes32)")[..10],
                &ua[2..]
            ),
            format!("0x{}", "00".repeat(32)),
        ));
        let payer = KeyRef::Native {
            seed: t.seed.clone(),
            network: "evm".into(),
            index: 0,
        };
        let req = |attrs: crate::account::RegisterAttrs, payer: KeyRef| crate::account::Register {
            key: key.clone(),
            chain: "local".into(),
            attrs,
            payer,
        };
        use crate::account::{PaymentKemAttrs, RegisterAttrs};
        let bare = RegisterAttrs {
            payment_kem: PaymentKemAttrs::NONE,
            ..Default::default()
        };
        let prepared = |r| {
            let acc = &acc;
            async move { acc.prepare_register(acc.review_register(r).await?).await }
        };
        let v = acc.review_register(req(bare, payer.clone())).await.unwrap();
        assert_eq!(dev.asked.load(SeqCst), 0, "asked at the review");
        let ws = acc.prepare_register(v).await.unwrap();
        assert_eq!(dev.asked.load(SeqCst), 1, "one answer for the PoP");
        assert_eq!(ws.len(), 1);
        assert_eq!(
            ws[0].entry(),
            if se { "register" } else { "registerWebAuthn" }
        );
        assert_eq!(ws[0].ua(), ua);
        let pop = ws[0]
            .review()
            .into_iter()
            .find(|f| f.name == "args.pop")
            .unwrap()
            .value;
        let kind = row.kind.unwrap();
        let kd = match se {
            true => xy(&device_key(2)),
            false => [
                xy(&device_key(1)),
                scaas_ua::sha256(RP_ID.as_bytes()).to_vec(),
            ]
            .concat(),
        };
        let ok = scaas_ua::ua_portable::check_registration(
            kind,
            &kd,
            &Default::default(),
            &unhex(&pop).unwrap(),
            &[],
            &|_| None,
        );
        assert_eq!(ok, Ok(()), "the PoP verifies (se: {se})");
        // its payment KEM entries, one more answer each
        let families = PaymentKemAttrs {
            zether_pool: cfg!(feature = "zether-anon"),
            pqz_pool: cfg!(feature = "pqz"),
        };
        let n = u32::from(families.zether_pool) + u32::from(families.pqz_pool);
        t.chain.lock().unwrap().answers.push((
            REGISTRY.into(),
            fake_chain::keccak_hex(b"paymentKemFamilies()")[..10].to_string(),
            format!("0x{:064x}", 0b110),
        ));
        let with = RegisterAttrs {
            payment_kem: families,
            ..Default::default()
        };
        prepared(req(with, payer.clone())).await.unwrap();
        assert_eq!(dev.asked.load(SeqCst), 2 + n, "the PoP, one per entry");
        // registered since without its entries: the ones signed and kept, no PoP and no further answer
        let answers = |sig: &str, out: String| {
            let sel = fake_chain::keccak_hex(sig.as_bytes())[..10].to_string();
            let mut c = t.chain.lock().unwrap();
            c.answers.retain(|(_, d, _)| !d.starts_with(&sel));
            c.answers.push((REGISTRY.into(), sel, out));
        };
        answers("isRegistered(bytes32)", format!("0x{:064x}", 1));
        let none = [96u64, 0, 224, 0, 96, 0, 0, 0].map(|n| format!("{n:064x}"));
        let none = format!("0x{}", none.concat());
        answers("paymentKemAt(bytes32,uint8,uint64)", none);
        let left = prepared(req(with, payer.clone())).await.unwrap();
        assert_eq!(left.len(), n as usize);
        assert_eq!(dev.asked.load(SeqCst), 2 + n, "nothing left to sign");
        answers("isRegistered(bytes32)", format!("0x{:064x}", 0));
        let kem = RegisterAttrs { kem: true, ..bare };
        assert_eq!(code(prepared(req(kem, payer.clone())).await), "Argument");
        assert_eq!(
            code(prepared(req(bare, key.clone())).await),
            "Argument",
            "a key row pays nothing"
        );
        dev.wrong_key.store(true, SeqCst);
        let refused = code(prepared(req(bare, payer.clone())).await);
        assert_eq!(
            refused,
            if se {
                "ExternalSignature"
            } else {
                "AuthenticatorRefused"
            }
        );
    }
}

/// Owner 2026-11-19, T3: a policy refusal never asks the device. A passkey row and a secure-element row each sign one
/// operation's typed data under another operation's check (another lane: `PolicyRefused`) with no request to the
/// `Authenticator`; the control, the same typed data under its own check, asks it once.
#[tokio::test(flavor = "multi_thread")]
async fn policy_refusal_asks_no_device() {
    for se in [false, true] {
        let dev = Arc::new(Device::default());
        let (t, p, _) = device_op(&dev, se).await;
        let mut d = cancel(&t, "token", TOKEN, "6", "0");
        d.signer = p.signer();
        d.message["from"] = p.t.message["from"].clone();
        let other = prepare(&t, d).await;
        let Key::External(row, _) = key_opened(&t.sdk, &p.signer()).await.unwrap() else {
            panic!("a key row")
        };
        let refused = external::sign(&t.sdk, &row, &p.t.td, &other.t.expect).await;
        assert_eq!(code(refused), "PolicyRefused", "se: {se}");
        assert_eq!(dev.asked.load(SeqCst), 0, "no device asked (se: {se})");
        assert!(
            external::sign(&t.sdk, &row, &p.t.td, &p.t.expect)
                .await
                .is_ok(),
            "the control (se: {se})"
        );
        assert_eq!(dev.asked.load(SeqCst), 1);
    }
}

/// Owner 2026-11-19, T4: `create_passkey_key(seed, name)` takes the RP ID from the SDK's configuration: the row's key data
/// ends with SHA-256 of [`RP_ID`] (the RP ID the device was asked for); an SDK configured with an `Authenticator` and no RP ID
/// refuses `AuthenticatorRefused` and asks the device nothing.
#[tokio::test(flavor = "multi_thread")]
async fn passkey_rp_id_from_config() {
    let dev = Arc::new(Device::default());
    let auth: Arc<dyn crate::platform::Authenticator> = dev.clone();
    let t = setup_with(0, |_, _| {}, Some(auth.clone())).await;
    let acc = t.sdk.account();
    acc.create_passkey_key(crate::account::CreatePasskeyKey {
        seed: t.seed.clone(),
        name: "phone".into(),
    })
    .await
    .unwrap();
    let row = acc
        .accounts(t.seed.clone())
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.shape == "key")
        .unwrap();
    let kd = [
        xy(&device_key(1)),
        scaas_ua::sha256(RP_ID.as_bytes()).to_vec(),
    ]
    .concat();
    assert_eq!(
        row.id_text,
        hex(&scaas_ua::derive_ua(0x0100, &kd, false).unwrap()),
        "the configured RP ID"
    );
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![t.chain_profile.clone()],
        store: MemoryStore::new(),
        rp_id: None,
        authenticator: Some(auth),
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let sec = |s: &str| {
        Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
    };
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    let r = sdk
        .account()
        .create_passkey_key(crate::account::CreatePasskeyKey {
            seed,
            name: "phone".into(),
        })
        .await;
    assert_eq!(code(r), "AuthenticatorRefused", "no RP ID configured");
}

/// PR A review, finding 4: `mtxOperatorTransfer` debits the message's `account`, a third party; a native signer moving a
/// derived holder's tokens adds the row's `ua_extra` (with the margin), a native holder nothing.
#[tokio::test(flavor = "multi_thread")]
async fn operator_transfer_quote_counts_a_derived_holder() {
    let t = setup(0, |p, _| {
        for b in p
            .gas
            .base
            .iter_mut()
            .filter(|b| b.entry == "mtxOperatorTransfer")
        {
            b.ua_extra = Some(15_000);
        }
    })
    .await;
    t.chain.lock().unwrap().nonces.insert(OTHER.into(), 3);
    let native = format!("0x{}{}", "00".repeat(12), &evm_address()[2..]);
    let mut gas = vec![];
    for account in [native.clone(), ua()] {
        let mut d = cancel(&t, "gov_router", OTHER, "5", "0");
        d.name = "UAOperatorTransfer";
        d.signer = payer(&t);
        let m = d.message.as_object_mut().unwrap();
        m.remove("lane");
        m.insert("from".into(), json!(native));
        m.insert("target".into(), json!(TOKEN));
        m.insert("account".into(), json!(account));
        m.insert("to".into(), json!(native));
        m.insert("amount".into(), json!("5"));
        m.insert("ref".into(), json!(uid()));
        m.insert("chainUid".into(), json!(uid()));
        let p = prepare(&t, d).await;
        let q = t
            .sdk
            .op()
            .quote(p, SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        gas.push(q.gas_limit);
    }
    assert_eq!(
        gas[1] - gas[0],
        gas::with_margin(15_000),
        "a derived holder, a native one"
    );
}

/// Owner 2026-11-19, G3: after signing and before anything is written, a self-relay's gas is recomputed from the signed
/// calldata: the signature's bytes beyond what the quote counted (the verify row's `sig_bytes`) at 64 gas a byte with the
/// margin, never below the quote's figure; the transaction is signed with it. Above `Limits::max_gas`: `SignedGasAboveCap`,
/// nothing written or sent, the operation still submittable (control: at the cap it is sent).
#[tokio::test(flavor = "multi_thread")]
async fn signed_gas_is_recomputed_from_the_signature() {
    // the tests' UA (0x0101, P-256) signs 128 bytes of key data and signature beyond the empty `UASig`
    let (mut sent_with, mut quoted) = (vec![], vec![]);
    for sig_bytes in [0u64, 100, 128, 1_000] {
        let t = setup(0, |p, _| {
            for v in p.gas.verify.iter_mut() {
                v.sig_bytes = sig_bytes;
            }
        })
        .await;
        let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
        let q = t
            .sdk
            .op()
            .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        let unsigned = submit::unsigned(&p).unwrap().calldata.len() as u64;
        let op = t.sdk.op().submit(p, q.clone()).await.unwrap();
        let row = state::row(&t.sdk, &op).await.unwrap();
        let signed = unhex(&row.calldata).unwrap().len() as u64;
        assert_eq!(signed - unsigned, 128, "P-256: key data and signature");
        let more = 128u64.saturating_sub(sig_bytes);
        assert_eq!(
            row.gas_limit,
            Some(q.gas_limit + gas::with_margin(64 * more)),
            "sig_bytes {sig_bytes}: raised by the uncounted bytes only, never lowered"
        );
        sent_with.push(row.gas_limit.unwrap() - q.gas_limit);
        quoted.push(q.gas_limit);
    }
    assert_eq!(sent_with, [12_288, 2_688, 0, 0]);
    // above the cap: refused by name, nothing written or sent, the operation put back; control: at the cap it is sent
    let whole = gas::without_margin(quoted[0]) + 64 * 128;
    for (over, max) in [(true, whole - 1), (false, whole)] {
        let t = setup(0, |_, l| l.max_gas = Some(max)).await;
        let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
        let q = t
            .sdk
            .op()
            .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        assert_eq!(
            (q.gas, q.gas_limit),
            (Some(quoted[0]), max),
            "the same figure, its limit cut to the cap"
        );
        let got = t.sdk.op().submit(p.clone(), q.clone()).await;
        if over {
            assert_eq!(code(got), "SignedGasAboveCap");
            assert!(
                state::rows(&t.sdk).await.unwrap().is_empty(),
                "nothing written"
            );
            assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
            Op::known(&t.sdk, &p).expect("put back");
        } else {
            got.unwrap();
            sent_txs(&t, 1).await;
        }
    }
}

/// PR A review, finding 3: `submit`'s re-quote after signing (G3) holds the raised figure to the chain's block gas limit, as the
/// quote does: one gas above it `GasAboveTxCap`, nothing written or sent, the operation put back; at it, sent, its limit the
/// block's (CLI-SDK-0009).
#[tokio::test(flavor = "multi_thread")]
async fn signed_gas_is_held_to_the_block_limit() {
    // the tests' UA (0x0101) signs 128 bytes beyond the empty `UASig`, the rows count none: the signed gas is the quote's
    // plus 64 × 128
    let more = 64 * 128;
    for over in [true, false] {
        let t = setup(0, |_, _| {}).await;
        let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
        let q = t
            .sdk
            .op()
            .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        let whole = gas::without_margin(q.gas.unwrap()) + more;
        t.chain.lock().unwrap().block_gas_limit = whole - u64::from(over);
        let got = t.sdk.op().submit(p.clone(), q.clone()).await;
        if over {
            assert_eq!(code(got), "GasAboveTxCap");
            assert!(
                state::rows(&t.sdk).await.unwrap().is_empty(),
                "nothing written"
            );
            assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
            Op::known(&t.sdk, &p).expect("put back");
        } else {
            let op = got.unwrap();
            let row = state::row(&t.sdk, &op).await.unwrap();
            assert_eq!(row.gas_limit, Some(whole), "control: at the limit");
            sent_txs(&t, 1).await;
        }
    }
}

/// PR A review, finding 2: `resend` of a gateway row as a self-relay recomputes the row's own figure (its entry, kind, signer
/// kind and lane state, from its stored message and arguments) and takes the larger of it and the payer's quote: a cancel's
/// quote passed for a Zether `mtxConfidentialTransfer` row does not lower it (the transfer's figure is taken); a payer's
/// quote above the row's figure is kept. Both raised by the signer's uncounted signature bytes (G3).
#[tokio::test(flavor = "multi_thread")]
async fn resend_as_self_relay_takes_the_rows_own_figure() {
    let more = gas::with_margin(64 * 128);
    let g1 = json!({"x0": uid(), "x1": uid(), "y0": uid(), "y1": uid()});
    for higher in [false, true] {
        let t = setup(1, |p, _| {
            // the lane state is part of the key: the fresh lane's row (the transfer's) above the used lane's
            for b in p.gas.base.iter_mut() {
                if b.entry == "mtxConfidentialTransfer" {
                    b.gas = if b.fresh { 3_000_000 } else { 2_000_000 };
                }
            }
        })
        .await;
        let until = t.chain.lock().unwrap().timestamp + 3600;
        let d = Draft {
            name: "UAZetherTransfer",
            kind: "zether",
            message: json!({"from": ua(), "args": {"accSeq": "1", "sendCounter": "1", "validUntilBlock": "99",
                "salt": "0x0102030405060708090a0b0c0d0e0f10", "beneficiaryUA": ua(), "decoyFee": "0", "yFrom": g1,
                "dOut": g1, "cDeb": g1, "legs": [{"yTo": g1, "cOut": g1, "cAud": g1, "dAud": g1}], "sealedMemo": "0x"},
                "proof": "0x01", "batch": "7", "validUntil": until.to_string(), "mode": 0, "relayer": ZERO, "fee": "0",
                "feeRecipient": ZERO}),
            ..cancel(&t, "token", TOKEN, "5", "0")
        };
        let p = prepare(&t, d).await;
        assert_eq!(p.entry(), "mtxConfidentialTransfer");
        // the transfer's own self-relay figure, before it is submitted on the gateway path
        let own = t
            .sdk
            .op()
            .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        let op = t
            .sdk
            .op()
            .submit(p.clone(), gateway_quote(&t, &p).await)
            .await
            .unwrap();
        let row = state::row(&t.sdk, &op).await.unwrap();
        assert_eq!(
            (row.path.as_str(), row.nonce.as_str()),
            ("gateway", "0"),
            "a fresh lane"
        );
        // the payer's quote of a cancel: another entry, far below the transfer's
        let c = prepare(&t, cancel(&t, "token", TOKEN, "6", "0")).await;
        let mut q = t
            .sdk
            .op()
            .quote(c, SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        assert!(q.gas_limit < own.gas_limit / 10);
        if higher {
            q.gas_limit = own.gas_limit + 1_500; // a figure 1,000 above
            q.gas = Some(q.gas_limit);
        }
        t.sdk.op().resend(op.clone(), q.clone()).await.unwrap();
        let row = state::row(&t.sdk, &op).await.unwrap();
        assert_eq!(row.path, "self");
        let want = if higher { q.gas_limit } else { own.gas_limit };
        assert_eq!(
            row.gas_limit,
            Some(want + more),
            "higher {higher}: the larger, never lowered"
        );
        sent_txs(&t, 1).await;
    }
}

/// Owner 2026-11-19, Q5: `resend` of a gateway operation as a self-relay recomputes its gas from the row's stored signed
/// calldata, as `submit` does (G3): the P-256 verify row counts 100 signature bytes (every other kind's 0, so a wrong signer
/// kind counts differently), so the signer's 128 bytes add `with_margin(64 × 28)` to the payer's quote, never below it, and
/// the transaction is signed with it. Above
/// `Limits::max_gas`: `SignedGasAboveCap`, the row unchanged and nothing sent (control: at the cap it is sent).
#[tokio::test(flavor = "multi_thread")]
async fn resend_as_self_relay_recomputes_the_signed_gas() {
    let mut quoted = 0;
    for (max, want) in [
        (None, "Ok"),
        (Some(-1), "SignedGasAboveCap"),
        (Some(0), "Ok"),
    ] {
        let (more, grown) = (gas::with_margin(64 * 28), 64 * 28);
        let t = setup(1, |p, l| {
            for v in p.gas.verify.iter_mut().filter(|v| v.signer == 0x0101) {
                v.sig_bytes = 100;
            }
            if let Some(d) = max {
                l.max_gas = Some((quoted + grown + d) as u64);
            }
        })
        .await;
        let p = prepare(&t, cancel(&t, "token", TOKEN, "6", "0")).await;
        let q = gateway_quote(&t, &p).await;
        let op = t.sdk.op().submit(p.clone(), q).await.unwrap();
        let before = state::row(&t.sdk, &op).await.unwrap();
        assert_eq!(before.path, "gateway");
        // the payer's quote of an operation of the same shape (the submitted one is taken)
        let p2 = prepare(&t, cancel(&t, "token", TOKEN, "7", "0")).await;
        let q2 = t
            .sdk
            .op()
            .quote(p2.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
            .await
            .unwrap();
        assert_eq!(
            submit::unsigned(&p).unwrap().calldata.len(),
            submit::unsigned(&p2).unwrap().calldata.len()
        );
        quoted = gas::without_margin(q2.gas.unwrap()) as i64;
        assert_eq!(code(t.sdk.op().resend(op.clone(), q2.clone()).await), want);
        let row = state::row(&t.sdk, &op).await.unwrap();
        if want == "Ok" {
            assert_eq!(row.path, "self");
            assert_eq!(
                row.gas_limit,
                Some((q2.gas.unwrap() + more).min(t.sdk.limits.max_gas.unwrap_or(u64::MAX))),
                "raised, never below the quote, cut to the cap"
            );
            sent_txs(&t, 1).await;
        } else {
            assert_eq!(
                (row.path, row.raw, row.gas_limit),
                ("gateway".into(), None, None)
            );
            assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
        }
    }
}

// --- bls12381-multi (0x0121), plan Task 17 (spec 2026-11-19-bls12381-multi §5.4, §8.4) ---

const REGISTRY: &str = "0x5ca00000000000000000000000000000000000c3";

/// A group of the seed's member keys `ua_key(0x0121, a, 0)` for the accounts `accounts`, unit weights, threshold `t`: its key
/// data (`0x` hex) and each account's index in it.
fn bls_group(accounts: &[u32], t: u16) -> (String, Vec<u8>) {
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    let keys: Vec<[u8; 256]> = accounts
        .iter()
        .map(|a| {
            w.ua_key(0x0121, *a, 0)
                .unwrap()
                .key_data()
                .try_into()
                .unwrap()
        })
        .collect();
    let (d, map) = scaas_ua::bls_multi::build_key_data_unweighted(&keys, t).unwrap();
    (hex(&d), map.iter().map(|i| *i as u8).collect())
}

fn bls_member(t: &T, key_data: &str, account: u32) -> KeyRef {
    KeyRef::BlsMulti {
        seed: t.seed.clone(),
        account,
        index: 0,
        key_data: key_data.into(),
    }
}

/// A `UACancelNonce` from the group's UA, signed by the group (member 0 coordinating).
async fn bls_prepared(t: &T, key_data: &str) -> Arc<Prepared> {
    let mut d = cancel(t, "token", TOKEN, "5", "0");
    d.signer = bls_member(t, key_data, 0);
    d.message["from"] = json!(hex(&bls_multi::ua(&d.signer).unwrap()));
    prepare(t, d).await
}

/// The named `UASig` objects of a job body (`signers` beside `signature`).
fn named_sigs(v: &Value, out: &mut Vec<Value>) {
    match v {
        Value::Object(o) if o.contains_key("signers") => out.push(v.clone()),
        Value::Object(o) => o.values().for_each(|x| named_sigs(x, out)),
        Value::Array(a) => a.iter().for_each(|x| named_sigs(x, out)),
        _ => {}
    }
}

/// Plan Task 17: each member signs its partial of the prepared group operation (its `from` the group's UA); the coordinator
/// aggregates and submits; the gateway's job carries the `UASig` by name, `{signature: σ (128 B), signers}`, never the
/// 160-byte object, and that aggregate verifies on the operation's `ua_msg`. A key the group does not list, or a member of
/// another group, signs nothing.
#[tokio::test(flavor = "multi_thread")]
async fn bls_multi_sign_collect_aggregate_submit() {
    let t = setup(1, |_, _| {}).await;
    let (d, _) = bls_group(&[0, 1, 2], 2);
    let p = bls_prepared(&t, &d).await;
    let op = t.sdk.op();
    let mut parts = vec![];
    for a in [0, 1, 2] {
        let part = op
            .bls_multi_part(p.clone(), bls_member(&t, &d, a))
            .await
            .unwrap();
        assert!(op.bls_multi_part_ok(&p, &part), "member {a}'s partial");
        parts.push(part);
    }
    assert_eq!(
        code(op.bls_multi_part(p.clone(), bls_member(&t, &d, 5)).await),
        "Argument",
        "a key the group does not list"
    );
    let (d2, _) = bls_group(&[0, 3], 2);
    assert_eq!(
        code(op.bls_multi_part(p.clone(), bls_member(&t, &d2, 0)).await),
        "Argument",
        "a member key of another group"
    );
    let q = gateway_quote(&t, &p).await;
    let id = op
        .submit_bls_multi(p.clone(), q, parts, false)
        .await
        .unwrap();
    // the row keeps the group's n for a later self-relay `resend`'s own figure (members)
    assert_eq!(state::row(&t.sdk, &id).await.unwrap().members, Some(3));
    let body = bodies(&t, 1).await.remove(0);
    let ua_msg = scaas_ua::wallet::scaas_bls_multi_message(&p.t.td).unwrap();
    let mut named = vec![];
    named_sigs(&serde_json::from_str(&body).unwrap(), &mut named);
    assert_eq!(named.len(), 1, "{body}");
    let s = &named[0];
    assert_eq!(
        s.as_object().unwrap().len(),
        2,
        "signature and signers only"
    );
    let sigma = unhex(s["signature"].as_str().unwrap()).unwrap();
    assert_eq!(sigma.len(), 128);
    let signers: Vec<u8> = s["signers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i.as_u64().unwrap() as u8)
        .collect();
    assert_eq!(signers.len(), 2, "a minimal set: t = 2 of three");
    let abi = scaas_ua::bls_multi::BlsMultiSig {
        signature: sigma.clone().try_into().unwrap(),
        signers,
        dropped: vec![],
    }
    .to_abi();
    assert!(!body.contains(&hex(&abi)[2..]), "never the 160-byte object");
    let d = unhex(&d).unwrap();
    assert!(scaas_ua::verify::verify(
        0x0121, &d, &ua_msg, &abi, false, true
    ));
}

/// N6, the stored paths (spec §5.3): the aggregate is minimal by default, every signer necessary (it verifies in the minimal
/// form); surplus only when asked (it verifies on the hot path only). The signer kind is 0x0121 and its quote counts the
/// group's n.
#[tokio::test(flavor = "multi_thread")]
async fn bls_multi_stored_path_minimal() {
    let t = setup(1, |_, _| {}).await;
    let (d, _) = bls_group(&[0, 1, 2, 3], 2);
    let p = bls_prepared(&t, &d).await;
    assert_eq!(quote::signer_kind(&t.sdk, &p).await.unwrap(), 0x0121);
    assert_eq!(bls_multi::members(&p.signer()), Some(4));
    let op = t.sdk.op();
    let mut parts = vec![];
    for a in 0..4 {
        parts.push(
            op.bls_multi_part(p.clone(), bls_member(&t, &d, a))
                .await
                .unwrap(),
        );
    }
    let ua_msg = scaas_ua::wallet::scaas_bls_multi_message(&p.t.td).unwrap();
    let kd = unhex(&d).unwrap();
    let sig_of = |surplus: bool| {
        let b = bls_multi::sign(&p, &parts, surplus).unwrap();
        let mut named = vec![];
        named_sigs(b.op.as_ref().unwrap(), &mut named);
        let s = &named[0];
        let sig = scaas_ua::bls_multi::BlsMultiSig {
            signature: unhex(s["signature"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            signers: s["signers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i.as_u64().unwrap() as u8)
                .collect(),
            dropped: vec![],
        };
        assert!(
            b.calldata.windows(160).any(|w| w == sig.to_abi()),
            "the calldata carries σ ‖ bitmap"
        );
        sig
    };
    let min = sig_of(false);
    assert_eq!(min.signers.len(), 2);
    assert!(
        scaas_ua::verify::verify(0x0121, &kd, &ua_msg, &min.to_abi(), false, true),
        "minimal"
    );
    let all = sig_of(true);
    assert_eq!(all.signers, vec![0, 1, 2, 3]);
    assert!(
        scaas_ua::verify::verify(0x0121, &kd, &ua_msg, &all.to_abi(), false, false),
        "hot path"
    );
    assert!(
        !scaas_ua::verify::verify(0x0121, &kd, &ua_msg, &all.to_abi(), false, true),
        "a surplus set is not the stored form"
    );
    // plain `submit` never signs for a group
    let q = gateway_quote(&t, &p).await;
    assert_eq!(code(op.submit(p.clone(), q).await), "Argument");
    // the quote counts the group's n: signer 289's verify row `gas + per_item × 4`
    let t = setup(0, |p, _| {
        p.gas.verify.push(crate::GasVerify {
            line: Default::default(),
            signer: 0x0121,
            gas: 0,
            sig_bytes: 0,
            margin: 0,
            per_item: Some(crate::GasPerItem {
                item: "members".into(),
                gas: 1_000,
                regular: None,
                measured_max: None,
            }),
        })
    })
    .await;
    let p = bls_prepared(&t, &d).await;
    let len = submit::unsigned(&p).unwrap().calldata.len() as u64;
    let q = t
        .sdk
        .op()
        .quote(p, SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    assert_eq!(
        q.gas_limit,
        gas::with_margin(100_000 + 1_000 * 4 + 21_000 + 64 * len)
    );
}

/// Spec §5.4: a bad partial is named by the coordinator's check and dropped from the aggregate while t of weight remain; below
/// t `BlsMultiBelowThreshold`, nothing sent and the prepared operation kept. A partial over another operation is bad.
#[tokio::test(flavor = "multi_thread")]
async fn bls_multi_bad_partial_named() {
    let t = setup(1, |_, _| {}).await;
    let (d, _) = bls_group(&[0, 1, 2], 2);
    let p = bls_prepared(&t, &d).await;
    let op = t.sdk.op();
    let good: Vec<_> = {
        let mut v = vec![];
        for a in 0..3 {
            v.push(
                op.bls_multi_part(p.clone(), bls_member(&t, &d, a))
                    .await
                    .unwrap(),
            );
        }
        v
    };
    // member 1's partial over another operation (another lane)
    let mut other = cancel(&t, "token", TOKEN, "6", "0");
    other.signer = bls_member(&t, &d, 0);
    other.message["from"] = json!(hex(&bls_multi::ua(&other.signer).unwrap()));
    let p2 = prepare(&t, other).await;
    let bad = op.bls_multi_part(p2, bls_member(&t, &d, 1)).await.unwrap();
    assert_eq!(bad.index, good[1].index);
    assert!(
        !op.bls_multi_part_ok(&p, &bad),
        "named: member {}",
        bad.index
    );
    let mut flipped = good[2].clone();
    let x = if &flipped.signature[200..202] == "00" {
        "01"
    } else {
        "00"
    };
    flipped.signature.replace_range(200..202, x); // a byte of σ_2's x coordinate
    assert!(!op.bls_multi_part_ok(&p, &flipped));
    // dropped while t remain: the signers are the two good ones
    let b = bls_multi::sign(&p, &[good[0].clone(), bad.clone(), good[2].clone()], false).unwrap();
    let mut named = vec![];
    named_sigs(b.op.as_ref().unwrap(), &mut named);
    let mut want = vec![good[0].index, good[2].index];
    want.sort_unstable();
    assert_eq!(named[0]["signers"], json!(want));
    // below t: refused, nothing sent, the prepared operation kept
    let q = gateway_quote(&t, &p).await;
    assert_eq!(
        code(
            op.submit_bls_multi(p.clone(), q.clone(), vec![good[0].clone(), bad], false)
                .await
        ),
        "BlsMultiBelowThreshold"
    );
    assert!(t.chain.lock().unwrap().bodies.is_empty(), "nothing sent");
    assert_eq!(
        code(
            op.submit_bls_multi(
                p.clone(),
                q.clone(),
                vec![good[0].clone(), good[0].clone()],
                false
            )
            .await
        ),
        "Argument",
        "an index twice"
    );
    op.submit_bls_multi(p, q, good, false).await.unwrap();
}

/// Spec §8.4, plan Task 17: the registration's self-relay quote is the reference row's `gas + per_item × n` (regular and
/// state gas, no verify part), the intrinsic cost and the calldata, no margin (a fixed-cost registry row, owner 2026-11-20:
/// approved lowering the registry-write margin); it grows with n; its regular bound the
/// row's `regular + per_item.regular × n` the same way (EIP-8037, controller call, owner auto-run 2026-11-19): a group of 64
/// members quotes a gas limit above 2^24, its regular bound within the cap, under a 200 M block gas limit, and is
/// `GasAboveTxCap` under a 25 M one; no registry, no row: refused.
#[tokio::test(flavor = "multi_thread")]
async fn bls_multi_register_quote_by_n() {
    let t = setup(0, |p, _| {
        p.registry = Some(REGISTRY.into());
        p.gas_opt_in = vec![gas::REFERENCE.into()];
    })
    .await;
    let op = t.sdk.op();
    let reference = crate::GasTable::parse_own(gas::reference_file()).unwrap();
    let row = reference
        .rows
        .base
        .iter()
        .find(|b| b.key() == ("registerBlsMulti", "account", true))
        .unwrap();
    let mut last = 0;
    for n in [2u32, 3, 5] {
        let (d, _) = bls_group(&(0..n).collect::<Vec<_>>(), 2);
        let q = op
            .quote_register_bls_multi("local".into(), d.clone(), payer(&t))
            .await
            .unwrap();
        let len = bls_multi::register_calldata(&unhex(&d).unwrap(), &[0; 128])
            .unwrap()
            .len() as u64;
        let g = row.gas + row.per_item.as_ref().unwrap().gas * u64::from(n);
        assert_eq!(q.gas_limit, g + 21_000 + 64 * len, "n {n}");
        let r =
            row.regular.unwrap() + row.per_item.as_ref().unwrap().regular.unwrap() * u64::from(n);
        assert_eq!(q.regular_gas, r + 21_000 + 64 * len, "regular n {n}");
        assert_eq!(q.gas_from, Some(GasSources::both(GasFrom::Reference)));
        assert!(q.gas_limit > last, "grows with n");
        last = q.gas_limit;
    }
    let (d64, _) = bls_group(&(0..64).collect::<Vec<_>>(), 32);
    // a block of 25 M (n 64 quotes about 30 M without the margin; it was the fake's 30 M under the margin, owner 2026-11-20)
    t.chain.lock().unwrap().block_gas_limit = 25_000_000;
    assert_eq!(
        code(
            op.quote_register_bls_multi("local".into(), d64.clone(), payer(&t))
                .await
        ),
        "GasAboveTxCap",
        "above a 25 M block gas limit"
    );
    let big = setup(0, |p, l| {
        p.registry = Some(REGISTRY.into());
        p.gas_opt_in = vec![gas::REFERENCE.into()];
        l.max_gas = Some(1 << 26);
    })
    .await;
    big.chain.lock().unwrap().block_gas_limit = 200_000_000;
    let q = big
        .sdk
        .op()
        .quote_register_bls_multi("local".into(), d64.clone(), payer(&big))
        .await
        .unwrap();
    assert!(q.gas_limit > 1 << 24, "n 64: {}", q.gas_limit);
    assert!(q.regular_gas <= 1 << 24, "n 64 regular: {}", q.regular_gas);
    // and sent: `register_bls_multi` holds the regular bound to the cap, the gas limit to the block's
    let parts: Vec<_> = (0..64)
        .map(|a| {
            big.sdk
                .op()
                .bls_multi_pop_part(bls_member(&big, &d64, a))
                .unwrap()
        })
        .collect();
    big.sdk
        .op()
        .register_bls_multi("local".into(), d64.clone(), parts, q)
        .await
        .unwrap();
    sent_txs(&big, 1).await;
    // T26 B2-3: a chain without a per-transaction cap holds the registration to 66 % of its block gas limit (owner 2026-12-02,
    // was half), at the quote and at `register_bls_multi`, before anything is signed; the control above (200 M, a cap of
    // 2^24) sent it
    let uncapped = setup(0, |p, l| {
        p.registry = Some(REGISTRY.into());
        p.gas_opt_in = vec![gas::REFERENCE.into()];
        p.tx_gas_cap = None;
        l.max_gas = Some(1 << 26);
    })
    .await;
    uncapped.chain.lock().unwrap().block_gas_limit = 200_000_000;
    let q = uncapped
        .sdk
        .op()
        .quote_register_bls_multi("local".into(), d64.clone(), payer(&uncapped))
        .await
        .unwrap();
    // the smallest block whose 66 % (rounded down) reaches the gas limit quotes it (the control); one below is refused
    let fits = (q.gas_limit * 100).div_ceil(66);
    uncapped.chain.lock().unwrap().block_gas_limit = fits;
    uncapped
        .sdk
        .op()
        .quote_register_bls_multi("local".into(), d64.clone(), payer(&uncapped))
        .await
        .unwrap();
    uncapped.chain.lock().unwrap().block_gas_limit = fits - 1;
    assert_eq!(
        code(
            uncapped
                .sdk
                .op()
                .quote_register_bls_multi("local".into(), d64.clone(), payer(&uncapped))
                .await
        ),
        "GasAboveBlockShare"
    );
    let parts: Vec<_> = (0..64)
        .map(|a| {
            uncapped
                .sdk
                .op()
                .bls_multi_pop_part(bls_member(&uncapped, &d64, a))
                .unwrap()
        })
        .collect();
    assert_eq!(
        code(
            uncapped
                .sdk
                .op()
                .register_bls_multi("local".into(), d64.clone(), parts, q)
                .await
        ),
        "GasAboveBlockShare"
    );
    let (d, _) = bls_group(&[0, 1], 2);
    let none = setup(0, |p, _| p.gas_opt_in = vec![gas::REFERENCE.into()]).await;
    assert_eq!(
        code(
            none.sdk
                .op()
                .quote_register_bls_multi("local".into(), d.clone(), payer(&none))
                .await
        ),
        "Argument",
        "no registry"
    );
    let unrowed = setup(0, |p, _| p.registry = Some(REGISTRY.into())).await;
    assert_eq!(
        code(
            unrowed
                .sdk
                .op()
                .quote_register_bls_multi("local".into(), d, payer(&unrowed))
                .await
        ),
        "GasUnquoted",
        "no row"
    );
}

/// Spec 2026-11-19-registry-verify-only-kinds §12 (CTR-UA-0065): a group registration goes to `kindHome(0x0121)` of the chain profile's
/// registry, which must be that registry: another home (the registry carries the kind verify-only) is `RegistrationVerifyOnly`,
/// none `RegistrationKindDisabled`, nothing quoted or sent; control: the registry its own home quotes.
#[tokio::test(flavor = "multi_thread")]
async fn bls_multi_register_target_is_kind_home() {
    let t = setup(0, |p, _| {
        p.registry = Some(REGISTRY.into());
        p.gas_opt_in = vec![gas::REFERENCE.into()];
    })
    .await;
    let op = t.sdk.op();
    let (d, _) = bls_group(&[0, 1, 2], 2);
    let reg = REGISTRY.to_ascii_lowercase();
    let quote = || op.quote_register_bls_multi("local".into(), d.clone(), payer(&t));
    quote().await.unwrap();
    let gen1 = format!("0x{}", "5c".repeat(20));
    t.chain.lock().unwrap().kind_home.insert(reg.clone(), gen1);
    assert_eq!(code(quote().await), "RegistrationVerifyOnly");
    t.chain
        .lock()
        .unwrap()
        .kind_home
        .insert(reg, format!("0x{}", "00".repeat(20)));
    assert_eq!(code(quote().await), "RegistrationKindDisabled");
    assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
}

/// Spec §4, plan Task 17: every member's PoP part (each checked), aggregated into the registration's `pop`, sent as
/// `registerBlsMulti` by the payer; a missing or bad part is `RegistrationPopInvalid`, nothing sent; the calldata decodes to
/// the vectors' named arguments (portable.json `blsMultiRegistrations`).
#[tokio::test(flavor = "multi_thread")]
async fn bls_multi_register_sends_the_pop() {
    use alloy::sol_types::SolCall;
    let t = setup(0, |p, l| {
        p.registry = Some(REGISTRY.into());
        p.gas_opt_in = vec![gas::REFERENCE.into()];
        // an app's total cap (ARCH-POS-0033: the default is the block gas limit), for `SignedGasAboveCap` below
        l.max_gas = Some(1 << 24);
    })
    .await;
    let op = t.sdk.op();
    let (d, _) = bls_group(&[0, 1, 2], 2);
    let parts: Vec<_> = (0..3)
        .map(|a| op.bls_multi_pop_part(bls_member(&t, &d, a)).unwrap())
        .collect();
    assert!(parts.iter().all(|p| op.bls_multi_pop_part_ok(&d, p)));
    let (d2, _) = bls_group(&[0, 1, 3], 2);
    let foreign = op.bls_multi_pop_part(bls_member(&t, &d2, 1)).unwrap();
    assert!(
        !op.bls_multi_pop_part_ok(&d, &foreign),
        "a part for another group"
    );
    let q = op
        .quote_register_bls_multi("local".into(), d.clone(), payer(&t))
        .await
        .unwrap();
    assert_eq!(
        code(
            op.register_bls_multi("local".into(), d.clone(), parts[..2].to_vec(), q.clone())
                .await
        ),
        "RegistrationPopInvalid",
        "a member missing"
    );
    let mut swapped = parts.clone();
    swapped[1].signature = foreign.signature.clone();
    assert_eq!(
        code(
            op.register_bls_multi("local".into(), d.clone(), swapped, q.clone())
                .await
        ),
        "RegistrationPopInvalid",
        "a bad part"
    );
    assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
    // the simulation needs more than the quote (G3's rule): its gas with the margin, here above `Limits::max_gas`
    let quoted = t.chain.lock().unwrap().gas;
    t.chain.lock().unwrap().gas = 1 << 24;
    assert_eq!(
        code(
            op.register_bls_multi("local".into(), d.clone(), parts.clone(), q.clone())
                .await
        ),
        "SignedGasAboveCap"
    );
    t.chain.lock().unwrap().gas = quoted;
    op.register_bls_multi("local".into(), d.clone(), parts.clone(), q)
        .await
        .unwrap();
    let raw = sent_txs(&t, 1).await.remove(0);
    let kd = unhex(&d).unwrap();
    let pop = scaas_ua::bls_multi::aggregate_pop(
        &kd,
        &parts
            .iter()
            .map(|p| (p.index, unhex(&p.signature).unwrap().try_into().unwrap()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let cd = bls_multi::register_calldata(&kd, &pop).unwrap();
    assert!(
        raw.contains(&hex(&cd)[2..]),
        "the registration's calldata sent"
    );
    // the vectors' rows: the calldata of their key data and pop decodes to their named arguments
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../smartcontracts/vectors/ua/portable.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    for r in v["blsMultiRegistrations"].as_array().unwrap() {
        let h = |x: &Value| unhex(x.as_str().unwrap()).unwrap();
        let cd = bls_multi::register_calldata(&h(&r["keyData"]), &h(&r["pop"])).unwrap();
        let c = bls_multi::registerBlsMultiCall::abi_decode(&cd).unwrap();
        let a = &r["args"];
        assert_eq!(
            c.key.aggKey.to_vec(),
            h(&a["key"]["aggKey"]),
            "{}",
            r["name"]
        );
        assert_eq!(
            u64::from(c.key.threshold),
            a["key"]["threshold"].as_u64().unwrap()
        );
        let m = a["key"]["members"].as_array().unwrap();
        assert_eq!(c.key.members.len(), m.len());
        for (x, y) in c.key.members.iter().zip(m) {
            assert_eq!(x.key.to_vec(), h(&y["key"]));
            assert_eq!(u64::from(x.weight), y["weight"].as_u64().unwrap());
        }
        assert_eq!(c.pop.to_vec(), h(&a["pop"]));
        assert!(c.pqzPop.is_empty() && c.attrs.pqzKey.is_empty() && c.attrs.kem.mlkemEk.is_empty());
    }
}

/// A URL nothing listens on (connection refused): a privileged port, which no other test's ephemeral bind can take.
const DOWN: &str = "http://127.0.0.1:1";

/// Waits until row `op` has the state `want`.
async fn row_state(sdk: &Arc<Sdk>, op: &str, want: &str) -> state::Row {
    state::when(sdk, op, |r| r.state == want && !r.detail.is_empty()).await
}

/// Review T26 B-5 (spec §13.3): `resend` of a self-relayed operation on the gateway path posts its operation to the gateways;
/// it never broadcasts the old transaction again. The twin: `resend` on its own path sends the same transaction
/// (`write_ahead_then_send`).
#[tokio::test(flavor = "multi_thread")]
async fn resend_of_a_self_relay_to_the_gateways_posts_to_them() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    let g = gateway_quote(&t, &p).await;
    let op = t.sdk.op().submit(p, q).await.unwrap();
    sent_txs(&t, 1).await;
    row_state(&t.sdk, &op, "sent").await;
    t.sdk.op().resend(op.clone(), g).await.unwrap();
    assert_eq!(bodies(&t, 1).await.len(), 1, "posted to the gateway");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(t.chain.lock().unwrap().sent.len(), 1, "no second broadcast");
    assert_eq!(state::row(&t.sdk, &op).await.unwrap().path, "gateway");
}

/// A second transaction of an own account is not the one that was sent. At another nonce it is new: refused, its nonce goes back
/// (EXTRA (l)), where the payer's next write would wait behind a gap no one fills; not out yet, `resume` sends it. At the nonce of
/// the one that was sent nothing goes back: that one may be in a mempool. A new one is not taken for the one whose nonce a later
/// write took (review R2-B-1). The fake endpoint's pending nonce is always 0.
#[tokio::test(flavor = "multi_thread")]
async fn another_own_transaction_is_not_the_sent_one() {
    let t = setup(1, |_, _| {}).await;
    let own = async |lane: &str| {
        let p = prepare(&t, cancel(&t, "token", TOKEN, lane, "0")).await;
        let path = SubmitPath::SelfRelay { payer: payer(&t) };
        (p.clone(), t.sdk.op().quote(p, path).await.unwrap())
    };
    let refuses = |on| t.chain.lock().unwrap().call_revert = on;
    let (p, q) = own("5").await;
    let n = q.tx_nonce;
    let g = gateway_quote(&t, &p).await;
    let op = t.sdk.op().submit(p, q.clone()).await.unwrap();
    row_state(&t.sdk, &op, "sent").await;
    // by the gateway, then by the payer again
    let again = async |q: &SubmitQuote| {
        t.sdk.op().resend(op.clone(), g.clone()).await.unwrap();
        code(t.sdk.op().resend(op.clone(), q.clone()).await)
    };
    let at = async || {
        let r = state::row(&t.sdk, &op).await.unwrap();
        (r.state, r.detail, r.tx_nonce.unwrap())
    };
    let is = |state: &str, detail: &str, n| (state.to_owned(), detail.to_owned(), n);
    let next = async || own("6").await.1.tx_nonce;

    refuses(true);
    assert_eq!(again(&q).await, "Ok");
    assert_eq!(
        at().await,
        is("sent", "SimRefused", n),
        "the sent one's nonce"
    );
    assert_eq!(next().await, n + 1, "the sent one holds it");
    assert_eq!(again(&own("6").await.1).await, "Ok");
    assert_eq!(at().await, is("signed", "SimRefused", n + 1), "a new one");
    assert_eq!(next().await, n + 1, "a new one's goes back");

    // a later write takes it, and one more is signed before the next one's refusal: that one's stays its own
    refuses(false);
    let (p, q) = own("7").await;
    t.sdk.op().submit(p, q).await.unwrap();
    sent_txs(&t, 2).await;
    let (_, q) = own("6").await;
    assert_eq!(q.tx_nonce, n + 2);
    for f in t.sdk.sent_nonces.lock().unwrap().values_mut() {
        *f = n + 4;
    }
    refuses(true);
    assert_eq!(again(&q).await, "Ok");
    assert_eq!(at().await, is("signed", "SimRefused", n + 2));
    refuses(false);
    let r = t.sdk.op().resend(op.clone(), q).await;
    assert_eq!(code(r), "Ok", "nothing took its nonce");
    let sent = sent_txs(&t, 3).await;

    // its simulation has no answer: it is not out, and `resume` sends it
    let (_, q) = own("6").await;
    t.chain.lock().unwrap().sim_down = true;
    assert_eq!(again(&q).await, "Ok");
    assert_eq!(at().await, is("signed", "Signed", n + 4), "not sent yet");
    t.chain.lock().unwrap().sim_down = false;
    assert_eq!(t.sdk.op().resume().await.unwrap(), 1);
    assert_eq!(at().await, is("sent", "Sent", n + 4));
    assert_eq!(sent_txs(&t, 4).await.len(), sent.len() + 1);
}

/// Review T26 B-6 (CLI-RPC-0009, spec §13.4): a send nothing accepted is not `sent`. Every gateway unreachable keeps the row
/// `signed`, so `resume` posts it again; every gateway refusing is `sent` with `GivenUpByEveryNode` (the twin,
/// `submit_returns_after_the_row_write`).
#[tokio::test(flavor = "multi_thread")]
async fn a_post_no_gateway_took_stays_signed() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = gateway_quote(&t, &p).await;
    t.chain.lock().unwrap().gw = Gw::Down;
    let op = t.sdk.op().submit(p, q).await.unwrap();
    bodies(&t, 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let row = state::row(&t.sdk, &op).await.unwrap();
    assert_eq!(row.state, "signed", "nothing accepted: {}", row.detail);
    t.chain.lock().unwrap().gw = Gw::Queue;
    assert_eq!(t.sdk.op().resume().await.unwrap(), 1);
    assert_eq!(bodies(&t, 2).await.len(), 2, "the same body again");
    assert_eq!(state::row(&t.sdk, &op).await.unwrap().state, "sent");
}

/// Review T26 B-6: a simulation that fails in transport is no `SimRefused` (which only the user's `resend` sends again): the
/// row stays `signed` and the next `resume` sends it. A revert stays `SimRefused` (the twin, `sim_refused_is_written_and_followed`).
#[tokio::test(flavor = "multi_thread")]
async fn a_simulation_down_in_transport_is_sent_at_the_next_resume() {
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    t.store.fail_sent.store(true, SeqCst);
    let op = t.sdk.op().submit(p, q).await.unwrap();
    sent_txs(&t, 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    t.store.fail_sent.store(false, SeqCst);
    t.chain.lock().unwrap().sim_down = true;
    let again = open(t.store.clone(), t.chain_profile.clone(), Limits::default()).await;
    assert_eq!(again.op().resume().await.unwrap(), 1);
    let row = state::row(&again, &op).await.unwrap();
    assert_eq!(
        (row.state.as_str(), row.detail != "SimRefused"),
        ("signed", true),
        "{}",
        row.detail
    );
    t.chain.lock().unwrap().sim_down = false;
    assert_eq!(
        again.op().resume().await.unwrap(),
        1,
        "sent at the next resume"
    );
    assert_eq!(sent_txs(&t, 2).await.len(), 2);
    assert_eq!(state::row(&again, &op).await.unwrap().state, "sent");
}

/// Review T26 B-8 (spec §13.4): `Op::resume` sends only rows of an EVM chain profile; a row of another family (a Soroban row cut
/// between its write-ahead and its send) is left as it is, never marked `sent`. The twin: an EVM row is sent
/// (`write_ahead_then_send`).
#[tokio::test(flavor = "multi_thread")]
async fn resume_leaves_another_familys_row() {
    let t = setup(0, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    t.store.fail_sent.store(true, SeqCst);
    let op = t.sdk.op().submit(p, q).await.unwrap();
    sent_txs(&t, 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    t.store.fail_sent.store(false, SeqCst);
    let mut other = state::row(&t.sdk, &op).await.unwrap();
    other.op = "sor-0001".into();
    other.chain = "soroban-local".into();
    other.name = "soroban".into();
    state::put(&t.sdk, &other).await.unwrap();
    let again = open(t.store.clone(), t.chain_profile.clone(), Limits::default()).await;
    assert_eq!(again.op().resume().await.unwrap(), 1, "the EVM row only");
    let r = state::row(&again, "sor-0001").await.unwrap();
    assert_eq!(
        (r.state.as_str(), r.detail.as_str()),
        ("signed", other.detail.as_str())
    );
}

/// Review T26 B-7 (ARCH-POS-0015, spec §4: a source that differs is not used): a gateway that cannot be read, or announces
/// another `chain_uid`, is left out; the quote names the others and the operation is posted to them only. None left:
/// refused. The twin: two good gateways both take it.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_down_or_of_another_chain_is_left_out() {
    let wrong = fake();
    wrong.lock().unwrap().gw_info["chains"][0]["chain_uid"] =
        format!("0x{}", "61".repeat(32)).into();
    let wrong_url = serve(wrong.clone()).await;
    let w2 = wrong_url.clone();
    let t = setup(1, move |p, _| {
        p.gateways.push(endpoint(DOWN));
        p.gateways.push(endpoint(&w2));
    })
    .await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let q = gateway_quote(&t, &p).await;
    assert_eq!(q.gateways, vec![0], "the good one only");
    t.sdk.op().submit(p, q).await.unwrap();
    assert_eq!(bodies(&t, 1).await.len(), 1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        wrong.lock().unwrap().bodies.is_empty(),
        "nothing to another chain's gateway"
    );
    // none left: refused, by the last reason
    let t = setup(0, move |p, _| {
        p.gateways.push(endpoint(DOWN));
        p.gateways.push(endpoint(&wrong_url));
    })
    .await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    assert_eq!(
        code(t.sdk.op().quote(p, SubmitPath::Gateway).await),
        "ChainProfileMismatch"
    );
    // the one that is down, alone: its connection failed, its address was not refused
    let t = setup(0, |p, _| p.gateways.push(endpoint(DOWN))).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let e = t.sdk.op().quote(p, SubmitPath::Gateway).await.unwrap_err();
    assert!(
        matches!(&e, SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed { last: Some(f), .. })
            if f.kind == scaas_rpc::FailureKind::Transport),
        "{e:?}"
    );
    // the twin: two good gateways
    let t = setup(2, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    assert_eq!(gateway_quote(&t, &p).await.gateways, vec![0, 1]);
}

/// Review T26 B-11 (CLI-RPC-0009, owner 2026-11-17, T13 S7): under `strict_majority` a relayed operation's failed-for-good
/// (`Consumed`, `Expired`) rests on the agreed read at the `finalized` block; a chain profile whose final block is a depth reads the
/// finalized block again when its own read shows one. The nonce spent at the depth's block but not at `finalized`: in
/// flight; spent at `finalized` too: `Consumed`. The twin under `failover` ends at the depth (one endpoint's basis).
#[tokio::test(flavor = "multi_thread")]
async fn strict_majority_ends_a_failed_operation_at_the_finalized_block() {
    for (policy, spent_from, want) in [
        (scaas_rpc::Policy::StrictMajority, 0x25, None),
        (
            scaas_rpc::Policy::StrictMajority,
            0x10,
            Some(OpState::Consumed {
                basis: crate::events::Basis::Majority,
            }),
        ),
        (
            scaas_rpc::Policy::Failover,
            0x25,
            Some(OpState::Consumed {
                basis: crate::events::Basis::OneEndpoint,
            }),
        ),
    ] {
        let t = setup(1, move |p, _| {
            p.finality = Finality::Depth(1);
            if policy == scaas_rpc::Policy::StrictMajority {
                p.rpc.push(p.rpc[0].clone());
                p.rpc[1].url.push_str("/second");
            }
            p.rpc_policy = policy;
        })
        .await;
        {
            let mut c = t.chain.lock().unwrap();
            c.head = 0x30;
            c.finalized = 0x20;
        }
        let (op, _) = submitted(&t, "token", TOKEN, "5").await;
        {
            let mut c = t.chain.lock().unwrap();
            c.nonces.insert(TOKEN.into(), 1);
            c.nonces_from = spent_from;
        }
        let s = t.sdk.op().state(op).await.unwrap();
        match want {
            Some(w) => assert_eq!(s, w, "{policy:?} {spent_from:#x}"),
            None => assert!(matches!(s, OpState::InFlight { .. }), "{policy:?}: {s:?}"),
        }
    }
}

/// Review D-1 (G1, CTR-GOV-0033): a router op of a derived id is followed on the map the router checks it on, `mtxNonceFor`, as
/// prepare and submit read it. A UA administering targets of two generations: the router's one map (`mtxNonce`) at 5, the
/// target's keyed map at 0. The op signed at keyed nonce 0 stays in flight while the keyed map is at 0, whatever the one map
/// says, and is `Consumed` once the keyed map passes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_router_ops_follow_reads_the_target_keyed_nonce() {
    let t = setup(0, |_, _| {}).await;
    let (router, target) = (OTHER, "0x5ca00000000000000000000000000000000000f6");
    t.chain.lock().unwrap().nonces.insert(router.into(), 5);
    let until = t.chain.lock().unwrap().timestamp + 3600;
    let mut d = cancel(&t, "gov_router", router, "5", "0");
    d.name = "UACancelNonceFor";
    d.message = json!({"from": ua(), "target": target, "lane": "5", "batch": "7", "validUntil": until.to_string(),
        "mode": 0, "relayer": ZERO, "fee": "0", "feeRecipient": ZERO});
    let p = prepare(&t, d).await;
    assert_eq!(
        p.t.message["nonce"],
        json!("0"),
        "prepare read the keyed map"
    );
    let q = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    let op = t.sdk.op().submit(p, q).await.unwrap();
    assert!(
        matches!(
            t.sdk.op().state(op.clone()).await.unwrap(),
            OpState::InFlight { .. }
        ),
        "the keyed map still at the op's nonce: in flight, the one map's 5 is another map's"
    );
    t.chain.lock().unwrap().nonces_for.insert(router.into(), 1);
    assert_eq!(
        t.sdk.op().state(op).await.unwrap(),
        OpState::Consumed {
            basis: crate::events::Basis::OneEndpoint
        },
        "the keyed map past it"
    );
}

/// G1 (CTR-GOV-0033): a router op of a derived id reads `mtxNonceFor(target, from, lane)`; a native id, another kind or no target
/// `mtxNonce(bytes32,uint256)`.
#[test]
fn a_router_ops_derived_lane_reads_the_target_keyed_nonce() {
    let sel = |s: &[u8]| scaas_ua::keccak256(s)[..4].to_vec();
    let (derived, native, t) = (
        [0xd1u8; 32],
        [[0u8; 12].as_slice(), &[0xa1u8; 20]].concat(),
        [0x70u8; 20],
    );
    let d = super::nonce_call("gov_router", &derived, U256::from(3), Some(t));
    assert_eq!(d[..4], sel(b"mtxNonceFor(address,bytes32,uint256)"));
    assert_eq!(
        (&d[16..36], &d[36..68], d[68..100][31]),
        (&t[..], &derived[..], 3)
    );
    assert_eq!(d.len(), 100);
    let plain = sel(b"mtxNonce(bytes32,uint256)");
    assert_eq!(
        super::nonce_call("gov_router", &native, U256::ZERO, Some(t))[..4],
        plain
    );
    assert_eq!(
        super::nonce_call("token", &derived, U256::ZERO, Some(t))[..4],
        plain
    );
    assert_eq!(
        super::nonce_call("gov_router", &derived, U256::ZERO, None)[..4],
        plain
    );
}

// --- user-profiles plan W4: an operation marked `imported` (spec §10.1, §14; CLI-UPR-0018; owner 2026-11-28 (4)) ---

/// The fake chain's JSON-RPC requests so far.
fn reads(t: &T) -> usize {
    t.chain.lock().unwrap().requests.len()
}

/// Row `op`'s state set to `s` (as a profile import marks it: `scaas-profile` `export.rs` `mark_imported`).
async fn mark(t: &T, op: &str, s: &str) {
    let mut r = state::row(&t.sdk, op).await.unwrap();
    r.state = s.into();
    state::force(&t.sdk, &r).await.unwrap();
}

/// A gateway operation submitted and `sent`, with its quote.
async fn sent_op(t: &T) -> (String, SubmitQuote) {
    let p = prepare(t, cancel(t, "token", TOKEN, "5", "0")).await;
    let q = gateway_quote(t, &p).await;
    let op = t.sdk.op().submit(p, q.clone()).await.unwrap();
    row_state(&t.sdk, &op, "sent").await;
    (op, q)
}

const IMPORTED: OpState = OpState::InFlight {
    detail: InFlight::Imported,
};

/// An `imported` row is not read without the user's word: `state` answers `InFlight { Imported }` and the chain sees no
/// request. The control first: the same row `sent` reads the chain.
#[tokio::test(flavor = "multi_thread")]
async fn w4_imported_not_read_without_the_word() {
    let t = setup(1, |_, _| {}).await;
    let (op, _) = sent_op(&t).await;
    let n = reads(&t);
    t.sdk.op().state(op.clone()).await.unwrap();
    assert!(reads(&t) > n, "control: a sent row reads the chain");
    mark(&t, &op, "imported").await;
    let n = reads(&t);
    assert_eq!(t.sdk.op().state(op.clone()).await.unwrap(), IMPORTED);
    assert_eq!(reads(&t), n, "no request without the word");
    assert_eq!(state::row(&t.sdk, &op).await.unwrap().state, "imported");
}

/// `follow_imported` is the word: the row becomes `sent`, the call itself sends and reads nothing, and `state` then reads its
/// chain facts as any sent row's, to its end (`Landed` on the executed event).
#[tokio::test(flavor = "multi_thread")]
async fn w4_follow_then_state_reads() {
    let t = setup(1, |_, _| {}).await;
    let (op, _) = sent_op(&t).await;
    mark(&t, &op, "imported").await;
    let seen = |t: &T| {
        let c = t.chain.lock().unwrap();
        (c.requests.len(), c.bodies.len(), c.sent.len())
    };
    let before = seen(&t);
    t.sdk.op().follow_imported(op.clone()).await.unwrap();
    assert_eq!(state::row(&t.sdk, &op).await.unwrap().state, "sent");
    assert_eq!(
        seen(&t),
        before,
        "the word follows; it sends and reads nothing"
    );
    let digest = state::row(&t.sdk, &op).await.unwrap().digest;
    let n = t.chain.lock().unwrap().finalized;
    t.chain
        .lock()
        .unwrap()
        .logs
        .push(executed_log(TOKEN, &digest, n, false));
    assert!(matches!(
        t.sdk.op().state(op).await.unwrap(),
        OpState::Landed { .. }
    ));
    assert!(seen(&t).0 > before.0, "followed: the chain read");
}

/// `resume` never sends an `imported` row. The control first: the same row `signed` is sent again.
#[tokio::test(flavor = "multi_thread")]
async fn w4_resume_skips_imported() {
    let t = setup(1, |_, _| {}).await;
    let (op, _) = sent_op(&t).await;
    mark(&t, &op, "signed").await;
    assert_eq!(t.sdk.op().resume().await.unwrap(), 1, "control: signed");
    bodies(&t, 2).await;
    row_state(&t.sdk, &op, "sent").await;
    mark(&t, &op, "imported").await;
    assert_eq!(t.sdk.op().resume().await.unwrap(), 0);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(t.chain.lock().unwrap().bodies.len(), 2, "nothing sent");
    assert_eq!(state::row(&t.sdk, &op).await.unwrap().state, "imported");
}

/// T13b ruling 7 with an `imported` earlier operation on the lane: a retry is that operation, counted as earlier without a read
/// (past its `validUntil` with its nonce unspent, a read would find it `Expired` and sign the retry anew; the control is
/// `retry_on_a_lane_waits_for_expired`, the same steps on a `sent` row).
#[tokio::test(flavor = "multi_thread")]
async fn w4_earlier_on_lane_counts_imported_unread() {
    let t = setup(1, |_, _| {}).await;
    let (first, _) = sent_op(&t).await;
    mark(&t, &first, "imported").await;
    t.chain.lock().unwrap().timestamp += 3_601;
    let mut d = cancel(&t, "token", TOKEN, "5", "0");
    d.message["validUntil"] = json!((t.chain.lock().unwrap().timestamp + 3600).to_string());
    let p = prepare(&t, d).await;
    let q = gateway_quote(&t, &p).await;
    assert_eq!(t.sdk.op().submit(p, q).await.unwrap(), first);
    assert_eq!(signs(&t), 1, "nothing signed again");
    assert_eq!(state::row(&t.sdk, &first).await.unwrap().state, "imported");
}

/// `follow_imported` takes an `imported` row only: `signed`, `sent`, a terminal row or an unknown id is `Argument`, the row
/// unchanged. The control: the same row `imported` is followed.
#[tokio::test(flavor = "multi_thread")]
async fn w4_follow_refuses_other_states() {
    let t = setup(1, |_, _| {}).await;
    let (op, _) = sent_op(&t).await;
    for s in [
        "signed", "sent", "landed", "reverted", "consumed", "expired",
    ] {
        mark(&t, &op, s).await;
        assert_eq!(
            code(t.sdk.op().follow_imported(op.clone()).await),
            "Argument",
            "{s}"
        );
        assert_eq!(state::row(&t.sdk, &op).await.unwrap().state, s);
    }
    assert_eq!(
        code(t.sdk.op().follow_imported("nope".into()).await),
        "Argument"
    );
    mark(&t, &op, "imported").await;
    t.sdk.op().follow_imported(op).await.unwrap();
}

/// Review B-2: a followed imported gateway operation self-relayed by `resend` would have the payer's key sign a transaction
/// to the import's own `contract` with its `calldata` (every field the export author's): `ConfirmationMissing`, nothing
/// signed, written or sent. The control: an operation of this SDK's own self-relays as before.
#[tokio::test(flavor = "multi_thread")]
async fn b2_followed_import_not_resigned_without_its_confirm() {
    let t = setup(1, |_, _| {}).await;
    let (op, _) = sent_op(&t).await;
    mark(&t, &op, "imported").await;
    t.sdk.op().follow_imported(op.clone()).await.unwrap();
    let p2 = prepare(&t, cancel(&t, "token", TOKEN, "7", "0")).await;
    let q2 = t
        .sdk
        .op()
        .quote(p2, SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    let before = state::row(&t.sdk, &op).await.unwrap();
    assert_eq!(
        code(t.sdk.op().resend(op.clone(), q2.clone()).await),
        "ConfirmationMissing"
    );
    let row = state::row(&t.sdk, &op).await.unwrap();
    assert_eq!((row.path, row.raw), (before.path, None), "nothing signed");
    assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
    let other = super::ConfirmImportedResign {
        contract: format!("0x{}", "11".repeat(20)),
    };
    assert_eq!(
        code(
            t.sdk
                .op()
                .resend_imported(op.clone(), q2.clone(), other)
                .await
        ),
        "ConfirmationMissing",
        "another contract named"
    );
    assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
    let named = super::ConfirmImportedResign {
        contract: before.contract.to_ascii_uppercase().replace("0X", "0x"),
    };
    t.sdk
        .op()
        .resend_imported(op.clone(), q2, named)
        .await
        .unwrap();
    assert_eq!(state::row(&t.sdk, &op).await.unwrap().path, "self");
    sent_txs(&t, 1).await;
    // the control: the same steps on this SDK's own row
    let t = setup(1, |_, _| {}).await;
    let (op, _) = sent_op(&t).await;
    let p2 = prepare(&t, cancel(&t, "token", TOKEN, "7", "0")).await;
    let q2 = t
        .sdk
        .op()
        .quote(p2, SubmitPath::SelfRelay { payer: payer(&t) })
        .await
        .unwrap();
    t.sdk.op().resend(op, q2).await.unwrap();
    sent_txs(&t, 1).await;
}

/// `resend` stays the user's own call: refused on an `imported` row (nothing sent), the same bytes once the row is followed.
#[tokio::test(flavor = "multi_thread")]
async fn w4_resend_after_follow() {
    let t = setup(1, |_, _| {}).await;
    let (op, q) = sent_op(&t).await;
    mark(&t, &op, "imported").await;
    assert_eq!(
        code(t.sdk.op().resend(op.clone(), q.clone()).await),
        "Argument"
    );
    assert_eq!(t.chain.lock().unwrap().bodies.len(), 1, "nothing sent");
    t.sdk.op().follow_imported(op.clone()).await.unwrap();
    t.sdk.op().resend(op, q).await.unwrap();
    let b = bodies(&t, 2).await;
    assert_eq!(b[1], b[0], "the same bytes");
}

/// The rows of a pool entry's variants (Zether anonymity L4 Task 17), `(variant, gas, regular)`, on an operation this file can
/// prepare: the lookup is by the prepared entry and what [`prepared::Typed::gas_variants`] carries.
#[cfg(feature = "zether-anon")]
fn variant_rows(of: &[(&str, u64, u64)]) -> crate::GasRows {
    let mut g = gas_rows(100_000);
    let base = g
        .base
        .iter()
        .find(|b| b.key() == ("mtxCancelNonce", "token", true) && b.entry != gas::TX_ENTRY);
    let base = base.unwrap().clone();
    g.base.retain(|b| b.entry == gas::TX_ENTRY);
    for (v, gas, regular) in of {
        g.base.push(crate::GasBase {
            variant: Some((*v).into()),
            gas: *gas,
            regular: Some(*regular),
            ..base.clone()
        });
    }
    g
}

#[cfg(feature = "zether-anon")]
async fn prepare_variant(
    t: &T,
    e: crate::confidential::pool_gas::PoolEntry,
    f: &crate::confidential::pool_gas::PoolFacts,
) -> Arc<Prepared> {
    // a used lane: a pool entry's rows are a fresh one's whatever it says
    t.chain.lock().unwrap().nonces.insert(TOKEN.into(), 1);
    let p = prepare(t, cancel(t, "token", TOKEN, "5", "0")).await;
    p.t.gas_variants.set(e.variants(f).unwrap()).unwrap();
    p
}

/// The requests of a quote, each by its method, and that none asks for an estimate.
#[cfg(feature = "zether-anon")]
fn quote_trace(t: &T) -> Vec<String> {
    let mut c = t.chain.lock().unwrap();
    let r: Vec<String> = std::mem::take(&mut c.requests);
    assert!(!r.iter().any(|b| b.contains("eth_estimateGas")), "{r:?}");
    let method = |b: &String| {
        b.split("\"method\":\"")
            .nth(1)
            .map(|m| m.split('"').next().unwrap().to_string())
    };
    r.iter().filter_map(method).collect()
}

/// ZAP-0078 (round-2 review Z-9): a first `CHAIN_DERIVED` public deposit is quoted at its first insert's row, the next one at
/// the steady row, both parts; each held to both caps, at them quoted, one above either refused, nothing signed.
#[cfg(feature = "zether-anon")]
#[tokio::test(flavor = "multi_thread")]
async fn a_pool_entry_is_quoted_at_the_row_of_its_variant() {
    use crate::confidential::pool_gas::{PoolEntry, PoolFacts};
    let e = PoolEntry::DepositPublic { delivery: false };
    let steady = PoolFacts {
        association: 1,
        creator: false,
        proof_system: 0,
        compact: false,
        next_index: 1,
        deposit_count: 1,
    };
    let first = PoolFacts {
        next_index: 0,
        deposit_count: 0,
        ..steady
    };
    let rows = |p: &mut ChainProfile| {
        p.gas = variant_rows(&[
            (
                "derived.no-delivery.note-first.label-first",
                9_000_000,
                2_000_000,
            ),
            (
                "derived.no-delivery.note-next.label-next",
                5_000_000,
                1_500_000,
            ),
        ]);
    };
    for (f, g, r) in [
        (first, 9_000_000, 2_000_000),
        (steady, 5_000_000, 1_500_000),
    ] {
        let t = setup(0, |p, _| rows(p)).await;
        let p = prepare_variant(&t, e, &f).await;
        let path = SubmitPath::SelfRelay { payer: payer(&t) };
        let own = 21_000 + 64 * submit::unsigned(&p).unwrap().calldata.len() as u64;
        t.chain.lock().unwrap().requests.clear();
        let q = t.sdk.op().quote(p.clone(), path.clone()).await.unwrap();
        quote_trace(&t);
        let want = (gas::with_margin(g + own), r + own);
        assert_eq!((q.gas_limit, q.regular_gas), want, "{f:?}");
        assert_eq!(q.gas_from, Some(GasSources::both(GasFrom::Chain)));
        // the block holds regular and state together
        for (below, wants) in [(0, "Ok"), (1, "GasAboveTxCap")] {
            t.chain.lock().unwrap().block_gas_limit = g + own - below;
            let got = code(t.sdk.op().quote(p.clone(), path.clone()).await);
            assert_eq!(got, wants, "the block {below} below");
        }
        // the per-transaction cap the regular part alone
        for (below, wants) in [(0, "Ok"), (1, "GasAboveTxCap")] {
            let t = setup(0, |p, _| {
                rows(p);
                p.tx_gas_cap = Some(q.regular_gas - below);
            })
            .await;
            let p = prepare_variant(&t, e, &f).await;
            let path = SubmitPath::SelfRelay { payer: payer(&t) };
            let got = code(t.sdk.op().quote(p, path).await);
            assert_eq!(got, wants, "the regular cap {below} below");
            assert_eq!(signs(&t), 0);
        }
        assert_eq!(signs(&t), 0);
    }
}

/// ZAP-0078 "Quotes": the recipient's account is a state the quote does not read: a hidden withdraw makes the requests of an
/// entry with one variant, and takes the dearest row.
#[cfg(feature = "zether-anon")]
#[tokio::test(flavor = "multi_thread")]
async fn a_pool_quote_reads_no_recipient() {
    use crate::confidential::pool_gas::{PoolEntry, PoolFacts};
    let f = PoolFacts {
        association: 0,
        creator: false,
        proof_system: 0,
        compact: false,
        next_index: 1,
        deposit_count: 1,
    };
    let t = setup(0, |p, _| {
        p.gas = variant_rows(&[
            ("public.all.no-delivery.no-link", 4_000_000, 3_000_000),
            (
                "all.lineage.no-link.no-delivery.bundle.first",
                6_800_000,
                3_900_000,
            ),
            (
                "all.lineage.no-link.no-delivery.bundle.pendc",
                6_200_000,
                3_950_000,
            ),
            (
                "all.lineage.no-link.no-delivery.bundle.full",
                5_600_000,
                3_800_000,
            ),
        ]);
    })
    .await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let mut traces = vec![];
    for (e, g, r) in [
        (
            PoolEntry::Withdraw {
                zether: false,
                delivery: false,
                link: false,
            },
            4_000_000,
            3_000_000,
        ),
        (
            PoolEntry::WithdrawHidden {
                delivery: false,
                link: false,
                second: false,
            },
            6_800_000,
            3_950_000,
        ),
    ] {
        let p = prepare_variant(&t, e, &f).await;
        let own = 21_000 + 64 * submit::unsigned(&p).unwrap().calldata.len() as u64;
        t.chain.lock().unwrap().requests.clear();
        let q = t.sdk.op().quote(p, path.clone()).await.unwrap();
        let want = (gas::with_margin(g + own), r + own);
        assert_eq!((q.gas_limit, q.regular_gas), want, "{e:?}");
        let mut m = quote_trace(&t);
        m.sort();
        traces.push(m);
    }
    assert!(
        !traces[0].is_empty(),
        "the control: a quote reads the chain"
    );
    assert_eq!(traces[0], traces[1]);
}

/// A variant with no row and no figure of the app's: the self-relay is refused with nothing estimated, signed or sent; the
/// app's figure is taken and named (the control).
#[cfg(feature = "zether-anon")]
#[tokio::test(flavor = "multi_thread")]
async fn no_row_no_figure_self_relay_is_gas_unquoted() {
    use crate::confidential::pool_gas::{PoolEntry, PoolFacts};
    let (t, p) = unmeasured_variant(0, PoolEntry::DepositPublic { delivery: false }).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let op = t.sdk.op();
    assert_eq!(code(op.quote(p.clone(), path.clone()).await), "GasUnquoted");
    quote_trace(&t);
    let q = op.quote_with_gas(p, path.clone(), 4_000_000).await.unwrap();
    assert_eq!(q.gas_from, Some(GasSources::both(GasFrom::App)));
    // the measured variant's
    let measured = PoolFacts {
        association: 0,
        creator: false,
        proof_system: 0,
        compact: false,
        next_index: 1,
        deposit_count: 1,
    };
    let p = prepare_variant(&t, PoolEntry::DepositPublic { delivery: false }, &measured).await;
    let q = t.sdk.op().quote(p, path).await.unwrap();
    assert_eq!(q.gas_from, Some(GasSources::both(GasFrom::Chain)));
    quote_trace(&t);
    assert_eq!(signs(&t), 0);
}

/// The same at a gateway: quoted, its gas marked unquoted, nothing estimated; with the app's figure the gas is shown.
#[cfg(feature = "zether-anon")]
#[tokio::test(flavor = "multi_thread")]
async fn no_row_no_figure_gateway_quote_is_unquoted() {
    use crate::confidential::pool_gas::PoolEntry;
    let (t, p) = unmeasured_variant(1, PoolEntry::DepositPublic { delivery: false }).await;
    let q = gateway_quote(&t, &p).await;
    assert_eq!((q.gas, q.gas_from), (None, None));
    let q = t
        .sdk
        .op()
        .quote_with_gas(p, SubmitPath::Gateway, 4_000_000)
        .await
        .unwrap();
    assert!(q.gas.is_some_and(|g| g > 4_000_000));
    quote_trace(&t);
    assert_eq!(signs(&t), 0);
}

/// An operation under an ASP on a chain whose table measured `ALL` alone.
#[cfg(feature = "zether-anon")]
async fn unmeasured_variant(
    gateways: usize,
    e: crate::confidential::pool_gas::PoolEntry,
) -> (T, Arc<Prepared>) {
    let t = setup(gateways, |p, _| {
        p.gas = variant_rows(&[("all.no-delivery.note-next.no-label", 3_000_000, 2_900_000)]);
    })
    .await;
    let asp = crate::confidential::pool_gas::PoolFacts {
        association: 2,
        creator: false,
        proof_system: 0,
        compact: false,
        next_index: 1,
        deposit_count: 1,
    };
    let p = prepare_variant(&t, e, &asp).await;
    t.chain.lock().unwrap().requests.clear();
    (t, p)
}

// --- S3 OPL-0002, OPL-0005 (a) (PQZ pool L4 Tasks 2, 4) ---

/// `r` as a Pending row under the id `op`: an `OFFCHAIN` debit written ahead, no verdict attached, of another message.
fn pending(r: &state::Row, op: &str) -> state::Row {
    let mut p = r.clone();
    p.op = op.into();
    p.state = "signed".into();
    p.detail = "VerdictPending".into();
    p.message["lane"] = json!("99");
    p.verdict = Some(json!({"request": {}, "sig": {}, "extra": {}, "quote": {}}));
    p
}

/// The write of a new row, by `submit` and by `hand_off`, removes the Pending rows of its lane and nonce, and a call that held
/// one in memory writes nothing after it. The control: a Pending row that differs in the chain, the contract, `from`, `batch` or
/// the nonce alone is kept, and so is a row of the lane whose verdict is attached.
#[tokio::test(flavor = "multi_thread")]
async fn pending_row_of_another_chain_or_contract_is_kept() {
    for hand_off in [false, true] {
        let t = setup(1, |_, _| {}).await;
        let (done, _) = sent_op(&t).await;
        mark(&t, &done, "expired").await;
        let base = state::row(&t.sdk, &done).await.unwrap();
        let mut same = pending(&base, "same");
        same.contract = same.contract.to_uppercase().replace("0X", "0x");
        type Edit = fn(&mut state::Row);
        let edits: [(&str, Edit); 6] = [
            ("chain", |r| r.chain = "other".into()),
            ("contract", |r| r.contract = OTHER.into()),
            ("from", |r| r.from = format!("0x{}", "77".repeat(32))),
            ("batch", |r| r.batch = "123".into()),
            ("nonce", |r| r.nonce = "1".into()),
            ("ready", |r| r.verdict = Some(json!({"attached": {}}))),
        ];
        state::put(&t.sdk, &same).await.unwrap();
        for (op, edit) in edits {
            let mut r = pending(&base, op);
            edit(&mut r);
            state::put(&t.sdk, &r).await.unwrap();
        }
        let p = prepare(&t, cancel(&t, "token", TOKEN, "6", "0")).await;
        let new = p.id();
        if hand_off {
            t.sdk.op().hand_off(p).await.unwrap();
        } else {
            let q = gateway_quote(&t, &p).await;
            t.sdk.op().submit(p, q).await.unwrap();
        }
        let held = state::put_held(&t.sdk, &same, &same).await.unwrap();
        assert_eq!(held, state::Held::Gone);
        let rows = state::rows(&t.sdk).await.unwrap();
        let left: Vec<&str> = rows
            .iter()
            .map(|r| r.op.as_str())
            .filter(|op| *op != done && rows.iter().any(|r| r.op == *op && r.digest != new))
            .collect();
        assert_eq!(
            left,
            ["chain", "contract", "from", "batch", "nonce", "ready"],
            "hand_off {hand_off}"
        );
    }
}

/// OPL-0010: of two debits of one taxed payment that wait for a verdict on two lanes the later is the payment: the write of its row
/// removes the other, as one on its own nonce. Another payment's stays.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_one_pending_row() {
    let t = setup(1, |_, _| {}).await;
    let (done, _) = sent_op(&t).await;
    let base = state::row(&t.sdk, &done).await.unwrap();
    for (op, name) in [("own", "zether:1"), ("other", "zether:2")] {
        let mut p = pending(&base, op);
        (p.batch, p.payment) = ("88".into(), Some(name.into()));
        state::put(&t.sdk, &p).await.unwrap();
    }
    let mut new = base;
    (new.op, new.batch, new.payment) = ("new".into(), "77".into(), Some("zether:1".into()));
    let paying = state::Paying {
        read_at: None,
        name: "zether:1".into(),
        seen: state::Past::default(),
        told: state::Told::default(),
        record: None,
    };
    let put = state::put_new(&t.sdk, &new, None, Some(&paying));
    put.await.unwrap();
    assert!(state::row(&t.sdk, "own").await.is_err());
    assert!(state::row(&t.sdk, "other").await.is_ok());
}

/// OPL-0010, 8: a taxed payment's row is written only if every other payment of its reference was there at its prepare, by name and in
/// whatever state since; one that spent nothing counts for nothing, nor does one of another reference, token or chain. The compare is
/// on the state the write is made on: another process that writes such a payment after the first read is seen.
#[cfg(any(feature = "pqz", feature = "zether"))]
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_reference_compared_in_the_write() {
    const STALE: &str = "PreparedStale";
    let t = setup(1, |_, _| {}).await;
    let (done, _) = sent_op(&t).await;
    let base = state::row(&t.sdk, &done).await.unwrap();
    let of = |op: String, name: String, batch: usize, id: usize| {
        let mut r = base.clone();
        (r.op, r.payment, r.batch) = (op, Some(name), batch.to_string());
        (r.state, r.message["args"]) = ("signed".into(), json!({"payId": format!("0x{id:064x}")}));
        r
    };
    // each case has a reference and two payments of its own
    let pair = |i: usize, id: usize| {
        (
            of(format!("new{i}"), format!("zether:new{i}"), 2 * i, id),
            of(
                format!("other{i}"),
                format!("zether:other{i}"),
                2 * i + 1,
                id,
            ),
        )
    };
    let put = async |new: &state::Row, told: &str| {
        let name = new.payment.clone().unwrap();
        let paying = state::Paying {
            read_at: None,
            seen: state::rows_and_past(&t.sdk, &name, None).await.unwrap().1,
            name,
            told: state::Told {
                reference: Some("this reference".into()),
                others: [(told.to_owned(), "of the review".to_owned())].into(),
            },
            record: None,
        };
        let done = code(state::put_new(&t.sdk, new, None, Some(&paying)).await);
        let held = state::row(&t.sdk, &new.op).await.is_ok();
        assert_eq!(held, done == "Ok", "{}: written", new.op);
        done
    };
    type Edit = fn(&mut state::Row);
    let cases: [(&str, Edit, bool, &str); 16] = [
        ("signed", |_| {}, false, STALE),
        ("sent", |r| r.state = "sent".into(), false, STALE),
        ("landed", |r| r.state = "landed".into(), false, STALE),
        ("spent", |r| r.state = "consumed".into(), false, STALE),
        ("reverted", |r| r.state = "reverted".into(), false, STALE),
        ("waits", |r| *r = pending(r, &r.op), false, STALE),
        (
            "of another account",
            |r| r.from = OTHER.into(),
            false,
            STALE,
        ),
        ("of no payment", |r| r.payment = None, false, STALE),
        ("told", |r| r.state = "sent".into(), true, "Ok"),
        ("told, landed", |r| r.state = "landed".into(), true, "Ok"),
        ("told, expired", |r| r.state = "expired".into(), true, "Ok"),
        ("expired", |r| r.state = "expired".into(), false, "Ok"),
        ("another token", |r| r.contract = OTHER.into(), false, "Ok"),
        ("another chain", |r| r.chain = "far".into(), false, "Ok"),
        (
            "another reference",
            |r| r.message["args"]["payId"] = json!(format!("0x{:064x}", 99)),
            false,
            "Ok",
        ),
        (
            "of the same payment",
            |r| r.payment = r.payment.take().map(|n| n.replace("other", "new")),
            false,
            "Ok",
        ),
    ];
    for (i, (what, edit, told, want)) in cases.into_iter().enumerate() {
        let (new, mut other) = pair(i, i + 1);
        edit(&mut other);
        state::force(&t.sdk, &other).await.unwrap();
        let told = if told {
            format!("zether:other{i}")
        } else {
            String::new()
        };
        assert_eq!(put(&new, &told).await, want, "{what}");
    }
    // no reference is no two payments' own
    let (new, other) = pair(20, 0);
    state::force(&t.sdk, &other).await.unwrap();
    assert_eq!(put(&new, "").await, "Ok");
    // one whose row the pruning took since: its stub has the reference's name, and none where it spent nothing
    for (i, (end, told, want)) in [
        ("landed", false, STALE),
        ("consumed", false, STALE),
        ("landed", true, "Ok"),
        ("expired", false, "Ok"),
    ]
    .into_iter()
    .enumerate()
    {
        let (new, mut other) = pair(30 + i, 30 + i);
        (other.state, other.ended_at) = (end.into(), Some(1));
        other.reference = Some("this reference".into());
        state::force(&t.sdk, &other).await.unwrap();
        assert!(
            state::row(&t.sdk, &other.op).await.is_err(),
            "{end}: pruned"
        );
        let earlier = format!("zether:other{}", 30 + i);
        let named = if told { earlier.as_str() } else { "" };
        assert_eq!(put(&new, named).await, want, "{end}, told {told}");
        // the next case has a store without this stub
        let get = t.store.inner.get("sdk.state".into(), String::new());
        let i = get.await.unwrap().unwrap();
        let mut v: Value = serde_json::from_slice(&i.bytes).unwrap();
        (v["references"], v["rev"]) = (json!({}), json!(i.rev + 1));
        let b = serde_json::to_vec(&v).unwrap();
        let policy = crate::vault::StorePolicy::default();
        let done = t
            .store
            .inner
            .put_if("sdk.state".into(), Some(i.rev), b, policy);
        done.await.unwrap();
    }
    // the write's own read is the one that looks
    let (new, other) = pair(21, 21);
    let name = new.payment.clone().unwrap();
    let get = t.store.inner.get("sdk.state".into(), String::new());
    let i = get.await.unwrap().unwrap();
    let mut v: Value = serde_json::from_slice(&i.bytes).unwrap();
    let ops = v["ops"].as_array_mut().unwrap();
    ops.push(serde_json::to_value(&other).unwrap());
    v["rev"] = json!(i.rev + 1);
    let paying = state::Paying {
        read_at: None,
        name,
        seen: state::Past::default(),
        told: state::Told::default(),
        record: None,
    };
    *t.store.late.lock().unwrap() = Some(serde_json::to_vec(&v).unwrap());
    let done = state::put_new(&t.sdk, &new, None, Some(&paying)).await;
    assert_eq!(code(done), STALE);
    assert!(state::row(&t.sdk, &other.op).await.is_ok());
    assert!(state::row(&t.sdk, &new.op).await.is_err());
}

/// A `target` is of the lane where the nonce view takes one alone, a router's operation of a derived id (CTR-GOV-0033): another
/// `target` is another nonce there. A token's `UARelayFee` names the call it pays for by that field, on its payer's ordinary lane.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_is_of_the_lane_on_a_router_alone() {
    let t = setup(1, |_, _| {}).await;
    let (done, _) = sent_op(&t).await;
    let base = state::row(&t.sdk, &done).await.unwrap();
    let native = format!("0x{}{}", "00".repeat(12), "a1".repeat(20));
    for (kind, from, kept) in [
        ("gov_router", ua(), true),
        ("gov_router", native, false),
        ("pqz", ua(), false),
        ("token", ua(), false),
    ] {
        let mut new = base.clone();
        (new.op, new.batch) = ("new".into(), "77".into());
        (new.kind, new.from) = (kind.into(), from);
        new.message["target"] = json!(TOKEN);
        let mut p = pending(&new, "held");
        p.message["target"] = json!(OTHER);
        state::put(&t.sdk, &p).await.unwrap();
        state::put_new(&t.sdk, &new, None, None).await.unwrap();
        let held = state::row(&t.sdk, "held").await.is_ok();
        assert_eq!(held, kept, "{kind} {}", new.from);
    }
}

/// OPL-0002, OPL-0005: a confidential operation past its commitment holds its nonce against every other, one without a proof (`mtxPay`)
/// and a relay fee paid on its lane included; its own retry and a cancel of the nonce are built.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_nonce_takes_its_retry_and_a_cancel_alone() {
    let t = setup(1, |_, _| {}).await;
    let until = t.chain.lock().unwrap().timestamp + 3_000;
    let draft = |name: &'static str, fields: serde_json::Value, until: u64| {
        let mut d = cancel(&t, "token", TOKEN, "5", "0");
        d.name = name;
        let m = d.message.as_object_mut().unwrap();
        m.remove("lane");
        if name == "UARelayFee" {
            for k in ["mode", "fee", "feeRecipient"] {
                m.remove(k);
            }
        }
        m.insert("validUntil".into(), json!(until.to_string()));
        m.extend(fields.as_object().unwrap().clone());
        (d.kind, d.signer) = ("token", ua_key(&t));
        d
    };
    let pay = |value: &str| {
        let f = json!({"to": format!("0x{}{}", "00".repeat(12), "77".repeat(20)), "value": value, "entryRef": format!("0x{}", "00".repeat(32))});
        draft("UAMetaTransfer", f, until)
    };
    let fee = json!({"target": OTHER, "callDataHash": format!("0x{}", "11".repeat(32)),
        "payee": format!("0x{}{}", "00".repeat(12), "77".repeat(20)), "value": "1"});
    // the held row: a shield's, whose retry is the same message under a later `validUntil`
    let p = prepare(&t, pay("4")).await;
    let (done, _) = sent_op(&t).await;
    mark(&t, &done, "expired").await;
    let mut held = state::row(&t.sdk, &done).await.unwrap();
    (held.op, held.entry) = ("held".into(), "mtxShield".into());
    (held.name, held.message) = (p.t.name.into(), p.t.message.clone());
    (held.state, held.detail) = ("sent".into(), "Queued".into());
    held.basis = None;
    held.ended_at = None;
    state::put(&t.sdk, &held).await.unwrap();
    let mut retry = pay("4");
    retry.message["validUntil"] = json!((until + 60).to_string());
    for (what, d, want) in [
        ("its retry", retry, "Ok"),
        ("a cancel", cancel(&t, "token", TOKEN, "5", "0"), "Ok"),
        ("another pay", pay("5"), "LaneCommitted"),
        (
            "a relay fee",
            draft("UARelayFee", fee, until),
            "LaneCommitted",
        ),
    ] {
        assert_eq!(code(Op::prepare(&t.sdk, d).await), want, "{what}");
    }
}

/// A write over a row read earlier is made where the row still stands as it was read: its state, its attached verdict, its path and its payer
/// transaction; a reason written meanwhile moves nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_copy_is_written_over_an_unmoved_row_alone() {
    let t = setup(1, |_, _| {}).await;
    let (done, _) = sent_op(&t).await;
    let base = state::row(&t.sdk, &done).await.unwrap();
    type Edit = fn(&mut state::Row);
    let edits: [(&str, Edit, state::Held); 5] = [
        (
            "reason",
            |r| r.refusal = Some("PreparedStale".into()),
            state::Held::Written,
        ),
        (
            "attached",
            |r| r.verdict = Some(json!({"attached": {}})),
            state::Held::Moved,
        ),
        ("sent", |r| r.state = "sent".into(), state::Held::Moved),
        (
            "signed again",
            |r| r.raw = Some("0x01".into()),
            state::Held::Moved,
        ),
        (
            "another way",
            |r| r.path = "self".into(),
            state::Held::Moved,
        ),
    ];
    for (what, edit, want) in edits {
        // one row each: a state never goes back
        let read = pending(&base, what);
        let mut mine = read.clone();
        mine.refusal = Some("VerdictRefused".into());
        let mut now = read.clone();
        edit(&mut now);
        state::put_over(&t.sdk, &now, &read).await.unwrap();
        let got = state::put_held(&t.sdk, &mine, &read).await.unwrap();
        assert_eq!(got, want, "{what}");
        let stored = state::row(&t.sdk, what).await.unwrap();
        let kept = if want == state::Held::Written {
            &mine
        } else {
            &now
        };
        assert_eq!(&stored, kept, "{what}");
    }
    // ZPX §6.1: a gateway that got the job meanwhile stays named
    let read = pending(&base, "posted");
    let mut now = read.clone();
    now.posted = vec!["one".into()];
    state::put(&t.sdk, &now).await.unwrap();
    state::put_held(&t.sdk, &read, &read).await.unwrap();
    let kept = state::row(&t.sdk, "posted").await.unwrap();
    assert_eq!(kept.posted, ["one"], "a stale held copy");
}

/// Review E-10: a copy of a row read before a request was made never takes a later state back, whoever writes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_copy_never_takes_a_state_back() {
    let t = setup(1, |_, _| {}).await;
    let (op, _) = sent_op(&t).await;
    let base = state::row(&t.sdk, &op).await.unwrap();
    for (now, late, stays) in [
        ("landed", "sent", true),
        ("landed", "expired", true),
        ("consumed", "sent", true),
        ("reverted", "signed", true),
        ("sent", "signed", true),
        ("reverted", "landed", false),
        ("sent", "landed", false),
    ] {
        let mut r = base.clone();
        (r.op, r.state) = (format!("{now} {late}"), now.into());
        state::put(&t.sdk, &r).await.unwrap();
        r.state = late.into();
        state::put(&t.sdk, &r).await.unwrap();
        let kept = state::row(&t.sdk, &r.op).await.unwrap().state;
        assert_eq!(kept, if stays { now } else { late }, "{}", r.op);
    }
}

/// A gateway operation's first send goes on after `submit`; the user self-relays it before that send has written its answer. The late
/// write, made of the row as it was before, leaves the payer's transaction and its nonce on the row: without them the next resend
/// would sign another transaction at a further nonce, and the first be followed by nothing. A copy that a poll holds is the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_cut_across_by_a_resend_leaves_its_transaction() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let (g, own) = (gateway_quote(&t, &p).await, payer(&t));
    let path = SubmitPath::SelfRelay { payer: own };
    let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
    let op = t.sdk.op().submit(p, g).await.unwrap();
    let before = row_state(&t.sdk, &op, "sent").await;
    assert!(before.raw.is_none(), "control: the gateway's");
    t.sdk.op().resend(op.clone(), q.clone()).await.unwrap();
    let signed = state::row(&t.sdk, &op).await.unwrap();
    assert!(signed.raw.is_some() && signed.tx_nonce.is_some());
    // the first send, of its own copy of the row, answered now
    let posts = bodies(&t, 1).await.len();
    crate::op::submit::send(&t.sdk, before.clone()).await;
    assert_eq!(bodies(&t, posts + 1).await.len(), posts + 1, "control");
    assert_eq!(state::row(&t.sdk, &op).await.unwrap(), signed);
    // a poll's copy, that ended by it or not
    for state in ["sent", "expired"] {
        let mut late = before.clone();
        late.state = state.into();
        assert!(!state::put(&t.sdk, &late).await.unwrap(), "{state}");
        let held = state::put_held(&t.sdk, &late, &before).await.unwrap();
        assert_eq!(held, state::Held::Moved, "{state}");
    }
    assert_eq!(state::row(&t.sdk, &op).await.unwrap(), signed);
    // so the next one sends the same transaction
    t.sdk.op().resend(op.clone(), q).await.unwrap();
    let sent = sent_txs(&t, 2).await;
    assert_eq!(sent[0], sent[1], "one transaction, one nonce");
    // the gateway's job landed: the poll that saw it ends the row, which still names the payer's transaction
    let now = state::row(&t.sdk, &op).await.unwrap();
    let mut late = before;
    (late.state, late.detail) = ("landed".into(), "spent".into());
    (late.landed, late.ended_at) = (Some((7, "0x07".into())), Some(t.sdk.now()));
    assert!(state::put(&t.sdk, &late).await.unwrap(), "a landing");
    let row = state::row(&t.sdk, &op).await.unwrap();
    assert_eq!((&row.state, &row.landed), (&late.state, &late.landed));
    assert_eq!((&row.path, row.tx_nonce), (&now.path, now.tx_nonce));
    assert_eq!(row.tx_id, now.tx_id);
    // and what its send answers after takes nothing back
    assert!(!state::put(&t.sdk, &now).await.unwrap());
    assert_eq!(state::row(&t.sdk, &op).await.unwrap(), row);
}

/// Of two self-relays of one gateway operation at a time the row holds the first, and the other's transaction goes nowhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_resend_that_another_overtook_sends_nothing() {
    let t = setup(1, |_, _| {}).await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let g = gateway_quote(&t, &p).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
    let op = t.sdk.op().submit(p, g).await.unwrap();
    let row = row_state(&t.sdk, &op, "sent").await;
    let mut first = row.clone();
    (first.path, first.raw) = ("self".into(), Some("0x01".into()));
    // written right after this resend read the row
    let item = t.store.get("sdk.state".into(), String::new()).await;
    let mut item: Value = serde_json::from_slice(&item.unwrap().unwrap().bytes).unwrap();
    item["ops"] = json!([first]);
    *t.store.late.lock().unwrap() = Some(serde_json::to_vec(&item).unwrap());
    let again = t.sdk.op().resend(op.clone(), q.clone()).await;
    assert_eq!(code(again), "Argument");
    assert_eq!(state::row(&t.sdk, &op).await.unwrap(), first);
    assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
    // its nonce is the payer's next one still
    state::force(&t.sdk, &row).await.unwrap();
    t.sdk.op().resend(op.clone(), q.clone()).await.unwrap();
    let kept = state::row(&t.sdk, &op).await.unwrap();
    assert_eq!(kept.tx_nonce, Some(q.tx_nonce), "control: it is sent");
}

/// PTX-0015's own record of what is paid: past the most kept build reads, one that no kept row was built from gives way, never the
/// first by name.
#[cfg(feature = "pqz")]
#[tokio::test(flavor = "multi_thread")]
async fn a_paid_payments_salts_outlive_the_unused_reads() {
    let t = setup(1, |_, _| {}).await;
    let (op, _) = sent_op(&t).await;
    let mut r = state::row(&t.sdk, &op).await.unwrap();
    r.payment = Some("a".into());
    state::put(&t.sdk, &r).await.unwrap();
    let names = (0..70).map(|i| format!("b{i:02}"));
    for name in ["a".to_owned()].into_iter().chain(names) {
        let v = json!({"salts": [&name]});
        state::keep_tax(&t.sdk, &name, None, &v).await.unwrap();
    }
    assert!(state::kept_tax(&t.sdk, "a").await.unwrap().is_some());
    assert!(state::kept_tax(&t.sdk, "b00").await.unwrap().is_none());
    assert!(state::kept_tax(&t.sdk, "b69").await.unwrap().is_some());
}

/// OPL-0010, 4: kept records are bounded by their bytes too: those of no row give way, never one of an operation that may land, and one
/// written over is counted once.
#[cfg(feature = "pqz")]
#[tokio::test(flavor = "multi_thread")]
async fn kept_records_are_bounded_by_their_bytes() {
    let t = setup(1, |_, _| {}).await;
    let (op, _) = sent_op(&t).await;
    let mut r = state::row(&t.sdk, &op).await.unwrap();
    r.payment = Some("a".into());
    state::put(&t.sdk, &r).await.unwrap();
    let big = json!("x".repeat(500_000));
    let put = async |name: &str, was: Option<&str>| {
        state::keep_tax(&t.sdk, name, was, &big).await.unwrap();
    };
    let kept = async || {
        let mut held = vec![];
        for name in ["a", "b", "c", "d", "e", "f"] {
            if state::kept_tax(&t.sdk, name).await.unwrap().is_some() {
                held.push(name);
            }
        }
        held
    };
    for name in ["a", "b", "c", "d"] {
        put(name, None).await;
    }
    assert_eq!(kept().await, ["a", "b", "c", "d"], "2,000,000 bytes fit");
    put("d", Some(&big.to_string())).await;
    assert_eq!(kept().await, ["a", "b", "c", "d"], "written over");
    put("e", None).await;
    assert_eq!(kept().await, ["a", "c", "d", "e"]);
    put("f", None).await;
    assert_eq!(kept().await, ["a", "d", "e", "f"]);
}

/// OPL-0010, 4: where every kept record has a row, one whose operations are decided gives way, and none of an operation that may still
/// land ever does: then the item holds more than its number.
#[cfg(feature = "pqz")]
#[tokio::test(flavor = "multi_thread")]
async fn a_live_payments_record_never_gives_way() {
    let t = setup(1, |_, _| {}).await;
    let (op, _) = sent_op(&t).await;
    let base = state::row(&t.sdk, &op).await.unwrap();
    let names: Vec<String> = (0..64).map(|i| format!("b{i:02}")).collect();
    let put = async |name: &str| {
        let v = json!({"salts": [name]});
        state::keep_tax(&t.sdk, name, None, &v).await.unwrap();
    };
    for name in &names {
        let mut r = base.clone();
        (r.op, r.payment) = (name.clone(), Some(name.clone()));
        if name == "b40" {
            r.state = "landed".into();
        }
        state::put(&t.sdk, &r).await.unwrap();
        put(name).await;
    }
    put("c0").await;
    let kept = async |name: &str| state::kept_tax(&t.sdk, name).await;
    assert!(kept("b40").await.unwrap().is_none(), "decided");
    put("c1").await;
    assert!(kept("c0").await.unwrap().is_none(), "of no row");
    let mut r = base.clone();
    (r.op, r.payment) = ("c1".into(), Some("c1".into()));
    state::put(&t.sdk, &r).await.unwrap();
    put("c2").await;
    for name in names.iter().map(String::as_str).chain(["c1", "c2"]) {
        let want = name != "b40";
        assert_eq!(kept(name).await.unwrap().is_some(), want, "{name}");
    }
}

/// S3 §5's refused cells: `drop_unsent` of any row but a Pending one, `resend` of an ended or an imported one: `Argument`, the
/// row unchanged, no request. The control: the Pending row is dropped.
#[tokio::test(flavor = "multi_thread")]
async fn refused_cells_write_and_request_nothing() {
    let t = setup(1, |_, _| {}).await;
    let (op, q) = sent_op(&t).await;
    let base = state::row(&t.sdk, &op).await.unwrap();
    let before = reads(&t);
    let cells = [
        ("signed", "Signed", true),
        ("signed", "SimRefused", true),
        ("sent", "Queued", true),
        ("imported", "Signed", false),
        ("imported", "VerdictPending", false),
        ("landed", "Signed", true),
        ("reverted", "Signed", true),
        ("consumed", "Signed", true),
        ("expired", "Signed", true),
    ];
    for (state, detail, attached) in cells {
        let mut r = pending(&base, "row");
        (r.state, r.detail) = (state.into(), detail.into());
        if attached {
            r.verdict = Some(json!({"request": {}, "attached": {}}));
        }
        state::force(&t.sdk, &r).await.unwrap();
        // a decided one is stored without its proof and calldata
        let stored = state::row(&t.sdk, "row").await.unwrap();
        assert_eq!((&stored.state, &stored.detail), (&r.state, &r.detail));
        let drop = t.sdk.op().drop_unsent("row".into()).await;
        assert_eq!(code(drop), "Argument", "drop_unsent {state}/{detail}");
        if !matches!(state, "signed" | "sent") {
            let again = t.sdk.op().resend("row".into(), q.clone()).await;
            assert_eq!(code(again), "Argument", "resend {state}");
        }
        assert_eq!(state::row(&t.sdk, "row").await.unwrap(), stored, "{state}");
    }
    assert_eq!(reads(&t), before, "no request");
    let p = pending(&base, "waits");
    state::put(&t.sdk, &p).await.unwrap();
    t.sdk.op().drop_unsent("waits".into()).await.unwrap();
    assert_eq!(code(state::row(&t.sdk, "waits").await), "Argument");
}

#[cfg(feature = "pqz")]
#[path = "committed_tests.rs"]
pub(crate) mod committed;

/// Zether anonymity L4 Task 18: the wallet's door, with this file's fixtures.
#[cfg(all(feature = "zether-anon", feature = "account"))]
#[path = "pool_door_tests.rs"]
mod pool_door_tests;

#[path = "figure_tests.rs"]
mod figure;

#[path = "receiver_tests.rs"]
mod receiver;

/// The fake node itself: a request without a body, as an editor sends to every port that opens, is closed, leaves the node alive and
/// is in no trace. The control: a body that does not parse is a client's fault and still brings the node down.
#[tokio::test]
async fn fake_node_drops_a_request_without_a_body_alone() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let node = fake();
    let url = serve(node.clone()).await;
    let at = url.trim_start_matches("http://").to_owned();
    let ask = async |request: String| {
        let mut s = tokio::net::TcpStream::connect(&at).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut got = [0u8; 12];
        let n = s.read(&mut got).await.unwrap_or(0);
        String::from_utf8_lossy(&got[..n]).to_string()
    };
    let post = |body: &str| {
        let n = body.len();
        format!("POST / HTTP/1.1\r\ncontent-length: {n}\r\n\r\n{body}")
    };
    assert_eq!(ask("GET / HTTP/1.1\r\nhost: x\r\n\r\n".into()).await, "");
    assert!(node.lock().unwrap().requests.is_empty());
    let id = post(r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#);
    assert_eq!(ask(id).await, "HTTP/1.1 200");
    assert_eq!(node.lock().unwrap().requests.len(), 1);
    assert_eq!(ask(post("{")).await, "");
    assert!(node.is_poisoned());
}
