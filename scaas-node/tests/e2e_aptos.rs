//! cargo test --test e2e_aptos -- --ignored --nocapture
//!
//! Cần localnet Aptos đã chạy và đã publish: `smartcontracts/move/aptos/scripts/devnet.sh up && … publish` (REST 32010, faucet
//! 32011, Indexer API 32015 — dải cổng của luồng S11; thư mục `$APTOS_LOCALNET_DIR`). Chứng minh:
//! 1. hai lane relayer từ mnemonic 24 từ (`m/44'/637'/i'/0'/0'`), nạp từ faucet; alice (chủ thể) không có APT;
//! 2. FA thử thật (`testfa`); ExternalPull giả trả địa chỉ metadata thật và TỪ CHỐI event của token chưa đăng ký;
//! 3. ANTI-LOCK đồng thời: X đã `signed` trên lane 0 nhưng bị GIỮ chưa gửi; Y đi hết tới `mined` trên lane 1; rồi X
//!    được thả và qua; phát lại X ⇒ mô phỏng từ chối ⇒ `dead`; hash tx tự tính = `hash` của REST;
//! 4. `Rejected`: tx ký với sequence cũ bị REST từ chối trước mempool ⇒ `adapter::Rejected`;
//! 5. khởi động lại: job `broadcast` trước crash được `recover_lane` chốt `mined`; job `signed` chưa gửi hết hạn ⇒
//!    `dead`;
//! 6. `index_step` (Indexer API + fullnode) báo `PaymentSettled` + `MetaTransactionExecuted` (digest = digest đã ký);
//!    event của một package bản sao và của FA chưa đăng ký bị bỏ; danh sách token rỗng ⇒ con trỏ đứng yên.
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path, State};
use axum::routing::post;
use axum::{Json, Router};
use scaas_node::adapter::{
    index_step, lane_step, recover_lane, Built, ChainAdapter, Expiry, Family, Head, Lane, Rejected,
    Signed, TxStatus,
};
use scaas_node::adapters::aptos::{
    account_of, addr_hex, lane_address, object_address, parse_addr, sha3, Addr, MetaOp,
};
use scaas_node::chain::SimError;
use scaas_node::config::{ChainCfg, ExternalPullCfg, FinalityCfg};
use scaas_node::external_pull::{ExternalPull, Job};
use scaas_node::keys::{lane_secret, Seed};
use scaas_node::signer::{Curve, LocalSigner, Signer};
use scaas_node::typed::Bound;
use serde_json::{json, Value};

const REST: &str = "http://127.0.0.1:32010/v1";
const FAUCET: &str = "http://127.0.0.1:32011";
const GQL: &str = "http://127.0.0.1:32015/v1/graphql";
const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                        abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const SHOP: &str = "0x5e";
/// The tests share the deployer's account, whose sequence the CLI reads.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn dir() -> PathBuf {
    std::env::var_os("APTOS_LOCALNET_DIR").map_or_else(
        || std::env::temp_dir().join("scaas-aptos-localnet"),
        PathBuf::from,
    )
}

fn read(name: &str) -> String {
    std::fs::read_to_string(dir().join(name))
        .unwrap_or_else(|e| panic!("{name}: {e} (run devnet.sh up && publish)"))
        .trim()
        .into()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

async fn get(path: &str) -> Value {
    scaas_rpc::tls::client()
        .get(format!("{REST}{path}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn balance(owner: &Addr, asset: &str) -> u64 {
    let body = json!({"function": "0x1::primary_fungible_store::balance", "type_arguments": ["0x1::object::ObjectCore"],
        "arguments": [addr_hex(owner), asset]});
    let v: Value = scaas_rpc::tls::client()
        .post(format!("{REST}/view"))
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v[0].as_str()
        .unwrap_or_else(|| panic!("balance: {v}"))
        .parse()
        .unwrap()
}

async fn fund(a: &Addr) {
    let r = scaas_rpc::tls::client()
        .post(format!(
            "{FAUCET}/mint?amount=1000000000&address={}",
            addr_hex(a)
        ))
        .send()
        .await
        .unwrap();
    assert!(
        r.status().is_success(),
        "faucet: {}",
        r.text().await.unwrap()
    );
    for _ in 0..60 {
        if balance(a, "0xa").await > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("faucet APT never arrived");
}

/// Tx native của deployer qua CLI (chỉ dựng môi trường, KHÔNG phải đường relayer).
fn cli(function: &str, args: &[String]) {
    let mut c = Command::new("aptos");
    c.current_dir(dir().join("cli")).args([
        "move",
        "run",
        "--profile",
        "deployer",
        "--assume-yes",
        "--function-id",
        function,
        "--args",
    ]);
    c.args(args);
    let out = c.output().expect("aptos in PATH");
    assert!(
        out.status.success(),
        "{function}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

// ------------------------------------------------------------------ fake ExternalPull (same transitions as e2e.rs)

fn allowed(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("queued", "nonce_leased")
            | ("nonce_leased", "queued" | "signed" | "dead" | "consumed")
            | (
                "signed",
                "broadcast" | "mined" | "reverted" | "queued" | "dead" | "consumed"
            )
            | (
                "broadcast",
                "mined" | "reverted" | "broadcast" | "queued" | "dead" | "consumed"
            )
            | ("mined", "reverted")
    )
}

#[derive(Default)]
struct FakeExternalPull {
    states: std::collections::HashMap<i64, String>,
    refused: Vec<Value>,
    jobs: Vec<Value>,
    reports: Vec<Value>,
    ingested: Vec<Value>,
    ingests: u32,
    indexed_block: u64,
    /// `blockchain.token.address` = địa chỉ metadata FA thật (L1/L2: indexer lọc theo đây).
    tokens: Vec<String>,
    inflight: Vec<Value>,
}

async fn fake(
    State(s): State<Arc<Mutex<FakeExternalPull>>>,
    Path((model, method)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let mut o = s.lock().unwrap();
    let out = match (model.as_str(), method.as_str()) {
        ("blockchain.chain", "node_config") => json!({
            "finality_mode": "instant", "finality_depth": 0, "finality_quorum": 1, "indexed_block": o.indexed_block,
            "tokens": o.tokens.iter().map(|a| json!({"address": a, "decimals": 6})).collect::<Vec<_>>(),
            "journal_max_nonce": null, "relay_poll_sent": true, "inflight": std::mem::take(&mut o.inflight)}),
        ("blockchain.relay.job", "relay_poll") => json!(std::mem::take(&mut o.jobs)),
        ("blockchain.relay.job", "relay_claim") => {
            for id in body["job_ids"].as_array().unwrap() {
                o.states.insert(id.as_i64().unwrap(), "nonce_leased".into());
            }
            body["job_ids"].clone()
        }
        ("blockchain.relay.job", "relay_report") => {
            let id = body["job_id"].as_i64().unwrap();
            let to = body["chain_state"].as_str().unwrap().to_string();
            let from = o
                .states
                .get(&id)
                .cloned()
                .unwrap_or_else(|| "queued".into());
            if !allowed(&from, &to) {
                o.refused.push(body.clone());
                return Json(
                    json!({"error": format!("Transition {from} -> {to} is not allowed.")}),
                );
            }
            o.states.insert(id, to);
            o.reports.push(body.clone());
            json!({"ok": true})
        }
        ("blockchain.chain.event", "chain_event_ingest") => {
            // Như ExternalPull thật: event của contract chưa đăng ký bị từ chối (L2).
            for e in body["events"].as_array().unwrap() {
                if !o
                    .tokens
                    .iter()
                    .any(|t| Some(t.as_str()) == e["contract"].as_str())
                {
                    o.refused.push(e.clone());
                }
            }
            o.ingests += 1;
            o.indexed_block = body["to_block"].as_u64().unwrap();
            o.ingested
                .extend(body["events"].as_array().unwrap().iter().cloned());
            json!({"indexed_block": o.indexed_block, "created": 0})
        }
        _ => json!({"error": "unexpected"}),
    };
    Json(out)
}

async fn start_fake(state: Arc<Mutex<FakeExternalPull>>) -> SocketAddr {
    let app = Router::new()
        .route("/json/2/{model}/{method}", post(fake))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

fn external_pull_at(addr: SocketAddr) -> ExternalPull {
    let cfg = ExternalPullCfg {
        url: format!("http://{addr}"),
        database: "t".into(),
        relay_api_key_env: String::new(),
        indexer_api_key_env: String::new(),
    };
    let pull = ExternalPull::with_key(&cfg, "k".into()).unwrap();
    // what its `node_config` declares, for a test that runs a lane without that read
    pull.says_sent
        .store(true, std::sync::atomic::Ordering::Relaxed);
    pull
}

/// Một `pay` của alice ký qua phong bì signMessage tối thiểu (ví seed R32) thành job `signed_op`.
#[allow(clippy::too_many_arguments)]
fn job(
    id: i64,
    alice: &LocalSigner,
    pkg: &Addr,
    asset: &str,
    amount: u128,
    ref_byte: u8,
    lane_byte: u8,
    valid_until: u64,
) -> (Value, [u8; 32]) {
    let from = lane_address(&alice.public_key());
    let op = MetaOp {
        chain_id: 4,
        contract: account_of(pkg, &from),
        asset: parse_addr(asset).unwrap(),
        op: 0,
        from,
        to: parse_addr(SHOP).unwrap(),
        amount,
        pay_ref: vec![ref_byte; 32],
        lane: vec![lane_byte; 32],
        nonce: 0,
        valid_until,
        relayer: [0u8; 32],
        extra: vec![0u8; 32],
    };
    let payload = op.encode();
    let digest = sha3(&payload);
    let env = format!(
        "APTOS\nmessage: scaas.metaop.v1:0x{}\nnonce: {}",
        alloy::hex::encode(digest),
        alloy::hex::encode(&op.lane)
    );
    let mut blob = alice.sign(env.as_bytes()).unwrap();
    blob.extend_from_slice(env.as_bytes());
    let j = json!({"id": id, "kind": "signed_op", "op": {
        "family": "aptos", "contract": addr_hex(&op.contract), "from": addr_hex(&from), "op_kind": "pay",
        "payload": alloy::hex::encode(&payload), "signature": alloy::hex::encode(&blob),
        "public_key": alloy::hex::encode(alice.public_key()), "auth_kind": "wallet", "digest": addr_hex(&digest),
        "valid_until": valid_until, "extra": {"asset": asset}}});
    (j, digest)
}

/// Adapter thật, nhưng `submit` của job `hold` chờ tới khi test thả `gate` (tx đã ký + đã journal `signed`).
struct Held {
    inner: Arc<dyn ChainAdapter>,
    hold: i64,
    gate: tokio::sync::Semaphore,
}

#[async_trait]
impl ChainAdapter for Held {
    async fn digest(&self, job: &Job) -> Result<Option<alloy::primitives::B256>, SimError> {
        self.inner.digest(job).await
    }
    fn family(&self) -> Family {
        self.inner.family()
    }
    fn chain_key(&self) -> &str {
        self.inner.chain_key()
    }
    fn lanes(&self) -> &[Lane] {
        self.inner.lanes()
    }
    fn unreadable(&self, job: &Job, lane: usize) -> Option<String> {
        self.inner.unreadable(job, lane)
    }
    async fn build(&self, job: &Job, lane: usize) -> Result<Built, SimError> {
        self.inner.build(job, lane).await
    }
    async fn sign(&self, b: Built, lane: usize, seq: u64) -> anyhow::Result<Signed> {
        self.inner.sign(b, lane, seq).await
    }
    async fn submit(&self, s: &Signed) -> anyhow::Result<()> {
        if s.job_id == self.hold {
            self.gate.acquire().await.unwrap().forget();
        }
        self.inner.submit(s).await
    }
    async fn tx_status(&self, tx: &str) -> anyhow::Result<TxStatus> {
        self.inner.tx_status(tx).await
    }
    async fn sequence(&self, lane: usize) -> anyhow::Result<u64> {
        self.inner.sequence(lane).await
    }
    async fn final_head(&self) -> anyhow::Result<Option<Head>> {
        self.inner.final_head().await
    }
    async fn block_hash(&self, h: u64) -> anyhow::Result<String> {
        self.inner.block_hash(h).await
    }
    async fn events(&self, from: u64, to: u64, contracts: &[String]) -> anyhow::Result<Vec<Value>> {
        self.inner.events(from, to, contracts).await
    }
}

fn states_of(state: &Arc<Mutex<FakeExternalPull>>, id: i64) -> Vec<String> {
    state
        .lock()
        .unwrap()
        .reports
        .iter()
        .filter(|r| r["job_id"] == id)
        .map(|r| r["chain_state"].as_str().unwrap().to_string())
        .collect()
}

async fn run_job(
    adapter: &dyn ChainAdapter,
    external_pull: &ExternalPull,
    state: &Arc<Mutex<FakeExternalPull>>,
    lane: usize,
    j: Value,
) -> Vec<String> {
    let id = j["id"].as_i64().unwrap();
    state.lock().unwrap().jobs.push(j);
    assert!(lane_step(adapter, external_pull, lane, "e2e")
        .await
        .unwrap());
    states_of(state, id)
}

fn cfg(package: &str) -> ChainCfg {
    let mut params = toml::Table::new();
    params.insert("package".into(), toml::Value::String(package.into()));
    params.insert("indexer_url".into(), toml::Value::String(GQL.into()));
    params.insert("tx_ttl_s".into(), toml::Value::Integer(120));
    ChainCfg {
        family: "aptos".into(),
        network: Some("4".into()),
        rpc_urls: vec![REST.into()],
        lanes: vec![0, 1],
        params,
        finality: FinalityCfg {
            mode: "instant".into(),
            depth: 0,
            quorum: 1,
        },
        poll_ms: 200,
        ..Default::default()
    }
}

#[tokio::test]
#[ignore]
async fn aptos_payments_relay_finalize_and_never_lock_each_other() {
    let _one = ONE.lock().await;
    let _ = tracing_subscriber::fmt().with_env_filter("warn").try_init();
    let (pkg, copy, deployer) = (read("package.txt"), read("copy.txt"), read("deployer.txt"));
    let (pkg_a, copy_a) = (parse_addr(&pkg).unwrap(), parse_addr(&copy).unwrap());
    assert_eq!(get("").await["chain_id"], 4);

    // FA thật do deployer tạo; alice (chủ thể) KHÔNG có APT, tiền nằm ở Account derived của nó.
    let busd = addr_hex(&object_address(&parse_addr(&deployer).unwrap(), b"BUSD"));
    let evil = addr_hex(&object_address(&parse_addr(&deployer).unwrap(), b"EVIL"));
    let alice = LocalSigner::new(Curve::Ed25519, &sha256(b"alice")).unwrap();
    let alice_addr = lane_address(&alice.public_key());
    let (acct, acct_copy) = (
        account_of(&pkg_a, &alice_addr),
        account_of(&copy_a, &alice_addr),
    );
    cli(
        &format!("{deployer}::coin::create"),
        &["hex:42555344".into()],
    );
    cli(
        &format!("{deployer}::coin::create"),
        &["hex:4556494c".into()],
    );
    for (a, sym) in [
        (acct, "42555344"),
        (acct_copy, "42555344"),
        (acct, "4556494c"),
    ] {
        cli(
            &format!("{deployer}::coin::mint"),
            &[
                format!("hex:{sym}"),
                format!("address:{}", addr_hex(&a)),
                "u64:100000".into(),
            ],
        );
    }
    assert_eq!(balance(&acct, &busd).await, 100_000);
    assert_eq!(
        balance(&alice_addr, "0xa").await,
        0,
        "alice has no gas at all"
    );

    // Hai lane từ mnemonic 24 từ.
    let seed = Seed::from_words(MNEMONIC, None).unwrap();
    let signers: Vec<LocalSigner> = [0u32, 1]
        .iter()
        .map(|&i| {
            let (curve, secret) = lane_secret(&seed, "aptos", i).unwrap();
            LocalSigner::new(curve, &secret).unwrap()
        })
        .collect();
    for s in &signers {
        fund(&lane_address(&s.public_key())).await;
    }
    let adapter = scaas_node::adapters::build(&cfg(&pkg), &signers).unwrap();
    assert_eq!(adapter.chain_key(), "aptos:4");
    assert_eq!(
        adapter.lanes()[0].address,
        "0x226b5b5c15d19946b1fd26c3e4ad36833fd8c9c11c612b1327e608f824a5f2d4"
    );
    assert!(adapter.lane_balance(0).await.unwrap().unwrap() > 0);

    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![busd.clone()],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let mut head0 = None;
    for _ in 0..60 {
        head0 = adapter.final_head().await.unwrap();
        if head0.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    state.lock().unwrap().indexed_block = head0.expect("indexer never reported progress").height;

    // ANTI-LOCK đồng thời: X `signed` trên lane 0 và bị giữ; Y (lane ExternalPull khác) đi hết trên lane 1.
    let vu = now() + 300;
    let (x, x_digest) = job(1, &alice, &pkg_a, &busd, 1000, 0x11, 0xa1, vu);
    let (y, y_digest) = job(2, &alice, &pkg_a, &busd, 500, 0x22, 0xa2, vu);
    let held = Held {
        inner: adapter.clone(),
        hold: 1,
        gate: tokio::sync::Semaphore::new(0),
    };
    state.lock().unwrap().jobs.push(x.clone());
    let x_run = lane_step(&held, &external_pull, 0, "e2e");
    let y_run = async {
        while states_of(&state, 1).last().map(String::as_str) != Some("signed") {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        state.lock().unwrap().jobs.push(y);
        assert!(lane_step(&held, &external_pull, 1, "e2e").await.unwrap());
        assert_eq!(
            states_of(&state, 2),
            ["signed", "broadcast", "mined"],
            "Y while X is in flight"
        );
        assert_eq!(states_of(&state, 1), ["signed"], "X still held, unsent");
        held.gate.add_permits(1);
    };
    let joined = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(x_run, y_run)
    })
    .await;
    let Ok((x_done, ())) = joined else {
        panic!("lanes stuck: {:#?}", state.lock().unwrap().reports)
    };
    assert!(x_done.unwrap());
    assert_eq!(states_of(&state, 1), ["signed", "broadcast", "mined"]);
    assert_eq!(balance(&parse_addr(SHOP).unwrap(), &busd).await, 1500);
    // Hash tự tính trước khi gửi = hash REST (RS11-7).
    let x_hash = state
        .lock()
        .unwrap()
        .reports
        .iter()
        .find(|r| r["job_id"] == 1 && r["chain_state"] == "signed")
        .unwrap()["tx_hash"]
        .clone();
    let x_tx = get(&format!(
        "/transactions/by_hash/{}",
        x_hash.as_str().unwrap()
    ))
    .await;
    assert_eq!(x_tx["hash"], x_hash);
    assert_eq!(x_tx["success"], true);
    // Phát lại X: mô phỏng abort, nonce lane đã dùng ⇒ `consumed` (R80: có thể relayer khác đã đưa lên), không tốn gas.
    let x_again = x.clone();
    let mut replay = x;
    replay["id"] = json!(3);
    assert_eq!(
        run_job(adapter.as_ref(), &external_pull, &state, 0, replay).await,
        ["consumed"]
    );

    // NODE-LANE-0009 (submit-lanes.md#expiry-family-read, 2): the view's own headers are its height and time, on this node too
    let t = now();
    for (until, lane, past) in [(t - 5, 0xe1, true), (t + 300, 0xe2, false)] {
        let (e, _) = job(20, &alice, &pkg_a, &busd, 10, 0xe0, lane, until);
        let e: Job = serde_json::from_value(e).unwrap();
        let want = Expiry::Unspent(Bound::Time(until), past);
        assert_eq!(adapter.expiry(&e, 0).await.unwrap(), want);
        if past {
            let Err(SimError::Revert(why)) = adapter.build(&e, 0).await else {
                panic!("an expired payload was not refused")
            };
            println!("GATE expired payload: {why}");
            assert!(adapter.says_expired(&why), "{why}");
        }
    }
    let spent: Job = serde_json::from_value(x_again).unwrap();
    assert_eq!(adapter.expiry(&spent, 0).await.unwrap(), Expiry::Spent);

    // REJECTED: ký với sequence cũ ⇒ REST từ chối trước mempool.
    let (r6, _) = job(6, &alice, &pkg_a, &busd, 10, 0x66, 0xa6, vu);
    let r6: Job = serde_json::from_value(r6).unwrap();
    let seq = adapter.sequence(0).await.unwrap();
    let stale = adapter
        .sign(adapter.build(&r6, 0).await.unwrap(), 0, seq - 1)
        .await
        .unwrap();
    let err = adapter.submit(&stale).await.unwrap_err();
    assert!(err.downcast_ref::<Rejected>().is_some(), "{err:#}");
    assert!(
        format!("{err}").contains("SEQUENCE_NUMBER_TOO_OLD"),
        "{err:#}"
    );
    assert_eq!(
        adapter.tx_status(&stale.tx_id).await.unwrap(),
        TxStatus::Unknown
    );

    // KHỞI ĐỘNG LẠI (merge TODO b). A: job đã `broadcast` trước crash ⇒ `recover_lane` của tiến trình mới chốt mined.
    let (a7, _) = job(7, &alice, &pkg_a, &busd, 70, 0x77, 0xa7, vu);
    let a7: Job = serde_json::from_value(a7).unwrap();
    let seq = adapter.sequence(0).await.unwrap();
    let s7 = adapter
        .sign(adapter.build(&a7, 0).await.unwrap(), 0, seq)
        .await
        .unwrap();
    adapter.submit(&s7).await.unwrap();
    // B: job `signed` (journal) nhưng chưa gửi, payload sắp hết hạn ⇒ không bao giờ vào sổ ⇒ dead.
    let (b8, _) = job(8, &alice, &pkg_a, &busd, 80, 0x88, 0xa8, now() + 3);
    let b8_row = b8.clone(); // the expiry read is of the payload's own lane and deadline
    let b8: Job = serde_json::from_value(b8).unwrap();
    let s8 = adapter
        .sign(
            adapter.build(&b8, 1).await.unwrap(),
            1,
            adapter.sequence(1).await.unwrap(),
        )
        .await
        .unwrap();
    drop(adapter);
    let adapter = scaas_node::adapters::build(&cfg(&pkg), &signers).unwrap(); // tiến trình mới
    {
        let mut o = state.lock().unwrap();
        o.states.insert(7, "broadcast".into());
        o.states.insert(8, "signed".into());
        o.inflight = vec![
            json!({"job_id": 7, "state": "broadcast", "tx_hash": s7.tx_id, "nonce": s7.sequence,
            "payload": {"id": 7, "kind": "signed_op", "op": {"valid_until": vu}}}),
        ];
    }
    tokio::time::timeout(
        Duration::from_secs(60),
        recover_lane(adapter.as_ref(), &external_pull, 0, "e2e"),
    )
    .await
    .expect("recovery A")
    .unwrap();
    assert_eq!(states_of(&state, 7), ["mined"]);
    state.lock().unwrap().inflight = vec![
        json!({"job_id": 8, "state": "signed", "tx_hash": s8.tx_id, "nonce": s8.sequence,
        "payload": b8_row}),
    ];
    tokio::time::timeout(
        Duration::from_secs(90),
        recover_lane(adapter.as_ref(), &external_pull, 1, "e2e"),
    )
    .await
    .expect("recovery B")
    .unwrap();
    assert_eq!(states_of(&state, 8), ["dead"]);

    // L2: thanh toán qua package BẢN SAO (cùng token đã đăng ký) và qua FA chưa đăng ký đều vào sổ nhưng không được báo.
    let copy_adapter = scaas_node::adapters::build(&cfg(&copy), &signers).unwrap();
    let (c9, _) = job(9, &alice, &copy_a, &busd, 90, 0x99, 0xa9, vu);
    assert_eq!(
        run_job(copy_adapter.as_ref(), &external_pull, &state, 1, c9).await,
        ["signed", "broadcast", "mined"]
    );
    let (e10, _) = job(10, &alice, &pkg_a, &evil, 33, 0xaa, 0xaa, vu);
    assert_eq!(
        run_job(adapter.as_ref(), &external_pull, &state, 1, e10).await,
        ["signed", "broadcast", "mined"]
    );

    // Final: index tới khi thấy X, Y, A (cursor không vượt Indexer API).
    for _ in 0..120 {
        while index_step(adapter.as_ref(), &external_pull).await.unwrap() {}
        if state
            .lock()
            .unwrap()
            .ingested
            .iter()
            .filter(|e| e["event"] == "PaymentSettled")
            .count()
            >= 3
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let ing = state.lock().unwrap().ingested.clone();
    let shop = addr_hex(&parse_addr(SHOP).unwrap());
    let settled: Vec<&Value> = ing
        .iter()
        .filter(|e| e["event"] == "PaymentSettled")
        .collect();
    assert_eq!(
        settled.len(),
        3,
        "X, Y, A only — not the copy package, not EVIL: {ing:#?}"
    );
    let pay_x = settled
        .iter()
        .find(|e| e["entry_ref"] == addr_hex(&[0x11u8; 32]))
        .expect("X settled");
    assert_eq!(
        (
            pay_x["contract"].as_str(),
            pay_x["to"].as_str(),
            pay_x["amount"].as_str()
        ),
        (Some(busd.as_str()), Some(shop.as_str()), Some("1000"))
    );
    assert_eq!(pay_x["from"], addr_hex(&alice_addr));
    assert_eq!(pay_x["tx_hash"], x_hash);
    for d in [x_digest, y_digest] {
        assert!(
            ing.iter()
                .any(|e| e["event"] == "MetaTransactionExecuted" && e["digest"] == addr_hex(&d)),
            "digest {}",
            addr_hex(&d)
        );
    }
    assert!(ing
        .iter()
        .all(|e| e["block_hash"].as_str().unwrap().len() == 66 && e["contract"] == busd));
    assert!(
        state.lock().unwrap().refused.is_empty(),
        "{:#?}",
        state.lock().unwrap().refused
    );

    // Danh sách token rỗng ⇒ không ingest, con trỏ đứng yên (L1).
    let (cursor, ingests) = {
        let mut o = state.lock().unwrap();
        o.tokens.clear();
        o.indexed_block = o.indexed_block.saturating_sub(5);
        (o.indexed_block, o.ingests)
    };
    assert!(!index_step(adapter.as_ref(), &external_pull).await.unwrap());
    let o = state.lock().unwrap();
    assert_eq!((o.indexed_block, o.ingests), (cursor, ingests));
    println!(
        "gas: X {} units at {} octa",
        x_tx["gas_used"], x_tx["gas_unit_price"]
    );
}

/// NODE-LANE-0026: a committed transaction has used its lane's sequence number, one that aborted and one out of gas.
#[tokio::test]
#[ignore]
async fn a_committed_aptos_failure_uses_its_sequence() {
    let _one = ONE.lock().await;
    let (pkg, deployer) = (read("package.txt"), read("deployer.txt"));
    let pkg_a = parse_addr(&pkg).unwrap();
    let asset = addr_hex(&object_address(&parse_addr(&deployer).unwrap(), b"FAIL"));
    let bob = LocalSigner::new(Curve::Ed25519, &sha256(b"bob")).unwrap();
    let account = account_of(&pkg_a, &lane_address(&bob.public_key()));
    let coin = |f: &str| format!("{deployer}::coin::{f}");
    cli(&coin("create"), &["hex:4641494c".into()]);
    let mint = [
        "hex:4641494c".into(),
        format!("address:{}", addr_hex(&account)),
        "u64:100000".into(),
    ];
    cli(&coin("mint"), &mint);
    let seed = Seed::from_words(MNEMONIC, None).unwrap();
    let signers: Vec<LocalSigner> = [2u32, 3]
        .iter()
        .map(|&i| {
            let (curve, secret) = lane_secret(&seed, "aptos", i).unwrap();
            LocalSigner::new(curve, &secret).unwrap()
        })
        .collect();
    for s in &signers {
        fund(&lane_address(&s.public_key())).await;
    }
    let cfg = ChainCfg {
        lanes: vec![2, 3],
        ..cfg(&pkg)
    };
    let adapter = scaas_node::adapters::build(&cfg, &signers).unwrap();
    let ended = |tx: String| {
        let adapter = adapter.clone();
        async move {
            for _ in 0..60 {
                match adapter.tx_status(&tx).await {
                    Ok(TxStatus::Unknown | TxStatus::Pending) => {}
                    r => return r,
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            panic!("{tx}: no end")
        }
    };
    let vu = now() + 300;
    // one signed operation on two lanes: one runs, the other aborts on the nonce
    let (x, _) = job(1, &bob, &pkg_a, &asset, 10, 0xb1, 0xb1, vu);
    let x: Job = serde_json::from_value(x).unwrap();
    let mut out = vec![];
    for lane in 0..2 {
        let before = adapter.sequence(lane).await.unwrap();
        let built = adapter.build(&x, lane).await.unwrap();
        out.push((before, adapter.sign(built, lane, before).await.unwrap()));
    }
    for (_, s) in &out {
        adapter.submit(s).await.unwrap();
    }
    let mut aborted = 0;
    for (lane, (before, s)) in out.iter().enumerate() {
        let status = ended(s.tx_id.clone()).await.unwrap();
        let after = adapter.sequence(lane).await.unwrap();
        println!("GATE lane {lane}: sequence {before} -> {after}, {status:?}");
        assert_eq!(after, before + 1, "{status:?}");
        if let TxStatus::Reverted { height, .. } = status {
            aborted += 1;
            let mark = adapter.op_consumed_from(&x, height.unwrap()).await;
            assert_eq!(mark.unwrap(), Some(true));
        }
    }
    assert_eq!(aborted, 1, "one ran, one aborted");
    // out of gas: signed for half of what the simulation asked
    let (y, _) = job(2, &bob, &pkg_a, &asset, 10, 0xb2, 0xb2, vu);
    let y: Job = serde_json::from_value(y).unwrap();
    let before = adapter.sequence(0).await.unwrap();
    let mut built = adapter.build(&y, 0).await.unwrap();
    built.meta["max_gas"] = json!(built.meta["max_gas"].as_u64().unwrap() / 2);
    let s = adapter.sign(built, 0, before).await.unwrap();
    adapter.submit(&s).await.unwrap();
    let e = ended(s.tx_id.clone()).await.unwrap_err();
    let after = adapter.sequence(0).await.unwrap();
    println!("GATE out of gas: sequence {before} -> {after}, {e:#}");
    assert!(e.is::<Rejected>(), "{e:#}");
    assert_eq!(after, before + 1);
    assert_eq!(adapter.op_consumed(&y).await.unwrap(), Some(false));
}
