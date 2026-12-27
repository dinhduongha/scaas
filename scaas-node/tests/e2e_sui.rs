//! cargo test --test e2e_sui -- --ignored --nocapture
//!
//! Cần `sui` (1.81+) trong PATH. Localnet thật: `sui start --force-regenesis` (RPC 31970, faucet 31971 —
//! dải cổng của luồng S7). Chứng minh:
//! 1. publish `smartcontracts/move/sui` + coin thử, mở `Account<SUI>`/`Account<DEMO>` cho alice (alice không có gas);
//! 2. hai lane relayer từ mnemonic 24 từ (`m/44'/784'/i'/0'/0'`), job `signed_op` (giả ExternalPull) đi qua
//!    `lane_step`: dry-run → ký → `signed` trước khi gửi → mined;
//! 3. ANTI-LOCK đồng thời (review L3): alice ký X (account SUI) và Y (account DEMO); X đã `signed` trên lane 0
//!    nhưng bị GIỮ chưa gửi; trong lúc đó Y đi hết tới `mined` trên lane 1; rồi X được thả và qua;
//!    phát lại X ⇒ dry-run từ chối ⇒ `consumed`;
//! 4. khởi động lại (review M3): lane 0 ký W rồi "chết" trước khi gửi; tiến trình mới gửi lại đúng bytes W trước
//!    khi dựng V — W và V đều vào sổ, không equivocation;
//! 5. `index_step` báo `PaymentSettled` + `MetaTransactionExecuted` (digest = digest đã ký) vùng final, lọc theo
//!    id `Registry<T>` mà ExternalPull (giả) trả trong `node_config` (review H1/H2).
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path, State};
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use scaas_node::adapter::{
    index_step, lane_step, Built, ChainAdapter, Expiry, Family, Head, Lane, Signed, TxStatus,
};
use scaas_node::adapters::sui::{
    addr_hex, lane_address, parse_addr, personal_digest, tx_signing_digest, Addr, MetaOp,
};
use scaas_node::chain::SimError;
use scaas_node::config::{ChainCfg, ExternalPullCfg, FinalityCfg};
use scaas_node::external_pull::{ExternalPull, Job};
use scaas_node::keys::{lane_secret, Seed};
use scaas_node::signer::{Curve, LocalSigner, Signer};
use serde_json::{json, Value};

const RPC: &str = "http://127.0.0.1:31970";
const FAUCET: &str = "http://127.0.0.1:31971";
const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                        abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const SHOP: &str = "0x5e";

/// The tests share the localnet's ports.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Net(Child);
impl Drop for Net {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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

async fn rpc(method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let v: Value = scaas_rpc::tls::client()
        .post(RPC)
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(v.get("error").is_none(), "{method}: {v}");
    v["result"].clone()
}

async fn start_localnet(more: &[&str]) -> Net {
    let child = Command::new("sui")
        .args([
            "start",
            "--force-regenesis",
            "--with-faucet=127.0.0.1:31971",
            "--fullnode-rpc-port",
            "31970",
        ])
        .args(more)
        .env("RUST_LOG", "error")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("sui in PATH");
    let net = Net(child);
    for _ in 0..120 {
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let ok = scaas_rpc::tls::client()
            .post(format!("{FAUCET}/v2/gas"))
            .json(&json!({"FixedAmountRequest": {"recipient": addr_hex(&[0u8; 32])}}))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        if ok {
            return net;
        }
    }
    panic!("localnet did not come up");
}

async fn faucet(to: &Addr) {
    let r = scaas_rpc::tls::client()
        .post(format!("{FAUCET}/v2/gas"))
        .json(&json!({"FixedAmountRequest": {"recipient": addr_hex(to)}}))
        .send()
        .await
        .unwrap();
    assert!(
        r.status().is_success(),
        "faucet: {}",
        r.text().await.unwrap()
    );
    for _ in 0..60 {
        let c = rpc(
            "suix_getCoins",
            json!([addr_hex(to), "0x2::sui::SUI", null, 50]),
        )
        .await;
        if !c["data"].as_array().unwrap().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("faucet coins never arrived");
}

/// Ký + gửi tx (bytes do RPC dựng — chỉ dùng cho bước dựng môi trường, KHÔNG phải đường relayer).
async fn exec(key: &LocalSigner, tx_b64: &str) -> Value {
    let tx = B64.decode(tx_b64).unwrap();
    let mut sig = vec![0u8];
    sig.extend(key.sign(&tx_signing_digest(&tx)).unwrap());
    sig.extend(key.public_key());
    let r = rpc(
        "sui_executeTransactionBlock",
        json!([tx_b64, [B64.encode(&sig)],
        {"showEffects": true, "showObjectChanges": true}, "WaitForLocalExecution"]),
    )
    .await;
    assert_eq!(r["effects"]["status"]["status"], "success", "{r}");
    r
}

async fn call(
    key: &LocalSigner,
    sender: &Addr,
    pkg: &str,
    module: &str,
    func: &str,
    tys: Value,
    args: Value,
) -> Value {
    let t = rpc(
        "unsafe_moveCall",
        json!([
            addr_hex(sender),
            pkg,
            module,
            func,
            tys,
            args,
            null,
            "100000000"
        ]),
    )
    .await;
    exec(key, t["txBytes"].as_str().unwrap()).await
}

fn created(r: &Value, ty_contains: &str) -> String {
    r["objectChanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            c["type"] == "created" && c["objectType"].as_str().unwrap_or("").contains(ty_contains)
        })
        .unwrap_or_else(|| panic!("no created {ty_contains} in {r}"))["objectId"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn publish(key: &LocalSigner, sender: &Addr, dir: &str) -> Value {
    let out = Command::new("sui")
        .args(["move", "build", "--dump-bytecode-as-base64", "--path", dir])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let b: Value = serde_json::from_str(&text[text.find('{').unwrap()..]).unwrap();
    let t = rpc(
        "unsafe_publish",
        json!([
            addr_hex(sender),
            b["modules"],
            b["dependencies"],
            null,
            "500000000"
        ]),
    )
    .await;
    exec(key, t["txBytes"].as_str().unwrap()).await
}

fn published(r: &Value) -> String {
    r["objectChanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "published")
        .unwrap()["packageId"]
        .as_str()
        .unwrap()
        .to_string()
}

fn bytes(b: &[u8]) -> Value {
    json!(b.iter().map(|x| *x as u64).collect::<Vec<_>>())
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
    indexed_block: u64,
    /// `blockchain.token.address` của chain = id `Registry<T>` thật (review H1/H2: indexer lọc theo đây).
    tokens: Vec<String>,
}

async fn fake(
    State(s): State<Arc<Mutex<FakeExternalPull>>>,
    Path((model, method)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let mut o = s.lock().unwrap();
    let out = match (model.as_str(), method.as_str()) {
        ("blockchain.chain", "node_config") => json!({
            "evm_chain_number": body["evm_chain_number"], "finality_mode": "instant", "finality_depth": 0,
            "finality_quorum": 1, "indexed_block": o.indexed_block,
            "tokens": o.tokens.iter().map(|a| json!({"address": a, "decimals": 9})).collect::<Vec<_>>(), "journal_max_nonce": null, "relay_poll_sent": true,
            "inflight": []}),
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

/// Một payment `pay` của alice đã ký (serialized ed25519) thành job `signed_op`.
fn job(
    id: i64,
    alice: &LocalSigner,
    account: &str,
    coin_type: &str,
    amount: u128,
    ref_byte: u8,
    lane_byte: u8,
) -> (Value, [u8; 32]) {
    let until = now() + 300;
    job_until(
        id, alice, account, coin_type, amount, ref_byte, lane_byte, until,
    )
}

#[allow(clippy::too_many_arguments)]
fn job_until(
    id: i64,
    alice: &LocalSigner,
    account: &str,
    coin_type: &str,
    amount: u128,
    ref_byte: u8,
    lane_byte: u8,
    valid_until: u64,
) -> (Value, [u8; 32]) {
    let op = MetaOp {
        network: b"localnet".to_vec(),
        contract: parse_addr(account).unwrap(),
        op: 0,
        from: lane_address(&alice.public_key()),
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
    let digest = personal_digest(&payload);
    let mut sig = vec![0u8];
    sig.extend(alice.sign(&digest).unwrap());
    sig.extend(alice.public_key());
    let j = json!({"id": id, "kind": "signed_op", "op": {
        "family": "sui", "contract": account, "from": addr_hex(&op.from), "op_kind": "pay",
        "payload": alloy::hex::encode(&payload), "signature": B64.encode(&sig), "public_key": null, "auth_kind": "wallet",
        "digest": addr_hex(&digest), "valid_until": op.valid_until, "extra": {"coin_type": coin_type}}});
    (j, digest)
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
    let reports = state.lock().unwrap().reports.clone();
    reports
        .iter()
        .filter(|r| r["job_id"] == id)
        .map(|r| r["chain_state"].as_str().unwrap().to_string())
        .collect()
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

#[tokio::test]
#[ignore]
async fn sui_payments_relay_finalize_and_never_lock_each_other() {
    let _ = tracing_subscriber::fmt().with_env_filter("warn").try_init();
    let _one = ONE.lock().await;
    let _net = start_localnet(&[]).await;
    let root_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../smartcontracts/move/sui");

    // Deployer (môi trường) và alice (chủ thể: KHÔNG bao giờ có gas).
    let deployer = LocalSigner::new(Curve::Ed25519, &sha256(b"deployer")).unwrap();
    let dep = lane_address(&deployer.public_key());
    let alice = LocalSigner::new(Curve::Ed25519, &sha256(b"alice")).unwrap();
    let alice_addr = lane_address(&alice.public_key());
    faucet(&dep).await;

    let p = publish(&deployer, &dep, root_dir).await;
    let pkg = published(&p);
    let (root, cap) = (created(&p, "::meta::Root"), created(&p, "::meta::AdminCap"));
    let d = publish(&deployer, &dep, &format!("{root_dir}/demo_coin")).await;
    let demo_pkg = published(&d);
    let treasury = created(&d, "TreasuryCap");
    let demo_t = format!("{demo_pkg}::demo::DEMO");

    call(
        &deployer,
        &dep,
        &pkg,
        "meta",
        "set_network",
        json!([]),
        json!([cap, root, bytes(b"localnet")]),
    )
    .await;
    let r = call(
        &deployer,
        &dep,
        &pkg,
        "meta",
        "new_registry",
        json!(["0x2::sui::SUI"]),
        json!([root]),
    )
    .await;
    let reg_sui = created(&r, "::meta::Registry<");
    let r = call(
        &deployer,
        &dep,
        &pkg,
        "meta",
        "new_registry",
        json!([demo_t]),
        json!([root]),
    )
    .await;
    let reg_demo = created(&r, "::meta::Registry<");
    let r = call(
        &deployer,
        &dep,
        &pkg,
        "meta",
        "open",
        json!(["0x2::sui::SUI"]),
        json!([reg_sui, 0, bytes(&alice.public_key())]),
    )
    .await;
    let acct_sui = created(&r, "::meta::Account<");
    let r = call(
        &deployer,
        &dep,
        &pkg,
        "meta",
        "open",
        json!([demo_t]),
        json!([reg_demo, 0, bytes(&alice.public_key())]),
    )
    .await;
    let acct_demo = created(&r, "::meta::Account<");

    // Nạp: SUI tách từ coin của deployer; DEMO đúc rồi nạp.
    let coins = rpc(
        "suix_getCoins",
        json!([addr_hex(&dep), "0x2::sui::SUI", null, 50]),
    )
    .await;
    let big = coins["data"][0]["coinObjectId"]
        .as_str()
        .unwrap()
        .to_string();
    let t = rpc(
        "unsafe_splitCoin",
        json!([addr_hex(&dep), big, ["5000000"], null, "100000000"]),
    )
    .await;
    let r = exec(&deployer, t["txBytes"].as_str().unwrap()).await;
    let sui_coin = r["objectChanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            c["type"] == "created"
                && c["objectType"]
                    .as_str()
                    .unwrap()
                    .contains("Coin<0x2::sui::SUI>")
        })
        .unwrap()["objectId"]
        .as_str()
        .unwrap()
        .to_string();
    call(
        &deployer,
        &dep,
        &pkg,
        "meta",
        "deposit",
        json!(["0x2::sui::SUI"]),
        json!([acct_sui, sui_coin]),
    )
    .await;
    let r = call(
        &deployer,
        &dep,
        "0x2",
        "coin",
        "mint_and_transfer",
        json!([demo_t]),
        json!([treasury, "1000000", addr_hex(&dep)]),
    )
    .await;
    let demo_coin = created(&r, "::coin::Coin<");
    call(
        &deployer,
        &dep,
        &pkg,
        "meta",
        "deposit",
        json!([demo_t]),
        json!([acct_demo, demo_coin]),
    )
    .await;
    assert!(
        rpc(
            "suix_getCoins",
            json!([addr_hex(&alice_addr), "0x2::sui::SUI", null, 5])
        )
        .await["data"]
            .as_array()
            .unwrap()
            .is_empty(),
        "alice has no gas at all"
    );

    // Hai lane từ mnemonic 24 từ.
    let seed = Seed::from_words(MNEMONIC, None).unwrap();
    let signers: Vec<LocalSigner> = [0u32, 1]
        .iter()
        .map(|&i| {
            let (curve, secret) = lane_secret(&seed, "sui", i).unwrap();
            LocalSigner::new(curve, &secret).unwrap()
        })
        .collect();
    for s in &signers {
        faucet(&lane_address(&s.public_key())).await;
    }
    let mut params = toml::Table::new();
    params.insert("package".into(), toml::Value::String(pkg.clone()));
    let journal = concat!(env!("CARGO_TARGET_TMPDIR"), "/sui-lane-journal");
    let _ = std::fs::remove_dir_all(journal);
    params.insert("lane_journal".into(), toml::Value::String(journal.into()));
    let cfg = ChainCfg {
        family: "sui".into(),
        network: Some("localnet".into()),
        evm_chain_number: 0,
        rpc_urls: vec![RPC.into()],
        signer_key_env: String::new(),
        private_key: None,
        lanes: vec![0, 1],
        params,
        finality: FinalityCfg {
            mode: "instant".into(),
            depth: 0,
            quorum: 1,
        },
        dex: None,
        poll_ms: 200,
        stuck_after_secs: 60,
        max_gas_per_tx: 3_000_000,
        max_fee_cap_gwei: 500,
        ..Default::default()
    };
    let adapter = scaas_node::adapters::build(&cfg, &signers).unwrap();
    assert_eq!(adapter.chain_key(), "sui:localnet");

    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![reg_sui.clone(), reg_demo.clone()],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let head0 = adapter.final_head().await.unwrap().unwrap().height;
    state.lock().unwrap().indexed_block = head0;

    // ANTI-LOCK đồng thời (review L3): X `signed` trên lane 0 và bị giữ; Y (account DEMO) đi hết trên lane 1.
    let (x, x_digest) = job(1, &alice, &acct_sui, "0x2::sui::SUI", 1000, 0x11, 0xa1);
    let (y, y_digest) = job(2, &alice, &acct_demo, &demo_t, 500, 0x22, 0xa2);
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
    let (x_done, ()) = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(x_run, y_run)
    })
    .await
    .expect("lanes stuck");
    assert!(x_done.unwrap());
    assert_eq!(states_of(&state, 1), ["signed", "broadcast", "mined"]);
    // Phát lại X: dry-run từ chối, nonce đã dùng ⇒ `consumed` (R80), không tốn gas.
    let x_again = x.clone();
    let mut replay = x;
    replay["id"] = json!(3);
    assert_eq!(
        run_job(adapter.as_ref(), &external_pull, &state, 0, replay).await,
        ["consumed"]
    );
    assert!(state.lock().unwrap().refused.is_empty());

    // NODE-LANE-0009 (submit-lanes.md#expiry-family-read, 2 and 5): the contract's own refusal of an expired payload, by the text the
    // node answers, starts the expiry read; past the deadline an unspent lane is out of reach, a spent one spent.
    let (e, _) = job_until(
        6,
        &alice,
        &acct_sui,
        "0x2::sui::SUI",
        10,
        0x66,
        0xa6,
        now() - 5,
    );
    let e: Job = serde_json::from_value(e).unwrap();
    let Err(SimError::Revert(why)) = adapter.build(&e, 0).await else {
        panic!("an expired payload was not refused")
    };
    println!("GATE expired payload: {why}");
    assert!(adapter.says_expired(&why), "{why}");
    let (n, _) = job(7, &alice, &acct_sui, "0x2::sui::SUI", 10, 0x67, 0xa7);
    let mut n: Job = serde_json::from_value(n).unwrap();
    n.op.as_mut().unwrap()["signature"] = json!(B64.encode([0u8; 97]));
    let Err(SimError::Revert(why)) = adapter.build(&n, 0).await else {
        panic!("a wrong signature was not refused")
    };
    println!("GATE wrong signature: {why}");
    assert!(!adapter.says_expired(&why), "{why}");
    let read = adapter.expiry(&e, 0).await.unwrap();
    assert_eq!(read, Expiry::OutOfReach);
    let spent: Job = serde_json::from_value(x_again).unwrap();
    assert_eq!(adapter.expiry(&spent, 0).await.unwrap(), Expiry::Spent);

    // KHỞI ĐỘNG LẠI (review M3): lane 0 dựng + ký W (journal ghi) rồi tiến trình "chết" trước khi gửi.
    let (w, _) = job(4, &alice, &acct_sui, "0x2::sui::SUI", 200, 0x44, 0xa4);
    let w_job: Job = serde_json::from_value(w).unwrap();
    let built = adapter.build(&w_job, 0).await.unwrap();
    let w_signed = adapter.sign(built, 0, 0).await.unwrap();
    drop(adapter);
    let adapter = scaas_node::adapters::build(&cfg, &signers).unwrap(); // tiến trình mới, cùng journal
    assert_eq!(
        adapter.tx_status(&w_signed.tx_id).await.unwrap(),
        TxStatus::Unknown,
        "W never sent"
    );
    let (v, _) = job(5, &alice, &acct_sui, "0x2::sui::SUI", 300, 0x55, 0xa5);
    let mut v_states = Vec::new();
    for _ in 0..10 {
        v_states = run_job(adapter.as_ref(), &external_pull, &state, 0, v.clone()).await;
        if v_states.last().map(String::as_str) == Some("mined") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(
        v_states.last().map(String::as_str),
        Some("mined"),
        "V: {v_states:?}"
    );
    assert!(
        matches!(
            adapter.tx_status(&w_signed.tx_id).await.unwrap(),
            TxStatus::Mined { .. }
        ),
        "W re-sent from the journal"
    );
    assert!(state.lock().unwrap().refused.is_empty());

    // Final: index tới khi thấy cả hai thanh toán.
    for _ in 0..60 {
        while index_step(adapter.as_ref(), &external_pull).await.unwrap() {}
        if state
            .lock()
            .unwrap()
            .ingested
            .iter()
            .filter(|e| e["event"] == "PaymentSettled")
            .count()
            >= 4
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let ing = state.lock().unwrap().ingested.clone();
    let shop = addr_hex(&parse_addr(SHOP).unwrap());
    let pay_x = ing
        .iter()
        .find(|e| e["event"] == "PaymentSettled" && e["entry_ref"] == addr_hex(&[0x11u8; 32]))
        .expect("X settled");
    assert_eq!(pay_x["contract"], reg_sui);
    assert_eq!(
        (pay_x["to"].as_str(), pay_x["amount"].as_str()),
        (Some(shop.as_str()), Some("1000"))
    );
    assert_eq!(pay_x["entry_ref"], addr_hex(&[0x11u8; 32]));
    assert_eq!(pay_x["from"], addr_hex(&alice_addr));
    let pay_y = ing
        .iter()
        .find(|e| e["event"] == "PaymentSettled" && e["contract"] == reg_demo)
        .expect("Y settled");
    assert_eq!(pay_y["amount"], "500");
    for d in [x_digest, y_digest] {
        assert!(
            ing.iter()
                .any(|e| e["event"] == "MetaTransactionExecuted" && e["digest"] == addr_hex(&d)),
            "digest {}",
            addr_hex(&d)
        );
    }
    let tx = ing[0]["tx_hash"].as_str().unwrap();
    assert!(tx.len() == 66 && ing[0]["block_hash"].as_str().unwrap().len() == 66);
    let shop_coins = rpc("suix_getAllBalances", json!([shop])).await;
    assert_eq!(shop_coins.as_array().unwrap().len(), 2, "{shop_coins}");
}

/// NODE-LANE-0026's open point: a failed transaction read before a checkpoint holds it, near an epoch's end. Past the epoch it is in a
/// checkpoint with the same effects, and its gas coin has moved once. `sui start` cannot stop its checkpoints alone, so the test sends
/// one failure after another through three epochs in place of that.
#[tokio::test]
#[ignore]
async fn a_sui_failure_before_a_checkpoint_survives_the_epoch() {
    let _one = ONE.lock().await;
    let _net = start_localnet(&["--epoch-duration-ms", "15000"]).await;
    let lane = LocalSigner::new(Curve::Ed25519, &sha256(b"failing")).unwrap();
    let me = lane_address(&lane.public_key());
    faucet(&me).await;
    faucet(&me).await;
    let mut params = toml::Table::new();
    params.insert("package".into(), toml::Value::String("0x2".into()));
    let journal = concat!(env!("CARGO_TARGET_TMPDIR"), "/sui-failing-journal");
    let _ = std::fs::remove_dir_all(journal);
    params.insert("lane_journal".into(), toml::Value::String(journal.into()));
    let cfg = ChainCfg {
        family: "sui".into(),
        network: Some("localnet".into()),
        rpc_urls: vec![RPC.into()],
        lanes: vec![0],
        params,
        ..Default::default()
    };
    let adapter = scaas_node::adapters::build(&cfg, std::slice::from_ref(&lane)).unwrap();
    let epoch = || async {
        let n = rpc("sui_getLatestCheckpointSequenceNumber", json!([])).await;
        let c = rpc("sui_getCheckpoint", json!([n])).await;
        c["epoch"].as_str().unwrap().parse::<u64>().unwrap()
    };
    let first = epoch().await;
    // each failure: its digest, its effects, and whether it was read before its checkpoint
    let mut all = vec![];
    while epoch().await < first + 3 {
        let coins = rpc(
            "suix_getCoins",
            json!([addr_hex(&me), "0x2::sui::SUI", null, 50]),
        )
        .await;
        let id = |i: usize| {
            coins["data"][i]["coinObjectId"]
                .as_str()
                .unwrap()
                .to_string()
        };
        // more than the coin holds: the call aborts
        let args = json!([
            addr_hex(&me),
            "0x2",
            "pay",
            "split",
            ["0x2::sui::SUI"],
            [id(1), "18000000000000000000"],
            id(0),
            "10000000"
        ]);
        let t = rpc("unsafe_moveCall", args).await;
        let tx = B64.decode(t["txBytes"].as_str().unwrap()).unwrap();
        let mut sig = vec![0u8];
        sig.extend(lane.sign(&tx_signing_digest(&tx)).unwrap());
        sig.extend(lane.public_key());
        let r = rpc(
            "sui_executeTransactionBlock",
            json!([t["txBytes"], [B64.encode(&sig)], {"showEffects": true}, "WaitForLocalExecution"]),
        )
        .await;
        assert_eq!(r["effects"]["status"]["status"], "failure", "{r}");
        let digest = r["digest"].as_str().unwrap().to_string();
        let hash = bs58::decode(&digest).into_vec().unwrap();
        let hash = format!("0x{}", alloy::hex::encode(hash));
        let early = match adapter.tx_status(&hash).await.unwrap() {
            TxStatus::Pending => true,
            TxStatus::Reverted {
                height: Some(_), ..
            } => false,
            s => panic!("{digest}: {s:?}"),
        };
        all.push((digest, hash, r["effects"].clone(), early));
    }
    let last = epoch().await;
    while epoch().await == last {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let early = all.iter().filter(|t| t.3).count();
    println!(
        "GATE {} failures over 3 epochs, {early} read before a checkpoint",
        all.len()
    );
    assert!(early > 0, "none was read before its checkpoint");
    for (digest, hash, effects, _) in &all {
        let now = rpc(
            "sui_getTransactionBlock",
            json!([digest, {"showEffects": true}]),
        )
        .await;
        assert_eq!(&now["effects"], effects, "{digest}: the same effects");
        assert!(now["checkpoint"].is_string(), "{digest}: in no checkpoint");
        let status = adapter.tx_status(hash).await.unwrap();
        assert!(
            matches!(
                status,
                TxStatus::Reverted {
                    height: Some(_),
                    ..
                }
            ),
            "{digest}: {status:?}"
        );
    }
    // the coin's version is the last failure's: none ran again
    let coin = &all.last().unwrap().2["gasObject"]["reference"];
    let now = rpc("sui_getObject", json!([coin["objectId"], {}])).await;
    let version = |v: &Value| v.to_string().trim_matches('"').to_string();
    assert_eq!(version(&now["data"]["version"]), version(&coin["version"]));
}
