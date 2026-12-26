//! cargo test --test e2e_cosmos -- --ignored --nocapture
//!
//! Cần docker + image `cosmwasm/wasmd:v0.61.15` và wasm đã build: `smartcontracts/cosmos/build-wasm.sh` (cần `wasm-opt`).
//! Devnet một node, chain-id `scaas-1`, CometBFT RPC 127.0.0.1:31990, REST 127.0.0.1:31991 (S9).
//! Chứng minh: hai lane dẫn xuất từ mnemonic 24 từ; chủ thể chỉ KÝ (không có tài khoản on-chain);
//! thanh toán qua `lane_step` (mô phỏng → ký → journal → broadcast → mined); payload hết hạn ⇒ `dead`;
//! anti-lock R62 end-to-end (X giữ lại, Y qua, rồi X qua); `index_step` gửi event final đúng digest/entry_ref.
//! Devnet TẮT indexer tx (`indexer = "null"`, như nhiều RPC validator): `mined` phải đến từ quét khối (review M2).
use std::net::SocketAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use scaas_node::adapter::{index_step, lane_step, ChainAdapter};
use scaas_node::adapters::cosmos::{account_address, CosmosAdapter};
use scaas_node::config::{ChainCfg, ExternalPullCfg, FinalityCfg};
use scaas_node::external_pull::ExternalPull;
use scaas_node::keys::{lane_secret, Seed};
use scaas_node::signer::{Curve, LocalSigner, Signer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const NAME: &str = "scaas-s9-wasmd";
const IMAGE: &str = "cosmwasm/wasmd:v0.61.15";
const CHAIN: &str = "scaas-1";
const RPC: &str = "http://127.0.0.1:31990";
const REST: &str = "http://127.0.0.1:31991";
const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

/// The tests share the container's name and ports.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Devnet;
impl Drop for Devnet {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", NAME]).output();
    }
}

const SETUP: &str = r##"set -e
C=$HOME/.wasmd/config
wasmd init n --chain-id scaas-1 >/dev/null 2>&1
sed -i 's/"stake"/"ustake"/g' $C/genesis.json
wasmd keys add validator --keyring-backend test >/dev/null 2>&1
wasmd keys add deployer --keyring-backend test >/dev/null 2>&1
wasmd genesis add-genesis-account validator 1000000000000ustake --keyring-backend test
wasmd genesis add-genesis-account deployer 1000000000000ustake --keyring-backend test
for a in $LANES; do wasmd genesis add-genesis-account $a 1000000000ustake; done
wasmd genesis gentx validator 250000000ustake --chain-id scaas-1 --keyring-backend test >/dev/null 2>&1
wasmd genesis collect-gentxs >/dev/null 2>&1
sed -i 's/^timeout_commit = .*/timeout_commit = "400ms"/' $C/config.toml
sed -i 's/^indexer = .*/indexer = "null"/' $C/config.toml
sed -i '/^\[api\]/,/^\[/ s/^enable = false/enable = true/' $C/app.toml
sed -i 's#^address = "tcp://localhost:1317"#address = "tcp://0.0.0.0:1317"#' $C/app.toml
sed -i 's/^minimum-gas-prices = .*/minimum-gas-prices = "0ustake"/' $C/app.toml
exec wasmd start --rpc.laddr tcp://0.0.0.0:26657
"##;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn start(lanes: &[String]) -> Devnet {
    let _ = Command::new("docker").args(["rm", "-f", NAME]).output();
    let wasm = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../smartcontracts/cosmos/artifacts"
    );
    let st = Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            NAME,
            "-p",
            "127.0.0.1:31990:26657",
            "-p",
            "127.0.0.1:31991:1317",
        ])
        // the devnet's resource cap (AGENTS.md: Docker bypasses `capped`; owner 2026-11-18)
        .args(["--memory", "2g", "--memory-swap", "2g", "--cpus", "2"])
        .args([
            "-v",
            &format!("{wasm}:/wasm:ro"),
            "-e",
            &format!("LANES={}", lanes.join(" ")),
        ])
        .args(["--entrypoint", "sh", IMAGE, "-c", SETUP])
        .status()
        .expect("docker");
    assert!(st.success(), "docker run");
    let http = scaas_rpc::tls::client();
    for _ in 0..240 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let ok = async {
            let s: Value = http
                .get(format!("{RPC}/status"))
                .send()
                .await
                .ok()?
                .json()
                .await
                .ok()?;
            let h: u64 = s["result"]["sync_info"]["latest_block_height"]
                .as_str()?
                .parse()
                .ok()?;
            http.get(format!("{REST}/cosmos/base/tendermint/v1beta1/node_info"))
                .send()
                .await
                .ok()?
                .error_for_status()
                .ok()?;
            (h >= 2).then_some(())
        };
        if ok.await.is_some() {
            return Devnet;
        }
    }
    panic!("wasmd did not start");
}

fn wasmd(args: &[&str]) -> Value {
    let out = Command::new("docker")
        .args(["exec", NAME, "wasmd"])
        .args(args)
        .args(["-o", "json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "wasmd {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        panic!(
            "json from wasmd {args:?}: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

/// Gửi một tx bằng khoá `deployer` (chỉ CheckTx: không có indexer tx để `q tx`).
fn deployer_tx(args: &[&str]) {
    let mut a = vec!["tx", "wasm"];
    a.extend_from_slice(args);
    a.extend_from_slice(&[
        "--from",
        "deployer",
        "--keyring-backend",
        "test",
        "--chain-id",
        CHAIN,
        "--gas",
        "auto",
        "--gas-adjustment",
        "1.5",
        "-y",
    ]);
    let r = wasmd(&a);
    assert_eq!(r["code"].as_u64(), Some(0), "{r}");
}

/// Chờ tx vào khối bằng truy vấn TRẠNG THÁI: `list` đổi so với `before` ⇒ trả phần tử mới.
async fn wait_new(list: impl Fn() -> Vec<String>, before: &[String]) -> String {
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if let Some(n) = list().into_iter().find(|x| !before.contains(x)) {
            return n;
        }
    }
    panic!("deployer tx not included");
}

fn strings(v: &Value, key: &str, field: Option<&str>) -> Vec<String> {
    let items = v[key].as_array().cloned().unwrap_or_default();
    items
        .iter()
        .filter_map(|i| field.map_or(i, |f| &i[f]).as_str().map(str::to_string))
        .collect()
}

async fn store(file: &str) -> String {
    let codes = || {
        strings(
            &wasmd(&["q", "wasm", "list-code"]),
            "code_infos",
            Some("code_id"),
        )
    };
    let before = codes();
    deployer_tx(&["store", &format!("/wasm/{file}")]);
    wait_new(codes, &before).await
}

async fn instantiate(code: &str, msg: &Value, label: &str) -> String {
    let list = || {
        strings(
            &wasmd(&["q", "wasm", "list-contract-by-code", code]),
            "contracts",
            None,
        )
    };
    let before = list();
    deployer_tx(&[
        "instantiate",
        code,
        &msg.to_string(),
        "--label",
        label,
        "--no-admin",
    ]);
    wait_new(list, &before).await
}

async fn balance(token: &str, who: &str) -> u128 {
    let q = B64.encode(json!({"balance": {"address": who}}).to_string());
    let v: Value = scaas_rpc::tls::client()
        .get(format!(
            "{REST}/cosmwasm/wasm/v1/contract/{token}/smart/{q}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["data"]["balance"].as_str().unwrap().parse().unwrap()
}

fn adr036_doc(signer: &str, data: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"account_number":"0","chain_id":"","fee":{{"amount":[],"gas":"0"}},"memo":"","msgs":[{{"type":"sign/MsgSignData","value":{{"data":"{}","signer":"{}"}}}}],"sequence":"0"}}"#,
        B64.encode(data),
        signer
    )
    .into_bytes()
}

struct Subject {
    key: LocalSigner,
    addr: String,
}

impl Subject {
    fn new(seed: u8) -> Self {
        let key = LocalSigner::new(Curve::Secp256k1, &[seed; 32]).unwrap();
        let addr = account_address("wasm", &key.public_key());
        Self { key, addr }
    }

    /// Job `signed_op` đúng như ExternalPull phát (payload hex, chữ ký base64 64 byte, khoá hex).
    fn job(
        &self,
        id: i64,
        token: &str,
        to: &str,
        amount: u128,
        lane: u8,
        valid_until: u64,
    ) -> (Value, String) {
        let payload = format!(
            r#"{{"amount":"{amount}","contract":"{token}","domain":"scaas.metaop.v1","extra":"","from":"{}","lane":"{}","network":"{CHAIN}","nonce":0,"op":"pay","pay_ref":"{}","relayer":"","to":"{to}","valid_until":{valid_until}}}"#,
            self.addr,
            alloy::hex::encode([lane; 32]),
            alloy::hex::encode([lane ^ 0x5a; 32])
        );
        let sig = self
            .key
            .sign(&Sha256::digest(adr036_doc(&self.addr, payload.as_bytes())))
            .unwrap();
        let digest = format!(
            "0x{}",
            alloy::hex::encode(Sha256::digest(payload.as_bytes()))
        );
        let job = json!({"id": id, "kind": "signed_op", "op": {
            "family": "cosmos", "contract": token, "from": self.addr, "op_kind": "pay",
            "payload": alloy::hex::encode(payload.as_bytes()), "signature": B64.encode(&sig[..64]),
            "public_key": alloy::hex::encode(self.key.public_key()), "auth_kind": "wallet", "digest": digest,
            "valid_until": valid_until, "extra": {}}});
        (job, digest)
    }
}

// ------------------------------------------------------------------ fake ExternalPull (như tests/e2e.rs)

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
    /// Token đăng ký ở ExternalPull, dạng bech32 thật (review H1: node_config phải đọc được chúng).
    tokens: Vec<String>,
}

async fn fake(
    State(s): State<Arc<Mutex<FakeExternalPull>>>,
    Path((model, method)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let mut o = s.lock().unwrap();
    let out = match (model.as_str(), method.as_str()) {
        ("blockchain.chain", "node_config") => {
            json!({"evm_chain_number": body["evm_chain_number"], "finality_mode": "instant",
            "finality_depth": 0, "finality_quorum": 1, "indexed_block": o.indexed_block,
            "tokens": o.tokens.iter().map(|t| json!({"address": t, "decimals": 6})).collect::<Vec<_>>(),
            "journal_max_nonce": null, "relay_poll_sent": true, "inflight": []})
        }
        ("blockchain.relay.job", "relay_poll") => {
            assert_eq!(body["evm_chain_number"], "cosmos:scaas-1");
            json!(std::mem::take(&mut o.jobs))
        }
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
            assert_eq!(
                body["from_block"].as_u64(),
                Some(o.indexed_block + 1),
                "cursor gap"
            );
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

fn cfg() -> ChainCfg {
    let mut params = toml::Table::new();
    params.insert("rest".into(), toml::Value::Array(vec![REST.into()]));
    params.insert("prefix".into(), "wasm".into());
    params.insert("denom".into(), "ustake".into());
    params.insert("gas_price".into(), "0".into());
    params.insert("zero_fee".into(), true.into());
    ChainCfg {
        family: "cosmos".into(),
        network: Some(CHAIN.into()),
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
        max_fee_cap_gwei: 0,
        ..Default::default()
    }
}

fn states(o: &Arc<Mutex<FakeExternalPull>>, id: i64) -> Vec<String> {
    let o = o.lock().unwrap();
    o.reports
        .iter()
        .filter(|r| r["job_id"] == id)
        .map(|r| r["chain_state"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
#[ignore]
async fn cosmos_payment_lanes_finality_and_anti_lock() {
    let _one = ONE.lock().await;
    let seed = Seed::from_words(MNEMONIC, None).unwrap();
    let signers: Vec<LocalSigner> = (0..2)
        .map(|i| {
            let (c, k) = lane_secret(&seed, "cosmos", i).unwrap();
            LocalSigner::new(c, &k).unwrap()
        })
        .collect();
    let lane_addrs: Vec<String> = signers
        .iter()
        .map(|s| account_address("wasm", &s.public_key()))
        .collect();
    assert_eq!(
        lane_addrs[0], "wasm1r5v5srda7xfth3hn2s26txvrcrntldju3hkw75",
        "same key as the cross vector"
    );
    let _net = start(&lane_addrs).await;

    let alice = Subject::new(7);
    let payee = account_address(
        "wasm",
        &LocalSigner::new(Curve::Secp256k1, &[8; 32])
            .unwrap()
            .public_key(),
    );
    let code = store("scaas_token.wasm").await;
    for f in ["scaas_mandate.wasm", "scaas_dex.wasm"] {
        store(f).await; // wasmd chấp nhận cả ba wasm (tính năng wasm, kích thước).
    }
    let init = |sym: &str| {
        json!({"name": sym, "symbol": sym, "decimals": 6,
        "initial_balances": [{"address": alice.addr, "amount": "1000000"}]})
    };
    let t1 = instantiate(&code, &init("TOKA"), "t1").await;
    let t2 = instantiate(&code, &init("TOKB"), "t2").await;

    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![t1.clone(), t2.clone()],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let adapter = CosmosAdapter::new(&cfg(), signers).unwrap();
    assert_eq!(adapter.lanes()[1].address, lane_addrs[1]);

    // Anti-lock (R62): Alice ký X (token 1) và Y (token 2) cùng lúc; X bị giữ lại.
    let vu = now() + 600;
    let (x, dx) = alice.job(1, &t1, &payee, 111, 1, vu);
    let (y, dy) = alice.job(2, &t2, &payee, 222, 2, vu);
    state.lock().unwrap().jobs.push(y);
    assert!(lane_step(&adapter, &external_pull, 0, "n#0").await.unwrap());
    assert_eq!(states(&state, 2), ["signed", "broadcast", "mined"]);
    let y_tx = state
        .lock()
        .unwrap()
        .reports
        .iter()
        .find_map(|r| {
            (r["job_id"] == 2)
                .then(|| r["tx_hash"].as_str())
                .flatten()
                .map(str::to_string)
        })
        .unwrap();
    let get_tx = scaas_rpc::tls::client()
        .get(format!(
            "{REST}/cosmos/tx/v1beta1/txs/{}",
            y_tx.trim_start_matches("0x").to_uppercase()
        ))
        .send()
        .await
        .unwrap();
    assert_ne!(
        get_tx.status().as_u16(),
        200,
        "indexer off: `mined` came from the block scan"
    );
    assert_eq!(balance(&t2, &payee).await, 222);
    assert_eq!(balance(&t1, &payee).await, 0, "X still withheld");
    state.lock().unwrap().jobs.push(x);
    assert!(lane_step(&adapter, &external_pull, 1, "n#1").await.unwrap());
    assert_eq!(states(&state, 1), ["signed", "broadcast", "mined"]);
    assert_eq!(balance(&t1, &payee).await, 111);
    assert_eq!(balance(&t1, &alice.addr).await, 1_000_000 - 111);

    // Payload hết hạn: mô phỏng bị contract từ chối ⇒ job chết, không gửi gì.
    let (late, _) = alice.job(3, &t1, &payee, 5, 3, now() - 3600);
    state.lock().unwrap().jobs.push(late);
    assert!(lane_step(&adapter, &external_pull, 0, "n#0").await.unwrap());
    assert_eq!(states(&state, 3), ["dead"]);
    let why = state.lock().unwrap().reports.last().unwrap()["error"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(why.contains("expired"), "{why}");
    // Replay của Y: mô phỏng từ chối, nonce đã tiêu ⇒ `consumed` (R80), không `dead`.
    let (y_again, _) = alice.job(4, &t2, &payee, 222, 2, vu);
    state.lock().unwrap().jobs.push(y_again);
    assert!(lane_step(&adapter, &external_pull, 1, "n#1").await.unwrap());
    assert_eq!(states(&state, 4), ["consumed"]);

    // Finality: indexer đưa event của vùng đã commit vào ExternalPull, đúng digest/entry_ref.
    for _ in 0..20 {
        if !index_step(&adapter, &external_pull).await.unwrap() {
            break;
        }
    }
    let o = state.lock().unwrap();
    assert!(o.refused.is_empty(), "{:?}", o.refused);
    let digests: Vec<&str> = o
        .ingested
        .iter()
        .filter(|e| e["event"] == "MetaTransactionExecuted")
        .filter_map(|e| e["digest"].as_str())
        .collect();
    assert_eq!(digests, [dy.as_str(), dx.as_str()], "Y then X");
    let pays: Vec<(&str, &str, &str)> = o
        .ingested
        .iter()
        .filter(|e| e["event"] == "PaymentSettled")
        .map(|e| {
            (
                e["contract"].as_str().unwrap(),
                e["amount"].as_str().unwrap(),
                e["entry_ref"].as_str().unwrap(),
            )
        })
        .collect();
    let r = |l: u8| format!("0x{}", alloy::hex::encode([l ^ 0x5a; 32]));
    assert_eq!(
        pays,
        [
            (t2.as_str(), "222", r(2).as_str()),
            (t1.as_str(), "111", r(1).as_str())
        ]
    );
    for e in &o.ingested {
        assert_eq!(e["from"].as_str(), Some(alice.addr.as_str()));
        assert!(
            e["block_hash"].as_str().unwrap().len() == 66
                && e["tx_hash"].as_str().unwrap().starts_with("0x")
        );
    }
}

/// `script` in the devnet's shell, its output's first JSON.
fn sh(script: &str) -> Value {
    let out = Command::new("docker")
        .args(["exec", NAME, "sh", "-c", script])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{script}: {err}");
    serde_json::from_str(text.trim()).unwrap_or_else(|_| json!(text.trim()))
}

/// The first field `name` anywhere in `v`, a number or its text.
fn number(v: &Value, name: &str) -> Option<u64> {
    let of = |x: &Value| x.as_u64().or_else(|| x.as_str()?.parse().ok());
    match v {
        Value::Object(o) => o
            .get(name)
            .and_then(of)
            .or_else(|| o.values().find_map(|x| number(x, name))),
        Value::Array(a) => a.iter().find_map(|x| number(x, name)),
        _ => None,
    }
}

async fn comet(method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let r = scaas_rpc::tls::client().post(RPC).json(&body).send().await;
    let v: Value = r.unwrap().json().await.unwrap();
    assert!(v["error"].is_null(), "{method}: {v}");
    v["result"].clone()
}

/// The result of `tx` in the first block above `from` that lists it, and that block; `None` within ten blocks.
async fn listed(tx: &str, from: u64) -> Option<(u64, Value)> {
    for h in from + 1..from + 11 {
        while number(&comet("status", json!({})).await, "latest_block_height").unwrap() < h {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let at = json!({"height": h.to_string()});
        let b = comet("block", at.clone()).await;
        let txs = b["block"]["data"]["txs"].as_array().cloned();
        let i = txs.unwrap_or_default().iter().position(|t| t == tx);
        if let Some(i) = i {
            let r = comet("block_results", at).await;
            return Some((h, r["txs_results"][i].clone()));
        }
    }
    None
}

/// NET-COS-0014, what leaves the sequence unused. Three transactions of one account that all pass `CheckTx`, in one block: the first sends
/// almost all away; the second's fee is above what is left (`sdk` 5); the third can pay but signs one sequence too far (`sdk` 32). Both
/// are listed as failed with no event of the handler, pay nothing and use no sequence, and the second's bytes land once the account
/// holds the fee. Then one whose message runs out of gas: `tx` events, the fee paid, the sequence raised.
#[tokio::test]
#[ignore]
async fn an_ante_failure_in_a_block_pays_no_fee() {
    let _one = ONE.lock().await;
    let _net = start(&[]).await;
    const TX: &str = "--keyring-backend test --chain-id scaas-1 -o json";
    let height =
        || async { number(&comet("status", json!({})).await, "latest_block_height").unwrap() };
    let named = |r: &Value, key: &str| {
        let events = r["events"].as_array().cloned().unwrap_or_default();
        events.iter().any(|e| {
            let all = e["attributes"].as_array().cloned().unwrap_or_default();
            e["type"] == "tx" && all.iter().any(|a| a["key"] == key)
        })
    };
    let mut seen = false;
    for n in 0..10 {
        let who = format!("poor{n}");
        sh(&format!(
            "wasmd keys add {who} --keyring-backend test >/dev/null 2>&1"
        ));
        let addr = sh(&format!("wasmd keys show {who} -a --keyring-backend test"));
        let addr = addr.as_str().unwrap().to_string();
        let account = || sh(&format!("wasmd q auth account {addr} -o json"));
        let sequence = || number(&account(), "sequence").unwrap_or(0);
        let balance = || {
            let b = sh(&format!("wasmd q bank balance {addr} ustake -o json"));
            number(&b, "amount").unwrap_or(0)
        };
        let fund = |amount: u64| {
            let r = sh(&format!(
                "wasmd tx bank send deployer {addr} {amount}ustake -y {TX}"
            ));
            assert_eq!(r["code"], 0, "{r}");
        };
        let holds = |at_least: u64| async move {
            for _ in 0..100 {
                if balance() >= at_least {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            panic!("the account was not funded");
        };
        fund(1_000_000);
        holds(1).await;
        let id = number(&account(), "account_number").unwrap();
        let signed = |amount: u64, fee: u64, gas: u64, sequence: u64| {
            let f = format!("$HOME/{who}-{sequence}-{gas}");
            let r = sh(&format!(
                "D=$(wasmd keys show deployer -a --keyring-backend test) && \
                 wasmd tx bank send {addr} $D {amount}ustake --fees {fee}ustake --gas {gas} --generate-only {TX} > {f} && \
                 wasmd tx sign {f} --from {who} --offline --account-number {id} --sequence {sequence} {TX} > {f}s && \
                 wasmd tx encode {f}s"
            ));
            r.as_str().unwrap().to_string()
        };
        let txs = [
            signed(970_000, 10_000, 200_000, 0),
            signed(1, 500_000, 200_000, 1),
            signed(1, 10_000, 200_000, 2),
        ];
        let from = height().await;
        let mut taken = true;
        for tx in &txs {
            let r = comet("broadcast_tx_sync", json!({"tx": tx})).await;
            taken &= r["code"] == 0;
        }
        if !taken {
            continue; // a block came between them: refused before the mempool
        }
        let mut at = vec![];
        for tx in &txs {
            at.push(listed(tx, from).await);
        }
        let [Some((h0, _)), Some((h, poor)), Some((h2, wrong))] = &at[..] else {
            continue;
        };
        if h0 != h || h != h2 {
            continue;
        }
        println!(
            "GATE block {h}: {poor}; {wrong}; sequence {}, balance {}",
            sequence(),
            balance()
        );
        for (r, code) in [(poor, 5), (wrong, 32)] {
            assert_eq!((&r["codespace"], &r["code"]), (&json!("sdk"), &json!(code)));
            assert!(!named(r, "fee") && !named(r, "acc_seq"), "{r}");
        }
        assert_eq!(
            (sequence(), balance()),
            (1, 20_000),
            "no sequence used, no fee paid"
        );
        fund(1_000_000);
        holds(20_001).await;
        assert_eq!(balance(), 1_020_000, "nothing owed");
        let again = comet("broadcast_tx_sync", json!({"tx": txs[1]})).await;
        assert_eq!(again["code"], 0, "the same bytes: {again}");
        let (h, r) = listed(&txs[1], *h).await.expect("listed again");
        println!("GATE block {h}: {r}");
        assert_eq!(r["code"], 0, "the same bytes land");
        assert_eq!(sequence(), 2);
        // enough gas for the handler, not for the message: the first that `CheckTx` takes
        let mut out = None;
        for gas in (30_000..120_000).step_by(2_000) {
            let tx = signed(1, 10_000, gas, 2);
            let (from, before) = (height().await, balance());
            let r = comet("broadcast_tx_sync", json!({"tx": tx})).await;
            if r["code"] == 0 {
                out = Some((gas, before, listed(&tx, from).await.expect("listed").1));
                break;
            }
        }
        let (gas, before, r) = out.expect("a gas limit that the handler fits");
        println!("GATE gas limit {gas}: {r}");
        assert_eq!((&r["codespace"], &r["code"]), (&json!("sdk"), &json!(11)));
        assert!(named(&r, "fee") && named(&r, "acc_seq"), "{r}");
        assert_eq!((sequence(), balance()), (3, before - 10_000));
        seen = true;
        break;
    }
    assert!(seen, "no block held the three transactions");
}
