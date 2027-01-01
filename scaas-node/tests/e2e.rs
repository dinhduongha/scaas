//! cargo test --test e2e -- --ignored --nocapture
//!
//! Cần `anvil` và `forge` trong PATH. Chứng minh trên EVM thật với contract thật, on the merged entries (CTR-MTX-0030,
//! ua-mtx-merge T18): every token, router and mandate-wallet job is a `ua_metatx` job (`UAMetaTransfer` / a named `UA<Op>` on
//! `bytes32` ids, `auth` a `UASig`); an EOA signs with its own key, no registry call (registry 0 too), fee 0 relayable.
//! 1. job outbox (giả ExternalPull) → simulate → ký → `signed` trước khi gửi → broadcast → receipt → the chain's UA events
//!    (`UAPaymentSettled`, `UAMetaTransactionExecuted`, never the address ones, R18) → indexer gửi `PaymentSettled` +
//!    `MetaTransactionExecuted` vùng final (the client's row names for both shapes);
//! 2. DEX (R35, NODE-DEX-0015) on a `SCaaSDex` clone: a SCaaS sell token's `UATradeOrder` in its domain (`auth`), an outside
//!    token's `DexOrder` in the DEX's domain, through the gateway → one settlement per taker → `mtxSettle` job through
//!    the outbox (fake ExternalPull) → balances, fees, relayer share; restart ⇒ same book; the UA cancels on the token (`ua_metatx`
//!    entry jobs) and on the DEX; the watcher brings final events back (`UALegSettled` for a SCaaS leg). No signer holds a wei
//!    of gas.
//! 3. The three gateway doors, the ordered cancel, a derived subject, an EOA to a UA, a relayed Zether proof under the UA tag
//!    and a mandate payment by an EOA delegate, each on its own anvil.
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use alloy::network::EthereumWallet;
use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::rpc::types::TransactionRequest;
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use alloy::sol_types::{SolCall, SolEvent, SolValue};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use scaas_node::abi::TradeOrder;
use scaas_node::abi::{
    IMtxIds, IToken, IUALedger, UAMetaTransaction, UAMetaTransfer, UASig, IERC165,
};
use scaas_node::chain::Chain;
use scaas_node::config::{ChainCfg, ExternalPullCfg, FinalityCfg};
use scaas_node::dex::venue::Venue;
use scaas_node::dex::{
    cancel_digest, canon, dex_order_hash, domain, trade_order_hash, ua_invalidate_digest, WireOrder,
};
use scaas_node::external_pull::{ExternalPull, OwnQueue};
use scaas_node::gateway::{router, AppState, GwChain};
use scaas_node::metatx::{Domain, UaMtx, MODE_RESTRICT_RELAYER};
use scaas_node::submit::{work_from_job, Submitter, BUMP_SKIPPED_CONSUMED};
use serde_json::{json, Value};

mod fork_gate;
mod own_queue;
use own_queue::own_queue;

const DEPLOYER: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
/// Address of `DEPLOYER`: forge needs `--sender` when a script links libraries and deploys by CREATE2.
const DEPLOYER_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const RELAYER: &str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

struct Anvil(Child);
impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

fn key(hex: &str) -> PrivateKeySigner {
    hex.parse().expect("private key")
}

fn small_key(n: u64) -> PrivateKeySigner {
    PrivateKeySigner::from_bytes(&B256::from(U256::from(n))).expect("key")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The block gas limit is the SCaaS testnet's (genesis 200 M, NET-EVM-0006): a creation's forge estimate (x1.30 here, no
/// `--gas-estimate-multiplier`) must fit it. The hardfork: [`fork_gate::hardfork`].
async fn start_anvil(chain_id: u64, port: u16) -> (Anvil, String) {
    start_anvil_on(chain_id, port, &fork_gate::hardfork())
        .await
        .unwrap_or_else(|e| panic!("{e}"))
}

/// As [`start_anvil`] at `fork`; once it answers, the live fork gate (KP-23) from the deploy key, before any broadcast
/// of the harness: a refusal is Err(the gate's line and the deploy key's nonce), the anvil stopped.
async fn start_anvil_on(chain_id: u64, port: u16, fork: &str) -> Result<(Anvil, String), String> {
    let child = Command::new("anvil")
        .args([
            "--chain-id",
            &chain_id.to_string(),
            "--hardfork",
            fork,
            "--gas-limit",
            "200000000",
            "--code-size-limit",
            "65536",
            "--port",
            &port.to_string(),
            "--silent",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("anvil in PATH");
    let anvil = Anvil(child);
    let rpc = format!("http://127.0.0.1:{port}");
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let p =
            ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
        if p.get_chain_id().await.is_ok() {
            break;
        }
    }
    fork_gate::gate(&rpc, DEPLOYER_ADDRESS)?;
    Ok((anvil, rpc))
}

/// KP-23 (plan Task 6): the harness refuses an anvil at osaka by the gate's name, before any broadcast (the deploy key's
/// nonce 0, read before the anvil stops).
#[tokio::test]
#[ignore]
async fn fork_gate_refuses_osaka() {
    let e = match start_anvil_on(31390, 31963, "osaka").await {
        Err(e) => e,
        Ok(_) => panic!("an anvil at osaka passed the gate"),
    };
    assert!(
        e.contains("[fork-gate] FAIL FORK_NO_EIP8037") && e.ends_with("nonce: 0"),
        "{e}"
    );
}

fn sc() -> &'static str {
    concat!(env!("CARGO_MANIFEST_DIR"), "/../smartcontracts/evm")
}

/// The anvil's `DEPLOY_NAME` (NET-EVM-0013: a chain not in `chain-uids.json`), its book `deployments/<name>.json`.
fn book_name(chain_id: u64) -> String {
    format!("local-{chain_id}-testnet")
}

/// Deploy factory + implementation + DEX + token demo (một nửa cung cho `holder`).
fn deploy(rpc: &str, chain_id: u64, holder: Address) -> Value {
    deploy_with(rpc, chain_id, holder, false)
}

/// As [`deploy`]; `zether`: the Zether stack too (`DEPLOY_ZETHER=1`, `deploy.sh`'s `--gas-estimate-multiplier 105`).
fn deploy_with(rpc: &str, chain_id: u64, holder: Address, zether: bool) -> Value {
    deploy_env(rpc, chain_id, holder, zether, &[])
}

/// As [`deploy_with`], with more environment for the script (`DEPLOY_PQCHAT`).
fn deploy_env(
    rpc: &str,
    chain_id: u64,
    holder: Address,
    zether: bool,
    env: &[(&str, &str)],
) -> Value {
    let sc = sc();
    let mut cmd = Command::new("forge");
    cmd.current_dir(sc).args([
        "script",
        "script/Deploy.s.sol",
        "--rpc-url",
        rpc,
        "--broadcast",
        "--slow",
        "--silent",
        "--disable-code-size-limit",
        "--sender",
        DEPLOYER_ADDRESS,
    ]);
    if zether {
        cmd.args(["--gas-estimate-multiplier", "105"])
            .env("DEPLOY_ZETHER", "true");
    }
    cmd.envs(env.iter().copied());
    let status = cmd
        .env("PRIVATE_KEY", DEPLOYER)
        .env("DEMO_SUPPLY", "1000000000000")
        .env("DEMO_HOLDER", format!("{holder:#x}"))
        .env("FOUNDRY_PROFILE", "scaas-testnet")
        // owner X1: the registry's txGasCap, the deploy book's value; a local anvil applies EIP-7825's 2^24
        .env("TX_GAS_CAP", "16777216")
        .env("DEPLOY_NAME", book_name(chain_id))
        .status()
        .expect("forge in PATH");
    assert!(status.success(), "forge script failed");
    let raw = std::fs::read_to_string(format!("{sc}/deployments/{}.json", book_name(chain_id)))
        .expect("deployments json");
    let dep: Value = serde_json::from_str(&raw).unwrap();
    // P4: the account keys are `smart_key_account_*` (the node reads neither; ExternalPull seeds from them)
    assert!(
        dep["smart_key_account_factory"].is_string()
            && dep["smart_key_account_implementation"].is_string()
    );
    assert!(
        dep.get("subject_account_factory").is_none(),
        "pre-P4 deploy JSON key"
    );
    // P5: the v1 line left the deploy (`legacy/p5/`); two demo tokens from the `OpenFactory`
    for k in ["factory", "implementation", "dex", "scaas_dex"] {
        assert!(dep.get(k).is_none(), "v1 deploy JSON key {k}");
    }
    assert!(dep["demo_token"].is_string() && dep["demo_token_2"].is_string());
    dep
}

/// Bản sao bảng chuyển trạng thái của `dms_blockchain` (`blockchain_relay_job.TRANSITIONS`):
/// fake ExternalPull từ chối đúng như ExternalPull thật, để e2e không xanh giả (review I12).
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
    tokens: Vec<String>,
    receiving: Vec<Value>,
    balance_reports: Vec<Value>,
    // --- DEX (dms_blockchain_dex) ---
    dex: String,
    markets: Vec<Value>,
    orders: BTreeMap<String, Value>,
    dex_trades: Vec<Value>,
    dex_events: Vec<Value>,
    dex_indexed: u64,
    next_job: i64,
    fail_commits: u32,
    failed: Vec<Value>,
}

async fn fake(
    State(s): State<Arc<Mutex<FakeExternalPull>>>,
    Path((model, method)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut o = s.lock().unwrap();
    let out = match (model.as_str(), method.as_str()) {
        ("blockchain.chain", "node_config") => json!({
            "evm_chain_number": body["evm_chain_number"], "finality_mode": "depth", "finality_depth": 0,
            "finality_quorum": 1, "indexed_block": o.indexed_block,
            "tokens": o.tokens.iter().map(|t| json!({"address": t, "decimals": 6})).collect::<Vec<_>>(),
            "journal_max_nonce": null, "inflight": [], "receiving_addresses": o.receiving,
            // no row of this source was sent before
            "relay_poll_sent": true}),
        ("blockchain.chain", "balance_report") => {
            let stale = body["height"].as_u64() != Some(o.indexed_block);
            o.balance_reports.push(body.clone());
            json!({"stale": stale, "mismatch": 0})
        }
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
                return (
                    StatusCode::OK,
                    Json(json!({"error": format!("Transition {from} -> {to} is not allowed.")})),
                );
            }
            o.states.insert(id, to);
            o.reports.push(body.clone());
            json!({"ok": true})
        }
        ("blockchain.chain.event", "chain_event_ingest") => {
            // the client's `_decode` (bamboo-dms 81cea08, review C1): an EVM row's addresses are 0x + 40 hex, or the
            // whole range is refused
            let addr = |v: &Value| {
                v.as_str().is_some_and(|s| {
                    s.len() == 42
                        && s.starts_with("0x")
                        && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
                })
            };
            if let Some(bad) = body["events"].as_array().unwrap().iter().find(|e| {
                ["contract", "from", "to", "fee_recipient", "relayer"]
                    .iter()
                    .any(|k| !e[*k].is_null() && !addr(&e[*k]))
            }) {
                o.refused.push(bad.clone());
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({"error": format!("not an EVM address in {bad}")})),
                );
            }
            o.indexed_block = body["to_block"].as_u64().unwrap();
            o.ingested
                .extend(body["events"].as_array().unwrap().iter().cloned());
            json!({"indexed_block": o.indexed_block, "created": 0})
        }
        ("blockchain.dex.market", "dex_markets") => json!({"dex": o.dex, "markets": o.markets}),
        ("blockchain.dex.order", "dex_book_load") => {
            let rows: Vec<Value> = o
                .orders
                .values()
                .filter(|r| r["state"] == "open" || r["state"] == "partial")
                .map(row_of)
                .collect();
            json!({"rows": rows})
        }
        ("blockchain.dex.order", "dex_book_commit") => {
            if o.fail_commits > 0 {
                o.fail_commits -= 1;
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "db down"})),
                );
            }
            for r in body["orders"].as_array().unwrap() {
                o.orders
                    .insert(r["order_hash"].as_str().unwrap().to_string(), r.clone());
            }
            let trades = body["trades"].as_array().unwrap().clone();
            o.dex_trades.extend(trades);
            for j in body["jobs"].as_array().unwrap() {
                o.next_job += 1;
                let id = 1000 + o.next_job;
                // every job carries its named op; a client keeps the kind it was given (`settle` and `cancel` go as `call`, a
                // SCaaS leg's cancel and invalidate as `ua_metatx`, R43)
                let kind = j["kind"]
                    .as_str()
                    .filter(|k| matches!(*k, "metatx" | "ua_metatx"))
                    .unwrap_or("call");
                o.jobs.push(json!({"id": id, "kind": kind, "op": j["op"]}));
            }
            json!({"ok": true})
        }
        ("blockchain.dex.trade", "dex_sync") => json!({"failed": std::mem::take(&mut o.failed)}),
        ("blockchain.dex.trade", "dex_cursor") => json!({"indexed_block": o.dex_indexed}),
        ("blockchain.dex.trade", "dex_fill_ingest") => {
            o.dex_indexed = body["to_block"].as_u64().unwrap();
            o.dex_events
                .extend(body["events"].as_array().unwrap().iter().cloned());
            json!({"indexed_block": o.dex_indexed})
        }
        _ => json!({"error": "unexpected"}),
    };
    (StatusCode::OK, Json(out))
}

/// A stored order as `dex_book_load` / `dex_sync` return it: a SCaaS leg's `auth` (T17) beside an outside leg's `signature`.
fn row_of(r: &Value) -> Value {
    let mut row = json!({"order_hash": r["order_hash"], "sell_token": r["sell_token"], "order": r["order"], "signature": r["signature"],
           "remaining": r["remaining"], "seq": r["seq"]});
    if !r["auth"].is_null() {
        row["auth"] = r["auth"].clone();
    }
    row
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

fn chain_cfg(chain_id: u64, rpc: &str, dex: Option<Address>) -> ChainCfg {
    ChainCfg {
        family: "evm".into(),
        network: None,
        evm_chain_number: chain_id,
        rpc_urls: vec![rpc.to_string()],
        signer_key_env: String::new(),
        private_key: None,
        lanes: vec![0],
        params: Default::default(),
        finality: FinalityCfg {
            mode: "depth".into(),
            depth: 0,
            quorum: 1,
        },
        dex,
        poll_ms: 200,
        stuck_after_secs: 60,
        max_gas_per_tx: 3_000_000,
        max_fee_cap_gwei: 500,
        ..Default::default()
    }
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

async fn balance(rpc: &str, token: Address, who: Address) -> U256 {
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let data = IToken::balanceOfCall { who }.abi_encode();
    let out = p
        .call(TransactionRequest::default().to(token).input(data.into()))
        .await
        .unwrap();
    U256::abi_decode(&out).unwrap()
}

/// The token's salted domain: `chain_uid` from the deploy JSON (the script checked it against block 0).
fn token_domain(dep: &Value, chain_id: u64, token: Address) -> Domain {
    Domain {
        name: "SCaaS MetaToken".into(),
        version: "1".into(),
        chain_id,
        verifying_contract: token,
        salt: dep["chain_uid"].as_str().unwrap().parse().unwrap(),
    }
}

/// A native id's `UASig` (R17: no key data, no members): its own ECDSA signature over `h`.
fn native_auth(signer: &PrivateKeySigner, h: B256) -> Value {
    json!({"keyData": "0x", "signature": format!("0x{}", alloy::hex::encode(signer.sign_hash_sync(&h).unwrap().as_bytes())), "members": []})
}

/// `signer`'s `UASig` over the token's digest of `m`.
fn sign(signer: &PrivateKeySigner, d: &Domain, m: &UaMtx) -> Value {
    native_auth(signer, m.digest(d))
}

/// A payment `UAMetaTransfer` (`entryRef` = `r`) on lane `batch` between two native ids.
#[allow(clippy::too_many_arguments)]
fn payment(
    from: Address,
    to: Address,
    value: u64,
    r: B256,
    batch: U256,
    mode: u32,
    relayer: Address,
    fee: u64,
    fee_recipient: Address,
) -> UaMtx {
    ua_payment(
        from.into_word(),
        to.into_word(),
        value,
        r,
        batch,
        mode,
        relayer,
        fee,
        fee_recipient,
    )
}

/// A payment `UAMetaTransfer` between ids.
#[allow(clippy::too_many_arguments)]
fn ua_payment(
    from: B256,
    to: B256,
    value: u64,
    r: B256,
    batch: U256,
    mode: u32,
    relayer: Address,
    fee: u64,
    fee_recipient: Address,
) -> UaMtx {
    UaMtx::Transfer(UAMetaTransfer {
        from,
        to,
        value: U256::from(value),
        entryRef: r,
        batch,
        nonce: U256::ZERO,
        validUntil: U256::from(now() + 300),
        mode,
        relayer,
        fee: U256::from(fee),
        feeRecipient: fee_recipient,
    })
}

/// An outbox `ua_metatx` job as the client stores it: `struct` names the signed struct (CTR-MTX-0015), `auth` its `UASig`.
fn job(id: i64, token: Address, m: &UaMtx, digest: &str, auth: Value) -> Value {
    let (kind, wire) = m.to_wire();
    json!({"id": id, "kind": "ua_metatx", "token": format!("{token:#x}"), "digest": digest, "auth": auth, "struct": kind, "m": wire})
}

/// R18 on the chain: a merged entry's receipt carries the UA events and neither address event.
async fn merged_events_only(rpc: &str, tx: &str) {
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let rc = p
        .get_transaction_receipt(tx.parse().unwrap())
        .await
        .unwrap()
        .expect("a receipt");
    let topics: Vec<B256> = rc
        .inner
        .logs()
        .iter()
        .filter_map(|l| l.topic0().copied())
        .collect();
    for t in [
        IUALedger::UAPaymentSettled::SIGNATURE_HASH,
        IUALedger::UAMetaTransactionExecuted::SIGNATURE_HASH,
    ] {
        assert!(topics.contains(&t), "{tx}: no UA event {t:#x}");
    }
    for t in [
        IToken::PaymentSettled::SIGNATURE_HASH,
        IToken::MetaTransactionExecuted::SIGNATURE_HASH,
    ] {
        assert!(
            !topics.contains(&t),
            "{tx}: an address event {t:#x} on a merged path"
        );
    }
}

/// The hash of job `id`'s first signed transaction.
fn tx_of(state: &Arc<Mutex<FakeExternalPull>>, id: i64) -> String {
    state
        .lock()
        .unwrap()
        .reports
        .iter()
        .find(|r| r["job_id"] == id && r["chain_state"] == "signed")
        .map(|r| r["tx_hash"].as_str().unwrap().to_string())
        .expect("a signed report")
}

#[tokio::test]
#[ignore]
async fn outbox_payment_reaches_chain_and_comes_back_final() {
    let chain_id = 31901;
    let (_anvil, rpc) = start_anvil(chain_id, 31901).await;
    let payer = small_key(0xA11CE);
    let dep = deploy(&rpc, chain_id, payer.address());
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();

    let relayer = key(RELAYER);
    let shop = Address::repeat_byte(0x5e);
    let entry_ref = keccak256(b"order-1");
    let d = token_domain(&dep, chain_id, token);
    let m = payment(
        payer.address(),
        shop,
        250_000_000,
        entry_ref,
        U256::from_be_bytes(keccak256(b"lane").0),
        MODE_RESTRICT_RELAYER,
        relayer.address(),
        0,
        Address::ZERO,
    );
    let auth = sign(&payer, &d, &m);
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        receiving: vec![json!({"token": format!("{token:#x}"), "address": format!("{shop:#x}")})],
        ..Default::default()
    }));
    state
        .lock()
        .unwrap()
        .jobs
        .push(job(1, token, &m, "0x", auth));
    let addr = start_fake(state.clone()).await;
    let external_pull = external_pull_at(addr);
    let cfg = chain_cfg(chain_id, &rpc, None);

    let mut s = Submitter::start(
        Chain::with_signer(&cfg, relayer.clone()).unwrap(),
        external_pull.clone(),
        cfg.clone(),
        "e2e".into(),
        Default::default(),
    )
    .await
    .unwrap();
    s.poll_outbox().await;
    for _ in 0..50 {
        s.track().await;
        if s.inflight_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(s.inflight_count(), 0, "receipt should be in after automine");

    let reports = state.lock().unwrap().reports.clone();
    let states: Vec<&str> = reports
        .iter()
        .map(|r| r["chain_state"].as_str().unwrap())
        .collect();
    assert_eq!(states, vec!["signed", "broadcast", "mined"], "{reports:?}");
    assert!(state.lock().unwrap().refused.is_empty());
    assert!(reports[0]["tx_hash"].as_str().unwrap().starts_with("0x"));
    assert_eq!(reports[0]["outer_nonce"], 0);
    assert_eq!(balance(&rpc, token, shop).await, U256::from(250_000_000u64));
    merged_events_only(&rpc, reports[0]["tx_hash"].as_str().unwrap()).await;

    let ichain = Chain::with_signer(&cfg, relayer.clone()).unwrap();
    assert!(scaas_node::indexer::step(&ichain, &external_pull, None)
        .await
        .unwrap());
    let ingested = state.lock().unwrap().ingested.clone();
    let pay = ingested
        .iter()
        .find(|e| e["event"] == "PaymentSettled")
        .expect("PaymentSettled ingested");
    assert_eq!(pay["entry_ref"], format!("{entry_ref:#x}"));
    // a native id is its address on the row, no `from_ua` (indexer::put_id)
    assert_eq!(
        (pay["from"].as_str(), pay.get("from_ua")),
        (Some(format!("{:#x}", payer.address()).as_str()), None)
    );
    assert_eq!(pay["amount"], "250000000");
    let exe = ingested
        .iter()
        .find(|e| e["event"] == "MetaTransactionExecuted")
        .expect("executed ingested");
    assert_eq!(exe["digest"], format!("{:#x}", m.digest(&d)));
    // Drift A (R56): the ERC-20 Transfer to the receiving wallet rides along with the same tx hash, so
    // ExternalPull can see it is matched by the PaymentSettled.
    let tr = ingested
        .iter()
        .find(|e| e["event"] == "Transfer")
        .expect("Transfer to the receiving wallet");
    assert_eq!(
        (&tr["tx_hash"], &tr["to"]),
        (&pay["tx_hash"], &json!(format!("{shop:#x}")))
    );
    // Drift C: balance at exactly the indexed height.
    assert!(
        scaas_node::drift::step(&ichain, &external_pull, "evm:31901")
            .await
            .unwrap()
    );
    let rep = state
        .lock()
        .unwrap()
        .balance_reports
        .last()
        .cloned()
        .unwrap();
    assert_eq!(
        rep["height"].as_u64(),
        Some(state.lock().unwrap().indexed_block)
    );
    assert_eq!(rep["balances"][0]["balance"], "250000000");
    // R55: a lane under its balance floor takes no new work.
    let mut poor = cfg.clone();
    poor.breaker.min_relayer_balance = Some(u128::MAX / 2);
    let mut s2 = Submitter::start(
        Chain::with_signer(&poor, key(RELAYER)).unwrap(),
        external_pull.clone(),
        poor,
        "e2e-2".into(),
        Default::default(),
    )
    .await
    .unwrap();
    assert!(
        s2.accepting(),
        "no sample yet: nothing known, nothing tripped"
    );
    s2.sample().await;
    assert!(!s2.accepting(), "balance floor");

    // Replay of the same signed job: simulation refuses it, but the subject nonce is spent by this very intent (R80)
    // -> `consumed` (classified from the MetaTransactionExecuted log: our lane landed it), never `dead`; no gas spent.
    state.lock().unwrap().jobs.push(job(
        2,
        token,
        &m,
        &format!("{:#x}", m.digest(&d)),
        sign(&payer, &d, &m),
    ));
    s.poll_outbox().await;
    let last = state.lock().unwrap().reports.last().cloned().unwrap();
    assert_eq!(
        (
            last["job_id"].as_i64(),
            last["chain_state"].as_str(),
            last["error"].as_str()
        ),
        (Some(2), Some("consumed"), Some("landed")),
        "{last}"
    );

    // PAY-FIX2 on a real chain: the lane holds fee income in the token, and a `call` job that would move it is refused
    // before simulation; a meta-transaction to a contract that is not a registered token (here: no contract) too. The address
    // `MetaTransfer` job of before the merge is refused by name (R43), nothing sent.
    let steal = IToken::transferCall {
        to: Address::repeat_byte(0x7e),
        value: U256::from(1u64),
    }
    .abi_encode();
    let mut jobs = vec![
        json!({"id": 3, "kind": "call", "call": {"target": format!("{token:#x}"),
        "calldata": format!("0x{}", alloy::hex::encode(steal)), "validUntil": (now() + 300).to_string()}}),
        json!({"id": 33, "kind": "call", "op": {"entry": "transfer", "token": format!("{token:#x}"), "args": {}}}),
    ];
    let elsewhere = Address::repeat_byte(0x99);
    jobs.push(job(
        4,
        elsewhere,
        &m,
        "0x",
        sign(&payer, &token_domain(&dep, chain_id, elsewhere), &m),
    ));
    let (kind, mut old) = m.to_wire();
    (old["from"], old["to"]) = (
        json!(format!("{:#x}", payer.address())),
        json!(format!("{shop:#x}")),
    );
    old["nonce"] = json!("1"); // the first is used
    jobs.push(json!({"id": 44, "token": format!("{token:#x}"), "digest": "0x", "struct": kind, "metatx": old,
        "signature": format!("0x{}", "11".repeat(65))}));
    state.lock().unwrap().jobs.extend(jobs);
    let nonce = ProviderBuilder::new()
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap())
        .get_transaction_count(relayer.address())
        .await
        .unwrap();
    s.poll_outbox().await;
    let reports = state.lock().unwrap().reports.clone();
    let of = |id: i64| {
        reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .unwrap()
            .clone()
    };
    unreadable(&of(3), "HEX_DATA_REFUSED");
    unreadable(&of(33), "UNKNOWN_ENTRY");
    // no contract there to read the nonce
    unreadable(&of(4), "TOKEN_NOT_SERVED");
    assert_eq!(of(44)["chain_state"], "dead");
    assert!(
        of(44)["error"]
            .as_str()
            .unwrap()
            .contains("OP_KIND_MISMATCH"),
        "{}",
        of(44)
    );
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    assert_eq!(
        p.get_transaction_count(relayer.address()).await.unwrap(),
        nonce,
        "nothing signed or sent"
    );

    // Against the real token: a `call` struct is hex, refused before simulation; the named merged `mtxCancelNonce` (Q2: on its
    // own lane, nonce-ordered) lands at fee 0, its typed digest computed by the node, and moves the payer's lane 99.
    let call = |data: Vec<u8>, batch: u64| {
        UaMtx::Call(UAMetaTransaction {
            from: payer.address().into_word(),
            data: data.into(),
            batch: U256::from(batch),
            nonce: U256::ZERO,
            validUntil: U256::from(now() + 300),
            mode: 0,
            relayer: Address::ZERO,
            fee: U256::ZERO,
            feeRecipient: Address::ZERO,
        })
    };
    let bad = call(
        IToken::transferCall {
            to: Address::repeat_byte(0x7e),
            value: U256::from(1u64),
        }
        .abi_encode(),
        5,
    );
    // the node reads no digest from a contract any more, so the contract checks the local ones here, on the live token
    let UaMtx::Call(ref as_call) = bad else {
        unreachable!()
    };
    assert_eq!(
        view(&rpc, token, IMtxIds::mtxDigestCall { m: as_call.clone() }).await,
        bad.digest(&d),
        "mtxDigest"
    );
    let UaMtx::Transfer(ref as_transfer) = m else {
        unreachable!()
    };
    assert_eq!(
        view(
            &rpc,
            token,
            IMtxIds::mtxTransferDigestCall {
                t: as_transfer.clone()
            }
        )
        .await,
        m.digest(&d),
        "mtxTransferDigest"
    );
    let good = json!({"id": 6, "kind": "ua_metatx", "op": signed_op(&payer, cancel_op(payer.address(), token, 99, 6), chain_id, d.salt)});
    state
        .lock()
        .unwrap()
        .jobs
        .extend([job(5, token, &bad, "0x", sign(&payer, &d, &bad)), good]);
    s.poll_outbox().await;
    for _ in 0..50 {
        s.track().await;
        if s.inflight_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let reports = state.lock().unwrap().reports.clone();
    let of = |id: i64| {
        reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(of(5)["chain_state"], "dead");
    assert!(
        of(5)["error"]
            .as_str()
            .unwrap()
            .contains("HEX_DATA_REFUSED"),
        "{}",
        of(5)
    );
    assert_eq!(of(6)["chain_state"], "mined", "{}", of(6));
    assert_eq!(
        view(
            &rpc,
            token,
            IMtxIds::mtxNonceCall {
                from: payer.address().into_word(),
                batch: U256::from(99)
            }
        )
        .await,
        U256::from(1u64)
    );

    // pay-meta-tax T42 (`pay_with_meta_on_anvil`): a pay job is the named entry `mtxPay(t, auth, meta)`, `meta` named per
    // schema (the node builds the body), on a free lane; the indexer gives `PaymentMeta`'s fields to its PaymentSettled
    // plan T83: `payNo` a right-aligned UUIDv7, `save` on: the token stores the record (`paymentsOf`)
    let named = json!({"salt": format!("{:#x}", B256::repeat_byte(0x51)), "payNo": "0x00000000000000000000000000000000019a6e3c5f007a3b8c4d5e6f708192a3", "save": true, "schema": 1,
        "body": {"note": "hello"}});
    let pid = scaas_node::metatx::meta_pay_id(
        &scaas_node::typed::pay_meta_of(
            &scaas_node::typed::parse("PayMeta", &named, "meta").unwrap(),
        )
        .unwrap(),
    );
    let pm = payment(
        payer.address(),
        shop,
        1_000,
        pid,
        U256::from(41),
        MODE_RESTRICT_RELAYER,
        relayer.address(),
        0,
        Address::ZERO,
    );
    let pay = signed_op(
        &payer,
        json!({"entry": "mtxPay", "contract": "token", "token": format!("{token:#x}"),
        "args": {"t": pm.to_wire().1, "meta": named}}),
        chain_id,
        d.salt,
    );
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 7, "kind": "ua_metatx", "op": pay}));
    s.poll_outbox().await;
    for _ in 0..50 {
        s.track().await;
        if s.inflight_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let reports = state.lock().unwrap().reports.clone();
    let of = |id: i64| {
        reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(of(7)["chain_state"], "mined", "{}", of(7));
    while scaas_node::indexer::step(&ichain, &external_pull, None)
        .await
        .unwrap()
    {}
    let ingested = state.lock().unwrap().ingested.clone();
    assert!(
        ingested.iter().all(|e| e["event"] != "PaymentMeta"),
        "never a row"
    );
    let paid = ingested
        .iter()
        .find(|e| e["event"] == "PaymentSettled" && e["entry_ref"] == format!("{pid:#x}"))
        .expect("pay-meta settled");
    assert_eq!(
        (
            paid["amount"].as_str(),
            paid["pay_no"].as_str(),
            paid["meta_body"].as_str()
        ),
        (
            Some("1000"),
            Some("0x00000000000000000000000000000000019a6e3c5f007a3b8c4d5e6f708192a3"),
            Some(format!("0x{}", alloy::hex::encode(b"hello")).as_str())
        )
    );
    assert_eq!(paid["meta_save"], true);

    // T17 (CTR-MTX-0027) on the real router: a fee-less `cancelNonce(77)` of the payer, its fee of 10 in open mode; the
    // node relays `relay` (call-table row RelayFeeRouter.relay, the `UARelayFee` of the payer's padded id), the fee reaches the
    // lane, the indexer joins RelayFeePaid
    let router: Address = dep["relay_fee_router"]
        .as_str()
        .expect("relay_fee_router in the deploy JSON")
        .parse()
        .unwrap();
    let out = p
        .call(
            TransactionRequest::default().to(router).input(
                scaas_node::abi::IRelayFeeRouter::EXECUTORCall {}
                    .abi_encode()
                    .into(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        Address::abi_decode(&out).unwrap(),
        router.create(1),
        "the executor the node derives (never paid)"
    );
    let inner = signed_op(
        &payer,
        cancel_op(payer.address(), token, 77, 8),
        chain_id,
        d.salt,
    );
    let parsed = scaas_node::typed::Op::parse(&inner, None).unwrap();
    let r = scaas_node::metatx::relay_ref(chain_id, token, &parsed.data);
    let inner_digest = parsed.typed.digest_on(chain_id, d.salt).unwrap();
    let relay = signed_op(
        &payer,
        json!({"entry": "mtxRelayFee", "contract": "token", "token": format!("{token:#x}"), "call": inner,
        "args": {"from": format!("{:#x}", payer.address().into_word()), "payee": format!("{:#x}", router.into_word()), "value": "10",
            "batch": "9", "nonce": "0", "validUntil": (now() + 300).to_string(), "relayer": format!("{router:#x}")}}),
        chain_id,
        d.salt,
    );
    let mut rcfg = cfg.clone();
    rcfg.params = toml::toml! { relay_fee = {} };
    let rf = rcfg.params["relay_fee"].as_table_mut().unwrap();
    rf.insert("router".into(), format!("{router:#x}").into());
    rf.insert(
        format!("{token:#x}"),
        toml::toml! { min_amount = 10 }.into(),
    );
    let before = balance(&rpc, token, relayer.address()).await;
    let mut s3 = Submitter::start(
        Chain::with_signer(&rcfg, relayer.clone()).unwrap(),
        external_pull.clone(),
        rcfg.clone(),
        "e2e-3".into(),
        Default::default(),
    )
    .await
    .unwrap();
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 9, "kind": "ua_metatx", "op": relay}));
    s3.poll_outbox().await;
    for _ in 0..50 {
        s3.track().await;
        if s3.inflight_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let reports = state.lock().unwrap().reports.clone();
    let of = |id: i64| {
        reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(of(9)["chain_state"], "mined", "{}", of(9));
    assert_eq!(
        balance(&rpc, token, relayer.address()).await,
        before + U256::from(10u64),
        "the fee reached the lane"
    );
    assert_eq!(
        view(
            &rpc,
            token,
            IMtxIds::mtxNonceCall {
                from: payer.address().into_word(),
                batch: U256::from(8)
            }
        )
        .await,
        U256::from(1u64),
        "the inner call ran"
    );
    while scaas_node::indexer::step(&ichain, &external_pull, Some(router))
        .await
        .unwrap()
    {}
    let ingested = state.lock().unwrap().ingested.clone();
    assert!(
        ingested.iter().all(|e| e["event"] != "RelayFeePaid"),
        "never a row"
    );
    assert!(
        ingested
            .iter()
            .any(|e| e["event"] == "MetaTransactionExecuted"
                && e["digest"] == format!("{inner_digest:#x}")),
        "the chain emitted the named entry's digest as the node computed it"
    );
    let fee = ingested
        .iter()
        .find(|e| e["event"] == "PaymentSettled" && e["entry_ref"] == format!("{r:#x}"))
        .expect("fee settled");
    assert_eq!(
        (fee["relay_target"].as_str(), fee["relay_payee"].as_str()),
        (
            Some(format!("{token:#x}").as_str()),
            Some(format!("{:#x}", relayer.address()).as_str())
        )
    );

    // T17 fix 1 (spec §9, R8): a SmartKeyAccount-signed mtxExecute(UAMetaTransaction, UASig) (a native contract id: its address
    // padded, ERC-1271 over `auth.signature`) sent with exactly the node's ERC-1271 floor for its calldata settles (the ERC-1271
    // call two frames below the token keeps its 400 k cap)
    let owner = small_key(0x5ca);
    let factory: Address = dep["smart_key_account_factory"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let first = SubjectKey {
        kind: 2,
        x: owner.address().into_word(),
        y: B256::ZERO,
        rpIdHash: B256::ZERO,
        originHash: B256::ZERO,
    };
    let acct = create(
        &rpc,
        &relayer,
        factory,
        deployCall {
            firstKey: first,
            guardian: Address::repeat_byte(0x6a),
        }
        .abi_encode(),
    )
    .await;
    let m = UaMtx::Call(UAMetaTransaction {
        from: acct.into_word(),
        data: alloy::hex::decode(format!("cfdd7aea{:064x}", 9))
            .unwrap()
            .into(),
        batch: U256::from(3),
        nonce: U256::ZERO,
        validUntil: U256::from(now() + 300),
        mode: 0,
        relayer: Address::ZERO,
        fee: U256::ZERO,
        feeRecipient: Address::ZERO,
    });
    // B P3-2 (CTR-ACC-0002): the account answers ERC-1271 by ERC-7739 only, over the token's `UAMetaTransaction`
    let typ = <UAMetaTransaction as alloy::sol_types::SolStruct>::eip712_encode_type();
    let sig = sign_7739(&rpc, &owner, acct, token, &typ, m.struct_hash()).await;
    let data = m.calldata(UASig {
        keyData: Bytes::new(),
        signature: sig.into(),
        members: vec![],
    });
    let floor = scaas_node::guard::erc1271_floor(data.len());
    let w = ProviderBuilder::new()
        .wallet(EthereumWallet::from(relayer.clone()))
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let rc = w
        .send_transaction(
            TransactionRequest::default()
                .to(token)
                .input(data.into())
                .gas_limit(floor),
        )
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(
        rc.status(),
        "settles at the floor {floor} (used {})",
        rc.gas_used
    );
    assert_eq!(
        view(
            &rpc,
            token,
            IMtxIds::mtxNonceCall {
                from: acct.into_word(),
                batch: U256::from(3)
            }
        )
        .await,
        U256::from(1u64),
        "the account's lane moved"
    );
}

fn sign_hash(signer: &PrivateKeySigner, h: B256) -> String {
    format!(
        "0x{}",
        alloy::hex::encode(signer.sign_hash_sync(&h).unwrap().as_bytes())
    )
}

/// A `TradeOrder` on the venue's DEX: sells `amount` for at least `receive_amount` of `receive`, home-bound to the lane.
/// The plain rows against forge's ABI: names and order of every argument and nested field, which a selector cannot pin
/// (`pop` / `pqzPop` swapped keep it). Reads `out/`: the deploy of any other test here builds it.
#[test]
#[ignore]
fn plain_rows_match_the_forge_abi() {
    use scaas_node::typed::{nested, rows};
    fn same(inputs: &[Value], fields: &[(String, String)], at: &str) {
        assert_eq!(inputs.len(), fields.len(), "{at}");
        for (i, (ty, name)) in inputs.iter().zip(fields) {
            let abi = i["type"].as_str().unwrap();
            // `SmartKeyAccount.mtxExecuteAsOwner` calls its last argument `signature`, the wallet `sig`: one row, the position counts;
            // PWR-0014: `createPublicWraps`'s `kind` (PWR-0003) is the job's `wrapKind`, never a token kind's number
            let abi_name = i["name"].as_str().unwrap().trim_end_matches('_');
            assert!(
                abi_name == name
                    || (abi_name == "signature" && name == "sig")
                    || (abi_name == "kind" && name == "wrapKind"),
                "{at}: {abi_name} / {name}"
            );
            let base = ty.trim_end_matches("[]");
            match nested(base) {
                Some(f) => {
                    assert_eq!(
                        abi.trim_start_matches("tuple"),
                        &ty[base.len()..],
                        "{at}.{name}"
                    );
                    same(
                        i["components"].as_array().unwrap(),
                        f,
                        &format!("{at}.{name}"),
                    );
                }
                None => assert_eq!(abi, ty, "{at}.{name}"),
            }
        }
    }
    let mut n = 0;
    for r in rows().iter().filter(|r| !r.typed) {
        for c in r.contracts {
            // ua-mtx-merge T18 (MD-11 (a)): no plain row is left on a mandate wallet (`mtxExecuteAsOwner(Raw)`, the flat
            // `mtxPayUnderMandate` / `mtxRevoke` in `legacy/ua-mtx-merge/typed.rs`)
            let art = match *c {
                "dex" => "ISCaaSDex",
                "registry" => "IUARegistry",
                "factory" => "SmartKeyAccountFactory",
                "account" => "SmartKeyAccount",
                // T93 (UA-7 P17, topics P45): the twelve `PqChat` writes
                "pqchat" => "IPqChat",
                // PqVault plan V8 (CTR-PQV-0011): the eight `PqVault` writes
                "pqvault" => "IPqVault",
                // chains-arweave T9 (CTR-CHAT-0022): `PqChatStore`'s one write, `storeMessage`
                "pqchatstore" => "IPqChatStore",
                // public wraps A7 (PWR-0014): `OpenFactory`'s unsigned `createPublicWraps`
                "open_factory" => "IOpenFactory",
                // SAU-0030, SAU-0039: the pools' payouts with a second auditor, each family's own interfaces
                "zether" if r.entry == "mtxPoolPayWithTaxSecondAuditor" => {
                    "IZetherSecondAuditorTax"
                }
                "zether" if r.entry.ends_with("SecondAuditor") => "IZetherSecondAuditor",
                "pqz" if r.entry == "mtxPoolPayWithTaxSecondAuditor" => "IPqzSecondAuditorTax",
                "pqz" if r.entry.ends_with("SecondAuditor") => "IPqzSecondAuditor",
                // zether-pool-tax P9 (ZPX-0010): the taxed payment, on the interface of kinds 10 and 11
                "zether" if r.entry == "mtxPoolPayWithTax" => "IZetherPoolTax",
                // zether-pool T19 / T22 (ZAP-0084): the two PERMISSIONLESS withdraws, on the Zether kinds' pool interface
                "zether" => "IZetherPool",
                // pqz-tax PC5 (PPX-0040): the taxed payment, on the interface of kinds 12 and 13
                "pqz" if r.entry == "mtxPoolPayWithTax" => "IPqzPoolTax",
                // pqz-pool L2 T11-T19 (PQP-0124): the nine pool entries without an envelope, on the PQZ kinds' pool interface
                "pqz" => "IPqzPool",
                other => panic!("a plain row on {other}: {}", r.entry),
            };
            let p = format!(
                "{}/../smartcontracts/evm/out/{}.sol/{art}.json",
                env!("CARGO_MANIFEST_DIR"),
                // a family's taxed interface with a second auditor is in the file of the other one
                art.strip_suffix("Tax")
                    .filter(|f| f.ends_with("SecondAuditor"))
                    .unwrap_or(art)
            );
            let v: Value = serde_json::from_str(
                &std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e} (forge build)")),
            )
            .unwrap();
            let f = v["abi"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| {
                    f["type"] == "function"
                        && f["name"] == r.entry
                        && f["inputs"].as_array().unwrap().len() == r.fields.len()
                })
                .unwrap_or_else(|| panic!("{art}.{} with {} arguments", r.entry, r.fields.len()));
            same(f["inputs"].as_array().unwrap(), &r.fields, r.entry);
            n += 1;
        }
    }
    assert_eq!(n, 74, "74 rows, one contract each (68 -> 74: the six pool payouts with a second auditor, SAU-0072; 67 -> 68: the PQZ kinds' mtxPoolPayWithTax, PPX-0040; 66 -> 67: the Zether kinds' mtxPoolPayWithTax, ZPX-0010; 65 -> 66: OpenFactory's createPublicWraps, PWR-0014, public wraps A7; 56 -> 65: the PQZ kinds' nine pool entries, mtxPoolDepositComplete, mtxPoolDepositPublic, mtxPoolWithdraw, mtxPoolWithdrawHidden, mtxPoolWithdrawStepA, mtxPoolWithdrawStepB, mtxPoolLink, mtxPoolRagequit, mtxPoolPostAspRoot, pqz-pool L2 T11-T19; 54 -> 56: the Zether kinds' mtxPoolWithdraw and mtxPoolWithdrawHidden, zether-pool T19, T22; 53 -> 54: the registry's setPaymentRequest, ZAP-54 Task 25b; 52 -> 53: the registry's setPaymentKemKey, ZAP-54 Task 25a; 46 -> 52: PqChat TreeKEM's six tree writes, commit / addPathList / addPathKeys / addPath / treeLeave / treeRemove, T4; 45 -> 46: PqChatStore's storeMessage, chains-arweave T9; 37 -> 45: PqVault's eight writes, PqVault plan V8; before (22 before MD-11 (a): the wallet's four flat rows retired; 18 -> 30, T93: PqChat's twelve; \
        30 -> 32: the DEX's mtxLiquidity (CTR-DEX-30) and PqChat's remove (UA-7 P48); 32 -> 34: the registry's setPqzScopedKey, \
        storePqzScopedPop (K3-3); 34 -> 35: the registry's updateMsig (CTR-UA-44); 35 -> 36: the registry's cacheExpandedKey \
        (NODE-JOB-29, TODO 3zh MD-14); 36 -> 37: the registry's registerBlsMulti (bls-multi Task 10)))");
}

/// The `UAEnvelope` of a native signer `from` (its padded id) on lane `batch` at `nonce`, fee 0, open relayer.
fn envelope(from: Address, batch: U256, nonce: u64) -> Value {
    let z = format!("{:#x}", Address::ZERO);
    json!({"from": format!("{:#x}", from.into_word()), "batch": batch.to_string(), "nonce": nonce.to_string(),
        "validUntil": (now() + 300).to_string(), "mode": 0, "relayer": z, "fee": "0", "feeRecipient": z})
}

/// The merged `mtxCancelNonce(UAEnvelope, lane, UASig)` (`UACancelNonce`, Q2) of `from` on `token`, on its own lane `batch`.
fn cancel_op(from: Address, token: Address, lane: u64, batch: u64) -> Value {
    json!({"entry": "mtxCancelNonce", "contract": "token", "token": format!("{token:#x}"), "args": {"lane": lane.to_string()},
        "envelope": envelope(from, U256::from(batch), 0)})
}

/// `op` signed by `key` (a native id's `UASig`) over the typed digest the node computes for it.
fn signed_op(key: &PrivateKeySigner, mut op: Value, chain_id: u64, uid: B256) -> Value {
    op["auth"] =
        json!({"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)), "members": []});
    let d = scaas_node::typed::Op::parse(&op, None)
        .unwrap()
        .typed
        .digest_on(chain_id, uid)
        .unwrap();
    op["auth"] = native_auth(key, d);
    op
}

#[allow(clippy::too_many_arguments)]
fn order(
    from: &PrivateKeySigner,
    receive: Address,
    amount: u64,
    receive_amount: u64,
    fee: u64,
    nonce: u64,
    relayer: Address,
    dex: Address,
) -> TradeOrder {
    TradeOrder {
        from: from.address(),
        receiveToken: receive,
        amount: U256::from(amount),
        receiveAmount: U256::from(receive_amount),
        minFill: U256::ZERO,
        fee: U256::from(fee),
        relayer,
        dex,
        destination: Address::ZERO,
        flags: 0,
        batch: U256::from(1),
        nonce: U256::from(nonce),
        validUntil: U256::from(now() + 600),
    }
}

async fn send(rpc: &str, from: &PrivateKeySigner, to: Address, data: Vec<u8>) {
    let p = ProviderBuilder::new()
        .wallet(EthereumWallet::from(from.clone()))
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let r = p
        .send_transaction(TransactionRequest::default().to(to).input(data.into()))
        .await
        .unwrap();
    assert!(r.get_receipt().await.unwrap().status());
}

/// The lane takes what the doors queued, and tracks it to its end.
async fn drain(s: &mut Submitter) {
    s.poll_outbox().await;
    for _ in 0..50 {
        s.track().await;
        if s.inflight_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(s.inflight_count(), 0);
}

alloy::sol! {
    // `owner` a UA id (CTR-GOV-0001 Change): a native account's is its address padded to 32 bytes
    struct DexConfig { bytes32 owner; uint32 relayerSharePpm; address treasury; bool listedOnly; uint64 grantDelay; address rescueTo; uint256 features; uint256 lockedFeatures; }
    function createDex(uint64 version, bytes initArgs, bytes32 salt) external returns (address dex);
    // the Change of CTR-GOV-0028 in round 3zb + 3zc (O6): bit 11's direct entry takes the DEX's chain word last
    function setMarket(address base, address quote, bool listed, bytes32 chainUid_) external;
    function approve(address spender, uint256 value) external returns (bool);
    function mint(address to, uint256 value) external; // `MockERC20`'s (an outside token), not a SCaaS token's
    function puller() external view returns (address);
    function listedOnly() external view returns (bool);
    struct SubjectKey { uint8 kind; bytes32 x; bytes32 y; bytes32 rpIdHash; bytes32 originHash; }
    function deploy(SubjectKey firstKey, address guardian) external returns (address account);
}

/// `eth_call` then send: the return value of a state-changing call (the DEX address from `createDex`).
async fn create(rpc: &str, from: &PrivateKeySigner, to: Address, data: Vec<u8>) -> Address {
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let out = p
        .call(
            TransactionRequest::default()
                .from(from.address())
                .to(to)
                .input(data.clone().into()),
        )
        .await
        .unwrap();
    send(rpc, from, to, data).await;
    Address::abi_decode(&out).unwrap()
}

/// A plain ERC-20 the factory never made (an "outside" token): `MockERC20` from `test/helpers/Mocks.sol`, built here
/// (`forge script` compiles only the script's own sources, so the deploy leaves no test artifacts).
async fn deploy_outside_token(rpc: &str, from: &PrivateKeySigner) -> Address {
    deploy_outside_token_of(rpc, from, 6).await
}

/// As [`deploy_outside_token`], of `decimals` decimals.
async fn deploy_outside_token_of(rpc: &str, from: &PrivateKeySigner, decimals: u8) -> Address {
    let sc = concat!(env!("CARGO_MANIFEST_DIR"), "/../smartcontracts/evm");
    let built = Command::new("forge")
        .current_dir(sc)
        .args(["build", "test/helpers/Mocks.sol"])
        .env("FOUNDRY_PROFILE", "scaas-testnet")
        .status();
    assert!(
        built.expect("forge in PATH").success(),
        "forge build test/helpers/Mocks.sol failed"
    );
    let raw = std::fs::read_to_string(format!("{sc}/out/Mocks.sol/MockERC20.json"))
        .expect("forge build output of test/helpers/Mocks.sol");
    let v: Value = serde_json::from_str(&raw).unwrap();
    let mut code = alloy::hex::decode(v["bytecode"]["object"].as_str().unwrap()).unwrap();
    code.extend(
        (
            "USD Coin".to_string(),
            "USDC".to_string(),
            U256::from(decimals),
        )
            .abi_encode_params(),
    );
    let p = ProviderBuilder::new()
        .wallet(EthereumWallet::from(from.clone()))
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let tx =
        alloy::network::TransactionBuilder::with_deploy_code(TransactionRequest::default(), code);
    p.send_transaction(tx)
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap()
        .contract_address
        .unwrap()
}

/// The node's book on the merged DEX leg (§3.4, CTR-DEX-0026, T17 on a chain): a SCaaS sell token's order is a `UATradeOrder` in
/// its token's domain with `auth`, an outside token's a `DexOrder`; partial fills, persistence across a restart, the UA cancel
/// and cancel-all as `ua_metatx` jobs on the token, an outside leg against a SCaaS one; a `TradeOrder` for a SCaaS leg is
/// refused `LEG_SHAPE`.
#[tokio::test]
#[ignore]
async fn dex_order_with_a_ua_trade_order_leg() {
    let _ = tracing_subscriber::fmt().with_env_filter("info").try_init();
    let chain_id = 31950; // S5 range
    let (_anvil, rpc) = start_anvil(chain_id, 18650).await;
    let alice = small_key(0xA11CE);
    let bob = small_key(0xB0B);
    let dave = small_key(0xDA7E);
    let dep = deploy(&rpc, chain_id, alice.address());
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let token_a: Address = dep["demo_token"].as_str().unwrap().parse().unwrap(); // half to alice
                                                                                 // the quote token is the deploy's second demo token (half to alice as well): no `TokenConfig` encoded here
    let token_b: Address = dep["demo_token_2"].as_str().unwrap().parse().unwrap();
    let factory: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();

    // 500 B to bob, a DEX clone with a 50 % relayer share, both markets listed — plain txs from the funded deployer
    // (= DEX owner, holding both of its powers from creation).
    let deployer = key(DEPLOYER);
    let alice_b0 = balance(&rpc, token_b, alice.address()).await;
    send(
        &rpc,
        &deployer,
        token_b,
        IToken::transferCall {
            to: bob.address(),
            value: U256::from(500_000_000u64),
        }
        .abi_encode(),
    )
    .await;
    let treasury = Address::repeat_byte(0x7a);
    let dex = create(
        &rpc,
        &deployer,
        factory,
        createDexCall {
            version: 1,
            initArgs: DexConfig {
                owner: deployer.address().into_word(),
                relayerSharePpm: 500_000,
                treasury,
                listedOnly: false,
                grantDelay: 0,
                rescueTo: Address::ZERO,
                features: U256::ZERO,
                lockedFeatures: U256::ZERO,
            }
            .abi_encode()
            .into(),
            salt: B256::repeat_byte(0xde),
        }
        .abi_encode(),
    )
    .await;
    send(
        &rpc,
        &deployer,
        dex,
        setMarketCall {
            base: token_a,
            quote: token_b,
            listed: true,
            chainUid_: uid,
        }
        .abi_encode(),
    )
    .await;
    let usdc = deploy_outside_token(&rpc, &deployer).await;
    send(
        &rpc,
        &deployer,
        usdc,
        mintCall {
            to: dave.address(),
            value: U256::from(1_000_000_000u64),
        }
        .abi_encode(),
    )
    .await;
    send(
        &rpc,
        &deployer,
        dex,
        setMarketCall {
            base: token_a,
            quote: usdc,
            listed: true,
            chainUid_: uid,
        }
        .abi_encode(),
    )
    .await;

    let relayer = key(RELAYER);
    let lane = relayer.address();
    let fee_wallet = Address::repeat_byte(0xfa);
    let mut cfg = chain_cfg(chain_id, &rpc, Some(dex));
    cfg.fee_recipient = Some(fee_wallet);
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token_a:#x}"), format!("{token_b:#x}")],
        dex: format!("{dex:#x}"),
        markets: vec![
            json!({"id": 1, "base": format!("{token_a:#x}"), "quote": format!("{token_b:#x}"), "base_decimals": 6,
                   "quote_decimals": 6, "maker_fee_ppm": 1000, "taker_fee_ppm": 2000, "min_base_amount": "1000"}),
            json!({"id": 2, "base": format!("{token_a:#x}"), "quote": format!("{usdc:#x}"), "base_decimals": 6,
                   "quote_decimals": 6, "maker_fee_ppm": 0, "taker_fee_ppm": 0, "min_base_amount": "0"}),
        ],
        ..Default::default()
    }));
    let queue = own_queue(&cfg, "e2e", lane).await;
    let external_pull = external_pull_at(start_fake(state.clone()).await).with_queue(queue.clone());
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, relayer.clone()).unwrap(),
        external_pull.clone(),
        cfg.clone(),
        "e2e".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let shared = Arc::new(Chain::with_signer(&cfg, relayer.clone()).unwrap());
    let venue = Venue::start(
        shared.clone(),
        external_pull.clone(),
        Some(external_pull.clone()),
        dex,
    )
    .await
    .unwrap();
    assert_eq!(
        venue.markets().await.len(),
        2,
        "both markets listed on the DEX, B SCaaS and USDC outside"
    );
    let tokens = Arc::new(RwLock::new(vec![token_a, token_b]));
    let guard = Arc::new(scaas_node::guard::Guard::new(&cfg, tokens.clone()).unwrap());
    let gw = GwChain {
        chain: shared.clone(),
        queue: queue.clone(),
        tokens,
        dex: Some(venue.clone()),
        breaker: None,
        fee_recipient: Some(fee_wallet),
        guard,
    };
    let app = router(AppState {
        chains: Arc::new([(chain_id, gw)].into_iter().collect()),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:18651")
        .await
        .unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = scaas_rpc::tls::client();
    let gw = "http://127.0.0.1:18651";
    let post = |path: &'static str, body: Value| {
        let http = http.clone();
        async move {
            let r = http
                .post(format!("{gw}{path}"))
                .json(&body)
                .send()
                .await
                .unwrap();
            let st = r.status().as_u16();
            (st, r.json::<Value>().await.unwrap())
        }
    };

    // 1. R84 (review C1): `feeRecipient`/`relayer` of an open-mode `UAMetaTransfer` are not signed, so a client can put
    //    anything there; through the open gateway (`/v1/ua-metatx`) the fee still lands in our configured wallet.
    let thief = Address::repeat_byte(0x7e);
    let m = payment(
        alice.address(),
        Address::repeat_byte(0x5e),
        1_000_000,
        B256::ZERO,
        U256::from_be_bytes(keccak256(b"e2e.r84").0),
        0x20,
        thief,
        1_000,
        thief,
    ); // FIXED fee, nothing bound
    let (kind, wire) = m.to_wire();
    let (st, body) = post(
        "/v1/ua-metatx",
        json!({"chain": chain_id, "token": token_a, "struct": kind, "m": wire,
        "auth": sign(&alice, &token_domain(&dep, chain_id, token_a), &m)}),
    )
    .await;
    assert_eq!(st, 202, "{body}");
    drain(&mut s).await;
    assert_eq!(
        (
            balance(&rpc, token_a, fee_wallet).await,
            balance(&rpc, token_a, thief).await
        ),
        (U256::from(1_000u64), U256::ZERO)
    );

    // SCaaS orders are `UATradeOrder`s signed in their sell token's salted domain: no allowance anywhere (CTR-TOK-0001).
    let hash = |sell: Address, o: &TradeOrder| {
        trade_order_hash(&domain("SCaaS MetaToken", chain_id, sell, uid), &canon(o))
    };
    let place = |sell: Address, o: TradeOrder, signer: &PrivateKeySigner| {
        let auth = native_auth(signer, hash(sell, &o));
        post(
            "/v1/dex/orders",
            json!({"chain": chain_id, "sellToken": sell, "order": WireOrder::from_ua(&canon(&o)), "auth": auth}),
        )
    };
    // R43 / T17: the address `TradeOrder` with a `signature` for a SCaaS sell token is refused by name, never booked
    let o = order(
        &alice,
        token_b,
        100_000_000,
        200_000_000,
        1_000,
        2,
        lane,
        dex,
    );
    let (st, body) = post(
        "/v1/dex/orders",
        json!({"chain": chain_id, "sellToken": token_a, "order": WireOrder::from_sol(&o),
        "signature": sign_hash(&alice, hash(token_a, &o))}),
    )
    .await;
    assert!(
        st == 400 && body["error"].as_str().unwrap().starts_with("LEG_SHAPE"),
        "{st} {body}"
    );

    // 2. Not home-bound (RS5-9) or another DEX (NODE-DEX-0016) ⇒ refused at the door.
    let (st, _) = place(
        token_a,
        order(
            &alice,
            token_b,
            100_000_000,
            200_000_000,
            1_000,
            1,
            Address::ZERO,
            dex,
        ),
        &alice,
    )
    .await;
    assert_eq!(st, 400);
    let (st, _) = place(
        token_a,
        order(
            &alice,
            token_b,
            100_000_000,
            200_000_000,
            1_000,
            1,
            lane,
            token_b,
        ),
        &alice,
    )
    .await;
    assert_eq!(st, 400);

    // 3. The ask rests; a bid is the taker of one settlement (NODE-DEX-0015).
    let ask = order(
        &alice,
        token_b,
        100_000_000,
        200_000_000,
        1_000,
        2,
        lane,
        dex,
    );
    let ask_hash = hash(token_a, &ask);
    let (st, body) = place(token_a, ask.clone(), &alice).await;
    assert_eq!(
        (st, body["status"].as_str()),
        (202, Some("resting")),
        "{body}"
    );
    let bid = order(&bob, token_a, 120_000_000, 60_000_000, 2_000, 4, lane, dex);
    let (st, body) = place(token_b, bid, &bob).await;
    assert_eq!(
        (st, body["status"].as_str()),
        (202, Some("filled")),
        "{body}"
    );
    drain(&mut s).await; // the mtxSettle job went through the client outbox
                         // the maker gets 120 B less its fee ceil(120e6 × 1000 / 1e6); the taker 60 A less ceil(60e6 × 2000 / 1e6);
                         // half of each fee to the lane that submitted, half to the treasury
    assert_eq!(
        balance(&rpc, token_b, alice.address()).await,
        alice_b0 + U256::from(120_000_000u64 - 120_000)
    );
    assert_eq!(
        balance(&rpc, token_a, bob.address()).await,
        U256::from(60_000_000u64 - 120_000)
    );
    assert_eq!(
        (
            balance(&rpc, token_b, lane).await,
            balance(&rpc, token_b, treasury).await
        ),
        (U256::from(60_000u64), U256::from(60_000u64))
    );
    assert_eq!(
        (
            balance(&rpc, token_a, lane).await,
            balance(&rpc, token_a, treasury).await
        ),
        (U256::from(60_000u64), U256::from(60_000u64))
    );
    assert_eq!(
        balance(&rpc, token_a, dex).await + balance(&rpc, token_b, dex).await,
        U256::ZERO
    );

    // 4. Restart: a fresh venue on the same client has the same book.
    let before = venue.rows().await;
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].remaining, "40000000");
    let venue2 = Venue::start(
        shared.clone(),
        external_pull.clone(),
        Some(external_pull.clone()),
        dex,
    )
    .await
    .unwrap();
    assert_eq!(venue2.rows().await, before);

    // 5. A failed commit leaves the book exactly as the client has it (review D20).
    state.lock().unwrap().fail_commits = 1;
    let (st, _) = place(
        token_b,
        order(&bob, token_a, 80_000_000, 40_000_000, 2_000, 5, lane, dex),
        &bob,
    )
    .await;
    assert_eq!(st, 503);
    assert_eq!(venue.rows().await, before);

    // 6. Cancel in the token's domain (`CancelUAOrder`, `auth`): a high-s copy of a valid signature is refused like the
    //    contract would (review I4); the canonical one takes the order off the book now and closes it on the token at the
    //    next sync (a `ua_metatx` `mtxCancelOrder` entry job).
    let td = domain("SCaaS MetaToken", chain_id, token_a, uid);
    let high_s = {
        let s = alice
            .sign_hash_sync(&cancel_digest(&td, &canon(&ask)))
            .unwrap();
        let n = U256::from_str_radix(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            16,
        )
        .unwrap();
        let flipped = alloy::primitives::Signature::new(s.r(), n - s.s(), !s.v());
        format!("0x{}", alloy::hex::encode(flipped.as_bytes()))
    };
    let (st, _) = post(
        "/v1/dex/cancel",
        json!({"chain": chain_id, "orderHash": format!("{ask_hash:#x}"),
        "auth": {"keyData": "0x", "signature": high_s, "members": []}}),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(venue.rows().await, before);
    let (st, body) = post(
        "/v1/dex/cancel",
        json!({"chain": chain_id, "orderHash": format!("{ask_hash:#x}"),
        "auth": native_auth(&alice, cancel_digest(&td, &canon(&ask)))}),
    )
    .await;
    assert_eq!(st, 202, "{body}");
    assert!(venue.rows().await.is_empty());
    venue.sync_once().await.unwrap();
    drain(&mut s).await;
    let pulled = |token: Address, h: B256| {
        let rpc = rpc.clone();
        async move {
            let p = ProviderBuilder::new()
                .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
            let out = p
                .call(
                    TransactionRequest::default()
                        .to(token)
                        .input(IToken::pulledCall { orderHash: h }.abi_encode().into()),
                )
                .await
                .unwrap();
            U256::abi_decode(&out).unwrap()
        }
    };
    assert_eq!(
        pulled(token_a, ask_hash).await,
        U256::from(100_000_000u64),
        "closed on the token"
    );

    // 7. The watcher brings final DEX and token events to the client with its own cursor.
    while venue.watch_once().await.unwrap() {}
    let ev = state.lock().unwrap().dex_events.clone();
    let names: Vec<&str> = ev.iter().map(|e| e["event"].as_str().unwrap()).collect();
    // a SCaaS leg settles as `UALegSettled`, never `LegSettled` (R18)
    assert!(
        names.contains(&"UALegSettled")
            && names.contains(&"OrderCancelled")
            && !names.contains(&"LegSettled"),
        "{names:?}"
    );
    let filled_alice = ev
        .iter()
        .find(|e| e["event"] == "UALegSettled" && e["order_hash"] == format!("{ask_hash:#x}"))
        .unwrap();
    assert_eq!(
        (
            filled_alice["dex_fee"].as_str(),
            filled_alice["relayer_share"].as_str()
        ),
        (Some("120000"), Some("60000"))
    );
    assert_eq!(state.lock().unwrap().dex_trades.len(), 1);

    // 8. A settle job that dies: the client marks its trade failed, sync hands both healthy sides back and they
    //    trade again as a NEW trade (no crossed book, no tag collision).
    let ask3 = order(&alice, token_b, 10_000_000, 20_000_000, 1_000, 7, lane, dex);
    let bid3 = order(&bob, token_a, 20_000_000, 10_000_000, 2_000, 8, lane, dex);
    assert_eq!(
        place(token_a, ask3.clone(), &alice).await.1["status"],
        "resting"
    );
    assert_eq!(
        place(token_b, bid3.clone(), &bob).await.1["status"],
        "filled"
    );
    let dead_tag = {
        let mut o = state.lock().unwrap();
        o.jobs.clear(); // the settle job never reaches the chain
        let t = o.dex_trades.last().unwrap().clone();
        let row = |h: B256| row_of(&o.orders[&format!("{h:#x}")]);
        let f = json!({"tag": t["tag"], "taker": {"row": row(hash(token_b, &bid3)), "fill": t["taker_fill"]},
                       "makers": [{"row": row(hash(token_a, &ask3)), "fill": t["makers"][0]["fill"]}]});
        o.failed.push(f);
        t["tag"].clone()
    };
    venue.sync_once().await.unwrap();
    let last = state.lock().unwrap().dex_trades.last().unwrap().clone();
    assert_ne!(last["tag"], dead_tag);
    assert!(
        venue.rows().await.is_empty(),
        "both sides traded again; nothing rests crossed"
    );
    drain(&mut s).await;
    assert_eq!(
        balance(&rpc, token_b, alice.address()).await,
        alice_b0 + U256::from(119_880_000u64 + 20_000_000 - 20_000)
    );
    assert_eq!(
        balance(&rpc, token_a, bob.address()).await,
        U256::from(59_880_000u64 + 10_000_000 - 20_000)
    );

    // 9. A dead trade whose taker is closed in the client (null row, review I3): the maker alone goes back to the
    //    book AND to the client, so a restart still has it.
    let ask4 = order(&alice, token_b, 10_000_000, 20_000_000, 1_000, 9, lane, dex);
    let bid4 = order(&bob, token_a, 20_000_000, 10_000_000, 2_000, 10, lane, dex);
    let ask4_hash = format!("{:#x}", hash(token_a, &ask4));
    assert_eq!(
        place(token_a, ask4.clone(), &alice).await.1["status"],
        "resting"
    );
    assert_eq!(
        place(token_b, bid4.clone(), &bob).await.1["status"],
        "filled"
    );
    {
        let mut o = state.lock().unwrap();
        o.jobs.clear();
        let t = o.dex_trades.last().unwrap().clone();
        let r = o.orders[&ask4_hash].clone();
        assert_eq!(r["state"], "filled");
        o.failed.push(
            json!({"tag": t["tag"], "taker": {"row": null, "fill": t["taker_fill"]},
                             "makers": [{"row": row_of(&r), "fill": t["makers"][0]["fill"]}]}),
        );
    }
    venue.sync_once().await.unwrap();
    let rows = venue.rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].order_hash.as_str(), rows[0].remaining.as_str()),
        (ask4_hash.as_str(), "10000000")
    );
    let stored = state.lock().unwrap().orders[&ask4_hash].clone();
    assert_eq!(
        (stored["state"].as_str(), stored["remaining"].as_str()),
        (Some("open"), Some("10000000"))
    );
    let venue3 = Venue::start(
        shared.clone(),
        external_pull.clone(),
        Some(external_pull.clone()),
        dex,
    )
    .await
    .unwrap();
    assert_eq!(venue3.rows().await, rows);

    // 10. Cancel-all on the token's order lane (`UAInvalidateNonces` on alice's id in A's domain, a `ua_metatx`
    //     `mtxInvalidateNonces` entry job).
    let (st, body) = post("/v1/dex/cancel-all", json!({"chain": chain_id, "sellToken": token_a, "from": format!("{:#x}", alice.address().into_word()),
        "batch": "1", "minNonce": "21", "auth": native_auth(&alice, ua_invalidate_digest(&td, alice.address().into_word(), U256::from(1), U256::from(21)))})).await;
    assert_eq!((st, body["orders"].as_u64()), (202, Some(1)), "{body}");
    assert!(venue.rows().await.is_empty());
    venue.sync_once().await.unwrap();
    drain(&mut s).await;
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let min = IToken::minNonceCall {
        from: alice.address().into_word(),
        batch: U256::from(1),
    }
    .abi_encode();
    let out = p
        .call(TransactionRequest::default().to(token_a).input(min.into()))
        .await
        .unwrap();
    assert_eq!(U256::abi_decode(&out).unwrap(), U256::from(21));

    // 11. An outside token (CTR-DEX-0018, -0022): dave's USDC order is a `DexOrder` in the DEX's domain, pulled through
    //     the `DexPuller` he approved (never the DEX); alice's A order takes it.
    let pull = {
        let out = p
            .call(
                TransactionRequest::default()
                    .to(dex)
                    .input(pullerCall {}.abi_encode().into()),
            )
            .await
            .unwrap();
        Address::abi_decode(&out).unwrap()
    };
    let _: Value = p
        .raw_request(
            "anvil_setBalance".into(),
            (dave.address(), "0xde0b6b3a7640000"),
        )
        .await
        .unwrap();
    send(
        &rpc,
        &dave,
        usdc,
        approveCall {
            spender: pull,
            value: U256::MAX,
        }
        .abi_encode(),
    )
    .await;
    let dd = domain("SCaaS Dex", chain_id, dex, uid);
    let usd = order(&dave, token_a, 200_000_000, 100_000_000, 0, 30, lane, dex);
    let usd_hash = dex_order_hash(&dd, usdc, &usd);
    let (st, body) = post(
        "/v1/dex/orders",
        json!({"chain": chain_id, "sellToken": usdc, "order": WireOrder::from_sol(&usd),
        "signature": sign_hash(&dave, usd_hash)}),
    )
    .await;
    assert_eq!(
        (st, body["status"].as_str(), body["order_hash"].as_str()),
        (202, Some("resting"), Some(&*format!("{usd_hash:#x}"))),
        "{body}"
    );
    let take = order(&alice, usdc, 100_000_000, 200_000_000, 0, 31, lane, dex);
    assert_eq!(place(token_a, take, &alice).await.1["status"], "filled");
    drain(&mut s).await;
    assert_eq!(
        balance(&rpc, usdc, alice.address()).await,
        U256::from(200_000_000u64)
    );
    assert_eq!(
        balance(&rpc, token_a, dave.address()).await,
        U256::from(100_000_000u64)
    );
    assert_eq!(
        balance(&rpc, usdc, dex).await + balance(&rpc, usdc, pull).await,
        U256::ZERO
    );
}

#[tokio::test]
#[ignore]
async fn dex_fill_below_half_settles_on_anvil() {
    let _ = tracing_subscriber::fmt().with_env_filter("info").try_init();
    let chain_id = 31951;
    let (_anvil, rpc) = start_anvil(chain_id, 18652).await;
    let alice = small_key(0xA11CE);
    let bob = small_key(0xB0B);
    let dep = deploy(&rpc, chain_id, alice.address());
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let token_a: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let token_b: Address = dep["demo_token_2"].as_str().unwrap().parse().unwrap();
    let factory: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let deployer = key(DEPLOYER);
    let alice_b0 = balance(&rpc, token_b, alice.address()).await;
    send(
        &rpc,
        &deployer,
        token_b,
        IToken::transferCall {
            to: bob.address(),
            value: U256::from(500_000_000u64),
        }
        .abi_encode(),
    )
    .await;
    let treasury = Address::repeat_byte(0x7a);
    let dex = create(
        &rpc,
        &deployer,
        factory,
        createDexCall {
            version: 1,
            initArgs: DexConfig {
                owner: deployer.address().into_word(),
                relayerSharePpm: 500_000,
                treasury,
                listedOnly: false,
                grantDelay: 0,
                rescueTo: Address::ZERO,
                features: U256::ZERO,
                lockedFeatures: U256::ZERO,
            }
            .abi_encode()
            .into(),
            salt: B256::repeat_byte(0xde),
        }
        .abi_encode(),
    )
    .await;
    send(
        &rpc,
        &deployer,
        dex,
        setMarketCall {
            base: token_a,
            quote: token_b,
            listed: true,
            chainUid_: uid,
        }
        .abi_encode(),
    )
    .await;

    let relayer = key(RELAYER);
    let lane = relayer.address();
    let cfg = chain_cfg(chain_id, &rpc, Some(dex));
    // market: no fees, min_base_amount 100 (< the 200 bid, so it is not a junk leg)
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token_a:#x}"), format!("{token_b:#x}")],
        dex: format!("{dex:#x}"),
        markets: vec![
            json!({"id": 1, "base": format!("{token_a:#x}"), "quote": format!("{token_b:#x}"), "base_decimals": 6,
                             "quote_decimals": 6, "maker_fee_ppm": 0, "taker_fee_ppm": 0, "min_base_amount": "100"}),
        ],
        ..Default::default()
    }));
    let queue = own_queue(&cfg, "e2e", lane).await;
    let external_pull = external_pull_at(start_fake(state.clone()).await).with_queue(queue.clone());
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, relayer.clone()).unwrap(),
        external_pull.clone(),
        cfg.clone(),
        "e2e".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let shared = Arc::new(Chain::with_signer(&cfg, relayer.clone()).unwrap());
    let venue = Venue::start(
        shared.clone(),
        external_pull.clone(),
        Some(external_pull.clone()),
        dex,
    )
    .await
    .unwrap();
    let tokens = Arc::new(RwLock::new(vec![token_a, token_b]));
    let guard = Arc::new(scaas_node::guard::Guard::new(&cfg, tokens.clone()).unwrap());
    let gw = GwChain {
        chain: shared.clone(),
        queue: queue.clone(),
        tokens,
        dex: Some(venue.clone()),
        breaker: None,
        fee_recipient: None,
        guard,
    };
    let app = router(AppState {
        chains: Arc::new([(chain_id, gw)].into_iter().collect()),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:18653")
        .await
        .unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = scaas_rpc::tls::client();
    let post = |body: Value| {
        let http = http.clone();
        async move {
            http.post("http://127.0.0.1:18653/v1/dex/orders")
                .json(&body)
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };
    let place = |sell: Address, o: TradeOrder, signer: &PrivateKeySigner| {
        let auth = native_auth(
            signer,
            trade_order_hash(&domain("SCaaS MetaToken", chain_id, sell, uid), &canon(&o)),
        );
        post(
            json!({"chain": chain_id, "sellToken": sell, "order": WireOrder::from_ua(&canon(&o)), "auth": auth}),
        )
    };

    // ask: 1000 A for 2000 B, minFill 0 (order() default)
    let ask = order(&alice, token_b, 1_000, 2_000, 0, 1, lane, dex);
    let ask_hash = format!(
        "{:#x}",
        trade_order_hash(
            &domain("SCaaS MetaToken", chain_id, token_a, uid),
            &canon(&ask)
        )
    );
    assert_eq!(place(token_a, ask, &alice).await["status"], "resting");

    // bid 200 A (400 B) is 20 % of the ask: it fills, the ask stays partial with 800 left
    assert_eq!(
        place(
            token_b,
            order(&bob, token_a, 400, 200, 0, 2, lane, dex),
            &bob
        )
        .await["status"],
        "filled"
    );
    drain(&mut s).await;
    let stored = state.lock().unwrap().orders[&ask_hash].clone();
    assert_eq!(
        (stored["state"].as_str(), stored["remaining"].as_str()),
        (Some("partial"), Some("800"))
    );
    assert_eq!(
        balance(&rpc, token_b, alice.address()).await,
        alice_b0 + U256::from(400u64)
    );
    assert_eq!(
        balance(&rpc, token_a, bob.address()).await,
        U256::from(200u64)
    );

    // a second bid of 100 A (200 B) fills again
    assert_eq!(
        place(
            token_b,
            order(&bob, token_a, 200, 100, 0, 3, lane, dex),
            &bob
        )
        .await["status"],
        "filled"
    );
    drain(&mut s).await;
    let stored = state.lock().unwrap().orders[&ask_hash].clone();
    assert_eq!(
        (stored["state"].as_str(), stored["remaining"].as_str()),
        (Some("partial"), Some("700"))
    );
    assert_eq!(
        balance(&rpc, token_b, alice.address()).await,
        alice_b0 + U256::from(600u64)
    );
    assert_eq!(
        balance(&rpc, token_a, bob.address()).await,
        U256::from(300u64)
    );
}

fn pay_job(
    payer: &PrivateKeySigner,
    dep: &Value,
    chain_id: u64,
    token: Address,
    id: i64,
    tag: &[u8],
) -> Value {
    let entry_ref = keccak256(tag);
    let m = payment(
        payer.address(),
        Address::repeat_byte(0x5e),
        1_000,
        entry_ref,
        U256::from_be_bytes(entry_ref.0),
        0,
        Address::ZERO,
        0,
        Address::ZERO,
    );
    let d = token_domain(dep, chain_id, token);
    job(
        id,
        token,
        &m,
        &format!("{:#x}", m.digest(&d)),
        sign(payer, &d, &m),
    )
}

/// R80 (S2, review H3): another relayer lands OUR intent. (1) While our tx is pending (dropped from anvil's pool so the
/// next block cannot include it — anvil evicts, rather than keeps, a tx under the base fee, review N11): the stuck re-check sees the subject nonce spent, reports `consumed`, never resends the meta-tx and frees the
/// outer nonce with a gap-filler (R18). (2) Same block, the peer pays more tip: our tx is mined and reverts ⇒ still
/// `consumed`, never `reverted`. No `dead`/`reverted` for either job; each payment lands exactly once.
#[tokio::test]
#[ignore]
async fn a_peer_landing_our_intent_makes_the_job_consumed_never_dead() {
    let chain_id = 31904;
    let (_anvil, rpc) = start_anvil(chain_id, 31904).await;
    let payer = small_key(0xC0FFEE);
    let dep = deploy(&rpc, chain_id, payer.address());
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let relayer = key(RELAYER);
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let peer = ProviderBuilder::new()
        .wallet(EthereumWallet::from(key(DEPLOYER)))
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let mut cfg = chain_cfg(chain_id, &rpc, None);
    cfg.stuck_after_secs = 1;
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, relayer.clone()).unwrap(),
        external_pull,
        cfg,
        "e2e".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let _: Value = p
        .raw_request("evm_setAutomine".into(), (false,))
        .await
        .unwrap();
    let gwei = 1_000_000_000u128;
    let mine = || async {
        p.raw_request::<_, Value>("evm_mine".into(), ())
            .await
            .unwrap()
    };
    let peer_sends = |job: &Value, max_fee: u128, tip: u128| {
        let w = work_from_job(&serde_json::from_value(job.clone()).unwrap(), None).unwrap();
        let tx = TransactionRequest::default()
            .to(w.to)
            .input(w.data.into())
            .gas_limit(500_000)
            .max_fee_per_gas(max_fee)
            .max_priority_fee_per_gas(tip);
        let peer = peer.clone();
        async move { peer.send_transaction(tx).await.unwrap() }
    };
    let states = |id: i64| -> Vec<String> {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .filter(|r| r["job_id"] == id)
            .map(|r| r["chain_state"].as_str().unwrap().to_string())
            .collect()
    };
    let error = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .unwrap()["error"]
            .clone()
    };

    // (1) Ours pending, the peer's lands.
    let j1 = pay_job(&payer, &dep, chain_id, token, 41, b"r80-stuck");
    state.lock().unwrap().jobs.push(j1.clone());
    s.poll_outbox().await;
    assert_eq!(states(41), ["signed", "broadcast"]);
    let ours = state
        .lock()
        .unwrap()
        .reports
        .iter()
        .find(|r| r["job_id"] == 41)
        .unwrap()["tx_hash"]
        .clone();
    let _: Value = p
        .raw_request("anvil_dropTransaction".into(), (ours,))
        .await
        .unwrap();
    let landed = peer_sends(&j1, 50 * gwei, 2 * gwei).await;
    mine().await;
    assert!(
        landed.get_receipt().await.unwrap().status(),
        "the peer landed it"
    );
    let before = BUMP_SKIPPED_CONSUMED.load(std::sync::atomic::Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    s.track().await;
    assert!(BUMP_SKIPPED_CONSUMED.load(std::sync::atomic::Ordering::Relaxed) > before);
    assert_eq!(states(41), ["signed", "broadcast", "consumed"]);
    assert_eq!(error(41), "landed_elsewhere");
    let pool: Value = p.raw_request("txpool_content".into(), ()).await.unwrap();
    let ours = pool["pending"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(&format!("{:#x}", relayer.address())))
        .unwrap_or_else(|| panic!("{pool}"))
        .1;
    let at0 = &ours["0"];
    assert_eq!(
        (
            at0["input"].as_str(),
            at0["to"].as_str().map(str::to_lowercase)
        ),
        (Some("0x"), Some(format!("{:#x}", relayer.address()))),
        "outer nonce 0 now carries a gap-filler, never the meta-tx again: {at0}"
    );
    mine().await;
    for _ in 0..30 {
        s.track().await;
        if s.inflight_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        s.inflight_count(),
        0,
        "the gap-filler settles the outer nonce"
    );
    assert_eq!(
        p.get_transaction_count(relayer.address()).await.unwrap(),
        1,
        "R18: no outer nonce abandoned"
    );

    // (2) Same block, the peer outbids our tip: our tx is mined and reverts.
    let j2 = pay_job(&payer, &dep, chain_id, token, 42, b"r80-race");
    state.lock().unwrap().jobs.push(j2.clone());
    s.poll_outbox().await;
    assert_eq!(states(42), ["signed", "broadcast"]);
    let landed = peer_sends(&j2, 50 * gwei, 10 * gwei).await;
    mine().await;
    assert!(landed.get_receipt().await.unwrap().status());
    for _ in 0..30 {
        s.track().await;
        if s.inflight_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(s.inflight_count(), 0);
    assert_eq!(
        states(42),
        ["signed", "broadcast", "consumed"],
        "our reverted receipt is not `reverted`"
    );
    assert_eq!(error(42), "landed_elsewhere");
    assert_eq!(
        p.get_transaction_count(relayer.address()).await.unwrap(),
        2,
        "our losing tx was mined (and reverted)"
    );

    assert!(
        state.lock().unwrap().refused.is_empty(),
        "{:?}",
        state.lock().unwrap().refused
    );
    assert_eq!(
        balance(&rpc, token, Address::repeat_byte(0x5e)).await,
        U256::from(2_000u64),
        "each payment once"
    );
}

/// R58/R62: the same EVM chain driven through the generic `ChainAdapter` + `lane_step` +
/// `index_step` path, with TWO relayer lanes derived from a 24-word mnemonic: each lane signs with
/// its own key, both payments land, the indexer ingests both.
#[tokio::test]
#[ignore]
async fn evm_adapter_runs_the_generic_lane_runner_on_two_mnemonic_lanes() {
    use scaas_node::adapter::{index_step, lane_step, ChainAdapter};
    use scaas_node::adapters::evm::EvmAdapter;
    use scaas_node::keys::{lane_secret, Seed};
    use scaas_node::signer::LocalSigner;

    let chain_id = 31903;
    let (_anvil, rpc) = start_anvil(chain_id, 31903).await;
    let payer = small_key(0xB0B);
    let dep = deploy(&rpc, chain_id, payer.address());
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let art = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
               abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    let seed = Seed::from_phrase(art.as_bytes(), None).unwrap();
    let signers: Vec<LocalSigner> = (0..2)
        .map(|i| {
            let (c, k) = lane_secret(&seed, "evm", i).unwrap();
            LocalSigner::new(c, &k).unwrap()
        })
        .collect();
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    for s in &signers {
        let _: Value = p
            .raw_request(
                "anvil_setBalance".into(),
                (s.address_hex(), "0xde0b6b3a7640000"),
            )
            .await
            .unwrap();
    }
    let mut cfg = chain_cfg(chain_id, &rpc, None);
    cfg.lanes = vec![0, 1];
    let chains = Chain::connect_lanes(&cfg, &signers).unwrap();
    let adapter = EvmAdapter::new(&cfg, chains, Arc::new(RwLock::new(vec![token]))).unwrap();
    assert_eq!(adapter.lanes().len(), 2);

    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    state
        .lock()
        .unwrap()
        .jobs
        .push(pay_job(&payer, &dep, chain_id, token, 11, b"generic-1"));
    assert!(lane_step(&adapter, &external_pull, 0, "e2e#0")
        .await
        .unwrap());
    state
        .lock()
        .unwrap()
        .jobs
        .push(pay_job(&payer, &dep, chain_id, token, 12, b"generic-2"));
    assert!(lane_step(&adapter, &external_pull, 1, "e2e#1")
        .await
        .unwrap());
    assert!(
        !lane_step(&adapter, &external_pull, 1, "e2e#1")
            .await
            .unwrap(),
        "nothing left"
    );

    let reports = state.lock().unwrap().reports.clone();
    let states: Vec<(i64, String)> = reports
        .iter()
        .map(|r| {
            (
                r["job_id"].as_i64().unwrap(),
                r["chain_state"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    for id in [11, 12] {
        let seq: Vec<&str> = states
            .iter()
            .filter(|(j, _)| *j == id)
            .map(|(_, s)| s.as_str())
            .collect();
        assert_eq!(seq, vec!["signed", "broadcast", "mined"], "{reports:?}");
    }
    let signed_by: std::collections::HashSet<String> = reports
        .iter()
        .filter(|r| r["chain_state"] == "signed")
        .map(|r| r["signer_address"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(signed_by, signers.iter().map(|s| s.address_hex()).collect());
    assert!(state.lock().unwrap().refused.is_empty());
    assert_eq!(
        balance(&rpc, token, Address::repeat_byte(0x5e)).await,
        U256::from(2_000u64)
    );

    while index_step(&adapter, &external_pull).await.unwrap() {}
    let settled = state
        .lock()
        .unwrap()
        .ingested
        .iter()
        .filter(|e| e["event"] == "PaymentSettled")
        .count();
    assert_eq!(settled, 2);
}

alloy::sol! {
    // the typed registration (IUARegistry; accounts.md CTR-UA-0007 / CTR-UA-0031)
    struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
    // ZAP-0054's `paymentKems` entry; the `UASig` parts renamed here (the ABI is by shape; `UASig` is imported from the node)
    struct RegInnerSig { uint16 index; bytes sig; }
    struct RegMemberSig { uint16 index; RegInnerSig[] members; bytes sig; }
    struct RegUASig { bytes keyData; bytes signature; RegMemberSig[] members; }
    struct UAPaymentKemAttr { uint8 family; uint64 version; KemKey kem; RegUASig sig; }
    struct UAAttrs { bytes pqzKey; bytes32 pqzPopHash; KemKey kem; bytes32 kemPkHash; UAPaymentKemAttr[] paymentKems; }
    function register(uint16 kind, bytes keyData, UAAttrs attrs, bytes pop, bytes pqzPop) external returns (bytes32 ua);
    function uaOf(uint16 kind, bytes keyData) external pure returns (bytes32);
    function kemRecordHash(bytes32 ua, uint64 version, KemKey kem) external pure returns (bytes32);
    function registrationDigest(bytes32 ua, uint16 kind, bytes32 pqzKeyHash, bytes32 kemRecordHash, bytes32 pqzPopHash) external pure returns (bytes32);
    function uaMessage(uint16 kind, bytes32 purposeTag, bytes32 digest) external pure returns (bytes32);
}

/// `(gas limit, max fee per gas)` of transaction `hash` (a replaced one is gone once its replacement lands).
async fn tx_fees(rpc: &str, hash: &str) -> (u64, u128) {
    use alloy::consensus::Transaction as _;
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let tx = p
        .get_transaction_by_hash(hash.parse().unwrap())
        .await
        .unwrap()
        .expect("a signed tx");
    (tx.gas_limit(), tx.max_fee_per_gas())
}

/// `r` ends a job that the node cannot read, or whose nonce it cannot (NODE-LANE-0009): never `dead`, for it may have landed elsewhere.
fn unreadable(r: &Value, code: &str) {
    let e = r["error"].as_str().unwrap_or_default();
    assert_eq!(r["chain_state"], "consumed", "{r}");
    assert!(e.starts_with("unknown: ") && e.contains(code), "{r}");
    assert!(e.ends_with("; not sent by this node"), "{r}");
}

/// One outbox poll, then track until every sent job settles.
async fn run_outbox(s: &mut Submitter) {
    s.poll_outbox().await;
    for _ in 0..50 {
        s.track().await;
        if s.inflight_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(s.inflight_count(), 0);
}

/// `UAKinds.SECP256K1`: a derived UA over a secp256k1 key (`keyData = x ‖ y`, ECDSA over `ua_msg`).
const UA_SECP256K1: u16 = 0x0108;

async fn view<C: SolCall>(rpc: &str, to: Address, c: C) -> C::Return {
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    C::abi_decode_returns(
        &p.call(
            TransactionRequest::default()
                .to(to)
                .input(c.abi_encode().into()),
        )
        .await
        .unwrap(),
    )
    .unwrap()
}

/// A derived secp256k1 UA of `owner`, registered by `deployer` with its PoP (no KEM key, no PQZ key): its id.
async fn register_ua(
    rpc: &str,
    registry: Address,
    deployer: &PrivateKeySigner,
    owner: &PrivateKeySigner,
) -> B256 {
    let key_data = Bytes::from(owner.public_key().to_vec());
    let ua = view(
        rpc,
        registry,
        uaOfCall {
            kind: UA_SECP256K1,
            keyData: key_data.clone(),
        },
    )
    .await;
    // no KEM key: kemRecordHash = hashStruct(UAKemRecord{ua, 0, 0, 0}), not 0
    let no_kem = KemKey {
        scheme: 0,
        mlkemEk: Default::default(),
        x25519: B256::ZERO,
    };
    let krh = view(
        rpc,
        registry,
        kemRecordHashCall {
            ua,
            version: 0,
            kem: no_kem.clone(),
        },
    )
    .await;
    let rd = view(
        rpc,
        registry,
        registrationDigestCall {
            ua,
            kind: UA_SECP256K1,
            pqzKeyHash: B256::ZERO,
            kemRecordHash: krh,
            pqzPopHash: B256::ZERO,
        },
    )
    .await;
    let pm = view(
        rpc,
        registry,
        uaMessageCall {
            kind: UA_SECP256K1,
            purposeTag: keccak256(b"scaas.ua.purpose.pop.v2"),
            digest: rd,
        },
    )
    .await;
    let pop = owner.sign_hash_sync(&pm).unwrap().as_bytes().to_vec();
    send(
        rpc,
        deployer,
        registry,
        registerCall {
            kind: UA_SECP256K1,
            keyData: key_data,
            attrs: UAAttrs {
                pqzKey: Default::default(),
                pqzPopHash: B256::ZERO,
                kem: no_kem,
                kemPkHash: B256::ZERO,
                paymentKems: vec![],
            },
            pop: pop.into(),
            pqzPop: Default::default(),
        }
        .abi_encode(),
    )
    .await;
    ua
}

/// A derived UA's `UASig` as explicit JSON: the key, the signature over the registry's `uaMessage(kind, purpose, digest)`.
async fn ua_auth(
    rpc: &str,
    registry: Address,
    owner: &PrivateKeySigner,
    purpose: &[u8],
    digest: B256,
) -> Value {
    let msg = view(
        rpc,
        registry,
        uaMessageCall {
            kind: UA_SECP256K1,
            purposeTag: keccak256(purpose),
            digest,
        },
    )
    .await;
    let sig = owner.sign_hash_sync(&msg).unwrap().as_bytes().to_vec();
    json!({"keyData": format!("0x{}", alloy::hex::encode(owner.public_key())), "signature": format!("0x{}", alloy::hex::encode(sig)), "members": []})
}

/// Review I1 / minor 4: every transaction the lane signed for a priced relay-fee job (`hashes`: the first and each
/// replacement, `(gas limit, max fee)` read while each was known to the node) stays at or under the job's fee ceiling
/// (`FEE_HEADROOM` x the first max fee), and the lane's actual ETH cost (`spent`) is covered by the quote at that
/// ceiling. Prints a QUOTE line; returns the quote.
fn quote_covers(sent: &[(u64, u128)], spent: U256, what: &str) -> u128 {
    let (gas, first) = sent[0];
    let ceiling = scaas_node::guard::fee_ceiling(first);
    let quote = scaas_node::guard::relay_quote(gas, ceiling, 0);
    let fees: Vec<u128> = sent.iter().map(|s| s.1).collect();
    println!("QUOTE {what}: quote {quote} wei (gas limit {gas} x ceiling {ceiling} = 2 x first max fee {first}); sends' max fees \
              {fees:?}; the lane's ETH decrease {spent}");
    assert!(
        fees.iter().all(|f| *f <= ceiling),
        "{what}: a send above the fee ceiling {ceiling}: {fees:?}"
    );
    assert!(
        sent.iter().all(|s| s.0 == gas),
        "{what}: replacements keep the gas limit"
    );
    assert!(
        U256::from(quote) >= spent,
        "{what}: the quote {quote} under-prices the lane's {spent} wei"
    );
    quote
}

/// `ua_metatx` (job-api.md) on the real token: a derived secp256k1 UA, registered and funded on the UA ledger, pays
/// (1) a pay-meta job (`mtxPayMeta` on ids), and (2) a relay fee for a fee-less call through `RelayFeeRouter.relay` (`UARelayFee`,
/// open mode: the fee reaches the lane); the node's quote covers the lane's real ETH cost of each, a fee worth less than
/// the quote at the token's `rate` (`convert = true`, NODE-JOB-0037) is refused before any signature, and the indexer gives the UA payments (ids) their meta
/// and relay fee.
#[tokio::test]
#[ignore]
async fn ua_pay_meta_and_relay_fee_jobs_on_anvil() {
    use scaas_node::metatx::{meta_pay_id, pay_lane, relay_ref};
    let chain_id = 31905;
    let (_anvil, rpc) = start_anvil(chain_id, 31905).await;
    let payer = small_key(0xA11CE);
    let dep = deploy(&rpc, chain_id, payer.address());
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let registry: Address = dep["ua_registry"].as_str().unwrap().parse().unwrap();
    let router: Address = dep["relay_fee_router"].as_str().unwrap().parse().unwrap();
    let (relayer, deployer) = (key(RELAYER), key(DEPLOYER));
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());

    // a derived secp256k1 UA: registered (its PoP), then funded on the token's UA ledger
    let owner = small_key(0x05ec);
    let ua = register_ua(&rpc, registry, &deployer, &owner).await;
    send(
        &rpc,
        &deployer,
        token,
        IUALedger::transferToUACall {
            to: ua,
            amount: U256::from(1_000_000u64),
        }
        .abi_encode(),
    )
    .await;
    assert_eq!(
        view(&rpc, token, IUALedger::balanceOfUACall { ua }).await,
        U256::from(1_000_000u64)
    );

    // wei per base unit: a fee of 1 is worth 10^11 wei, of 1,000 10^14 (anvil's quotes here are ~10^13)
    let price: u128 = 100_000_000_000;
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let mut cfg = chain_cfg(chain_id, &rpc, None);
    cfg.params = toml::toml! { relay_fee = {} };
    let rf = cfg.params["relay_fee"].as_table_mut().unwrap();
    rf.insert("router".into(), format!("{router:#x}").into());
    let fee = toml::Table::from_iter([
        ("charge".to_string(), true.into()),
        ("convert".to_string(), true.into()),
        ("rate".to_string(), price.to_string().into()),
    ]);
    rf.insert(format!("{token:#x}"), fee.into());
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, relayer.clone()).unwrap(),
        external_pull.clone(),
        cfg.clone(),
        "e2e-ua".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let d = token_domain(&dep, chain_id, token);
    let last = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .cloned()
            .unwrap()
    };
    let signed = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .find(|r| r["job_id"] == id && r["chain_state"] == "signed")
            .map(|r| r["tx_hash"].as_str().unwrap().to_string())
            .unwrap()
    };
    let eth = || async { p.get_balance(relayer.address()).await.unwrap() };

    // (1) a UA's pay (pay-meta-tax T42): the named entry mtxPay with its PayMeta, the node's digest is the token's
    let shop = Address::repeat_byte(0x5e);
    let named = json!({"salt": format!("{:#x}", B256::repeat_byte(0x52)), "payNo": format!("{:#x}", B256::with_last_byte(77))});
    let pid = meta_pay_id(
        &scaas_node::typed::pay_meta_of(
            &scaas_node::typed::parse("PayMeta", &named, "meta").unwrap(),
        )
        .unwrap(),
    );
    let t = UAMetaTransfer {
        from: ua,
        to: shop.into_word(),
        value: U256::from(1_000u64),
        entryRef: pid,
        batch: pay_lane(&pid),
        nonce: U256::ZERO,
        validUntil: U256::from(now() + 300),
        mode: MODE_RESTRICT_RELAYER,
        relayer: relayer.address(),
        fee: U256::ZERO,
        feeRecipient: Address::ZERO,
    };
    let m = UaMtx::Transfer(t.clone());
    assert_eq!(
        view(&rpc, token, IMtxIds::mtxTransferDigestCall { t }).await,
        m.digest(&d),
        "mtxTransferDigest"
    );
    let pay = json!({"entry": "mtxPay", "contract": "token", "token": format!("{token:#x}"), "args": {"t": m.to_wire().1, "meta": named},
        "auth": ua_auth(&rpc, registry, &owner, b"scaas.ua.purpose.metatx.v1", m.digest(&d)).await});
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 1, "kind": "ua_metatx", "op": pay}));
    run_outbox(&mut s).await;
    assert_eq!(last(1)["chain_state"], "mined", "{}", last(1));
    assert_eq!(
        balance(&rpc, token, shop).await,
        U256::from(1_000u64),
        "the UA paid the shop"
    );

    // (2) UA relay fee for the payer's fee-less merged cancelNonce(55) (its native id), open mode
    let inner = signed_op(
        &payer,
        cancel_op(payer.address(), token, 55, 12),
        chain_id,
        d.salt,
    );
    let r = relay_ref(
        chain_id,
        token,
        &scaas_node::typed::Op::parse(&inner, None).unwrap().data,
    );
    // pay-meta-tax T38: the UA payer's own relay-fee lane 12, at `nonce`
    let relay_job = |id: i64, value: u64, inner: Value, nonce: u64| {
        let mut op = json!({"entry": "mtxRelayFee", "contract": "token", "token": format!("{token:#x}"), "call": inner,
            "args": {"from": format!("{ua:#x}"), "payee": format!("{:#x}", router.into_word()), "value": value.to_string(),
                "batch": "12", "nonce": nonce.to_string(), "validUntil": (now() + 300).to_string(), "relayer": format!("{router:#x}")},
            "auth": {"keyData": "0x", "signature": "0x", "members": []}});
        let digest = scaas_node::typed::Op::parse(&op, None)
            .unwrap()
            .typed
            .digest_on(chain_id, d.salt)
            .unwrap();
        let (rpc, owner) = (rpc.clone(), owner.clone());
        async move {
            op["auth"] = ua_auth(
                &rpc,
                registry,
                &owner,
                b"scaas.ua.purpose.metatx.v1",
                digest,
            )
            .await;
            json!({"id": id, "kind": "ua_metatx", "op": op})
        }
    };
    // a fee of 1 is worth 10^11 wei, under the quote: nothing signed, retried later (the quote follows the fees)
    let n0 = p.get_transaction_count(relayer.address()).await.unwrap();
    let j = relay_job(2, 1, inner.clone(), 0).await;
    state.lock().unwrap().jobs.push(j);
    run_outbox(&mut s).await;
    let l = last(2);
    assert!(
        l["chain_state"] == "queued"
            && l["error"]
                .as_str()
                .unwrap()
                .starts_with("RELAY_FEE_REFUSED"),
        "{l}"
    );
    assert_eq!(
        p.get_transaction_count(relayer.address()).await.unwrap(),
        n0,
        "nothing signed or sent"
    );
    // a fee of 1,000 (10^14 wei at the price) covers it
    let j = relay_job(3, 1_000, inner.clone(), 0).await;
    state.lock().unwrap().jobs.push(j);
    let (b0, f0) = (eth().await, balance(&rpc, token, relayer.address()).await);
    run_outbox(&mut s).await;
    assert_eq!(last(3)["chain_state"], "mined", "{}", last(3));
    let quote = quote_covers(
        &[tx_fees(&rpc, &signed(3)).await],
        b0 - eth().await,
        "relay (secp256k1 UA payer, open mode)",
    );
    assert!(
        1_000 * price >= quote,
        "the fee at the token's rate covers the quote"
    );
    assert_eq!(
        balance(&rpc, token, relayer.address()).await,
        f0 + U256::from(1_000u64),
        "the fee reached the lane"
    );
    let lane12 = IMtxIds::mtxNonceCall {
        from: payer.address().into_word(),
        batch: U256::from(12),
    };
    assert_eq!(
        view(&rpc, token, lane12).await,
        U256::from(1u64),
        "the inner call ran"
    );
    assert_eq!(
        view(&rpc, token, IUALedger::balanceOfUACall { ua }).await,
        U256::from(1_000_000u64 - 2_000)
    );

    // the indexer: the UA payments are PaymentSettled rows of the id, with their meta and relay fee
    let ichain = Chain::with_signer(&cfg, relayer.clone()).unwrap();
    while scaas_node::indexer::step(&ichain, &external_pull, Some(router))
        .await
        .unwrap()
    {}
    let ingested = state.lock().unwrap().ingested.clone();
    assert!(
        ingested
            .iter()
            .all(|e| e["event"] != "PaymentMeta" && e["event"] != "RelayFeePaid"),
        "never rows"
    );
    // review C1: the client's ingest (mirrored by the fake) takes every row; a derived UA is UA_POOL + its id
    assert!(
        state.lock().unwrap().refused.is_empty(),
        "{:?}",
        state.lock().unwrap().refused
    );
    let (pool, uid) = (
        format!("{:#x}", scaas_node::metatx::ua_pool()),
        format!("{ua:#x}"),
    );
    let paid = ingested
        .iter()
        .find(|e| e["event"] == "PaymentSettled" && e["entry_ref"] == format!("{pid:#x}"))
        .expect("UA pay-meta settled");
    assert_eq!(
        (
            paid["from"].as_str(),
            paid["from_ua"].as_str(),
            paid["to"].as_str(),
            paid["amount"].as_str()
        ),
        (
            Some(pool.as_str()),
            Some(uid.as_str()),
            Some(format!("{shop:#x}").as_str()),
            Some("1000")
        )
    );
    assert_eq!(paid["pay_no"], format!("{:#x}", B256::with_last_byte(77)));
    assert_eq!(paid["meta_save"], false);
    let fee = ingested
        .iter()
        .find(|e| e["event"] == "PaymentSettled" && e["entry_ref"] == format!("{r:#x}"))
        .expect("UA relay fee settled");
    assert_eq!(
        (
            fee["from_ua"].as_str(),
            fee["relay_target"].as_str(),
            fee["relay_payee"].as_str()
        ),
        (
            Some(uid.as_str()),
            Some(format!("{token:#x}").as_str()),
            Some(format!("{:#x}", relayer.address()).as_str())
        )
    );
    let exe = ingested
        .iter()
        .find(|e| e["event"] == "MetaTransactionExecuted" && e["from_ua"] == uid.as_str())
        .expect("UA executed");
    assert_eq!(
        (exe["from"].as_str(), exe["digest"].clone()),
        (Some(pool.as_str()), json!(format!("{:#x}", m.digest(&d))))
    );

    // review I1 / minor 4: a priced relay whose send is stuck (no blocks) is replaced, every replacement at or under
    // the job's fee ceiling (2 x the first max fee; unclamped, 25 % bumps pass it on the fourth); once mined, the lane's
    // cost is inside the quote. A second lane runner (stuck after 1 s) on the same key, the first one idle.
    let inner = signed_op(
        &payer,
        cancel_op(payer.address(), token, 56, 13),
        chain_id,
        d.salt,
    );
    let mut cfg2 = cfg.clone();
    cfg2.stuck_after_secs = 1;
    let mut s2 = Submitter::start(
        Chain::with_signer(&cfg2, relayer.clone()).unwrap(),
        external_pull.clone(),
        cfg2,
        "e2e-ua-2".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let _: Value = p
        .raw_request("evm_setAutomine".into(), (false,))
        .await
        .unwrap();
    let j = relay_job(4, 1_000, inner, 1).await;
    state.lock().unwrap().jobs.push(j);
    let b0 = eth().await;
    s2.poll_outbox().await;
    assert_eq!(last(4)["chain_state"], "broadcast", "{}", last(4));
    let hashes = || -> Vec<String> {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .filter(|r| r["job_id"] == 4 && r["tx_hash"].is_string())
            .map(|r| r["tx_hash"].as_str().unwrap().to_string())
            .collect()
    };
    let mut sent = vec![tx_fees(&rpc, &hashes()[0]).await];
    for _ in 0..7 {
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        s2.track().await;
        let h = hashes();
        if h.len() > sent.len() {
            sent.push(tx_fees(&rpc, h.last().unwrap()).await);
        }
    }
    assert!(sent.len() >= 3, "replaced while stuck: {sent:?}");
    let _: Value = p.raw_request("evm_mine".into(), ()).await.unwrap();
    let _: Value = p
        .raw_request("evm_setAutomine".into(), (true,))
        .await
        .unwrap();
    for _ in 0..30 {
        s2.track().await;
        if s2.inflight_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(last(4)["chain_state"], "mined", "{}", last(4));
    quote_covers(&sent, b0 - eth().await, "relay replaced while stuck");
    assert_eq!(
        view(
            &rpc,
            token,
            IMtxIds::mtxNonceCall {
                from: payer.address().into_word(),
                batch: U256::from(13)
            }
        )
        .await,
        U256::from(1u64)
    );
}

/// Spec 2026-11-02-governance §3.6, §12.7 (plan T15) on the real contracts, the router's merged entry (ua-mtx-merge T7): a DEX
/// owner EOA with no gas signs `mtxSetListedOnly(UAEnvelope, …, UASig)` on the chain's `GovernanceRouter` with its own key (its
/// padded id, `batch` = the target, one lane per target); as a `ua_metatx` job on a chain with no `governance_routers` it goes
/// `dead` `CALL_TARGET_REFUSED` with nothing sent; on a chain that names the router it is relayed at fee 0, and the DEX's
/// `listedOnly()` reads true: the router authenticated the owner's native id for that one call.
#[tokio::test]
#[ignore]
async fn router_op_signed_by_an_eoa() {
    let chain_id = 31906;
    let (_anvil, rpc) = start_anvil(chain_id, 31906).await;
    let owner = small_key(0x60F); // never funded
    let dep = deploy(&rpc, chain_id, owner.address());
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let router: Address = dep["governance_router"].as_str().unwrap().parse().unwrap();
    let factory: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let deployer = key(DEPLOYER);
    let dex = create(
        &rpc,
        &deployer,
        factory,
        createDexCall {
            version: 1,
            initArgs: DexConfig {
                owner: owner.address().into_word(),
                relayerSharePpm: 0,
                treasury: Address::repeat_byte(0x7a),
                listedOnly: false,
                grantDelay: 0,
                rescueTo: Address::ZERO,
                features: U256::ZERO,
                lockedFeatures: U256::ZERO,
            }
            .abi_encode()
            .into(),
            salt: B256::repeat_byte(0x60),
        }
        .abi_encode(),
    )
    .await;
    assert!(!view(&rpc, dex, listedOnlyCall {}).await);
    let op = signed_op(
        &owner,
        json!({"entry": "mtxSetListedOnly", "contract": "gov_router", "token": format!("{router:#x}"),
        "args": {"target": format!("{dex:#x}"), "on": true,
            "chainUid": format!("{:#x}", view(&rpc, dex, pqz3f::chainUidCall {}).await)}, // the DEX's chain word (CTR-GOV-0028 Change)
        "envelope": envelope(owner.address(), U256::from_be_slice(dex.as_slice()), 0)}),
        chain_id,
        uid,
    );
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let relayer = key(RELAYER);
    let report = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .cloned()
            .unwrap()
    };

    let without = chain_cfg(chain_id, &rpc, None);
    let mut s = Submitter::start(
        Chain::with_signer(&without, relayer.clone()).unwrap(),
        external_pull.clone(),
        without.clone(),
        "e2e-gov-0".into(),
        Default::default(),
    )
    .await
    .unwrap();
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 1, "kind": "ua_metatx", "op": op.clone()}));
    run_outbox(&mut s).await;
    assert_eq!(report(1)["chain_state"], "dead", "{}", report(1));
    assert!(
        report(1)["error"]
            .as_str()
            .unwrap()
            .contains("CALL_TARGET_REFUSED"),
        "{}",
        report(1)
    );
    assert!(!view(&rpc, dex, listedOnlyCall {}).await, "nothing sent");

    let with = ChainCfg {
        governance_routers: vec![router],
        ..without
    };
    let mut s = Submitter::start(
        Chain::with_signer(&with, relayer.clone()).unwrap(),
        external_pull.clone(),
        with.clone(),
        "e2e-gov-1".into(),
        Default::default(),
    )
    .await
    .unwrap();
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 2, "kind": "ua_metatx", "op": op}));
    run_outbox(&mut s).await;
    assert_eq!(report(2)["chain_state"], "mined", "{}", report(2));
    assert!(
        view(&rpc, dex, listedOnlyCall {}).await,
        "the owner's op ran through the router"
    );
    let lane = IMtxIds::mtxNonceCall {
        from: owner.address().into_word(),
        batch: U256::from_be_slice(dex.as_slice()),
    };
    assert_eq!(
        view(&rpc, router, lane).await,
        U256::from(1u64),
        "the router's nonce, on the target's lane"
    );
}

alloy::sol! {
    function roleHolderLevel() external view returns (uint8 level, uint8 pendingLevel, uint64 eta);
}

/// CTR-GOV-0038 (plan RH4) on the real contracts: the owner EOA, with no gas, sets the role-holder level of a token and of a DEX
/// through the router, each a `ua_metatx` job relayed at fee 0. A level out of range and a grant the new level refuses are `dead`
/// by the contract's decoded error with nothing sent (the lane's nonce stands); the first job sent again is `consumed`.
#[tokio::test]
#[ignore]
async fn role_holder_level_set_by_an_eoa() {
    let chain_id = 31954;
    let (_anvil, rpc) = start_anvil(chain_id, 31954).await;
    let owner = small_key(0x61D); // never funded
    let dep = deploy(&rpc, chain_id, owner.address());
    let at = |k: &str| -> Address { dep[k].as_str().unwrap().parse().unwrap() };
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let (router, factory) = (at("governance_router"), at("token_factory"));
    let deployer = key(DEPLOYER);
    let id = owner.address().into_word();
    let dex = create(
        &rpc,
        &deployer,
        factory,
        createDexCall {
            version: 1,
            initArgs: DexConfig {
                owner: id,
                relayerSharePpm: 0,
                treasury: Address::repeat_byte(0x7a),
                listedOnly: false,
                grantDelay: 0,
                rescueTo: Address::ZERO,
                features: U256::ZERO,
                lockedFeatures: U256::ZERO,
            }
            .abi_encode()
            .into(),
            salt: B256::repeat_byte(0x61),
        }
        .abi_encode(),
    )
    .await;
    let token = create(
        &rpc,
        &deployer,
        factory,
        createTokenCall {
            kind: 0,
            version: 1,
            initArgs: TokenConfig {
                name: "Level".into(),
                symbol: "LVL".into(),
                decimals: 6,
                features: U256::from(3u8), // PAYABLE, MINT
                owner: id,
                ..Default::default()
            }
            .abi_encode()
            .into(),
            salt: B256::repeat_byte(0x62),
        }
        .abi_encode(),
    )
    .await;
    let op = |entry: &str, target: Address, nonce: u64, mut args: Value| {
        args["target"] = json!(format!("{target:#x}"));
        args["chainUid"] = json!(format!("{uid:#x}"));
        signed_op(
            &owner,
            json!({"entry": entry, "contract": "gov_router", "token": format!("{router:#x}"), "args": args,
                "envelope": envelope(owner.address(), U256::from_be_slice(target.as_slice()), nonce)}),
            chain_id,
            uid,
        )
    };
    let set = |target, nonce, level: u8| {
        op(
            "mtxSetRoleHolderLevel",
            target,
            nonce,
            json!({"level": level}),
        )
    };
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let cfg = ChainCfg {
        governance_routers: vec![router],
        ..chain_cfg(chain_id, &rpc, None)
    };
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
        external_pull,
        cfg.clone(),
        "e2e-level".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let grant =
        json!({"bit": 1, "account": format!("{:#x}", Address::repeat_byte(0xe0).into_word())});
    for (id, op, want, why) in [
        (1, set(token, 0, 2), "mined", ""),
        (2, set(dex, 0, 1), "mined", ""),
        (3, set(token, 1, 3), "dead", "RoleHolderLevelInvalid"),
        (
            4,
            op("mtxGrantRole", token, 1, grant),
            "dead",
            "RoleNotContract",
        ),
        (5, set(token, 0, 2), "consumed", ""),
    ] {
        state
            .lock()
            .unwrap()
            .jobs
            .push(json!({"id": id, "kind": "ua_metatx", "op": op}));
        run_outbox(&mut s).await;
        let g = state.lock().unwrap();
        let r = g.reports.iter().rev().find(|r| r["job_id"] == id).unwrap();
        assert_eq!(r["chain_state"], want, "{r}");
        assert!(r["error"].as_str().unwrap_or_default().contains(why), "{r}");
    }
    let level = |t| view(&rpc, t, roleHolderLevelCall {});
    assert_eq!((level(token).await.level, level(dex).await.level), (2, 1));
    let lane = IMtxIds::mtxNonceCall {
        from: owner.address().into_word(),
        batch: U256::from_be_slice(token.as_slice()),
    };
    assert_eq!(
        view(&rpc, router, lane).await,
        U256::from(1u64),
        "the two refusals sent nothing"
    );
}

alloy::sol! {
    function predictAddress(bytes32 creatorId, uint16 contractClass, uint16 kind, bytes32 salt) external view returns (address);
    function isDex(address dex) external view returns (bool);
    function isToken(address token) external view returns (bool);
    /// `PqChat`'s owner (class 3, kind 0): 0 or its creator.
    function owner() external view returns (bytes32);
    /// `PqChat`'s signature-storage setting (CTR-CHAT-0023): 0 `none`, 2 `sstore2`.
    function sigStore() external view returns (uint8);
}

/// Owner 2026-11-12 (every state-changing `mtx*` relayable, fee 0 too): an EOA with no gas signs `mtxCreateDex` and `mtxCreateToken`
/// on the chain's `GovernanceRouter`, the config as named JSON; the node encodes it as the factory's `initArgs` and relays both at
/// fee 0: the factory records a DEX and a token at the creator's predicted addresses. The negative: the same creation with a job
/// `initHash` is `dead` `BAD_PAYLOAD`, nothing sent (the lane's nonce does not move).
#[tokio::test]
#[ignore]
async fn router_creations_signed_by_an_eoa() {
    let chain_id = 31918;
    let (_anvil, rpc) = start_anvil(chain_id, 31918).await;
    let owner = small_key(0x61F); // never funded
    let dep = deploy(&rpc, chain_id, owner.address());
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let router: Address = dep["governance_router"].as_str().unwrap().parse().unwrap();
    let factory: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let lane = U256::from_be_slice(factory.as_slice());
    let z = |b: u8| format!("{:#x}", B256::repeat_byte(b));
    let a = |b: u8| format!("{:#x}", Address::repeat_byte(b));
    let me = format!("{:#x}", owner.address().into_word());
    let dex_op = signed_op(
        &owner,
        json!({"entry": "mtxCreateDex", "contract": "gov_router", "token": format!("{router:#x}"),
        "args": {"target": format!("{factory:#x}"), "version": "1", "salt": z(0x61),
            "config": {"admin": me, "relayerSharePpm": 0, "treasury": a(0x7a), "listedOnly": true, "grantDelay": "0", "rescueTo": a(0),
                "features": "0", "lockedFeatures": "0"}},
        "envelope": envelope(owner.address(), lane, 0)}),
        chain_id,
        uid,
    );
    // PQP-0001, ZAP-0001: both pools off on this release, every field named (apart: one json! is past the macro's recursion limit)
    let pqz_pool = json!({"mode": 0, "hashMatrix": 0, "hashKind": 0, "ragequitMode": 0, "associationMode": 0, "aspUA": z(0),
        "auditorLink": false, "denominations": [], "maxFee": "0"});
    let zether_pool = json!({"mode": 0, "denominations": [], "ragequitMode": 0, "auditorLink": false, "associationMode": 0,
        "aspUA": z(0), "depositProofSystem": 0});
    let token_op = signed_op(
        &owner,
        json!({"entry": "mtxCreateToken", "contract": "gov_router", "token": format!("{router:#x}"),
        "args": {"target": format!("{factory:#x}"), "kind": 0, "version": "1", "salt": z(0x62),
            "config": {"name": "Relayed", "symbol": "RLY", "decimals": 6, "features": "1", "lockedFeatures": "0", "admin": me,
                "roles": {"minter": z(0), "rateAdmin": z(0), "guardian": z(0), "issuer": z(0), "compliance": z(0), "burner": z(0)},
                "initialSupply": "1000", "initialHolder": format!("{:#x}", owner.address()), "legs": [], "rate": {"rateDelay": 0, "maxRateStepBps": 0},
                "conf": {"auditorKey": "0x", "shieldScale": "0", "maxShielded": "0", "confidentialFee": "0", "disclosureMode": 0, "auditorMode": 0,
                    "minDecoyFee": "0", "pqzVerifyMode": 0, "pqzVerifierUA": z(0), "pqzVerifierFixed": false, "proofStore": 0, "verifierFee": "0",
                    "verifierFeeMax": "0", "pqzOwnKey": false, "pqzOpening": false, "pqzProofCarry": 0,
                    "pqzPool": pqz_pool, "zetherPool": zether_pool},
                "grantDelay": "0", "rescueTo": a(0), "maxSupply": "0", "maxWrapSupply": "0",
                "reg": {"complianceRegistry": a(0), "requiredFlags": "0", "deniedFlags": "0", "termsHash": z(0), "taxRecipient": z(0)}}},
        "envelope": envelope(owner.address(), lane, 1)}),
        chain_id,
        uid,
    );
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let report = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .cloned()
            .unwrap()
    };
    let cfg = ChainCfg {
        governance_routers: vec![router],
        // A router DEX creation deploys code: under EIP-8037 the job's gas is regular + state, about 4.3 M
        // (forge, solc 0.8.38 / OZ 5.7.0: regular 329,444 + state 3,951,990 = 4,281,434; anvil 1.9.0's
        // eth_estimateGas 4,453,209). The fixture's 3 M lane cap only passed under anvil 1.8.5, whose estimate
        // left the state part out (deps round 2026-11-29). The SCaaS testnet lane runs at 64 M.
        max_gas_per_tx: 8_000_000,
        ..chain_cfg(chain_id, &rpc, None)
    };
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
        external_pull.clone(),
        cfg.clone(),
        "e2e-create".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let mut forged = dex_op.clone();
    forged["args"]["initHash"] = json!(z(1));
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 1, "kind": "ua_metatx", "op": forged}));
    run_outbox(&mut s).await;
    assert_eq!(report(1)["chain_state"], "dead", "{}", report(1));
    assert!(
        report(1)["error"]
            .as_str()
            .unwrap()
            .contains("BAD_PAYLOAD: args.initHash"),
        "{}",
        report(1)
    );
    let nonce = IMtxIds::mtxNonceCall {
        from: owner.address().into_word(),
        batch: lane,
    };
    assert_eq!(
        view(&rpc, router, nonce.clone()).await,
        U256::ZERO,
        "nothing sent"
    );
    for (id, op) in [(2, dex_op), (3, token_op)] {
        state
            .lock()
            .unwrap()
            .jobs
            .push(json!({"id": id, "kind": "ua_metatx", "op": op}));
        run_outbox(&mut s).await;
        assert_eq!(report(id)["chain_state"], "mined", "{}", report(id));
    }
    let dex = view(
        &rpc,
        factory,
        predictAddressCall {
            creatorId: owner.address().into_word(),
            contractClass: 2,
            kind: 0,
            salt: B256::repeat_byte(0x61),
        },
    )
    .await;
    let tok = view(
        &rpc,
        factory,
        predictAddressCall {
            creatorId: owner.address().into_word(),
            contractClass: 1,
            kind: 0,
            salt: B256::repeat_byte(0x62),
        },
    )
    .await;
    assert!(
        view(&rpc, factory, isDexCall { dex }).await && view(&rpc, dex, listedOnlyCall {}).await,
        "the DEX, its named config"
    );
    assert!(
        view(&rpc, factory, isTokenCall { token: tok }).await,
        "the token"
    );
    assert_eq!(
        view(&rpc, router, nonce).await,
        U256::from(2u64),
        "two creations on the factory's lane"
    );
}

/// Owner 2026-11-12 (`mtxCreateInstance`: both the generic row and the per-class ones): an EOA with no gas signs two `PqChat`
/// creations (class 3, kind 0) on the chain's `GovernanceRouter`, relayed at fee 0: one names its `init_call` bytes
/// (`initialize(0, 0)`: owner 0, the setting `none`), the other the class's named config `{owner: <creator>}`, which the node builds
/// into the call with the default setting `sstore2` (CTR-CHAT-0023); both instances stand at the creator's predicted addresses with
/// their owners and settings. The negatives, `dead` with nothing sent (the lane's nonce does
/// not move): both forms in one job, an owner that is not the creator, an unpublished release (`RELEASE_UNKNOWN`, read from the
/// factory before the simulation).
#[tokio::test]
#[ignore]
async fn router_instance_creations_signed_by_an_eoa() {
    let chain_id = 31919;
    let (_anvil, rpc) = start_anvil(chain_id, 31919).await;
    let owner = small_key(0x620); // never funded
    let dep = deploy_env(
        &rpc,
        chain_id,
        owner.address(),
        false,
        &[("DEPLOY_PQCHAT", "true")],
    );
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let router: Address = dep["governance_router"].as_str().unwrap().parse().unwrap();
    let factory: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    assert!(
        dep["pqchat_implementation"].is_string(),
        "PqChat release 1 of (3, 0)"
    );
    let lane = U256::from_be_slice(factory.as_slice());
    let z = |b: u8| format!("{:#x}", B256::repeat_byte(b));
    let me = format!("{:#x}", owner.address().into_word());
    let op = |args: Value, nonce: u64| {
        signed_op(
            &owner,
            json!({"entry": "mtxCreateInstance", "contract": "gov_router",
        "token": format!("{router:#x}"), "args": args, "envelope": envelope(owner.address(), lane, nonce)}),
            chain_id,
            uid,
        )
    };
    let base = |salt: u8, version: &str| {
        json!({"target": format!("{factory:#x}"), "contractClass": 3, "kind": 0, "version": version,
        "salt": z(salt)})
    };
    let with = |mut a: Value, k: &str, v: Value| {
        a[k] = v;
        a
    };
    let init_zero = json!(format!(
        "0x{}{}",
        alloy::hex::encode(&alloy::primitives::keccak256("initialize(bytes32,uint8)")[..4]),
        "00".repeat(64)
    ));
    let raw_op = op(with(base(0x71, "1"), "init_call", init_zero.clone()), 0);
    let named_op = op(with(base(0x72, "1"), "config", json!({"owner": me})), 1);
    // the two refused at parse: no digest to sign (the node computes none), so a filler `UASig` (the refusal is by name, before
    // any signature check)
    let unsigned = |args: Value, nonce: u64| {
        json!({"entry": "mtxCreateInstance", "contract": "gov_router",
        "token": format!("{router:#x}"), "args": args, "envelope": envelope(owner.address(), lane, nonce),
        "auth": {"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)), "members": []}})
    };
    let both = unsigned(
        with(
            with(base(0x73, "1"), "config", json!({"owner": me})),
            "init_call",
            init_zero,
        ),
        2,
    );
    let stranger = unsigned(
        with(base(0x74, "1"), "config", json!({"owner": z(0x0b)})),
        2,
    );
    let unpublished = op(with(base(0x75, "9"), "config", json!({"owner": me})), 2);
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let report = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .cloned()
            .unwrap()
    };
    let cfg = ChainCfg {
        governance_routers: vec![router],
        ..chain_cfg(chain_id, &rpc, None)
    };
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
        external_pull.clone(),
        cfg.clone(),
        "e2e-instance".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let nonce = IMtxIds::mtxNonceCall {
        from: owner.address().into_word(),
        batch: lane,
    };
    for (id, op, want) in [
        (1, both, "BAD_PAYLOAD: args.config and args.init_call"),
        (2, stranger, "args.config.owner: 0 or the creator"),
        (3, unpublished, "RELEASE_UNKNOWN"),
    ] {
        state
            .lock()
            .unwrap()
            .jobs
            .push(json!({"id": id, "kind": "ua_metatx", "op": op}));
        run_outbox(&mut s).await;
        assert_eq!(report(id)["chain_state"], "dead", "{}", report(id));
        assert!(
            report(id)["error"].as_str().unwrap().contains(want),
            "{want}: {}",
            report(id)
        );
    }
    assert_eq!(
        view(&rpc, router, nonce.clone()).await,
        U256::ZERO,
        "nothing sent"
    );
    for (id, op) in [(4, raw_op), (5, named_op)] {
        state
            .lock()
            .unwrap()
            .jobs
            .push(json!({"id": id, "kind": "ua_metatx", "op": op}));
        run_outbox(&mut s).await;
        assert_eq!(report(id)["chain_state"], "mined", "{}", report(id));
    }
    let at = |salt: u8| predictAddressCall {
        creatorId: owner.address().into_word(),
        contractClass: 3,
        kind: 0,
        salt: B256::repeat_byte(salt),
    };
    let (raw_at, named_at) = (
        view(&rpc, factory, at(0x71)).await,
        view(&rpc, factory, at(0x72)).await,
    );
    assert_eq!(
        view(&rpc, raw_at, ownerCall {}).await,
        B256::ZERO,
        "init_call: initialize(0)"
    );
    assert_eq!(
        view(&rpc, named_at, ownerCall {}).await,
        owner.address().into_word(),
        "the named config: the creator owns it"
    );
    assert_eq!(
        (
            view(&rpc, raw_at, sigStoreCall {}).await,
            view(&rpc, named_at, sigStoreCall {}).await
        ),
        (0, 2),
        "init_call: none; the named config: the default sstore2"
    );
    assert_eq!(
        view(&rpc, router, nonce).await,
        U256::from(2u64),
        "two creations on the factory's lane"
    );
}

// ------------------------------------------------------------------ the merged entries on anvil (ua-mtx-merge T18)

alloy::sol! {
    // `IFactoryToken` (CTR-TOK-0025) and the release calls of `OpenFactory` (plan 5g-Z2); `TokenKind` as its `uint8`
    #[derive(Default)]
    // round 3zb (CTR-GOV-0029): + `burner`, the sixth seat
    struct Roles { bytes32 minter; bytes32 rateAdmin; bytes32 guardian; bytes32 issuer; bytes32 compliance; bytes32 burner; }
    #[derive(Default)]
    struct Leg { address underlying; uint256 num; uint256 den; }
    #[derive(Default)]
    struct RateConfig { uint32 rateDelay; uint16 maxRateStepBps; }
    #[derive(Default)]
    // group 3f (spec §3, AV-2): `pqzVerifyMode`, `pqzVerifierUA`, `pqzVerifierFixed` appended (0, 0, false for every other kind);
    // group 3h T60 (pqz-proof-path spec §4.1): `proofStore` (0 NONE, 1 LOG; 0 for every other kind)
    struct ConfidentialConfig { bytes auditorKey; uint256 shieldScale; uint256 maxShielded; uint256 confidentialFee; uint8 disclosureMode;
        uint8 auditorMode; uint256 minDecoyFee; uint8 pqzVerifyMode; bytes32 pqzVerifierUA; bool pqzVerifierFixed; uint8 proofStore;
        uint64 verifierFee; uint64 verifierFeeMax; // round 3t (CTR-PQZ-0036): the verifier fee and its cap (0 off)
        bool pqzOwnKey; bool pqzOpening; // the three-key model (CTR-PQZ-0037): the key class (false, false off PQZ)
        uint8 pqzProofCarry; // CTR-PQZ-0082: 0 PROOF, 1 HASH (0 off PQZ)
        PqzPoolConfig pqzPool; ZetherPoolConfig zetherPool; } // PQP-0001, ZAP-0001: both pools off until built (all zero)
    #[derive(Default)]
    struct PqzPoolConfig { uint8 mode; uint8 hashMatrix; uint8 hashKind; uint8 ragequitMode; uint8 associationMode; bytes32 aspUA;
        bool auditorLink; uint64[] denominations; uint64 maxFee; }
    #[derive(Default)]
    struct ZetherPoolConfig { uint8 mode; uint64[] denominations; uint8 ragequitMode; bool auditorLink; uint8 associationMode;
        bytes32 aspUA; uint8 depositProofSystem; }
    /// Regulated-kinds spec §2.4 (plan T25): the regulated kinds' (8-13) only; a plain kind refuses any set field.
    #[derive(Default)]
    struct RegulatedParams { address complianceRegistry; uint64 requiredFlags; uint64 deniedFlags; bytes32 termsHash;
        bytes32 taxRecipient; }
    #[derive(Default)]
    struct TokenConfig { string name; string symbol; uint8 decimals; uint256 features; uint256 lockedFeatures; bytes32 owner; Roles roles;
        uint256 initialSupply; address initialHolder; Leg[] legs; RateConfig rate; ConfidentialConfig conf; uint64 grantDelay;
        address rescueTo; uint256 maxSupply; uint256 maxWrapSupply; RegulatedParams reg; } // round 3zc (CTR-GOV-0030): + maxWrapSupply
    // chain-neutral releases (CTR-TOK-0029, plan T71 / T74): the factory fills its own `chainUid` and router; `params` the
    // class's chain values
    struct FactoryEnv { address registry; address smartKeyAccountImpl; bool hedera; address[] deps; bytes32[] params;
        address[] libs; bytes32[] libCodeHashes; }
    function tokenEnvOf(uint8 kind, uint16 envVersion) external view returns (FactoryEnv);
    function publishTokenEnv(uint8 kind, uint16 envVersion, bytes32 chainUid, FactoryEnv env) external;
    function deployTokenImplementation(uint8 kind, uint64 version, uint16 envVersion, bytes initcode, bytes implArgs, bytes32 chainUid) external returns (address);
    function createToken(uint8 kind, uint64 version, bytes initArgs, bytes32 salt) external returns (address);
    function registry() external view returns (address);
    function epoch(address token) external view returns (uint64);
    // T66b §4.5 (CTR-TOK-0030): a token release names its body modules in `implArgs`, one named struct; `modules()` lists them
    struct ImplArgs { address[] modules; }
    // SAU-0022: the PQZ kinds' releases name the most payees of a transfer with both auditors
    struct PqzImplArgs { address[] modules; uint256 secondAuditorBothMaxPayees; }
    struct RegulatedPqzImplArgs { bytes32 complianceRegistryCodehash; address[] modules; uint256 secondAuditorBothMaxPayees; }
    function implementationOf(uint8 kind, uint64 version) external view returns (address);
    function modules() external view returns (address[]);
}

/// The init code of forge's artifact `out/<file>/<name>.json`, each library linked at the address the deploy of `chain_id` gave it
/// (`broadcast/Deploy.s.sol/<chain_id>/run-latest.json`).
fn linked(chain_id: u64, file: &str, name: &str) -> Vec<u8> {
    let read = |p: String| -> Value {
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
            .unwrap()
    };
    let art = read(format!("{}/out/{file}/{name}.json", sc()));
    let run = read(format!(
        "{}/broadcast/Deploy.s.sol/{chain_id}/run-latest.json",
        sc()
    ));
    let libs: std::collections::HashMap<String, String> = run["libraries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            let (path, addr) = l.as_str().unwrap().rsplit_once(':').unwrap();
            (path.to_string(), addr[2..].to_lowercase())
        })
        .collect();
    let mut code = art["bytecode"]["object"]
        .as_str()
        .unwrap()
        .trim_start_matches("0x")
        .to_string();
    for (path, by) in art["bytecode"]["linkReferences"].as_object().unwrap() {
        for (lib, at) in by.as_object().unwrap() {
            let addr = &libs[&format!("{path}:{lib}")];
            for o in at.as_array().unwrap() {
                let i = 2 * o["start"].as_u64().unwrap() as usize;
                code.replace_range(i..i + 40, addr);
            }
        }
    }
    alloy::hex::decode(code).unwrap()
}

/// A `NORMAL` token whose `registry()` is 0 (the UA path off: CTR-UA-0018 at registry 0): the deploy's env 1 with `registry` 0 as
/// env 2, a `NormalToken` release on it (version 2) and a clone holding `supply` for `holder`, all through the factory.
async fn registry_zero_token(
    rpc: &str,
    chain_id: u64,
    dep: &Value,
    holder: Address,
    supply: u64,
) -> Address {
    let deployer = key(DEPLOYER);
    let f: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let mut env = view(
        rpc,
        f,
        tokenEnvOfCall {
            kind: 0,
            envVersion: 1,
        },
    )
    .await;
    assert_ne!(
        env.registry,
        Address::ZERO,
        "the deploy's NORMAL release is on the registry"
    );
    env.registry = Address::ZERO;
    let chain_uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap(); // the factory's word (CTR-GOV-0027)
    send(
        rpc,
        &deployer,
        f,
        publishTokenEnvCall {
            kind: 0,
            envVersion: 2,
            chainUid: chain_uid,
            env,
        }
        .abi_encode(),
    )
    .await;
    let code = linked(chain_id, "NormalToken.sol", "NormalToken");
    // T66b §4.5: version 2 names version 1's body modules (pinned in env 1, so in env 2)
    let v1 = view(
        rpc,
        f,
        implementationOfCall {
            kind: 0,
            version: 1,
        },
    )
    .await;
    let impl_args = ImplArgs {
        modules: view(rpc, v1, modulesCall {}).await,
    }
    .abi_encode()
    .into();
    let chain_uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    send(
        rpc,
        &deployer,
        f,
        deployTokenImplementationCall {
            kind: 0,
            version: 2,
            envVersion: 2,
            initcode: code.into(),
            implArgs: impl_args,
            chainUid: chain_uid,
        }
        .abi_encode(),
    )
    .await;
    let c = TokenConfig {
        name: "SCaaS Registry Zero".into(),
        symbol: "bRZ".into(),
        decimals: 6,
        features: U256::from(1u8), // PAYABLE
        initialSupply: U256::from(supply),
        initialHolder: holder,
        ..Default::default()
    };
    let t = create(
        rpc,
        &deployer,
        f,
        createTokenCall {
            kind: 0,
            version: 2,
            initArgs: c.abi_encode().into(),
            salt: B256::repeat_byte(0x20),
        }
        .abi_encode(),
    )
    .await;
    assert_eq!(view(rpc, t, registryCall {}).await, Address::ZERO);
    t
}

/// The last report of job `id`.
fn report(state: &Arc<Mutex<FakeExternalPull>>, id: i64) -> Value {
    state
        .lock()
        .unwrap()
        .reports
        .iter()
        .rev()
        .find(|r| r["job_id"] == id)
        .cloned()
        .unwrap_or_else(|| panic!("no report of job {id}"))
}

/// A fake client serving `tokens`, and one submitter on the `RELAYER` lane.
async fn outbox(
    chain_id: u64,
    rpc: &str,
    tokens: &[Address],
) -> (Arc<Mutex<FakeExternalPull>>, ExternalPull, Submitter) {
    let (state, external_pull, s, _) = outbox_and_door(chain_id, rpc, tokens).await;
    (state, external_pull, s)
}

/// [`outbox`] and the own queue its lane reads, for a gateway's doors.
async fn outbox_and_door(
    chain_id: u64,
    rpc: &str,
    tokens: &[Address],
) -> (
    Arc<Mutex<FakeExternalPull>>,
    ExternalPull,
    Submitter,
    Arc<OwnQueue>,
) {
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: tokens.iter().map(|t| format!("{t:#x}")).collect(),
        ..Default::default()
    }));
    let cfg = chain_cfg(chain_id, rpc, None);
    let worker = format!("e2e-{chain_id}");
    let queue = own_queue(&cfg, &worker, key(RELAYER).address()).await;
    let external_pull = external_pull_at(start_fake(state.clone()).await).with_queue(queue.clone());
    let s = Submitter::start(
        Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
        external_pull.clone(),
        cfg,
        worker,
        Default::default(),
    )
    .await
    .unwrap();
    (state, external_pull, s, queue)
}

/// Spec §8 invariant 4, R1 / C: an EOA's `UAMetaTransfer` at fee 0 (mode `NONE`, open relayer) on a token whose `registry()` is
/// 0 is relayed: its own key, no registry asked, the UA events on the chain. A derived side on that token is refused by the node
/// by name (R44), nothing sent.
#[tokio::test]
#[ignore]
async fn eoa_mtx_transfer_relayed_at_fee_zero_registry_zero() {
    let chain_id = 31907;
    let (_anvil, rpc) = start_anvil(chain_id, 31907).await;
    let payer = small_key(0xEE0A);
    let dep = deploy(&rpc, chain_id, payer.address());
    let token = registry_zero_token(&rpc, chain_id, &dep, payer.address(), 1_000_000).await;
    let (state, external_pull, mut s) = outbox(chain_id, &rpc, &[token]).await;
    let d = token_domain(&dep, chain_id, token);
    let shop = Address::repeat_byte(0x5e);
    let m = payment(
        payer.address(),
        shop,
        700,
        keccak256(b"rz-1"),
        U256::from(1),
        0,
        Address::ZERO,
        0,
        Address::ZERO,
    );
    state
        .lock()
        .unwrap()
        .jobs
        .push(job(1, token, &m, "0x", sign(&payer, &d, &m)));
    let derived = ua_payment(
        payer.address().into_word(),
        B256::repeat_byte(0xaa),
        1,
        keccak256(b"rz-2"),
        U256::from(2),
        0,
        Address::ZERO,
        0,
        Address::ZERO,
    );
    state
        .lock()
        .unwrap()
        .jobs
        .push(job(2, token, &derived, "0x", sign(&payer, &d, &derived)));
    let n0 = ProviderBuilder::new()
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap())
        .get_transaction_count(key(RELAYER).address())
        .await
        .unwrap();
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 1)["chain_state"],
        "mined",
        "{}",
        report(&state, 1)
    );
    assert_eq!(balance(&rpc, token, shop).await, U256::from(700u64));
    merged_events_only(&rpc, &tx_of(&state, 1)).await;
    let r2 = report(&state, 2);
    assert!(
        r2["chain_state"] == "dead" && r2["error"].as_str().unwrap().contains("registry() = 0"),
        "{r2}"
    );
    let n1 = ProviderBuilder::new()
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap())
        .get_transaction_count(key(RELAYER).address())
        .await
        .unwrap();
    assert_eq!(n1, n0 + 1, "one transaction: the EOA's");
    while scaas_node::indexer::step(
        &Chain::with_signer(&chain_cfg(chain_id, &rpc, None), key(RELAYER)).unwrap(),
        &external_pull,
        None,
    )
    .await
    .unwrap()
    {}
    let paid = state
        .lock()
        .unwrap()
        .ingested
        .iter()
        .find(|e| e["event"] == "PaymentSettled")
        .cloned()
        .expect("settled");
    assert_eq!(
        (paid["from"].as_str(), paid.get("from_ua")),
        (Some(format!("{:#x}", payer.address()).as_str()), None)
    );
}

/// R1 / R2: an EOA pays a derived UA (`to` its id) through `mtxExecuteTransfer(UAMetaTransfer, UASig)`: the EOA's own key, the
/// id credited on the UA ledger, the client's row carrying `to_ua`.
#[tokio::test]
#[ignore]
async fn eoa_mtx_transfer_to_a_ua() {
    let chain_id = 31908;
    let (_anvil, rpc) = start_anvil(chain_id, 31908).await;
    let payer = small_key(0xEE0B);
    let dep = deploy(&rpc, chain_id, payer.address());
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let registry: Address = dep["ua_registry"].as_str().unwrap().parse().unwrap();
    let ua = register_ua(&rpc, registry, &key(DEPLOYER), &small_key(0x05ed)).await;
    let (state, external_pull, mut s) = outbox(chain_id, &rpc, &[token]).await;
    let d = token_domain(&dep, chain_id, token);
    let m = ua_payment(
        payer.address().into_word(),
        ua,
        4_200,
        keccak256(b"to-ua"),
        U256::from(3),
        0,
        Address::ZERO,
        0,
        Address::ZERO,
    );
    state
        .lock()
        .unwrap()
        .jobs
        .push(job(1, token, &m, "0x", sign(&payer, &d, &m)));
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 1)["chain_state"],
        "mined",
        "{}",
        report(&state, 1)
    );
    assert_eq!(
        view(&rpc, token, IUALedger::balanceOfUACall { ua }).await,
        U256::from(4_200u64)
    );
    merged_events_only(&rpc, &tx_of(&state, 1)).await;
    while scaas_node::indexer::step(
        &Chain::with_signer(&chain_cfg(chain_id, &rpc, None), key(RELAYER)).unwrap(),
        &external_pull,
        None,
    )
    .await
    .unwrap()
    {}
    let paid = state
        .lock()
        .unwrap()
        .ingested
        .iter()
        .find(|e| e["event"] == "PaymentSettled")
        .cloned()
        .expect("settled");
    assert_eq!(
        (paid["from"].as_str(), paid["to_ua"].as_str()),
        (
            Some(format!("{:#x}", payer.address()).as_str()),
            Some(format!("{ua:#x}").as_str())
        )
    );
}

/// R2 / B: a derived UA (secp256k1, registered, funded on the UA ledger) signs a `UAMetaTransfer` through the registry
/// (`uaMessage`, purpose metatx); the node relays it at fee 0 and the row carries `from_ua`, `from` the `UA_POOL`.
#[tokio::test]
#[ignore]
async fn derived_mtx_transfer_relayed() {
    let chain_id = 31909;
    let (_anvil, rpc) = start_anvil(chain_id, 31909).await;
    let dep = deploy(&rpc, chain_id, key(DEPLOYER).address());
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let registry: Address = dep["ua_registry"].as_str().unwrap().parse().unwrap();
    let owner = small_key(0x05ee);
    let ua = register_ua(&rpc, registry, &key(DEPLOYER), &owner).await;
    send(
        &rpc,
        &key(DEPLOYER),
        token,
        IUALedger::transferToUACall {
            to: ua,
            amount: U256::from(10_000u64),
        }
        .abi_encode(),
    )
    .await;
    let (state, external_pull, mut s) = outbox(chain_id, &rpc, &[token]).await;
    let d = token_domain(&dep, chain_id, token);
    let shop = Address::repeat_byte(0x5e);
    let m = ua_payment(
        ua,
        shop.into_word(),
        2_500,
        keccak256(b"derived"),
        U256::from(4),
        0,
        Address::ZERO,
        0,
        Address::ZERO,
    );
    let auth = ua_auth(
        &rpc,
        registry,
        &owner,
        b"scaas.ua.purpose.metatx.v1",
        m.digest(&d),
    )
    .await;
    state
        .lock()
        .unwrap()
        .jobs
        .push(job(1, token, &m, "0x", auth));
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 1)["chain_state"],
        "mined",
        "{}",
        report(&state, 1)
    );
    assert_eq!(balance(&rpc, token, shop).await, U256::from(2_500u64));
    assert_eq!(
        view(&rpc, token, IUALedger::balanceOfUACall { ua }).await,
        U256::from(7_500u64)
    );
    merged_events_only(&rpc, &tx_of(&state, 1)).await;
    while scaas_node::indexer::step(
        &Chain::with_signer(&chain_cfg(chain_id, &rpc, None), key(RELAYER)).unwrap(),
        &external_pull,
        None,
    )
    .await
    .unwrap()
    {}
    let paid = state
        .lock()
        .unwrap()
        .ingested
        .iter()
        .find(|e| e["event"] == "PaymentSettled")
        .cloned()
        .expect("settled");
    let pool = format!("{:#x}", scaas_node::metatx::ua_pool());
    assert_eq!(
        (paid["from"].as_str(), paid["from_ua"].as_str()),
        (Some(pool.as_str()), Some(format!("{ua:#x}").as_str()))
    );
}

/// Q2 (R19): the merged `mtxCancelNonce(UAEnvelope, lane, UASig)` of an EOA is nonce-ordered on its own lane: relayed at fee 0
/// it bumps the cancelled lane, so the transfer signed there never lands; on the cancel's lane a nonce out of order is not
/// sent, the next in order is.
#[tokio::test]
#[ignore]
async fn ordered_cancel_relayed() {
    let chain_id = 31910;
    let (_anvil, rpc) = start_anvil(chain_id, 31910).await;
    let payer = small_key(0xEE0C);
    let dep = deploy(&rpc, chain_id, payer.address());
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let (state, _external_pull, mut s) = outbox(chain_id, &rpc, &[token]).await;
    let d = token_domain(&dep, chain_id, token);
    let shop = Address::repeat_byte(0x5e);
    let nonce = |lane: u64| {
        view(
            &rpc,
            token,
            IMtxIds::mtxNonceCall {
                from: payer.address().into_word(),
                batch: U256::from(lane),
            },
        )
    };
    // the payment signed on lane 5, withheld; the cancel of lane 5 on the cancel's own lane 6 at nonce 0
    let t = payment(
        payer.address(),
        shop,
        900,
        keccak256(b"cancelled"),
        U256::from(5),
        0,
        Address::ZERO,
        0,
        Address::ZERO,
    );
    let cancel = |lane: u64, at: u64| {
        let mut op = cancel_op(payer.address(), token, lane, 6);
        op["envelope"]["nonce"] = json!(at.to_string());
        signed_op(&payer, op, chain_id, d.salt)
    };
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 1, "kind": "ua_metatx", "op": cancel(5, 0)}));
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 1)["chain_state"],
        "mined",
        "{}",
        report(&state, 1)
    );
    assert_eq!(
        (nonce(5).await, nonce(6).await),
        (U256::from(1u64), U256::from(1u64))
    );
    // the cancelled payment: its nonce is spent by no intent of its own (R80: `consumed`, never `dead`), never sent
    let sent = |st: &Arc<Mutex<FakeExternalPull>>, id: i64| {
        st.lock()
            .unwrap()
            .reports
            .iter()
            .any(|r| r["job_id"] == id && r["chain_state"] == "signed")
    };
    state
        .lock()
        .unwrap()
        .jobs
        .push(job(2, token, &t, "0x", sign(&payer, &d, &t)));
    // lane 6 at nonce 2 skips nonce 1: out of order, the simulation refuses it (the subject nonce is behind it: `dead`), never sent
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 3, "kind": "ua_metatx", "op": cancel(8, 2)}));
    run_outbox(&mut s).await;
    let (r2, r3) = (report(&state, 2), report(&state, 3));
    assert!(!sent(&state, 2) && r2["chain_state"] == "consumed", "{r2}");
    assert!(
        !sent(&state, 3)
            && r3["chain_state"] == "dead"
            && r3["error"].as_str().unwrap().contains("MetaTxBadNonce"),
        "{r3}"
    );
    assert_eq!(balance(&rpc, token, shop).await, U256::ZERO);
    // the next in order lands
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 4, "kind": "ua_metatx", "op": cancel(8, 1)}));
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 4)["chain_state"],
        "mined",
        "{}",
        report(&state, 4)
    );
    assert_eq!(
        (nonce(6).await, nonce(8).await),
        (U256::from(2u64), U256::from(1u64))
    );
    assert!(
        state.lock().unwrap().refused.is_empty(),
        "{:?}",
        state.lock().unwrap().refused
    );
}

/// The three gateway doors (T15, R43 / R44, Q7) on a chain: `/v1/metatx` refuses an address `MetaTransfer` on a token by name,
/// `/v1/ua-metatx` relays an EOA's `UAMetaTransfer` at fee 0, `/v1/op` a named merged entry (`mtxCancelNonce`); each lands.
#[tokio::test]
#[ignore]
async fn gateway_doors_end_to_end() {
    let chain_id = 31911;
    let (_anvil, rpc) = start_anvil(chain_id, 31911).await;
    let payer = small_key(0xEE0D);
    let dep = deploy(&rpc, chain_id, payer.address());
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let (_state, _external_pull, mut s, queue) = outbox_and_door(chain_id, &rpc, &[token]).await;
    let cfg = chain_cfg(chain_id, &rpc, None);
    let tokens = Arc::new(RwLock::new(vec![token]));
    let guard = Arc::new(scaas_node::guard::Guard::new(&cfg, tokens.clone()).unwrap());
    let gw = GwChain {
        chain: Arc::new(Chain::with_signer(&cfg, key(RELAYER)).unwrap()),
        queue: queue.clone(),
        tokens,
        dex: None,
        breaker: None,
        fee_recipient: None,
        guard,
    };
    let app = router(AppState {
        chains: Arc::new([(chain_id, gw)].into_iter().collect()),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = scaas_rpc::tls::client();
    let post = |path: &str, body: Value| {
        let (http, url) = (http.clone(), format!("{gw_url}{path}"));
        async move {
            let r = http.post(url).json(&body).send().await.unwrap();
            (r.status().as_u16(), r.json::<Value>().await.unwrap())
        }
    };
    let d = token_domain(&dep, chain_id, token);
    let shop = Address::repeat_byte(0x5e);
    let m = payment(
        payer.address(),
        shop,
        1_234,
        keccak256(b"door"),
        U256::from(1),
        0,
        Address::ZERO,
        0,
        Address::ZERO,
    );
    let (kind, wire) = m.to_wire();
    // the address door: an address `MetaTransfer` on a token names no entry any more (R43)
    let mut old = wire.clone();
    (old["from"], old["to"]) = (
        json!(format!("{:#x}", payer.address())),
        json!(format!("{shop:#x}")),
    );
    let (st, body) = post(
        "/v1/metatx",
        json!({"chain": chain_id, "token": token, "struct": kind, "m": old,
        "signature": format!("0x{}", "11".repeat(65))}),
    )
    .await;
    assert!(
        st == 400
            && body["error"]
                .as_str()
                .unwrap()
                .starts_with("OP_KIND_MISMATCH"),
        "{st} {body}"
    );
    // the UA door
    let (st, body) = post("/v1/ua-metatx", json!({"chain": chain_id, "token": token, "struct": kind, "m": wire, "auth": sign(&payer, &d, &m)})).await;
    assert_eq!(st, 202, "{body}");
    drain(&mut s).await;
    assert_eq!(balance(&rpc, token, shop).await, U256::from(1_234u64));
    // door A: a named merged entry
    let (st, body) = post("/v1/op", json!({"chain": chain_id, "op": signed_op(&payer, cancel_op(payer.address(), token, 41, 42), chain_id, d.salt)})).await;
    assert_eq!(st, 202, "{body}");
    drain(&mut s).await;
    assert_eq!(
        view(
            &rpc,
            token,
            IMtxIds::mtxNonceCall {
                from: payer.address().into_word(),
                batch: U256::from(41)
            }
        )
        .await,
        U256::from(1u64)
    );
    // R18: the token emitted the UA events of both, never an address one
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let logs = p
        .get_logs(
            &alloy::rpc::types::Filter::new()
                .address(token)
                .from_block(0),
        )
        .await
        .unwrap();
    let count = |t: B256| logs.iter().filter(|l| l.topic0() == Some(&t)).count();
    assert_eq!(
        count(IUALedger::UAMetaTransactionExecuted::SIGNATURE_HASH),
        2
    );
    assert_eq!(count(IUALedger::UAPaymentSettled::SIGNATURE_HASH), 1);
    assert_eq!(
        count(IToken::PaymentSettled::SIGNATURE_HASH)
            + count(IToken::MetaTransactionExecuted::SIGNATURE_HASH),
        0
    );
}

/// Q6 (MD-11), CTR-ACC-0012 on a chain: a `MandateWallet` of an EOA owner with no registry (`registry_ = 0`); the owner sets the
/// mandate and the payee through the wallet's merged entries, and the delegate, an EOA with no gas, pays through
/// `mtxPayUnderMandate(UAEnvelope, …, UASig)` on `mandatePayLane(entryRef)`, each a `ua_metatx` job at fee 0. The flat builder
/// (`mtxExecuteAsOwnerRaw`, MD-11 (a)) is refused by name, nothing sent.
#[tokio::test]
#[ignore]
async fn mandate_payment_relayed_by_an_eoa_delegate() {
    let chain_id = 31912;
    let (_anvil, rpc) = start_anvil(chain_id, 31912).await;
    let (owner, delegate) = (small_key(0x0A11), small_key(0xDE1E)); // neither funded
    let dep = deploy(&rpc, chain_id, key(DEPLOYER).address());
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let built = Command::new("forge")
        .current_dir(sc())
        .args(["build", "src/wallet/MandateWallet.sol"])
        .env("FOUNDRY_PROFILE", "scaas-testnet")
        .status();
    assert!(
        built.expect("forge in PATH").success(),
        "forge build src/wallet/MandateWallet.sol failed"
    );
    let mut code = linked(chain_id, "MandateWallet.sol", "MandateWallet");
    code.extend((owner.address().into_word(), uid, Address::ZERO, false).abi_encode_params());
    let p = ProviderBuilder::new()
        .wallet(EthereumWallet::from(key(DEPLOYER)))
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let tx =
        alloy::network::TransactionBuilder::with_deploy_code(TransactionRequest::default(), code);
    let wallet = p
        .send_transaction(tx)
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap()
        .contract_address
        .unwrap();
    assert_eq!(
        view(&rpc, wallet, registryCall {}).await,
        Address::ZERO,
        "no registry"
    );
    send(
        &rpc,
        &key(DEPLOYER),
        token,
        IToken::transferCall {
            to: wallet,
            value: U256::from(1_000_000u64),
        }
        .abi_encode(),
    )
    .await;
    let (state, _external_pull, mut s) = outbox(chain_id, &rpc, &[token]).await;
    let shop = Address::repeat_byte(0x5e);
    let w = |entry: &str, args: Value, from: Address, batch: U256| {
        json!({"entry": entry, "contract": "wallet", "token": format!("{wallet:#x}"),
        "args": args, "envelope": envelope(from, batch, 0)})
    };
    let t = format!("{token:#x}");
    let set = signed_op(
        &owner,
        w(
            "mtxSetMandate",
            json!({"token": t, "delegate": format!("{:#x}", delegate.address().into_word()),
        "maxPerPayment": "500000", "maxPerPeriod": "800000", "periodSeconds": "86400", "expiry": (now() + 86_400).to_string()}),
            owner.address(),
            U256::from(1),
        ),
        chain_id,
        uid,
    );
    let payee = signed_op(
        &owner,
        w(
            "mtxSetPayee",
            json!({"token": t, "payee": format!("{:#x}", shop.into_word()), "allowed": true}),
            owner.address(),
            U256::from(2),
        ),
        chain_id,
        uid,
    );
    state.lock().unwrap().jobs.extend([
        json!({"id": 1, "kind": "ua_metatx", "op": set}),
        json!({"id": 2, "kind": "ua_metatx", "op": payee}),
    ]);
    run_outbox(&mut s).await;
    for id in [1, 2] {
        assert_eq!(
            report(&state, id)["chain_state"],
            "mined",
            "{}",
            report(&state, id)
        );
    }
    let epoch = view(&rpc, wallet, epochCall { token }).await;
    assert_eq!(epoch, 1);
    // the delegate's payment on the lane of its entryRef, nonce 0; pay-meta-tax T42: its `PayMeta` last, `entryRef` the commitment
    let named = json!({"salt": format!("{:#x}", keccak256(b"invoice 9")), "payNo": format!("{:#x}", keccak256(b"invoice 9")), "save": true});
    let entry_ref = scaas_node::metatx::meta_pay_id(
        &scaas_node::typed::pay_meta_of(
            &scaas_node::typed::parse("PayMeta", &named, "meta").unwrap(),
        )
        .unwrap(),
    );
    let pay = |entry: &str| {
        signed_op(
            &delegate,
            w(
                entry,
                json!({"token": t, "payee": format!("{:#x}", shop.into_word()), "amount": "300000",
        "entryRef": format!("{entry_ref:#x}"), "epoch": epoch.to_string(), "meta": named.clone()}),
                delegate.address(),
                scaas_node::typed::mandate_pay_lane(entry_ref.as_slice()),
            ),
            chain_id,
            uid,
        )
    };
    let n0 = p
        .get_transaction_count(key(RELAYER).address())
        .await
        .unwrap();
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 3, "kind": "ua_metatx", "op": pay("mtxPayUnderMandate")}));
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 3)["chain_state"],
        "mined",
        "{}",
        report(&state, 3)
    );
    assert_eq!(balance(&rpc, token, shop).await, U256::from(300_000u64));
    assert_eq!(balance(&rpc, token, wallet).await, U256::from(700_000u64));
    assert_eq!(
        p.get_transaction_count(key(RELAYER).address())
            .await
            .unwrap(),
        n0 + 1
    );
    // the wallet's own event of the merged path, on the delegate's id
    let rc = p
        .get_transaction_receipt(tx_of(&state, 3).parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        rc.inner.logs().iter().any(|l| l.address() == wallet
            && l.topic0() == Some(&IUALedger::UAMetaTransactionExecuted::SIGNATURE_HASH)
            && l.topics()[1] == delegate.address().into_word()),
        "UAMetaTransactionExecuted of the delegate's id"
    );
    // MD-11 (a): the flat builder is no entry of the node any more
    let mut flat = json!({"entry": "mtxExecuteAsOwnerRaw", "contract": "wallet", "token": format!("{wallet:#x}"),
        "args": {"data": "0x", "nonce": "0", "validUntil": (now() + 300).to_string(), "sig": "0x"}});
    flat["signature"] = json!("0x");
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 4, "kind": "metatx", "op": flat}));
    run_outbox(&mut s).await;
    let r4 = report(&state, 4);
    unreadable(&r4, "UNKNOWN_ENTRY");
    assert_eq!(
        p.get_transaction_count(key(RELAYER).address())
            .await
            .unwrap(),
        n0 + 1,
        "nothing sent"
    );
}

alloy::sol! {
    // the Zether layer's direct entries and views (`IZetherToken`, `ZetherLayer`), `UAMetaTransaction` by its ABI
    struct AccountState { bytes accC; bytes accD; bytes pendingC; bytes pendingD; uint64 accSeq; uint64 pendingSeq; uint64 sendCounter;
        uint64 modeNonce; uint8 mode; }
    struct ZetherEnvelope { bytes32 from; bytes data; uint256 batch; uint256 nonce; uint256 validUntil; uint32 mode; address relayer;
        uint256 fee; address feeRecipient; }
    function accountState(bytes32 ua) external view returns (AccountState);
    function envelopeBinding(ZetherEnvelope m) external view returns (bytes32);
    function mtxShield(bytes32 toUA, uint256 amount) external;
    function mtxRollOver(bytes32 ua, uint256 n) external;
}

/// `zether-cli <cmd>` (clients/zether-prover, `ZETHER_CLI` overrides the path) on the JSON request `req`.
fn zether_cli(cmd: &str, req: &Value) -> Value {
    use std::io::Write;
    let cli = std::env::var("ZETHER_CLI").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../clients/zether-prover/target/release/zether-cli"
        )
        .into()
    });
    let mut c = Command::new(&cli)
        .arg(cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| {
            panic!("{cli}: {e} (cargo build --release --bin zether-cli in clients/zether-prover)")
        });
    c.stdin
        .take()
        .unwrap()
        .write_all(req.to_string().as_bytes())
        .unwrap();
    let out = c.wait_with_output().unwrap();
    assert!(out.status.success(), "zether-cli {cmd} failed");
    serde_json::from_slice(&out.stdout).unwrap()
}

/// A Zether UA of the test key keccak256(`seed`) (its top byte 0: < r), its portable PoP from clientkeys, registered by
/// `deployer`: the key, the UA, the public key's 128 bytes in hex.
async fn zether_ua(
    rpc: &str,
    registry: Address,
    deployer: &PrivateKeySigner,
    seed: &[u8],
) -> (B256, B256, String) {
    let mut x = keccak256(seed);
    x.0[0] = 0;
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let js = format!("import {{ zetherPop }} from '{root}/clients/clientkeys/src/zether.js'; import {{ fromHex }} from '{root}/clients/clientkeys/src/bytes.js';\
        const p = zetherPop('bls12381', fromHex('{x:#x}')); console.log(JSON.stringify({{Y: p.Y, UA: p.UA, pop: p.pop}}));");
    let out = Command::new("node")
        .args(["--input-type=module", "-e", &js])
        .output()
        .expect("node in PATH");
    assert!(
        out.status.success(),
        "clientkeys zetherPop: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let p: Value = serde_json::from_slice(&out.stdout).unwrap();
    let hexb = |v: &Value| {
        Bytes::from(alloy::hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap())
    };
    let ua: B256 = p["UA"].as_str().unwrap().parse().unwrap();
    send(
        rpc,
        deployer,
        registry,
        registerCall {
            kind: 0x0141,
            keyData: hexb(&p["Y"]),
            attrs: UAAttrs {
                pqzKey: Bytes::new(),
                pqzPopHash: B256::ZERO,
                kem: KemKey {
                    scheme: 0,
                    mlkemEk: Bytes::new(),
                    x25519: B256::ZERO,
                },
                kemPkHash: B256::ZERO,
                paymentKems: vec![],
            },
            pop: hexb(&p["pop"]),
            pqzPop: Bytes::new(),
        }
        .abi_encode(),
    )
    .await;
    (x, ua, p["Y"].as_str().unwrap().to_string())
}

/// CTR-ZTH-0051 (R35) through the node: a classical Zether unshield proof bound to the UA binding of an EOA's envelope
/// (`SCAAS-ZETHER-UA-ENVELOPE-V1`, `from` the payer's padded id), relayed as the named merged entry `mtxUnshield(UAEnvelope, …,
/// UASig)` (`UAZetherUnshield`) in a `ua_metatx` job at fee 0: the payer signs with its own key, the proof is the Zether UA's.
/// The binding the client computes equals the token's `envelopeBinding`; the node's digest equals `zether-cli namedCall`'s.
#[tokio::test]
#[ignore]
async fn relayed_zether_proof_under_the_ua_tag() {
    let chain_id = 31913;
    let (_anvil, rpc) = start_anvil(chain_id, 31913).await;
    let deployer = key(DEPLOYER);
    let dep = deploy_with(&rpc, chain_id, deployer.address(), true);
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let factory: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let registry: Address = dep["zether_registry"].as_str().unwrap().parse().unwrap();
    let (x, ua, _) = zether_ua(&rpc, registry, &deployer, b"scaas.e2e.node.zether.x").await;
    // a NORMAL_ZETHER token (BUNDLE, no auditor, scale 1), 1234 shielded to the UA and rolled over
    let c = TokenConfig {
        name: "Zether Node E2E".into(),
        symbol: "zN".into(),
        decimals: 6,
        features: U256::from(1u8),
        initialSupply: U256::from(1_000_000u64),
        initialHolder: deployer.address(),
        conf: ConfidentialConfig {
            shieldScale: U256::from(1u8),
            maxShielded: U256::from(1u64 << 40),
            ..Default::default()
        },
        ..Default::default()
    };
    let t = create(
        &rpc,
        &deployer,
        factory,
        createTokenCall {
            kind: 2,
            version: 1,
            initArgs: c.abi_encode().into(),
            salt: B256::repeat_byte(0x2e),
        }
        .abi_encode(),
    )
    .await;
    send(
        &rpc,
        &deployer,
        t,
        mtxShieldCall {
            toUA: ua,
            amount: U256::from(1_234u64),
        }
        .abi_encode(),
    )
    .await;
    send(
        &rpc,
        &deployer,
        t,
        mtxRollOverCall {
            ua,
            n: U256::from(1u8),
        }
        .abi_encode(),
    )
    .await;
    let st = view(&rpc, t, accountStateCall { ua }).await;
    // the payer EOA's envelope (fee 0, open relayer) and its UA binding under the UA tag, as a client computes it
    let payer = small_key(0xEE0E);
    let from = payer.address().into_word();
    let (batch, valid_until) = (U256::from(7u8), U256::from(now() + 3_600));
    let nonce = view(&rpc, t, IMtxIds::mtxNonceCall { from, batch }).await;
    let binding = keccak256(
        (
            keccak256(b"SCAAS-ZETHER-UA-ENVELOPE-V1"),
            U256::from(chain_id),
            uid,
            t,
            from,
            batch,
            nonce,
            valid_until,
            U256::ZERO,
            Address::ZERO,
            U256::ZERO,
            Address::ZERO,
        )
            .abi_encode_params(),
    );
    let m = ZetherEnvelope {
        from,
        data: Bytes::new(),
        batch,
        nonce,
        validUntil: valid_until,
        mode: 0,
        relayer: Address::ZERO,
        fee: U256::ZERO,
        feeRecipient: Address::ZERO,
    };
    assert_eq!(
        view(&rpc, t, envelopeBindingCall { m }).await,
        binding,
        "the token's envelopeBinding"
    );
    // the prover binds the unshield of 20 to it; `namedCall` gives the typed message and the digest the payer signs
    let block = ProviderBuilder::new()
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap())
        .get_block_number()
        .await
        .unwrap();
    let hx = |b: &Bytes| format!("0x{}", alloy::hex::encode(b));
    let burn = zether_cli(
        "proveBurn",
        &json!({"curve": "bls12381", "key": {"x": format!("{x:#x}")}, "chainId": chain_id,
        "chainUid": format!("{uid:#x}"), "token": format!("{t:#x}"), "sendCounter": st.sendCounter, "accSeq": st.accSeq,
        "validUntilBlock": block + 100_000, "acc": {"C": hx(&st.accC), "D": hx(&st.accD)}, "balance": 1_234, "fee": 0,
        "disclosureMode": "bundle", "auditorMode": "none", "yAud": null, "includeWitness": true, "envelopeBinding": format!("{binding:#x}"),
        "amount": 20, "recipient": format!("{:#x}", deployer.address())}),
    );
    let z = format!("{:#x}", Address::ZERO);
    let env = json!({"from": format!("{from:#x}"), "batch": batch.to_string(), "nonce": nonce.to_string(), "validUntil": valid_until.to_string(),
        "mode": "0", "relayer": z, "fee": "0", "feeRecipient": z});
    let named = zether_cli(
        "namedCall",
        &json!({"op": "UAZetherUnshield", "chainId": chain_id, "chainUid": format!("{uid:#x}"),
        "token": format!("{t:#x}"), "env": env, "payload": burn["payload"], "proof": burn["proof"], "beneficiary": format!("{:#x}", B256::ZERO),
        "amount": "20", "recipient": format!("{:#x}", deployer.address().into_word())}),
    );
    // the node's op: the typed message's envelope fields apart, the rest its named arguments
    let mut args = named["message"].as_object().unwrap().clone();
    let mut envelope = serde_json::Map::new();
    for k in [
        "from",
        "batch",
        "nonce",
        "validUntil",
        "mode",
        "relayer",
        "fee",
        "feeRecipient",
    ] {
        envelope.insert(k.into(), args.remove(k).unwrap());
    }
    envelope["mode"] = json!(0);
    let op = json!({"entry": "mtxUnshield", "contract": "zether", "struct": "UAZetherUnshield", "token": format!("{t:#x}"),
        "envelope": envelope, "args": args});
    let op = signed_op(&payer, op, chain_id, uid);
    let node_digest = scaas_node::typed::Op::parse(&op, None)
        .unwrap()
        .typed
        .digest_on(chain_id, uid)
        .unwrap();
    assert_eq!(
        format!("{node_digest:#x}"),
        named["digest"].as_str().unwrap().to_lowercase(),
        "the node's digest is the prover's"
    );
    let (state, _external_pull, mut s) = outbox(chain_id, &rpc, &[t]).await;
    let public = balance(&rpc, t, deployer.address()).await;
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 1, "kind": "ua_metatx", "op": op}));
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 1)["chain_state"],
        "mined",
        "{}",
        report(&state, 1)
    );
    assert_eq!(
        balance(&rpc, t, deployer.address()).await,
        public + U256::from(20u8),
        "the unshield paid the recipient"
    );
    assert_eq!(
        view(&rpc, t, IMtxIds::mtxNonceCall { from, batch }).await,
        nonce + U256::from(1u8),
        "the payer's lane moved"
    );
    let rc = ProviderBuilder::new()
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap())
        .get_transaction_receipt(tx_of(&state, 1).parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        rc.inner.logs().iter().any(|l| l.topic0()
            == Some(&IUALedger::UAMetaTransactionExecuted::SIGNATURE_HASH)
            && l.topics()[1] == from),
        "UAMetaTransactionExecuted of the payer's id"
    );
    let after = view(&rpc, t, accountStateCall { ua }).await;
    let left = zether_cli(
        "decrypt",
        &json!({"curve": "bls12381", "key": {"x": format!("{x:#x}")}, "ct": {"C": hx(&after.accC), "D": hx(&after.accD)},
        "tableBits": 18, "boundBits": 32}),
    );
    assert_eq!(
        left["amount"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| left["amount"].to_string()),
        "1214",
        "the UA's balance by decryption"
    );
}

/// SAU-0072 on a real Zether token with a real proof: a transfer that names a second auditor C goes through the node and is mined; the
/// entry's record names C, C's list holds it, and the index has C's row. The same job to a payee that is C itself is `dead` by the
/// contract's name, nothing sent. UNAUDITED.
#[tokio::test]
#[ignore]
async fn zether_transfer_with_a_second_auditor_on_anvil() {
    use scaas_node::abi::ISecondAuditor;
    let chain_id = 31971;
    let (_anvil, rpc) = start_anvil(chain_id, 31971).await;
    let deployer = key(DEPLOYER);
    let dep = deploy_with(&rpc, chain_id, deployer.address(), true);
    let at = |k: &str| -> Address { dep[k].as_str().unwrap().parse().unwrap() };
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let registry = at("zether_registry");
    let (x, ua, _) = zether_ua(&rpc, registry, &deployer, b"scaas.e2e.second.from").await;
    let (_, _, y_to) = zether_ua(&rpc, registry, &deployer, b"scaas.e2e.second.to").await;
    let (_, c_ua, y_c) = zether_ua(&rpc, registry, &deployer, b"scaas.e2e.second.c").await;
    let c = TokenConfig {
        name: "Zether Second E2E".into(),
        symbol: "zS".into(),
        decimals: 6,
        features: U256::from(1u8),
        initialSupply: U256::from(1_000_000u64),
        initialHolder: deployer.address(),
        conf: ConfidentialConfig {
            shieldScale: U256::from(1u8),
            maxShielded: U256::from(1u64 << 40),
            ..Default::default()
        },
        ..Default::default()
    };
    let call = createTokenCall {
        kind: 2,
        version: 1,
        initArgs: c.abi_encode().into(),
        salt: B256::repeat_byte(0x2f),
    };
    let t = create(&rpc, &deployer, at("token_factory"), call.abi_encode()).await;
    let shield = mtxShieldCall {
        toUA: ua,
        amount: U256::from(1_000u64),
    };
    let roll = mtxRollOverCall {
        ua,
        n: U256::from(1u8),
    };
    for data in [shield.abi_encode(), roll.abi_encode()] {
        send(&rpc, &deployer, t, data).await;
    }
    let st = view(&rpc, t, accountStateCall { ua }).await;
    let pr = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let last_block = pr.get_block_number().await.unwrap() + 100_000;
    let payer = small_key(0xEE2C);
    let from = payer.address().into_word();
    let until = U256::from(now() + 3_600);
    let hx = |b: &[u8]| format!("0x{}", alloy::hex::encode(b));
    let g1 = |v: &Value| {
        let w = &v.as_str().unwrap()[2..];
        assert_eq!(w.len(), 256, "a point is four words");
        json!({"x0": format!("0x{}", &w[..64]), "x1": format!("0x{}", &w[64..128]), "y0": format!("0x{}", &w[128..192]),
            "y1": format!("0x{}", &w[192..])})
    };
    let (z, a0) = (
        format!("{:#x}", B256::ZERO),
        format!("{:#x}", Address::ZERO),
    );
    let pay_id = B256::repeat_byte(0x3d);
    // the payment of 300 under lane `batch`, `second` named as its second auditor
    let op = |batch: u64, second: B256| {
        let (rpc, payer, y_to, y_c, st) = (&rpc, &payer, &y_to, &y_c, &st);
        let (g1, hx, z, a0) = (&g1, &hx, &z, &a0);
        async move {
            let m = ZetherEnvelope {
                from,
                data: Bytes::new(),
                batch: U256::from(batch),
                nonce: U256::ZERO,
                validUntil: until,
                mode: 0,
                relayer: Address::ZERO,
                fee: U256::ZERO,
                feeRecipient: Address::ZERO,
            };
            let binding = view(rpc, t, envelopeBindingCall { m }).await;
            let b = zether_cli(
                "second-transfer",
                &json!({"key": {"x": format!("{x:#x}")}, "chainId": chain_id, "chainUid": format!("{uid:#x}"),
                "token": format!("{t:#x}"), "envelopeBinding": format!("{binding:#x}"), "sendCounter": st.sendCounter,
                "accSeq": st.accSeq, "validUntilBlock": last_block, "accC": hx(&st.accC), "accD": hx(&st.accD), "balance": 1_000,
                "yTo": y_to, "amount": 300, "yC": y_c, "payId": format!("{pay_id:#x}")}),
            );
            let args = json!({"accSeq": st.accSeq.to_string(), "sendCounter": st.sendCounter.to_string(),
                "validUntilBlock": last_block.to_string(), "salt": b["salt"], "beneficiaryUA": z, "decoyFee": "0",
                "yFrom": g1(&b["yFrom"]), "dOut": g1(&b["dOut"]), "cDeb": g1(&b["cDeb"]), "sealedMemo": b["sealedMemo"],
                "legs": [{"yTo": g1(&b["yTo"]), "cOut": g1(&b["cOut"]), "cAud": g1(&b["cAud"]), "dAud": g1(&b["dAud"])}]});
            let op = json!({"entry": "mtxConfidentialTransferSecondAuditor", "contract": "zether", "token": format!("{t:#x}"),
                "envelope": {"from": format!("{from:#x}"), "batch": batch.to_string(), "nonce": "0", "validUntil": until.to_string(),
                    "mode": 0, "relayer": a0, "fee": "0", "feeRecipient": a0},
                "args": {"args": args, "cAud2": [g1(&b["cAud2"])], "auditorUA": z, "auditorCheck": 0,
                    "secondAuditorUA": format!("{second:#x}"), "payId": format!("{pay_id:#x}"), "recordMode": 0, "proof": b["proof"]}});
            signed_op(payer, op, chain_id, uid)
        }
    };
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{t:#x}")],
        ..Default::default()
    }));
    let mut cfg = chain_cfg(chain_id, &rpc, None);
    cfg.max_gas_per_tx = 16_000_000; // the proof's check and the record: 7.4 M
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let chain = Chain::with_signer(&cfg, key(RELAYER)).unwrap();
    let mut s = Submitter::start(chain, external_pull, cfg, "e2e".into(), Default::default())
        .await
        .unwrap();
    let refused = op(1, ua).await;
    let good = op(0, c_ua).await;
    state.lock().unwrap().jobs = vec![
        json!({"id": 1, "kind": "ua_metatx", "op": refused}),
        json!({"id": 2, "kind": "ua_metatx", "op": good}),
    ];
    run_outbox(&mut s).await;
    let r = report(&state, 1);
    assert!(
        r["chain_state"] == "dead" && r["tx_hash"].is_null(),
        "the payer as its own second auditor: {r}"
    );
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("SecondAuditorAsParty"),
        "{r}"
    );
    let r = report(&state, 2);
    assert_eq!(r["chain_state"], "mined", "{r}");
    second_auditor_indexed(&rpc, chain_id, t, c_ua, 1).await;
    let rc = pr.get_transaction_receipt(tx_of(&state, 2).parse().unwrap());
    let rc = rc.await.unwrap().unwrap();
    let named = rc
        .inner
        .logs()
        .iter()
        .find(|l| l.topic0() == Some(&ISecondAuditor::SecondAuditorNamed::SIGNATURE_HASH));
    let r#ref = named.expect("SecondAuditorNamed").topics()[2];
    let rec = view(&rpc, t, ISecondAuditor::secondAuditorOfCall { r#ref }).await;
    assert_eq!(
        (rec.secondAuditorUA, rec.payId, rec.stateCopy, rec.pool),
        (c_ua, pay_id, false, false)
    );
}

// ------------------------------------------------------------------ regulated kinds 8-13 on anvil (plan T35)

alloy::sol! {
    function isFrozen(bytes32 account) external view returns (bool);
}

/// The deploy with the regulated releases and the canonical `ComplianceRegistry` (`DEPLOY_REGULATED`, its admin a UA id since
/// round 3r, CTR-GOV-0023: `COMPLIANCE_ADMIN` the native id of a contract, code set by `anvil_setCode`), a `SmartKeyAccount` of
/// `issuer_key` as the `issuer`, and a kind-8 token with `FREEZE` whose supply is `holder`'s. No list
/// is on: no registry read.
async fn regulated_token(
    chain_id: u64,
    rpc: &str,
    issuer_key: &PrivateKeySigner,
    holder: Address,
) -> (Value, Address, Address) {
    let admin = Address::repeat_byte(0xad);
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let _: Value = p
        .raw_request("anvil_setCode".into(), (admin, "0x00"))
        .await
        .unwrap();
    let sc = sc();
    let status = Command::new("forge")
        .current_dir(sc)
        .args([
            "script",
            "script/Deploy.s.sol",
            "--rpc-url",
            rpc,
            "--broadcast",
            "--slow",
            "--silent",
            "--disable-code-size-limit",
            "--sender",
            DEPLOYER_ADDRESS,
        ])
        .env("PRIVATE_KEY", DEPLOYER)
        .env("DEMO_SUPPLY", "1000000000000")
        .env("DEMO_HOLDER", format!("{holder:#x}"))
        .env("FOUNDRY_PROFILE", "scaas-testnet")
        .env("DEPLOY_REGULATED", "true")
        // owner X1: the registry's txGasCap, the deploy book's value; a local anvil applies EIP-7825's 2^24
        .env("TX_GAS_CAP", "16777216")
        .env("COMPLIANCE_ADMIN", format!("{:#x}", admin.into_word()))
        .env("DEPLOY_NAME", book_name(chain_id))
        .status()
        .expect("forge in PATH");
    assert!(status.success(), "forge script failed");
    let dep: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{sc}/deployments/{}.json", book_name(chain_id))).unwrap(),
    )
    .unwrap();
    assert!(
        dep["implementation_normal_regulated"].is_string()
            && dep["compliance_registry"].is_string(),
        "{dep}"
    );
    let deployer = key(DEPLOYER);
    let factory: Address = dep["smart_key_account_factory"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let first = SubjectKey {
        kind: 2,
        x: issuer_key.address().into_word(),
        y: B256::ZERO,
        rpIdHash: B256::ZERO,
        originHash: B256::ZERO,
    };
    let issuer = create(
        rpc,
        &deployer,
        factory,
        deployCall {
            firstKey: first,
            guardian: Address::repeat_byte(0x6a),
        }
        .abi_encode(),
    )
    .await;
    let f: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let c = TokenConfig {
        name: "SCaaS Regulated".into(),
        symbol: "bREG".into(),
        decimals: 6,
        features: U256::from(1u64 << 5), // FREEZE
        owner: deployer.address().into_word(),
        roles: Roles {
            issuer: issuer.into_word(),
            ..Default::default()
        },
        initialSupply: U256::from(1_000_000u64),
        initialHolder: holder,
        reg: RegulatedParams {
            termsHash: B256::repeat_byte(0x7e),
            ..Default::default()
        },
        ..Default::default()
    };
    let t = create(
        rpc,
        &deployer,
        f,
        createTokenCall {
            kind: 8,
            version: 1,
            initArgs: c.abi_encode().into(),
            salt: B256::repeat_byte(0x35),
        }
        .abi_encode(),
    )
    .await;
    let id = view(
        rpc,
        t,
        IERC165::supportsInterfaceCall {
            id: scaas_node::abi::regulated_interface_id().into(),
        },
    )
    .await;
    assert!(
        id,
        "a kind-8 token answers type(IRegulatedToken).interfaceId (the node's XOR)"
    );
    (dep, t, issuer)
}

/// A contract's EIP-712 domain separator from its own `eip712Domain()` (the five SCaaS fields).
async fn separator(rpc: &str, c: Address) -> B256 {
    let d = view(rpc, c, scaas_node::abi::IToken::eip712DomainCall {}).await;
    keccak256((keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"),
        keccak256(d.name.as_bytes()), keccak256(d.version.as_bytes()), d.chainId, d.verifyingContract, d.salt).abi_encode())
}

/// The router's `mtxFreeze` (`mtx<Op>`, op `UA<Op>`), or another of the eight, signed by the issuer account through ERC-1271, on the
/// target's lane. A `SmartKeyAccount` answers ERC-1271 by ERC-7739 only (B P3-2, CTR-ACC-0002): its owner key signs
/// `TypedDataSign{contents: the router's struct, the account's domain}` under the router's separator, in the account's
/// `(keyIndex, proof, sig)` form, then `app ‖ contents ‖ contentsDescription ‖ uint16(len)` (the router's type string).
#[allow(clippy::too_many_arguments)]
async fn issuer_op(
    rpc: &str,
    entry: &str,
    args: Value,
    issuer: Address,
    owner: &PrivateKeySigner,
    router: Address,
    token: Address,
    nonce: u64,
) -> Value {
    // the target's chain word, every role holder's op's last field (CTR-GOV-0028 Change, round 3zb + 3zc)
    let mut args = args;
    args["chainUid"] = json!(format!(
        "{:#x}",
        view(rpc, token, pqz3f::chainUidCall {}).await
    ));
    let mut op = json!({"entry": entry, "contract": "gov_router", "token": format!("{router:#x}"), "args": args,
        "envelope": envelope(issuer, U256::from_be_slice(token.as_slice()), nonce),
        "auth": {"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)), "members": []}});
    let p = scaas_node::typed::Op::parse(&op, None).unwrap();
    let sig = sign_7739(
        rpc,
        owner,
        issuer,
        router,
        &p.row.type_string(),
        p.typed.struct_hash.unwrap(),
    )
    .await;
    op["auth"]["signature"] = json!(format!("0x{}", alloy::hex::encode(sig)));
    op
}

/// A `SmartKeyAccount`'s (key 0, secp256k1 `owner`) ERC-7739 signature for the struct `contents` of type `typ` in `app`'s domain
/// (B P3-2, CTR-ACC-0002): `owner` signs `0x1901 ‖ app ‖ hashStruct(TypedDataSign{contents, the account's domain})` in the account's
/// `(keyIndex, proof, sig)` form, then `app ‖ contents ‖ typ ‖ uint16(len)` (implicit contents description).
async fn sign_7739(
    rpc: &str,
    owner: &PrivateKeySigner,
    account: Address,
    app: Address,
    typ: &str,
    contents: B256,
) -> Vec<u8> {
    let name = &typ[..typ.find('(').unwrap()];
    let (sep, acct) = (
        separator(rpc, app).await,
        view(rpc, account, scaas_node::abi::IToken::eip712DomainCall {}).await,
    );
    let th = keccak256(format!("TypedDataSign({name} contents,string name,string version,uint256 chainId,address verifyingContract,\
bytes32 salt){typ}"));
    let tds = keccak256(
        (
            th,
            contents,
            keccak256(acct.name.as_bytes()),
            keccak256(acct.version.as_bytes()),
            acct.chainId,
            acct.verifyingContract,
            acct.salt,
        )
            .abi_encode(),
    );
    let m = keccak256([&[0x19u8, 0x01][..], sep.as_slice(), tds.as_slice()].concat());
    let ecdsa = owner.sign_hash_sync(&m).unwrap().as_bytes().to_vec();
    let inner = (U256::ZERO, Vec::<B256>::new(), Bytes::from(ecdsa)).abi_encode_params();
    [
        &inner[..],
        sep.as_slice(),
        contents.as_slice(),
        typ.as_bytes(),
        &(typ.len() as u16).to_be_bytes(),
    ]
    .concat()
}

/// Regulated-kinds spec §3.1, §7 (plan T35): the issuer's `mtxFreeze` on the chain's `GovernanceRouter`, a `ua_metatx` job relayed at
/// fee 0 by a lane that holds no role (the issuer a contract, ERC-1271); the token's `isFrozen` reads true, and the indexer
/// sends `AccountFrozen` with an `alert`.
#[tokio::test]
#[ignore]
async fn regulated_freeze_relayed_by_router() {
    let chain_id = 31914;
    let (_anvil, rpc) = start_anvil(chain_id, 31914).await;
    let (owner, holder) = (small_key(0x35A), small_key(0x35B));
    let (dep, token, issuer) = regulated_token(chain_id, &rpc, &owner, holder.address()).await;
    let router: Address = dep["governance_router"].as_str().unwrap().parse().unwrap();
    let a = holder.address().into_word();
    let op = issuer_op(&rpc, "mtxFreeze", json!({"target": format!("{token:#x}"), "account": format!("{a:#x}"),
        "ref": format!("{:#x}", B256::repeat_byte(0x5e)), "recordId": format!("{:#x}", B256::ZERO)}), issuer, &owner, router, token, 0).await;
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let cfg = ChainCfg {
        governance_routers: vec![router],
        ..chain_cfg(chain_id, &rpc, None)
    };
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
        external_pull.clone(),
        cfg.clone(),
        "e2e-reg-0".into(),
        Default::default(),
    )
    .await
    .unwrap();
    assert!(!view(&rpc, token, isFrozenCall { account: a }).await);
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 1, "kind": "ua_metatx", "op": op}));
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 1)["chain_state"],
        "mined",
        "{}",
        report(&state, 1)
    );
    assert!(
        view(&rpc, token, isFrozenCall { account: a }).await,
        "the issuer's freeze ran through the router"
    );
    let ichain = Chain::with_signer(&cfg, key(RELAYER)).unwrap();
    while scaas_node::indexer::step(&ichain, &external_pull, Some(router))
        .await
        .unwrap()
    {}
    let ingested = state.lock().unwrap().ingested.clone();
    let f = ingested
        .iter()
        .find(|e| e["event"] == "AccountFrozen")
        .unwrap_or_else(|| panic!("no AccountFrozen in {ingested:?}"));
    assert_eq!(
        (f["account"].as_str(), f["alert"].as_bool()),
        (Some(format!("{a:#x}").as_str()), Some(true)),
        "{f}"
    );
}

/// Regulated-kinds spec §7 (plan T35): a frozen holder's transfer is refused by name and never `dead` while it may still land: the
/// simulation reverts `Frozen`, the job goes back `queued` with `REGULATED_REFUSED: Frozen(…)` and nothing is sent; after the
/// issuer's `mtxUnfreeze` the same job is relayed and mined.
#[tokio::test]
#[ignore]
async fn regulated_transfer_refused_frozen() {
    let chain_id = 31915;
    let (_anvil, rpc) = start_anvil(chain_id, 31915).await;
    let (owner, holder) = (small_key(0x35C), small_key(0x35D));
    let (dep, token, issuer) = regulated_token(chain_id, &rpc, &owner, holder.address()).await;
    let router: Address = dep["governance_router"].as_str().unwrap().parse().unwrap();
    let a = holder.address().into_word();
    let ref_ = format!("{:#x}", B256::repeat_byte(0x5e));
    let freeze = issuer_op(
        &rpc,
        "mtxFreeze",
        json!({"target": format!("{token:#x}"), "account": format!("{a:#x}"), "ref": ref_,
        "recordId": format!("{:#x}", B256::ZERO)}),
        issuer,
        &owner,
        router,
        token,
        0,
    )
    .await;
    let unfreeze = issuer_op(
        &rpc,
        "mtxUnfreeze",
        json!({"target": format!("{token:#x}"), "account": format!("{a:#x}"), "ref": ref_}),
        issuer,
        &owner,
        router,
        token,
        1,
    )
    .await;
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let cfg = ChainCfg {
        governance_routers: vec![router],
        ..chain_cfg(chain_id, &rpc, None)
    };
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
        external_pull.clone(),
        cfg.clone(),
        "e2e-reg-1".into(),
        Default::default(),
    )
    .await
    .unwrap();
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 1, "kind": "ua_metatx", "op": freeze}));
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 1)["chain_state"],
        "mined",
        "{}",
        report(&state, 1)
    );
    let to = Address::repeat_byte(0x77);
    let m = payment(
        holder.address(),
        to,
        5,
        B256::ZERO,
        U256::from(4),
        0,
        Address::ZERO,
        0,
        Address::ZERO,
    );
    let d = token_domain(&dep, chain_id, token);
    let sent_before = ProviderBuilder::new()
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap())
        .get_transaction_count(key(RELAYER).address())
        .await
        .unwrap();
    let transfer = job(
        2,
        token,
        &m,
        &format!("{:#x}", m.digest(&d)),
        sign(&holder, &d, &m),
    );
    state.lock().unwrap().jobs.push(transfer.clone());
    run_outbox(&mut s).await;
    let r = report(&state, 2);
    assert_eq!(r["chain_state"], "queued", "a refusal, never dead: {r}");
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .starts_with("REGULATED_REFUSED: Frozen("),
        "{r}"
    );
    let sent_after = ProviderBuilder::new()
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap())
        .get_transaction_count(key(RELAYER).address())
        .await
        .unwrap();
    assert_eq!(sent_after, sent_before, "nothing sent");
    state
        .lock()
        .unwrap()
        .jobs
        .push(json!({"id": 3, "kind": "ua_metatx", "op": unfreeze}));
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 3)["chain_state"],
        "mined",
        "{}",
        report(&state, 3)
    );
    state.lock().unwrap().jobs.push(transfer); // the client's queue hands a `queued` job out again
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 2)["chain_state"],
        "mined",
        "the refused job landed after the unfreeze: {}",
        report(&state, 2)
    );
    assert_eq!(balance(&rpc, token, to).await, U256::from(5u8));
}

/// Group 3g (spec 2026-11-06-pqz-key-versions §7.3, T55): a PQZ key rotation's registry half through the node on anvil (no PQZ
/// precompile here, so the registry has no `0x0142` verifier: a version is eligible by this build's set length with its proof
/// bytes stored, KV-2). portable.json's `fndsa512` (a Falcon key, verified on chain): `register` without a PQZ key, then version 0
/// (`setPqzKey(ua, 0, …)`, `storePqzPop(ua, 0, …)`) and version 1 as `call` jobs from named fields, the version a field; version
/// 1 stored without its proof is the pending version (latest 1, current 0); its proof moves current to 1. The indexer's rows
/// carry the pending and the current feed, and the node finds the `UAPqzKeyCurrent` a `PQZ_KEY_ROTATED` needs. UNAUDITED.
#[tokio::test]
#[ignore]
async fn pqz_rotation_on_anvil() {
    use scaas_node::abi::IUARegistry;
    let chain_id = 31916;
    let (_anvil, rpc) = start_anvil(chain_id, 31916).await;
    let dep = deploy(&rpc, chain_id, key(DEPLOYER).address());
    let registry: Address = dep["ua_registry"].as_str().unwrap().parse().unwrap();
    let p: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{}/../vectors/ua/portable.json", sc())).unwrap(),
    )
    .unwrap();
    let named = |table: &str, name: &str| {
        p[table]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap()
            .clone()
    };
    let set = "n2304-kmax4096"; // the committed PqzSet.sol the deploy built
    let (reg, v0, v1) = (
        named("registrations", "fndsa512"),
        named("pqzKeyRecords", &format!("fndsa512/{set}")),
        named("pqzKeyVersions", &format!("fndsa512/v1/{set}")),
    );
    let ua: B256 = reg["ua"].as_str().unwrap().parse().unwrap();

    let state = Arc::new(Mutex::new(FakeExternalPull::default()));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let mut cfg = chain_cfg(chain_id, &rpc, None);
    cfg.ua_registries = vec![registry];
    cfg.max_gas_per_tx = 64_000_000; // a Falcon registration with its KEM key, the SCaaS testnet's relayer cap
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
        external_pull,
        cfg.clone(),
        "e2e-pqzver".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let until = (now() + 300).to_string();
    let mut id = 0;
    let mut job = |entry: &str, args: Value| {
        id += 1;
        let mut a = args;
        a.as_object_mut().unwrap().remove("entry");
        state.lock().unwrap().jobs.push(json!({"id": id, "kind": "call", "op": {"entry": entry, "token": format!("{registry:#x}"),
            "validUntil": until, "args": a}}));
        id
    };
    let last = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .cloned()
            .unwrap_or_default()
    };
    let mined = |id: i64| last(id)["chain_state"] == "mined";
    let key_of = || async { view(&rpc, registry, IUARegistry::pqzKeyOfCall { ua }).await };
    let latest = || async { view(&rpc, registry, IUARegistry::pqzKeyLatestCall { ua }).await };

    let r = job("register", reg["args"].clone());
    run_outbox(&mut s).await;
    assert!(mined(r), "register fndsa512: {}", last(r));
    let mut a0 = v0["args"].clone();
    a0["version"] = json!("0");
    let (k0, s0) = (
        job("setPqzKey", a0),
        job(
            "storePqzPop",
            json!({"ua": format!("{ua:#x}"), "version": "0",
        "pqzPop": named("registrations", &format!("mldsa65/{set}"))["pqzPop"]}),
        ),
    );
    run_outbox(&mut s).await;
    assert!(
        mined(k0) && mined(s0),
        "version 0 through the node: {} {}",
        last(k0),
        last(s0)
    );
    assert_eq!(
        (key_of().await.version, latest().await),
        (0, 0),
        "version 0 current"
    );
    let mut a1 = v1["args"].clone();
    a1["version"] = json!("1"); // the node's uint64 is a decimal string (job-api.md), the vector's a number
    let k1 = job("setPqzKey", a1);
    run_outbox(&mut s).await;
    assert!(mined(k1), "version 1 through the node: {}", last(k1));
    let (c, l) = (key_of().await, latest().await);
    assert_eq!(
        (c.version, l),
        (0, 1),
        "version 1 stored without its proof: pending, current stays 0"
    );
    let at = view(&rpc, registry, IUARegistry::pqzKeyAtCall { ua, version: 1 }).await;
    let chain = Chain::with_signer(&cfg, key(RELAYER)).unwrap();
    assert_eq!(
        chain.code_len(at.ptr).await.unwrap(),
        chain.code_len(c.ptr).await.unwrap(),
        "the pending version has this set's length"
    );
    let s1 = job(
        "storePqzPop",
        json!({"ua": format!("{ua:#x}"), "version": "1", "pqzPop": v1["pqzPop"]}),
    );
    run_outbox(&mut s).await;
    assert!(
        mined(s1),
        "version 1's proof through the node: {}",
        last(s1)
    );
    assert_eq!(key_of().await.version, 1, "version 1 current");
    assert!(
        chain
            .pqz_key_current_since(registry, &[ua], 100)
            .await
            .unwrap(),
        "the UAPqzKeyCurrent a PQZ_KEY_ROTATED reads"
    );
    assert!(
        !chain
            .pqz_key_current_since(registry, &[B256::repeat_byte(7)], 100)
            .await
            .unwrap(),
        "another UA has none"
    );
    // the indexer's rows of the registry's events
    let pr = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let head = pr.get_block_number().await.unwrap();
    let logs = pr
        .get_logs(&scaas_node::indexer::pay_filter_with(
            0,
            head,
            &mut vec![],
            None,
            &[registry],
        ))
        .await
        .unwrap();
    let rows = scaas_node::indexer::pqz_key_origin(
        scaas_node::indexer::pay_events(&logs, None),
        &scaas_node::indexer::Line::one(registry),
    );
    let feed = |f: &str| {
        rows.iter()
            .filter(|r| r["feed"] == f && r["ua"] == json!(format!("{ua:#x}")))
            .map(|r| r["version"].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        (feed("pqz_pending"), feed("pqz_current")),
        (vec![json!(0), json!(1)], vec![json!(0), json!(1)]),
        "{rows:?}"
    );
}

// ------------------------------------------------------------------ group 3f: PQZ verifier mode, OFFCHAIN on anvil (T47)

mod pqz3f {
    alloy::sol! {
        // group 3h (T59): `ownTag` after `salt`; the three-key model (CTR-PQZ-0040): `uFrom` after `vAuditor`, the two openings last
        #[derive(Default)]
        struct PqzOpening { bytes mlkemCt; bytes32 x25519Eph; bytes sealedSeed; }
        struct PqzTransferArgs { uint64 p; uint256 validUntilBlock; uint256 shieldIn; bytes32 fromUA; uint64 keyVersion; bytes32 toUA;
            bytes32 beneficiaryUA; bytes16 salt; bytes32 ownTag; bytes u; bytes vTo; bytes vFrom; bytes vAuditor; bytes uFrom;
            bytes sealedMemo; PqzOpening openingTo; PqzOpening openingAuditor; }
        // K3-0003 (CTR-UA-0043): what a scoped key record signs (`setPqzScopedKey` / `storePqzScopedPop`: the node's `IUARegistry`)
        function pqzScopedKeyRecordDigest(bytes32 ua, uint8 keyClass, bytes32 chainUid, address token, uint64 version,
            bytes32 pqzKeyHash, bytes32 pqzPopHash, bytes32 openKemHash, uint64 validUntilBlock) external pure returns (bytes32);
        function chainUid() external view returns (bytes32);
        function transferSingleStatement(PqzTransferArgs t, bytes32 auditorUA, uint64 auditorKeyVersion, uint8 auditorCheck,
            bytes32 binding) external view returns (bytes);
        function pqzRevokeVerifier(bytes32 chainUid_) external; // CTR-GOV-0028: the token's chain word
        function pqzScopedKeyDigest(bytes32 ua, uint8 keyClass, bytes32 chainUid, address token, uint64 version,
            bytes32 pqzKeyHash) external pure returns (bytes32); // what an `R_REG` proof of a scoped key binds
        function implementationOf(uint8 kind, uint64 version) external view returns (address);
        // the token's auditor list (ABS-0003, 0004, 0006), bit 32's holder
        function grantRole(uint8 bit, bytes32 holder, bytes32 chainUid_) external;
        struct ConsentInner { uint16 index; bytes sig; } // `UASig` of the registry, declared here for the selector
        struct ConsentMember { uint16 index; ConsentInner[] members; bytes sig; }
        struct Consent { bytes keyData; bytes signature; ConsentMember[] members; }
        function enrolAuditorUA(bytes32 auditor, Consent consent, bytes32 chainUid_) external;
        function enableAuditor(bytes32 auditorUA, bytes32 chainUid_) external;
        function disableAuditor(bytes32 auditorUA, bytes32 chainUid_) external;
        function setUaAuditor(bytes32 ua, bytes32 auditorUA, bytes32 chainUid_) external;
        function setTokenKindEnabled(uint8 kind, bool on, bytes32 chainUid) external;
        function latestTokenEnvVersion(uint8 kind) external view returns (uint16);
        function latestVersion(uint8 kind) external view returns (uint64);
        function uaAuthDigest(bytes32 ua, bytes32 purposeTag, bytes32 digest) external view returns (bytes32);
        function mtxShield(bytes32 toUA, uint256 amount) external;
        function totalShielded() external view returns (uint256);
        function keyHashOf(uint16 kind, bytes keyData) external pure returns (bytes32);
        // the taxed payment's configuration (PTX-0005, 0006, 0008), the issuer's
        function setConfTaxAccount(bytes32 account, bytes32 chainUid_) external;
        function setConfTaxClass(uint8 taxClass, uint8 taxMode, uint32 rateMinPpm, uint32 rateMaxPpm, bool capped, uint64 floor,
            bytes32 chainUid_) external;
        function setConfMinAmt(uint64 minAmt, bytes32 chainUid_) external;
        function setConfFeeFloors(uint32 feeRatePpm, uint64 feeFloor, bytes32 chainUid_) external;
        // group 3h (T58, T63): the debit record's view
        struct DebitRecordView { address prevBlob; uint64 p; uint16 deltaP; uint8 proofStore; uint64 shieldIn; uint64 keyVersion;
            uint64 prevCounter; bool hasPrev; bytes32 proofHash; }
        function pqzDebitRecord(bytes32 ua, uint64 counter) external view returns (DebitRecordView memory);
    }
}

/// `UAKinds.FNDSA512`: Falcon-512 over the 32-byte `ua_msg` (pure Solidity, `FndsaVerifier`; no precompile).
const UA_FNDSA512: u16 = 0x0132;

/// A plain CREATE of `code` by `from`: the new contract.
async fn deploy_code(rpc: &str, from: &PrivateKeySigner, code: Vec<u8>) -> Address {
    use alloy::network::TransactionBuilder;
    let p = ProviderBuilder::new()
        .wallet(EthereumWallet::from(from.clone()))
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let r = p
        .send_transaction(TransactionRequest::default().with_deploy_code(code))
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(r.status(), "CREATE reverted");
    r.contract_address.unwrap()
}

/// The init code of `out/<name>.sol/<name>.json`, every library linked by placeholder: the base deploy's
/// (`broadcast/Deploy.s.sol/<chain_id>/run-latest.json`) or `extra`'s; with the transitive library closure, leaf first.
fn linked_closure(
    chain_id: u64,
    name: &str,
    extra: &BTreeMap<String, Address>,
) -> (Vec<u8>, Vec<Address>) {
    linked_closure_in(chain_id, None, name, extra)
}

/// As [`linked_closure`] for contract `name` of the artifact file `file` (`<name>.sol` when `None`; a body module sits in
/// its kind's `<Kind>Modules.sol`).
fn linked_closure_in(
    chain_id: u64,
    file: Option<&str>,
    name: &str,
    extra: &BTreeMap<String, Address>,
) -> (Vec<u8>, Vec<Address>) {
    let read = |p: String| -> Value {
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
            .unwrap()
    };
    let run = read(format!(
        "{}/broadcast/Deploy.s.sol/{chain_id}/run-latest.json",
        sc()
    ));
    let mut libs: BTreeMap<String, Address> = run["libraries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            let (path, addr) = l.as_str().unwrap().rsplit_once(':').unwrap();
            (path.to_string(), addr.parse().unwrap())
        })
        .collect();
    libs.extend(extra.iter().map(|(k, v)| (k.clone(), *v)));
    fn walk(
        file: &str,
        name: &str,
        libs: &BTreeMap<String, Address>,
        out: &mut Vec<Address>,
    ) -> Vec<u8> {
        let p = format!("{}/out/{file}/{name}.json", sc());
        let art: Value = serde_json::from_str(
            &std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}")),
        )
        .unwrap();
        let mut code = art["bytecode"]["object"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x")
            .to_string();
        for (path, by) in art["bytecode"]["linkReferences"].as_object().unwrap() {
            for (lib, at) in by.as_object().unwrap() {
                let a = *libs
                    .get(&format!("{path}:{lib}"))
                    .unwrap_or_else(|| panic!("{path}:{lib} not deployed"));
                walk(path.rsplit('/').next().unwrap(), lib, libs, out);
                if !out.contains(&a) {
                    out.push(a);
                }
                for o in at.as_array().unwrap() {
                    let i = 2 * o["start"].as_u64().unwrap() as usize;
                    code.replace_range(i..i + 40, &alloy::hex::encode(a));
                }
            }
        }
        alloy::hex::decode(code).unwrap()
    }
    let mut closure = Vec::new();
    let code = walk(
        file.unwrap_or(&format!("{name}.sol")),
        name,
        &libs,
        &mut closure,
    );
    (code, closure)
}

/// Every library the artifacts `roots` (file, contract) link and the base deploy did not write, deployed by `from`, a library
/// after the ones it links itself: the `extra` of [`linked_closure`].
async fn deploy_missing_libs(
    rpc: &str,
    chain_id: u64,
    from: &PrivateKeySigner,
    roots: &[(String, String)],
) -> BTreeMap<String, Address> {
    let read = |p: String| -> Value {
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
            .unwrap()
    };
    let run = read(format!(
        "{}/broadcast/Deploy.s.sol/{chain_id}/run-latest.json",
        sc()
    ));
    let mut seen: Vec<String> = run["libraries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap().rsplit_once(':').unwrap().0.into())
        .collect();
    /// Post-order: `out` gets a library after every library it links.
    fn walk(file: &str, name: &str, seen: &mut Vec<String>, out: &mut Vec<(String, String)>) {
        let p = format!("{}/out/{file}/{name}.json", sc());
        let art: Value = serde_json::from_str(
            &std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}")),
        )
        .unwrap();
        for (path, by) in art["bytecode"]["linkReferences"].as_object().unwrap() {
            for lib in by.as_object().unwrap().keys() {
                let id = format!("{path}:{lib}");
                if !seen.contains(&id) {
                    seen.push(id.clone());
                    walk(path.rsplit('/').next().unwrap(), lib, seen, out);
                    out.push((id, lib.clone()));
                }
            }
        }
    }
    let mut order = Vec::new();
    for (file, name) in roots {
        walk(file, name, &mut seen, &mut order);
    }
    let mut extra = BTreeMap::new();
    for (id, lib) in order {
        let file = id.rsplit(['/', ':']).nth(1).unwrap().to_string();
        let (code, _) = linked_closure_in(chain_id, Some(&file), &lib, &extra);
        extra.insert(id, deploy_code(rpc, from, code).await);
    }
    extra
}

/// T66b §4.5: `kind`'s body modules as (artifact file, contract) in its `implArgs` order, from the generated
/// `script/KindModules.sol` (`kindModuleNames`, the list DeployBase reads).
fn kind_module_names(kind: u8) -> Vec<(String, String)> {
    let src = std::fs::read_to_string(format!("{}/script/KindModules.sol", sc())).unwrap();
    let at = src
        .find(&format!("if (kind == {kind}) {{"))
        .unwrap_or_else(|| panic!("kind {kind} in KindModules.sol"));
    let body = &src[at..at + src[at..].find("return n;").unwrap()];
    body.split('"')
        .skip(1)
        .step_by(2)
        .map(|q| {
            let (f, n) = q.split_once(':').unwrap();
            (f.to_string(), n.to_string())
        })
        .collect()
}

/// `kind`'s body modules for `factory` (`core`: the kind's constructor argument, "" on 0-5), each a plain CREATE, its
/// libraries linked as `linked_closure`; the modules and the union of their link closures.
async fn kind_modules(
    rpc: &str,
    chain_id: u64,
    from: &PrivateKeySigner,
    factory: Address,
    kind: u8,
    core: Bytes,
    extra: &BTreeMap<String, Address>,
) -> (Vec<Address>, Vec<Address>) {
    let (mut ms, mut libs) = (Vec::new(), Vec::new());
    for (file, name) in kind_module_names(kind) {
        let (mut code, closure) = linked_closure_in(chain_id, Some(&file), &name, extra);
        code.extend((factory, core.clone()).abi_encode_params());
        ms.push(deploy_code(rpc, from, code).await);
        libs.extend(
            closure
                .into_iter()
                .filter(|l| !libs.contains(l))
                .collect::<Vec<_>>(),
        );
    }
    (ms, libs)
}

/// The typed `PqzAuth` digest of a debit statement (`PqzCore.authDigest`, pqz-core `pqz-vectors`'s `auth_digest`): the typehash,
/// `op`, the 640 header bytes, `bodyHash = keccak256(stmt[640..])`, `proofHash = keccak256(proof)`, in the token's domain (the header's chainId, token, chainUid).
/// `named`: the auditor a payment names, its UA, key version and flag (ABS-0001), zero words for none.
fn pqz_auth_digest(op: u8, stmt: &[u8], proof: &[u8], named: (B256, u64, u8)) -> B256 {
    const T: &[u8] = b"PqzAuth(uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,\
bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,\
bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 bodyHash,\
bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck)";
    let mut o = [0u8; 32];
    o[31] = op;
    let h = keccak256(
        [
            &keccak256(T)[..],
            &o[..],
            &stmt[..640],
            &keccak256(&stmt[640..])[..],
            &keccak256(proof)[..],
            &(named.0, named.1, U256::from(named.2)).abi_encode(),
        ]
        .concat(),
    );
    in_domain_of(stmt, h)
}

/// The EIP-712 digest of struct hash `h` in the domain of statement `stmt`'s token (its header's chainId, token, chainUid).
fn in_domain_of(stmt: &[u8], h: B256) -> B256 {
    let d = keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)");
    let domain = keccak256(
        [
            &d[..],
            &keccak256(b"SCaaS PqzToken")[..],
            &keccak256(b"1")[..],
            &stmt[64..96],
            &stmt[96..128],
            &stmt[512..544],
        ]
        .concat(),
    );
    keccak256([&[0x19, 0x01][..], &domain[..], &h[..]].concat())
}

/// The typed `PqzTaxAuth` digest of a taxed statement (`PqzTaxLib.authDigest`): the node's own row gives the type string, then
/// op 16, the 1,024 header and block bytes, the class, `keccak256(stmt[1024..])`, `keccak256(proof)`, no named auditor.
fn pqz_tax_auth_digest(class: u8, stmt: &[u8], proof: &[u8]) -> B256 {
    let row = scaas_node::typed::rows()
        .iter()
        .find(|r| r.name == "PqzTaxAuth")
        .unwrap();
    let fields: Vec<String> = row.fields.iter().map(|(t, n)| format!("{t} {n}")).collect();
    let word = |x: u8| U256::from(x).to_be_bytes::<32>();
    let h = keccak256(
        [
            &keccak256(format!("PqzTaxAuth({})", fields.join(",")))[..],
            &word(16)[..],
            &stmt[..1024],
            &word(class)[..],
            &keccak256(&stmt[1024..])[..],
            &keccak256(proof)[..],
            &[0; 96],
        ]
        .concat(),
    );
    in_domain_of(stmt, h)
}

/// A fresh `fndsa512` UA (the PQ signer a PQZ key needs, verified in Solidity on anvil) registered with an unproven PQZ key of the
/// set's length and its proof bytes stored unchecked (no `pqz-mlwe` verifier on this registry; an `OFFCHAIN` token accepts it).
struct PqHolder {
    ua: B256,
    pk: Vec<u8>,
    sk: pqcrypto_falcon::falconpadded512::SecretKey,
}

impl PqHolder {
    async fn register(
        rpc: &str,
        registry: Address,
        deployer: &PrivateKeySigner,
        pqz_key: Vec<u8>,
        pqz_pop: Vec<u8>,
    ) -> Self {
        use pqcrypto_falcon::falconpadded512 as falcon;
        use pqcrypto_traits::sign::PublicKey as _;
        let (pk, sk) = falcon::keypair();
        let pk = pk.as_bytes().to_vec();
        let ua = view(
            rpc,
            registry,
            uaOfCall {
                kind: UA_FNDSA512,
                keyData: pk.clone().into(),
            },
        )
        .await;
        let no_kem = KemKey {
            scheme: 0,
            mlkemEk: Default::default(),
            x25519: B256::ZERO,
        };
        let krh = view(
            rpc,
            registry,
            kemRecordHashCall {
                ua,
                version: 0,
                kem: no_kem.clone(),
            },
        )
        .await;
        // the registry's own key hash of a PQZ key (`keyHashOf(pqz-mlwe, key)`, not its keccak)
        // no key: both words 0 (a holder with scoped keys only)
        let (kh, ph) = if pqz_key.is_empty() {
            (B256::ZERO, B256::ZERO)
        } else {
            let kind = 0x0142;
            let key_data = pqz_key.clone().into();
            (
                view(
                    rpc,
                    registry,
                    pqz3f::keyHashOfCall {
                        kind,
                        keyData: key_data,
                    },
                )
                .await,
                keccak256(&pqz_pop),
            )
        };
        let rd = view(
            rpc,
            registry,
            registrationDigestCall {
                ua,
                kind: UA_FNDSA512,
                pqzKeyHash: kh,
                kemRecordHash: krh,
                pqzPopHash: ph,
            },
        )
        .await;
        let me = Self { ua, pk, sk };
        let pop = me.sign(rpc, registry, b"scaas.ua.purpose.pop.v2", rd).await;
        send(
            rpc,
            deployer,
            registry,
            registerCall {
                kind: UA_FNDSA512,
                keyData: me.pk.clone().into(),
                attrs: UAAttrs {
                    pqzKey: pqz_key.into(),
                    pqzPopHash: ph,
                    kem: no_kem,
                    kemPkHash: B256::ZERO,
                    paymentKems: vec![],
                },
                pop: pop.into(),
                pqzPop: pqz_pop.into(),
            }
            .abi_encode(),
        )
        .await;
        me
    }

    /// K3-0003: its scoped `version` for `scope` (class 3, the token; the opening off: no KEM key), signed under
    /// `PURPOSE_PQZ_SCOPED_KEY` over the registry's `pqzScopedKeyRecordDigest`, then the proof bytes stored.
    async fn register_scoped(
        &self,
        rpc: &str,
        registry: Address,
        deployer: &PrivateKeySigner,
        (scope, version): (Address, u64),
        pqz_key: Vec<u8>,
        pqz_pop: Vec<u8>,
    ) {
        let kh = view(
            rpc,
            registry,
            pqz3f::keyHashOfCall {
                kind: 0x0142,
                keyData: pqz_key.clone().into(),
            },
        )
        .await;
        let (ph, uid) = (
            keccak256(&pqz_pop),
            view(rpc, registry, pqz3f::chainUidCall {}).await,
        );
        let rd = view(
            rpc,
            registry,
            pqz3f::pqzScopedKeyRecordDigestCall {
                ua: self.ua,
                keyClass: 3,
                chainUid: uid,
                token: scope,
                version,
                pqzKeyHash: kh,
                pqzPopHash: ph,
                openKemHash: B256::ZERO,
                validUntilBlock: u64::MAX,
            },
        )
        .await;
        let sig = self
            .sign(rpc, registry, b"scaas.ua.purpose.pqz-scoped-key.v1", rd)
            .await;
        use scaas_node::abi::IUARegistry as R;
        let no_kem = R::KemKey {
            scheme: 0,
            mlkemEk: Bytes::new(),
            x25519: B256::ZERO,
        };
        send(
            rpc,
            deployer,
            registry,
            R::setPqzScopedKeyCall {
                ua: self.ua,
                scope,
                version,
                pqzKey: pqz_key.into(),
                pqzPopHash: ph,
                openKem: no_kem,
                validUntilBlock: u64::MAX,
                sig: UASig {
                    keyData: Bytes::new(),
                    signature: sig.into(),
                    members: vec![],
                },
            }
            .abi_encode(),
        )
        .await;
        send(
            rpc,
            deployer,
            registry,
            R::storePqzScopedPopCall {
                ua: self.ua,
                scope,
                version,
                pqzPop: pqz_pop.into(),
            }
            .abi_encode(),
        )
        .await;
    }

    /// The Falcon signature over the registry's `uaMessage(fndsa512, purpose, digest)`.
    async fn sign(&self, rpc: &str, registry: Address, purpose: &[u8], digest: B256) -> Vec<u8> {
        use pqcrypto_falcon::falconpadded512 as falcon;
        use pqcrypto_traits::sign::DetachedSignature as _;
        let m = view(
            rpc,
            registry,
            uaMessageCall {
                kind: UA_FNDSA512,
                purposeTag: keccak256(purpose),
                digest,
            },
        )
        .await;
        falcon::detached_sign(m.as_slice(), &self.sk)
            .as_bytes()
            .to_vec()
    }

    /// Its `UASig`: a stored kind's carries the signature only (CTR-UA-0017: `keyData` empty, the key from the record).
    async fn auth(&self, rpc: &str, registry: Address, purpose: &[u8], digest: B256) -> Value {
        let sig = self.sign(rpc, registry, purpose, digest).await;
        json!({"keyData": "0x", "signature": format!("0x{}", alloy::hex::encode(sig)), "members": []})
    }
}

/// An `OFFCHAIN` NORMAL_PQZ token on anvil, from the artifacts (no PQZ precompile here, so only a zero-dep release works): the
/// base stack by the deploy script; the five PQZ libraries and the release (kind 4, `deps = [0]`) on the base factory (notice 0
/// on an e2e chain); the token's verifier the test EOA `verifier` (transferable), owner the deployer; two `fndsa512` holders.
struct OffchainStack {
    _anvil: Anvil,
    rpc: String,
    chain_id: u64,
    uid: B256,
    registry: Address,
    token: Address,
    verifier: PrivateKeySigner,
    from: PqHolder,
    to: PqHolder,
    /// Kind 12's tax account.
    tax: Option<PqHolder>,
    /// The list stack's shared auditor.
    auditor: Option<PqHolder>,
    /// The token's release, the reference verifier's `[releases]`, and the set it is built at.
    release: Address,
    set: String,
    /// The set's ciphertext part lengths (`PqzSet.PK`, `PqzSet.V`).
    pk_len: usize,
    v_len: usize,
}

async fn offchain_stack(chain_id: u64) -> OffchainStack {
    offchain_stack_vf(chain_id, 0).await
}

/// Round 3t (CTR-PQZ-0036): the stack with `verifierFee = verifierFeeMax = vf`.
async fn offchain_stack_vf(chain_id: u64, vf: u64) -> OffchainStack {
    offchain_stack_of(chain_id, vf, 4, false, 0).await
}

/// The stack of `kind` 4 (`NormalPqzToken`), or 12 (`NormalPqzRegulatedToken`, the taxed confidential payment's): the deployer
/// is its issuer too, and a third holder is the tax account. `list`: the token has a shared auditor (mode OPTIONAL) and bit 32,
/// which the deployer holds, and no holder has a PQZ key yet (the test registers real ones, [`RealPqz::scoped`]). `carry`: the
/// token's `pqzProofCarry` (1: a debit names its proof by the hash, CTR-PQZ-0082).
async fn offchain_stack_of(
    chain_id: u64,
    vf: u64,
    kind: u8,
    list: bool,
    carry: u8,
) -> OffchainStack {
    let deployer = key(DEPLOYER);
    let (anvil, rpc) = start_anvil(chain_id, chain_id as u16).await;
    let dep = deploy(&rpc, chain_id, deployer.address());
    let at = |k: &str| -> Address {
        dep[k]
            .as_str()
            .unwrap_or_else(|| panic!("{k}"))
            .parse()
            .unwrap()
    };
    let (factory, registry) = (at("token_factory"), at("ua_registry"));
    let face = if kind == 12 {
        "NormalPqzRegulatedToken"
    } else {
        "NormalPqzToken"
    };
    let mut roots = kind_module_names(kind);
    roots.push((format!("{face}.sol"), face.to_string()));
    let extra = deploy_missing_libs(&rpc, chain_id, &deployer, &roots).await;
    let (code, mut libs) = linked_closure(chain_id, face, &extra);
    // spec 2026-11-05-regulated-kinds §5: the pinned registry code hash of a regulated kind; this token names no registry
    let codehash = B256::repeat_byte(0xc0);
    let core: Bytes = if kind == 12 {
        codehash.abi_encode().into()
    } else {
        Bytes::new()
    };
    // T66b §4.5: the kind's body modules, their link closures beside the face's, the modules pinned after the libraries
    let (ms, mlibs) = kind_modules(&rpc, chain_id, &deployer, factory, kind, core, &extra).await;
    libs.extend(
        mlibs
            .into_iter()
            .filter(|l| !libs.contains(l))
            .collect::<Vec<_>>(),
    );
    libs.extend(ms.iter().copied());
    let pr = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let mut hashes = Vec::new();
    for l in &libs {
        hashes.push(keccak256(pr.get_code_at(*l).await.unwrap()));
    }
    let mut env = view(
        &rpc,
        factory,
        tokenEnvOfCall {
            kind: 0,
            envVersion: 1,
        },
    )
    .await;
    (env.deps, env.libs, env.libCodeHashes) = (vec![Address::ZERO], libs, hashes);
    let ev = view(&rpc, factory, pqz3f::latestTokenEnvVersionCall { kind }).await + 1;
    let chain_uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    send(
        &rpc,
        &deployer,
        factory,
        publishTokenEnvCall {
            kind,
            envVersion: ev,
            chainUid: chain_uid,
            env,
        }
        .abi_encode(),
    )
    .await;
    let ver = view(&rpc, factory, pqz3f::latestVersionCall { kind }).await + 1;
    send(
        &rpc,
        &deployer,
        factory,
        deployTokenImplementationCall {
            kind,
            version: ver,
            envVersion: ev,
            initcode: code.into(),
            implArgs: if kind == 12 {
                RegulatedPqzImplArgs {
                    complianceRegistryCodehash: codehash,
                    modules: ms,
                    secondAuditorBothMaxPayees: U256::from(4),
                }
                .abi_encode()
                .into()
            } else {
                PqzImplArgs {
                    modules: ms,
                    secondAuditorBothMaxPayees: U256::from(4),
                }
                .abi_encode()
                .into()
            },
            chainUid: chain_uid,
        }
        .abi_encode(),
    )
    .await;
    send(
        &rpc,
        &deployer,
        factory,
        pqz3f::setTokenKindEnabledCall {
            kind,
            on: true,
            chainUid: chain_uid,
        }
        .abi_encode(),
    )
    .await;
    let verifier = small_key(0x3f47);
    let auditor = match list {
        true => Some(PqHolder::register(&rpc, registry, &deployer, vec![], vec![]).await),
        false => None,
    };
    let c = TokenConfig {
        name: "SCaaS PQZ OFFCHAIN".into(),
        symbol: "pqOFF".into(),
        decimals: 6,
        // PAYABLE; on kind 12 TAX (23), RELAY_FEE_MIN (33), TAX_ACCOUNT (34)
        features: U256::from(if kind == 12 {
            1u64 | 1 << 23 | 1 << 33 | 1 << 34
        } else if list {
            1 | 1 << 32 // AUDITOR: a token with a list
        } else {
            1
        }),
        owner: deployer.address().into_word(),
        roles: Roles {
            issuer: if kind == 12 {
                deployer.address().into_word()
            } else {
                B256::ZERO
            },
            ..Default::default()
        },
        reg: if kind == 12 {
            RegulatedParams {
                termsHash: B256::repeat_byte(0x7e),
                taxRecipient: Address::repeat_byte(0x7a).into_word(),
                ..Default::default()
            }
        } else {
            Default::default()
        },
        initialSupply: U256::from(1_000_000u64),
        initialHolder: deployer.address(),
        conf: ConfidentialConfig {
            auditorKey: auditor
                .as_ref()
                .map_or(Bytes::new(), |a| a.ua.to_vec().into()),
            auditorMode: if list { 2 } else { 0 },
            shieldScale: U256::from(1u8),
            maxShielded: U256::from(1u64 << 40),
            pqzVerifyMode: 1,
            pqzVerifierUA: verifier.address().into_word(),
            pqzVerifierFixed: false,
            verifierFee: vf,
            verifierFeeMax: vf,
            pqzOwnKey: true,
            pqzProofCarry: carry,
            ..Default::default()
        }, // class 3 (CTR-PQZ-0037), the opening off: the holders' records scoped to the token
        ..Default::default()
    };
    let token = create(
        &rpc,
        &deployer,
        factory,
        createTokenCall {
            kind,
            version: ver,
            initArgs: c.abi_encode().into(),
            salt: B256::repeat_byte(0x3f),
        }
        .abi_encode(),
    )
    .await;
    let cfg = view(
        &rpc,
        token,
        scaas_node::abi::IPqzToken::pqzVerifyConfigCall {},
    )
    .await;
    assert_eq!(
        (cfg.pqzVerifyMode, cfg.verifier, cfg.fixed_),
        (1, verifier.address().into_word(), false),
        "an OFFCHAIN token"
    );
    // the holders: real PQZ keys of this set from portable.json (two different ones), the proof bytes stored unchecked
    let set = std::fs::read_to_string(format!("{}/src/pqz/PqzSet.sol", sc())).unwrap();
    let constant = |n: &str| -> usize {
        let at = format!("uint256 internal constant {n} = ");
        let i = set.find(&at).unwrap_or_else(|| panic!("PqzSet.{n}")) + at.len();
        set[i..i + set[i..].find(';').unwrap()]
            .replace('_', "")
            .trim()
            .parse()
            .unwrap()
    };
    let name = set
        .split("string internal constant NAME = \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let p: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{}/../vectors/ua/portable.json", sc())).unwrap(),
    )
    .unwrap();
    let row = |t: &str, n: &str| {
        p[t].as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == n)
            .unwrap_or_else(|| panic!("{t} {n}"))
            .clone()
    };
    let hexb =
        |v: &Value| alloy::hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap();
    let pop = hexb(&row("registrations", &format!("mldsa65/{name}"))["pqzPop"]);
    let (key_a, key_b) = (
        hexb(&row("pqzKeyRecords", &format!("fndsa512/{name}"))["pqzKey"]),
        hexb(&row("pqzKeyRecords", &format!("mldsa87/{name}"))["pqzKey"]),
    );
    let class1 = |k: &Vec<u8>| match list {
        true => (vec![], vec![]),
        false => (k.clone(), pop.clone()),
    };
    let (k, p) = class1(&key_a);
    let from = PqHolder::register(&rpc, registry, &deployer, k, p).await;
    let (k, p) = class1(&key_b);
    let to = PqHolder::register(&rpc, registry, &deployer, k, p).await;
    // class 3 (K3-0003): each holder's version 0 scoped to the token, the other's portable key (a key is unique per UA, `pqzKeyUsed`;
    // pk_f != pk_t, KV-9), the proof bytes stored unchecked (no 0x0142 verifier on anvil)
    if !list {
        from.register_scoped(&rpc, registry, &deployer, (token, 0), key_b, pop.clone())
            .await;
        to.register_scoped(&rpc, registry, &deployer, (token, 0), key_a, pop.clone())
            .await;
    }
    let tax = if kind == 12 {
        let key = |n: &str| hexb(&row("pqzKeyRecords", &format!("{n}/{name}"))["pqzKey"]);
        let tax =
            PqHolder::register(&rpc, registry, &deployer, key("fndsa1024"), pop.clone()).await;
        tax.register_scoped(
            &rpc,
            registry,
            &deployer,
            (token, 0),
            key("msig-pq-native"),
            pop,
        )
        .await;
        Some(tax)
    } else {
        None
    };
    // NET-ALL-0022: the word derived from block 0's hash and the chain id, the one the registry and the token hold
    let g = pr
        .get_block_by_number(0.into())
        .await
        .unwrap()
        .unwrap()
        .header
        .hash;
    let uid = B256::from(scaas_ua::chain_uid(&g.0, chain_id));
    let release = view(
        &rpc,
        factory,
        pqz3f::implementationOfCall { kind, version: ver },
    )
    .await;
    OffchainStack {
        _anvil: anvil,
        rpc,
        chain_id,
        uid,
        registry,
        token,
        verifier,
        from,
        to,
        tax,
        auditor,
        release,
        set: name,
        pk_len: constant("PK"),
        v_len: constant("V"),
    }
}

/// The empty `PqzOpening` (a token with the opening off; CTR-PQZ-0040).
fn no_opening() -> Value {
    json!({"mlkemCt": "0x", "x25519Eph": format!("{:#x}", B256::ZERO), "sealedSeed": "0x"})
}

impl OffchainStack {
    /// Op 1 from `from` to `to` (nothing shielded: in `OFFCHAIN` mode the token never checks the proof, the verifier's verdict
    /// does), at the subject's next nonce: the job without `pqz_verdict`, the statement the token builds, the proof.
    async fn transfer_job(&self, id: i64, nonce: u64) -> (Value, Vec<u8>, Vec<u8>) {
        self.transfer_job_tagged(id, nonce, B256::ZERO).await
    }

    /// `transfer_job` with the debit's `ownTag` (group 3h: a named field of the args).
    async fn transfer_job_tagged(
        &self,
        id: i64,
        nonce: u64,
        own_tag: B256,
    ) -> (Value, Vec<u8>, Vec<u8>) {
        self.pay_job(id, nonce, own_tag, None).await
    }

    /// `transfer_job_tagged`; with `real`, the payment names its auditor and its ciphertext and proof are real.
    async fn pay_job(
        &self,
        id: i64,
        nonce: u64,
        own_tag: B256,
        real: Option<&Audited<'_>>,
    ) -> (Value, Vec<u8>, Vec<u8>) {
        use scaas_node::abi::{IPqzToken, UAMetaTransaction};
        let pr = ProviderBuilder::new()
            .connect_reqwest(scaas_rpc::tls::client(), self.rpc.parse().unwrap());
        let block = pr.get_block_number().await.unwrap();
        let lanes = |n: usize, b: u8| -> Vec<u8> {
            (0..n / 8)
                .flat_map(|_| {
                    let mut w = [0u8; 8];
                    w[7] = b;
                    w
                })
                .collect()
        };
        let named = real.map_or((B256::ZERO, 0, 0), |r| r.named);
        let mut t = pqz3f::PqzTransferArgs {
            p: real.map_or(0, |_| 1), // a real balance: the one credit of this stack, the shield

            validUntilBlock: U256::from(block + 200),
            shieldIn: U256::ZERO,
            fromUA: self.from.ua,
            keyVersion: 0,
            toUA: self.to.ua,
            beneficiaryUA: B256::ZERO,
            salt: alloy::primitives::FixedBytes([0x5a; 16]),
            ownTag: own_tag,
            u: lanes(self.pk_len, 1).into(),
            vTo: lanes(self.v_len, 1).into(),
            vFrom: lanes(self.v_len, 1).into(),
            vAuditor: real.map_or(vec![], |_| lanes(self.v_len, 1)).into(),
            uFrom: Bytes::new(),
            sealedMemo: Bytes::new(),
            openingTo: Default::default(),
            openingAuditor: Default::default(),
        };
        let until = now() + 600;
        let m = UAMetaTransaction {
            from: self.from.ua,
            data: Bytes::new(),
            batch: U256::ZERO,
            nonce: U256::from(nonce),
            validUntil: U256::from(until),
            mode: 0,
            relayer: Address::ZERO,
            fee: U256::ZERO,
            feeRecipient: Address::ZERO,
        };
        let binding = view(&self.rpc, self.token, IPqzToken::envelopeBindingCall { m }).await;
        let statement = |t: &pqz3f::PqzTransferArgs| {
            let c = pqz3f::transferSingleStatementCall {
                t: t.clone(),
                auditorUA: named.0,
                auditorKeyVersion: named.1,
                auditorCheck: named.2,
                binding,
            };
            async move { view(&self.rpc, self.token, c).await.to_vec() }
        };
        let mut stmt = statement(&t).await;
        let mut proof = vec![0x9f; 96];
        if let Some(r) = real {
            let c = r.pqz.ask(json!({"do": "encrypt", "seed": r.pqz.seed(self.from.ua, 0), "stmt": hx(&stmt), "amount": r.amount,
                "pkTo": hx(&r.pk_to), "pkAuditor": hx(&r.pk_auditor), "rnd": hx(&keccak256(id.to_be_bytes())[..])}));
            let part = |n: &str| Bytes::from(alloy::hex::decode(c[n].as_str().unwrap()).unwrap());
            (t.u, t.vTo, t.vFrom, t.vAuditor) =
                (part("u"), part("vTo"), part("vFrom"), part("vAuditor"));
            stmt = statement(&t).await;
            let a = r.pqz.ask(json!({"do": "debit", "stmt": hx(&stmt), "wit": c["wit"], "rnd": hx(&keccak256(&stmt)[..])}));
            proof = alloy::hex::decode(a["proof"].as_str().unwrap()).unwrap();
        }
        let pqz_auth = self
            .from
            .auth(
                &self.rpc,
                self.registry,
                b"scaas.ua.purpose.zether-auth.v1",
                pqz_auth_digest(1, &stmt, &proof, named),
            )
            .await;
        let h = |b: &[u8]| format!("0x{}", alloy::hex::encode(b));
        let args = json!({"p": t.p.to_string(), "validUntilBlock": (block + 200).to_string(), "shieldIn": "0", "fromUA": format!("{:#x}", self.from.ua),
            "keyVersion": "0", "toUA": format!("{:#x}", self.to.ua), "beneficiaryUA": format!("{:#x}", B256::ZERO), "salt": h(&[0x5a; 16]),
            "ownTag": format!("{own_tag:#x}"), "u": h(&t.u), "vTo": h(&t.vTo), "vFrom": h(&t.vFrom), "vAuditor": h(&t.vAuditor), "uFrom": "0x",
            "sealedMemo": "0x", "openingTo": no_opening(), "openingAuditor": no_opening()});
        let envelope = json!({"from": format!("{:#x}", self.from.ua), "batch": "0", "nonce": nonce.to_string(), "validUntil": until.to_string(),
            "mode": 0, "relayer": format!("{:#x}", Address::ZERO), "fee": "0", "feeRecipient": format!("{:#x}", Address::ZERO)});
        let mut op = json!({"entry": "mtxConfidentialTransferSingle", "contract": "pqz", "token": format!("{:#x}", self.token),
            // round 3t (CTR-PQZ-0036): an OFFCHAIN debit names its proved fee word, word 256 of the statement the token built
            "envelope": envelope, "args": {"args": args, "auditorUA": format!("{:#x}", named.0), "auditorKeyVersion": named.1.to_string(), "auditorCheck": named.2,
                "proof": h(&proof), "pqzAuth": pqz_auth, "accHint": "0x",
                "pqz_fee": U256::from_be_slice(&stmt[256..288]).to_string()},
            "auth": {"keyData": "0x", "signature": "0x", "members": []}});
        let (w, _) = scaas_node::submit::work_of_op(Some(id), &op, None).unwrap();
        let digest = w.typed.unwrap().digest_on(self.chain_id, self.uid).unwrap();
        op["auth"] = self
            .from
            .auth(
                &self.rpc,
                self.registry,
                b"scaas.ua.purpose.metatx.v1",
                digest,
            )
            .await;
        (
            json!({"id": id, "kind": "ua_metatx", "op": op}),
            stmt,
            proof,
        )
    }

    /// A taxed payment from `from` to `to` in class 1 at 80,000 ppm, no fee leg, no envelope, no auditor (PTX-0031), at nonce
    /// `nonce`: the job without a verdict, and the statement the token's `taxStatement` builds.
    async fn tax_job(&self, id: i64, nonce: u64) -> (Value, Vec<u8>) {
        use scaas_node::abi::{IPqzToken, UAMetaTransaction};
        let pr = ProviderBuilder::new()
            .connect_reqwest(scaas_rpc::tls::client(), self.rpc.parse().unwrap());
        let block = pr.get_block_number().await.unwrap();
        let h = |b: &[u8]| format!("0x{}", alloy::hex::encode(b));
        let part = |n: usize| h(&[0, 0, 0, 0, 0, 0, 0, 1].repeat(n / 8));
        let z = format!("{:#x}", B256::ZERO);
        let ua = |x: B256| format!("{x:#x}");
        let mut args = json!({"p": "0", "validUntilBlock": (block + 200).to_string(), "shieldIn": "0", "fromUA": ua(self.from.ua),
            "keyVersion": "0", "beneficiaryUA": z, "salt": h(&[0x5a; 16]), "ownTag": z, "vFrom": part(self.v_len),
            "payee": ua(self.to.ua), "taxAccount": ua(self.tax.as_ref().unwrap().ua), "feePayee": z, "taxClass": 1,
            "taxRateLo": 80_000, "taxFloor": "0", "taxRateHi": 80_000, "taxCap": "0", "minAmt": "10", "feeRateLo": 0, "feeFloor": "0",
            "payId": ua(B256::repeat_byte(0x1d)), "kemVersionPayee": "0", "kemVersionTax": "0", "uPay": part(self.pk_len),
            "vNet": part(self.v_len), "vTax": part(self.v_len)});
        for k in [
            "uFrom",
            "sealedMemo",
            "envelopePayee",
            "envelopeTax",
            "sealedRef",
            "vNetAuditor",
            "vTaxAuditor",
            "uFee",
            "vFee",
            "vFeeAuditor",
        ] {
            args[k] = json!("0x");
        }
        for k in [
            "openingPayee",
            "openingTax",
            "openingAuditor",
            "openingFeePayee",
            "openingFeeAuditor",
        ] {
            args[k] = no_opening();
        }
        let until = now() + 600;
        let m = UAMetaTransaction {
            from: self.from.ua,
            data: Bytes::new(),
            batch: U256::ZERO,
            nonce: U256::from(nonce),
            validUntil: U256::from(until),
            mode: 0,
            relayer: Address::ZERO,
            fee: U256::ZERO,
            feeRecipient: Address::ZERO,
        };
        let binding = view(&self.rpc, self.token, IPqzToken::envelopeBindingCall { m }).await;
        // `taxStatement(t, auditorUA, auditorKeyVersion, auditorCheck, binding)`, no auditor named
        use alloy::dyn_abi::DynSolValue as V;
        let t = scaas_node::typed::parse("PqzPayWithTaxArgs", &args, "args").unwrap();
        let word = |x: B256| V::FixedBytes(x, 32);
        let zero = |bits| V::Uint(U256::ZERO, bits);
        let tail = V::Tuple(vec![t, word(B256::ZERO), zero(64), zero(8), word(binding)]);
        let sig = format!(
            "taxStatement({},bytes32,uint64,uint8,bytes32)",
            scaas_node::typed::abi_of("PqzPayWithTaxArgs")
        );
        let data = [
            &keccak256(sig)[..4],
            &tail.abi_encode_sequence().unwrap()[..],
        ]
        .concat();
        let out = pr
            .call(
                TransactionRequest::default()
                    .to(self.token)
                    .input(Bytes::from(data).into())
                    .gas_limit(60_000_000),
            )
            .await
            .unwrap();
        let stmt = Bytes::abi_decode(&out).unwrap().to_vec();
        let proof = vec![0x9f; 96];
        let pqz_auth = self
            .from
            .auth(
                &self.rpc,
                self.registry,
                b"scaas.ua.purpose.pqz-tax-auth.v1",
                pqz_tax_auth_digest(1, &stmt, &proof),
            )
            .await;
        let a0 = format!("{:#x}", Address::ZERO);
        let mut op = json!({"entry": "mtxConfidentialPayWithTax", "contract": "pqz", "token": format!("{:#x}", self.token),
            "envelope": {"from": ua(self.from.ua), "batch": "0", "nonce": nonce.to_string(), "validUntil": until.to_string(), "mode": 0,
                "relayer": a0, "fee": "0", "feeRecipient": a0},
            "args": {"args": args, "auditorUA": z, "auditorKeyVersion": "0", "auditorCheck": 0, "proof": h(&proof),
                "pqzAuth": pqz_auth, "accHint": "0x", "pqz_fee": U256::from_be_slice(&stmt[256..288]).to_string()},
            "auth": {"keyData": "0x", "signature": "0x", "members": []}});
        let (w, _) = scaas_node::submit::work_of_op(Some(id), &op, None).unwrap();
        let digest = w.typed.unwrap().digest_on(self.chain_id, self.uid).unwrap();
        op["auth"] = self
            .from
            .auth(
                &self.rpc,
                self.registry,
                b"scaas.ua.purpose.metatx.v1",
                digest,
            )
            .await;
        (json!({"id": id, "kind": "ua_metatx", "op": op}), stmt)
    }

    /// A transfer of `from` to `to` with the tax account's holder as its second auditor C, at nonce `nonce`, on a `HASH` token: the
    /// job names its proof by the hash and brings its own verdict (SAU-0072, CTR-PQZ-0082).
    async fn second_job(&self, id: i64, nonce: u64, pay_id: B256) -> Value {
        use alloy::dyn_abi::DynSolValue as V;
        use scaas_node::abi::{IPqzToken, ISecondAuditor, UAMetaTransaction};
        let pr = ProviderBuilder::new()
            .connect_reqwest(scaas_rpc::tls::client(), self.rpc.parse().unwrap());
        let block = pr.get_block_number().await.unwrap();
        let h = |b: &[u8]| format!("0x{}", alloy::hex::encode(b));
        let part = |n: usize| h(&[0, 0, 0, 0, 0, 0, 0, 1].repeat(n / 8));
        let (z, c) = (B256::ZERO, self.tax.as_ref().unwrap().ua);
        let args = json!({"p": "0", "validUntilBlock": (block + 200).to_string(), "shieldIn": "0", "fromUA": self.from.ua,
            "keyVersion": "0", "beneficiaryUA": z, "decoyFee": "0", "salt": h(&[0x5a; 16]), "ownTag": z, "u": [part(self.pk_len)],
            "legs": [{"ua": self.to.ua, "v": part(self.v_len), "vAuditor": "0x"}], "vFrom": part(self.v_len), "sealedMemo": "0x"});
        let second = json!({"auditorUA": z, "auditorKeyVersion": "0", "auditorCheck": 0, "secondAuditorUA": c,
            "secondAuditorKeyVersion": "0", "vSecondAuditor": [part(self.v_len)], "uFrom": "0x", "openingTo": no_opening(),
            "openingAuditor": no_opening(), "openingSecondAuditor": no_opening(), "payId": pay_id, "recordMode": 1});
        let until = now() + 600;
        let m = UAMetaTransaction {
            from: self.from.ua,
            data: Bytes::new(),
            batch: U256::ZERO,
            nonce: U256::from(nonce),
            validUntil: U256::from(until),
            mode: 0,
            relayer: Address::ZERO,
            fee: U256::ZERO,
            feeRecipient: Address::ZERO,
        };
        let binding = view(&self.rpc, self.token, IPqzToken::envelopeBindingCall { m }).await;
        let parsed = |t: &str, v: &Value| scaas_node::typed::parse(t, v, "args").unwrap();
        let call = V::Tuple(vec![
            parsed("PqzMultiArgs", &args),
            parsed("PqzSecondAuditorArgs", &second),
            V::Bytes(vec![]),
            V::FixedBytes(binding, 32),
        ]);
        let sig = format!(
            "transferSecondAuditorStatement({},{},bytes,bytes32)",
            scaas_node::typed::abi_of("PqzMultiArgs"),
            scaas_node::typed::abi_of("PqzSecondAuditorArgs")
        );
        let data = [
            &keccak256(sig)[..4],
            &call.abi_encode_sequence().unwrap()[..],
        ]
        .concat();
        let call = TransactionRequest::default()
            .to(self.token)
            .input(Bytes::from(data).into())
            .gas_limit(60_000_000);
        let stmt = Bytes::abi_decode(&pr.call(call).await.unwrap()).unwrap();
        let proof = vec![0x9f; 96];
        // the payer's `PqzSecondAuditorAuth` (SAU-0031): op 18, the header, the two hashes, no state's auditor, then C's words
        let rows = scaas_node::typed::rows().iter();
        let row = { rows }.find(|r| r.name == "PqzSecondAuditorAuth").unwrap();
        let fields: Vec<String> = row.fields.iter().map(|(t, n)| format!("{t} {n}")).collect();
        let word = |x: u8| U256::from(x).to_be_bytes::<32>();
        let auth = keccak256(
            [
                &keccak256(format!("PqzSecondAuditorAuth({})", fields.join(",")))[..],
                &word(18)[..],
                &stmt[..640],
                &keccak256(&stmt[640..])[..],
                &keccak256(&proof)[..],
                &[0; 96],
                &c[..],
                &word(0)[..],
                &pay_id[..],
                &word(1)[..],
            ]
            .concat(),
        );
        let sign =
            |purpose: &'static [u8], d: B256| self.from.auth(&self.rpc, self.registry, purpose, d);
        let auth = in_domain_of(&stmt, auth);
        let pqz_auth = sign(b"scaas.ua.purpose.zether-auth.v1", auth).await;
        let psid = ISecondAuditor::secondAuditorPsidCall {};
        let psid = view(&self.rpc, self.token, psid).await;
        let a0 = Address::ZERO;
        let mut op = json!({"entry": "mtxConfidentialTransferSecondAuditor", "contract": "pqz", "token": self.token,
            "envelope": {"from": self.from.ua, "batch": "0", "nonce": nonce.to_string(), "validUntil": until.to_string(), "mode": 0,
                "relayer": a0, "fee": "0", "feeRecipient": a0},
            "args": {"args": args, "second": second, "proof_hash": keccak256(&proof), "pqzAuth": pqz_auth, "accHint": "0x",
                "pqz_fee": U256::from_be_slice(&stmt[256..288]).to_string(),
                "pqz_verdict": self.verdict_under(psid, &stmt, &proof).await},
            "auth": {"keyData": "0x", "signature": "0x", "members": []}});
        let (w, _) = scaas_node::submit::work_of_op(Some(id), &op, None).unwrap();
        let digest = w.typed.unwrap().digest_on(self.chain_id, self.uid).unwrap();
        op["auth"] = sign(b"scaas.ua.purpose.metatx.v1", digest).await;
        json!({"id": id, "kind": "ua_metatx", "op": op})
    }

    /// The verifier EOA's `pqz_verdict` over the token's own statement and the proof at the token's epoch: what a PQZ verifier
    /// (off-chain) signs (spec §11.2); the test makes it, the node never signs.
    async fn verdict(&self, stmt: &[u8], proof: &[u8]) -> Value {
        use scaas_node::abi::IPqzToken;
        let psid = view(&self.rpc, self.token, IPqzToken::proofSystemIdCall {}).await;
        self.verdict_under(psid, stmt, proof).await
    }

    async fn verdict_under(&self, psid: B256, stmt: &[u8], proof: &[u8]) -> Value {
        use scaas_node::abi::IPqzToken;
        let epoch = view(&self.rpc, self.token, IPqzToken::pqzVerifyConfigCall {})
            .await
            .pqzVerifierEpoch;
        let until = now() + 300;
        let pv = json!({"token": format!("{:#x}", self.token), "chainId": self.chain_id.to_string(), "proofSystemId": format!("{psid:#x}"),
            "statementHash": format!("{:#x}", keccak256(stmt)), "proofHash": format!("{:#x}", keccak256(proof)), "pqzVerifierEpoch": epoch,
            "validUntil": until.to_string()});
        let sh = scaas_node::typed::struct_hash_of(
            "PqzVerdict",
            &scaas_node::typed::parse("PqzVerdict", &pv, "v").unwrap(),
        )
        .unwrap();
        let sep = scaas_node::dex::domain("SCaaS PqzToken", self.chain_id, self.token, self.uid)
            .separator();
        let d = keccak256([&[0x19, 0x01][..], &sep[..], &sh[..]].concat());
        let ua = self.verifier.address().into_word();
        let ad = view(
            &self.rpc,
            self.registry,
            pqz3f::uaAuthDigestCall {
                ua,
                purposeTag: keccak256(b"scaas.ua.purpose.pqz-verdict.v1"),
                digest: d,
            },
        )
        .await;
        let sig = self
            .verifier
            .sign_hash_sync(&ad)
            .unwrap()
            .as_bytes()
            .to_vec();
        json!({"pqzVerifierEpoch": epoch, "validUntil": until.to_string(),
            "auth": {"keyData": "0x", "signature": format!("0x{}", alloy::hex::encode(sig)), "members": []}})
    }

    /// A lane on a fake client serving the token, `[pqz_verifier]` as given.
    async fn lane(
        &self,
        pqz: scaas_node::config::PqzVerifierCfg,
    ) -> (Arc<Mutex<FakeExternalPull>>, Submitter) {
        let state = Arc::new(Mutex::new(FakeExternalPull {
            tokens: vec![format!("{:#x}", self.token)],
            ..Default::default()
        }));
        let external_pull = external_pull_at(start_fake(state.clone()).await);
        let mut cfg = chain_cfg(self.chain_id, &self.rpc, None);
        cfg.ua_registries = vec![self.registry];
        cfg.max_gas_per_tx = 64_000_000;
        cfg.pqz_verifier = pqz;
        let s = Submitter::start(
            Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
            external_pull,
            cfg.clone(),
            format!("e2e-3f-{}", self.chain_id),
            Default::default(),
        )
        .await
        .unwrap();
        (state, s)
    }

    /// The token's rows of the whole chain through the indexer's decoder and joins, with the health state stamped.
    async fn rows(&self) -> Vec<Value> {
        let pr = ProviderBuilder::new()
            .connect_reqwest(scaas_rpc::tls::client(), self.rpc.parse().unwrap());
        let head = pr.get_block_number().await.unwrap();
        let logs = pr
            .get_logs(&scaas_node::indexer::pay_filter(
                0,
                head,
                vec![self.token],
                None,
            ))
            .await
            .unwrap();
        let mut rows = scaas_node::indexer::pay_events(&logs, None);
        scaas_node::indexer::pqz_health(&mut Default::default(), &mut rows);
        rows
    }
}

/// A PQZ verifier (off-chain) stand-in for the e2e: `POST /v1/pqz-verdict` signs, with the test's verifier EOA, a verdict over the
/// request's own `statement` and `proof` at the request's epoch and answers in the reference service's shape (`scaas-pqz-verifier`
/// also rebuilds and checks them and runs `pqz-ffi`, which would refuse the e2e's dummy proof; this one shows the node's request
/// carries what a verifier needs).
async fn fake_pqz_verifier(stack: &OffchainStack) -> (String, Arc<Mutex<Vec<Value>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (rpc, registry, token, chain_id, uid, verifier) = (
        stack.rpc.clone(),
        stack.registry,
        stack.token,
        stack.chain_id,
        stack.uid,
        stack.verifier.clone(),
    );
    let s2 = seen.clone();
    let app = Router::new().route("/v1/pqz-verdict", post(move |Json(req): Json<Value>| {
        let (rpc, verifier, seen) = (rpc.clone(), verifier.clone(), s2.clone());
        async move {
            seen.lock().unwrap().push(req.clone());
            let b = |k: &str| alloy::hex::decode(req[k].as_str().unwrap_or("0x").trim_start_matches("0x")).unwrap_or_default();
            let (stmt, proof) = (b("statement"), b("proof"));
            let epoch = req["pqzVerifierEpoch"].as_u64().unwrap_or(0);
            let psid = if req["op"]["entry"] == "mtxConfidentialPayWithTax" {
                view(&rpc, token, scaas_node::abi::IPqzToken::proofSystemIdTaxCall {}).await
            } else {
                view(&rpc, token, scaas_node::abi::IPqzToken::proofSystemIdCall {}).await
            };
            let until = now() + 300;
            let pv = json!({"token": format!("{token:#x}"), "chainId": chain_id.to_string(), "proofSystemId": format!("{psid:#x}"),
                "statementHash": format!("{:#x}", keccak256(&stmt)), "proofHash": format!("{:#x}", keccak256(&proof)),
                "pqzVerifierEpoch": epoch, "validUntil": until.to_string()});
            let sh = scaas_node::typed::struct_hash_of("PqzVerdict", &scaas_node::typed::parse("PqzVerdict", &pv, "v").unwrap()).unwrap();
            let sep = scaas_node::dex::domain("SCaaS PqzToken", chain_id, token, uid).separator();
            let d = keccak256([&[0x19, 0x01][..], &sep[..], &sh[..]].concat());
            let ad = view(&rpc, registry, pqz3f::uaAuthDigestCall { ua: verifier.address().into_word(),
                purposeTag: keccak256(b"scaas.ua.purpose.pqz-verdict.v1"), digest: d }).await;
            let sig = verifier.sign_hash_sync(&ad).unwrap().as_bytes().to_vec();
            // the reference verifier's answer (scaas-pqz-verifier `Signed`): the verdict and its signature
            let mut pv = pv;
            (pv["chainId"], pv["validUntil"]) = (json!(chain_id), json!(until));
            Json(json!({"pqzVerdict": pv, "pqzVerdictSig": {"keyData": "0x", "signature": format!("0x{}", alloy::hex::encode(sig)), "members": []}}))
        }
    }));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, seen)
}

/// Group 3f (spec §11.1, T47), on anvil with no PQZ precompile: an `OFFCHAIN` token's op 1 through the node, twice. The first job
/// names `pqz_verdict` (the verifier EOA's signature, made by the test); the second names none and the node fetches it from the
/// configured endpoint, whose request carries the statement and proof the node rebuilt. The node rebuilds each `PqzVerdict`, the
/// token accepts it (`PqzVerified` over exactly `keccak256(statement)`, `keccak256(proof)`), and the indexer joins it to the
/// `ConfidentialTransfer` of the same transaction with its position. The node signs nothing and never reads the precompile.
/// Round 3t (CTR-PQZ-0036, spec §15 (10)): the token charges `verifierFee = 3`, so the holder shields first (the fee leaves
/// `totalShielded`: at 0 the debit underflows); each job names `pqz_fee` = word 256 = 3 (no beneficiary), the verifier EOA's
/// ERC-20 balance grows by 3 per op and `totalShielded` falls by 3. UNAUDITED.
#[tokio::test]
#[ignore]
async fn pqz_offchain_transfer_on_anvil() {
    const VF: u64 = 3;
    let st = offchain_stack_vf(31947, VF).await;
    let deployer = key(DEPLOYER);
    send(
        &st.rpc,
        &deployer,
        st.token,
        pqz3f::mtxShieldCall {
            toUA: st.from.ua,
            amount: U256::from(100u8),
        }
        .abi_encode(),
    )
    .await;
    let shielded = || async { view(&st.rpc, st.token, pqz3f::totalShieldedCall {}).await };
    let paid = || async { balance(&st.rpc, st.token, st.verifier.address()).await };
    assert_eq!(
        (shielded().await, paid().await),
        (U256::from(100u8), U256::ZERO),
        "shielded first"
    );
    let (url, seen) = fake_pqz_verifier(&st).await;
    let (state, mut s) = st
        .lane(scaas_node::config::PqzVerifierCfg {
            endpoints: vec![url],
            ..Default::default()
        })
        .await;
    let last = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .cloned()
            .unwrap_or_default()
    };
    let (mut j1, stmt1, proof1) = st.transfer_job(1, 0).await;
    assert_eq!(
        U256::from_be_slice(&stmt1[256..288]),
        U256::from(VF),
        "the fee word: vf alone, no beneficiary"
    );
    j1["op"]["args"]["pqz_verdict"] = st.verdict(&stmt1, &proof1).await;
    state.lock().unwrap().jobs.push(j1);
    run_outbox(&mut s).await;
    assert_eq!(
        last(1)["chain_state"],
        "mined",
        "the job's verdict: {}",
        last(1)
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "a usable job verdict: no endpoint asked"
    );
    let (j2, stmt2, proof2) = st.transfer_job(2, 1).await;
    state.lock().unwrap().jobs.push(j2);
    run_outbox(&mut s).await;
    assert_eq!(
        last(2)["chain_state"],
        "mined",
        "the fetched verdict: {}",
        last(2)
    );
    let req = seen.lock().unwrap()[0].clone();
    assert_eq!(
        (req["statement"].as_str(), req["op"]["entry"].as_str()),
        (
            Some(format!("0x{}", alloy::hex::encode(&stmt2)).as_str()),
            Some("mtxConfidentialTransferSingle")
        ),
        "the statement the node rebuilt"
    );
    let rows = st.rows().await;
    let pr =
        ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), st.rpc.parse().unwrap());
    for (id, stmt, proof) in [(1, &stmt1, &proof1), (2, &stmt2, &proof2)] {
        let hash: B256 = last(id)["tx_hash"]
            .as_str()
            .unwrap_or_default()
            .parse()
            .unwrap_or_default();
        let hash = if hash == B256::ZERO {
            tx_of(&state, id).parse().unwrap()
        } else {
            hash
        };
        let rc = pr.get_transaction_receipt(hash).await.unwrap().unwrap();
        let row = rows
            .iter()
            .find(|r| {
                r["event"] == "ConfidentialTransfer" && r["tx_hash"] == json!(format!("{hash:#x}"))
            })
            .unwrap_or_else(|| panic!("job {id}: no ConfidentialTransfer row: {rows:?}"));
        assert_eq!(
            row["pqz_verified"]["statement_hash"],
            json!(format!("{:#x}", keccak256(stmt))),
            "job {id}"
        );
        assert_eq!(
            row["pqz_verified"]["proof_hash"],
            json!(format!("{:#x}", keccak256(proof))),
            "job {id}"
        );
        assert_eq!(
            row["pqz_verified"]["verifier"],
            json!(format!("{:#x}", st.verifier.address().into_word())),
            "job {id}"
        );
        assert_eq!(
            row["tx_index"].as_u64(),
            rc.transaction_index,
            "job {id}: the transaction's position"
        );
        assert_eq!(
            row["pqz_last_verdict_at"].as_u64(),
            rc.block_number,
            "job {id}: the health signal"
        );
    }
    assert!(
        rows.iter().all(|r| r["event"] != "PqzVerified"),
        "joined, never a row of its own"
    );
    assert_eq!(
        (shielded().await, paid().await),
        (U256::from(100 - 2 * VF), U256::from(2 * VF)),
        "the verifier paid vf per op"
    );
    let chain = Chain::with_signer(&chain_cfg(st.chain_id, &st.rpc, None), key(RELAYER)).unwrap();
    let pqz: Address = "0x000000000000000000000000000000005caa0f01"
        .parse()
        .unwrap();
    assert!(
        !chain.is_contract_at(pqz).await.unwrap(),
        "no PQZ precompile on this chain"
    );
}

/// PTX-0040, PTX-0041 (plan F3), on anvil with the verifier fake: a taxed confidential payment of an `OFFCHAIN` kind-12 token. The
/// node rebuilds the taxed statement (the token's own `taxStatement`), asks a verdict under `proofSystemIdTax()` and lands it;
/// one signed before the class's rate changed is `dead` as `TaxTermsMismatch` with nothing sent, and one
/// lands on the same nonce once the rate is back. The proof is a dummy: only the verdict is checked here. UNAUDITED.
#[tokio::test]
#[ignore]
async fn pqz_taxed_payment_on_anvil() {
    const VF: u64 = 3;
    let st = offchain_stack_of(31953, VF, 12, false, 0).await;
    let deployer = key(DEPLOYER);
    let tax = st.tax.as_ref().unwrap().ua;
    let class = |rate: u32| {
        pqz3f::setConfTaxClassCall {
            taxClass: 1,
            taxMode: 1,
            rateMinPpm: rate,
            rateMaxPpm: 0,
            capped: false,
            floor: 0,
            chainUid_: st.uid,
        }
        .abi_encode()
    };
    for data in [
        pqz3f::setConfTaxAccountCall {
            account: tax,
            chainUid_: st.uid,
        }
        .abi_encode(),
        class(80_000),
        pqz3f::setConfMinAmtCall {
            minAmt: 10,
            chainUid_: st.uid,
        }
        .abi_encode(),
        pqz3f::mtxShieldCall {
            toUA: st.from.ua,
            amount: U256::from(100u8),
        }
        .abi_encode(),
    ] {
        send(&st.rpc, &deployer, st.token, data).await;
    }
    let (url, seen) = fake_pqz_verifier(&st).await;
    let (state, mut s) = st
        .lane(scaas_node::config::PqzVerifierCfg {
            endpoints: vec![url],
            ..Default::default()
        })
        .await;
    let last = |id: i64| {
        let g = state.lock().unwrap();
        g.reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .cloned()
            .unwrap_or_default()
    };
    let paid = || async { balance(&st.rpc, st.token, st.verifier.address()).await };
    let (j1, stmt) = st.tax_job(1, 0).await;
    state.lock().unwrap().jobs.push(j1);
    run_outbox(&mut s).await;
    assert_eq!(last(1)["chain_state"], "mined", "{}", last(1));
    assert_eq!(
        seen.lock().unwrap()[0]["statement"],
        json!(format!("0x{}", alloy::hex::encode(&stmt))),
        "the statement the node rebuilt is the token's"
    );
    assert_eq!(paid().await, U256::from(VF));
    let (j2, _) = st.tax_job(2, 1).await;
    send(&st.rpc, &deployer, st.token, class(90_000)).await;
    state.lock().unwrap().jobs.push(j2);
    run_outbox(&mut s).await;
    assert_eq!(last(2)["chain_state"], "dead", "{}", last(2));
    assert!(
        last(2)["error"]
            .as_str()
            .unwrap()
            .contains("TaxTermsMismatch"),
        "{}",
        last(2)
    );
    assert!(last(2)["tx_hash"].is_null(), "nothing sent: {}", last(2));
    send(&st.rpc, &deployer, st.token, class(80_000)).await;
    let (j3, _) = st.tax_job(3, 1).await;
    state.lock().unwrap().jobs.push(j3);
    run_outbox(&mut s).await;
    assert_eq!(
        last(3)["chain_state"],
        "mined",
        "the same nonce: {}",
        last(3)
    );
    assert_eq!(paid().await, U256::from(2 * VF));
}

/// ZTX-0021, ZTX-0031 on a real token of kind 10, with a real proof: a taxed Zether payment with a hidden fee is priced by its
/// public floor for the node whose `hidden_fee_ua` is the UA the registry gave the fee leg's key. The same job is refused by a
/// node that names another UA and by one whose quote the floor does not reach, nothing sent; then it is mined, and that key opens
/// the hidden fee. UNAUDITED.
#[tokio::test]
#[ignore]
async fn zether_taxed_payment_on_anvil() {
    let chain_id = 31966;
    let (_anvil, rpc) = start_anvil(chain_id, 31966).await;
    let deployer = key(DEPLOYER);
    let pr = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let admin = Address::repeat_byte(0xad); // a contract (CTR-GOV-0023)
    let _: Value = pr
        .raw_request("anvil_setCode".into(), (admin, "0x00"))
        .await
        .unwrap();
    let admin = format!("{:#x}", admin.into_word());
    let dep = deploy_env(
        &rpc,
        chain_id,
        deployer.address(),
        true,
        &[("DEPLOY_REGULATED", "true"), ("COMPLIANCE_ADMIN", &admin)],
    );
    let at = |k: &str| -> Address { dep[k].as_str().unwrap().parse().unwrap() };
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let registry = at("zether_registry");
    let (x, from, _) = zether_ua(&rpc, registry, &deployer, b"scaas.e2e.ztax.from").await;
    let (_, net, y_net) = zether_ua(&rpc, registry, &deployer, b"scaas.e2e.ztax.net").await;
    let (_, tax, y_tax) = zether_ua(&rpc, registry, &deployer, b"scaas.e2e.ztax.tax").await;
    let (x_fee, fee, y_fee) = zether_ua(&rpc, registry, &deployer, b"scaas.e2e.ztax.fee").await;
    let own = deployer.address().into_word();
    let c = TokenConfig {
        name: "Zether Tax E2E".into(),
        symbol: "zTAX".into(),
        decimals: 6,
        // PAYABLE, TAX (23), RELAY_FEE_MIN (33), TAX_ACCOUNT (34)
        features: U256::from(1u64 | 1 << 23 | 1 << 33 | 1 << 34),
        owner: own,
        roles: Roles {
            issuer: own,
            ..Default::default()
        },
        reg: RegulatedParams {
            termsHash: B256::repeat_byte(0x7e),
            taxRecipient: Address::repeat_byte(0x7a).into_word(),
            ..Default::default()
        },
        initialSupply: U256::from(1_000_000u64),
        initialHolder: deployer.address(),
        conf: ConfidentialConfig {
            shieldScale: U256::from(1u8),
            maxShielded: U256::from(1u64 << 40),
            ..Default::default()
        },
        ..Default::default()
    };
    let t = create(
        &rpc,
        &deployer,
        at("token_factory"),
        createTokenCall {
            kind: 10,
            version: 1,
            initArgs: c.abi_encode().into(),
            salt: B256::repeat_byte(0x5a),
        }
        .abi_encode(),
    )
    .await;
    for data in [
        pqz3f::setConfTaxAccountCall {
            account: tax,
            chainUid_: uid,
        }
        .abi_encode(),
        pqz3f::setConfTaxClassCall {
            taxClass: 1,
            taxMode: 1,
            rateMinPpm: 80_000,
            rateMaxPpm: 0,
            capped: false,
            floor: 0,
            chainUid_: uid,
        }
        .abi_encode(),
        pqz3f::setConfMinAmtCall {
            minAmt: 10,
            chainUid_: uid,
        }
        .abi_encode(),
        pqz3f::grantRoleCall {
            bit: 33,
            holder: own,
            chainUid_: uid,
        }
        .abi_encode(),
        pqz3f::setConfFeeFloorsCall {
            feeRatePpm: 0,
            feeFloor: 5,
            chainUid_: uid,
        }
        .abi_encode(),
        mtxShieldCall {
            toUA: from,
            amount: U256::from(1_000u64),
        }
        .abi_encode(),
        mtxRollOverCall {
            ua: from,
            n: U256::from(1u8),
        }
        .abi_encode(),
    ] {
        send(&rpc, &deployer, t, data).await;
    }
    // the payment: 500, its tax of 8 %, a hidden fee of 7 over the floor of 5; signed by an EOA, proven by the Zether key
    let payer = small_key(0xEE10);
    let st = view(&rpc, t, accountStateCall { ua: from }).await;
    let until = U256::from(now() + 3_600);
    let m = ZetherEnvelope {
        from: payer.address().into_word(),
        data: Bytes::new(),
        batch: U256::ZERO,
        nonce: U256::ZERO,
        validUntil: until,
        mode: 0,
        relayer: Address::ZERO,
        fee: U256::ZERO,
        feeRecipient: Address::ZERO,
    };
    let binding = view(&rpc, t, envelopeBindingCall { m }).await;
    let last_block = pr.get_block_number().await.unwrap() + 100_000;
    let hx = |b: &[u8]| format!("0x{}", alloy::hex::encode(b));
    let leg = |ua: B256, y: &str, amount: u64| json!({"ua": format!("{ua:#x}"), "yTo": y, "amount": amount.to_string()});
    let b = zether_cli(
        "proveTax",
        &json!({"curve": "bls12381", "key": {"x": format!("{x:#x}")}, "chainId": chain_id, "chainUid": format!("{uid:#x}"),
        "token": format!("{t:#x}"), "envelopeBinding": format!("{binding:#x}"), "sendCounter": st.sendCounter, "accSeq": st.accSeq,
        "validUntilBlock": last_block, "acc": {"C": hx(&st.accC), "D": hx(&st.accD)}, "balance": "1000", "taxClass": 1,
        "terms": {"taxRateLo": "80000", "taxFloor": "0", "taxRateHi": "80000", "taxCap": "0", "minAmt": "10", "feeRateLo": "0",
            "feeFloor": "5"},
        "net": leg(net, &y_net, 500), "tax": leg(tax, &y_tax, 40), "relayFee": leg(fee, &y_fee, 7), "auditor": false}),
    );
    let g1 = |v: &Value| {
        let w = &v.as_str().unwrap()[2..];
        assert_eq!(w.len(), 256, "a point is four words");
        json!({"x0": format!("0x{}", &w[..64]), "x1": format!("0x{}", &w[64..128]), "y0": format!("0x{}", &w[128..192]),
            "y1": format!("0x{}", &w[192..])})
    };
    let sent = |j: usize| {
        let l = &b["legs"][j];
        json!({"yTo": g1(&l["yTo"]), "cOut": g1(&l["cOut"]), "cAud": g1(&l["cAud"]), "dAud": g1(&l["dAud"])})
    };
    let z = format!("{:#x}", B256::ZERO);
    let a0 = format!("{:#x}", Address::ZERO);
    let args = json!({"accSeq": st.accSeq.to_string(), "sendCounter": st.sendCounter.to_string(),
        "validUntilBlock": last_block.to_string(), "salt": b["salt"], "beneficiaryUA": z, "yFrom": g1(&b["yFrom"]),
        "dOut": g1(&b["dOut"]), "cDeb": g1(&b["cDeb"]), "sealedMemo": format!("0x{}", &b["memo"].as_str().unwrap()[34..]),
        "net": sent(0), "tax": sent(1), "relayFee": sent(2), "taxClass": 1, "taxRateLo": 80_000, "taxFloor": "0", "taxRateHi": 80_000,
        "taxCap": "0", "minAmt": "10", "feeRateLo": 0, "feeFloor": "5", "payId": z, "envelopePayee": "0x", "kemVersionPayee": "0",
        "envelopeTax": "0x", "kemVersionTax": "0"});
    let op = json!({"entry": "mtxConfidentialPayWithTax", "contract": "zether", "token": format!("{t:#x}"),
        "envelope": {"from": format!("{:#x}", payer.address().into_word()), "batch": "0", "nonce": "0", "validUntil": until.to_string(),
            "mode": 0, "relayer": a0, "fee": "0", "feeRecipient": a0},
        "args": {"args": args, "auditorUA": z, "auditorCheck": 0, "proof": b["proof"]}});
    let op = signed_op(&payer, op, chain_id, uid);
    // the job on a node of its own, which converts at `rate` wei per base unit and names `hidden` as its UA
    let node = |hidden: B256, rate: u128| {
        let (rpc, op) = (rpc.clone(), op.clone());
        let router = dep["relay_fee_router"].clone();
        async move {
            let state = Arc::new(Mutex::new(FakeExternalPull {
                tokens: vec![format!("{t:#x}")],
                jobs: vec![json!({"id": 1, "kind": "ua_metatx", "op": op})],
                ..Default::default()
            }));
            let external_pull = external_pull_at(start_fake(state.clone()).await);
            let mut cfg = chain_cfg(chain_id, &rpc, None);
            cfg.max_gas_per_tx = 16_000_000;
            cfg.params = toml::toml! { relay_fee = {} };
            let rf = cfg.params["relay_fee"].as_table_mut().unwrap();
            rf.insert("router".into(), router.as_str().unwrap().into());
            let rule = toml::Table::from_iter([
                ("charge".to_string(), true.into()),
                ("convert".to_string(), true.into()),
                ("rate".to_string(), rate.to_string().into()),
                ("hidden_fee_ua".to_string(), format!("{hidden:#x}").into()),
            ]);
            rf.insert(format!("{t:#x}"), rule.into());
            let mut s = Submitter::start(
                Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
                external_pull,
                cfg,
                format!("e2e-ztax-{rate}-{hidden:#x}"),
                Default::default(),
            )
            .await
            .unwrap();
            run_outbox(&mut s).await;
            report(&state, 1)
        }
    };
    let relayer = key(RELAYER).address();
    let n0 = pr.get_transaction_count(relayer).await.unwrap();
    const RICH: u128 = 1_000_000_000_000_000_000; // the floor of 5 is worth 5 coins
    for (hidden, rate, why) in [
        (net, RICH, "not to this node's hidden_fee_ua"),
        (fee, 1, "fee 5 x rate 1/1 wei is below the quote"),
    ] {
        let r = node(hidden, rate).await;
        assert!(r["tx_hash"].is_null(), "{why}: {r}");
        let e = r["error"].as_str().unwrap();
        assert!(e.contains("RELAY_FEE_REFUSED") && e.contains(why), "{r}");
    }
    assert_eq!(
        pr.get_transaction_count(relayer).await.unwrap(),
        n0,
        "nothing sent"
    );
    let r = node(fee, RICH).await;
    assert_eq!(r["chain_state"], "mined", "{r}");
    let got = view(&rpc, t, accountStateCall { ua: fee }).await;
    let opened = zether_cli(
        "decrypt",
        &json!({"curve": "bls12381", "key": {"x": format!("{x_fee:#x}")},
        "ct": {"C": hx(&got.pendingC), "D": hx(&got.pendingD)}, "tableBits": 18, "boundBits": 32}),
    );
    assert_eq!(
        opened["amount"].to_string().trim_matches('"'),
        "7",
        "the operator's key opens its fee"
    );
}

/// The index over the whole chain, its store a new one: C's `n` entries on `token`, each a row of the token's own record.
async fn second_auditor_indexed(rpc: &str, chain_id: u64, token: Address, c: B256, n: usize) {
    use scaas_node::indexer::step_health;
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state).await);
    let cfg = chain_cfg(chain_id, rpc, None);
    let queue = own_queue(&cfg, "e2e-index", key(RELAYER).address()).await;
    let chain = Chain::with_signer(&cfg, key(RELAYER)).unwrap();
    let (line, at) = (Default::default(), cfg.chain_key());
    let store = Some((queue.store.as_ref(), at.as_str()));
    let (health, owners) = (&mut Default::default(), &mut Default::default());
    while step_health(&chain, &external_pull, None, &line, health, owners, store)
        .await
        .unwrap()
    {}
    let rows = queue
        .store
        .second_auditor_entries(&at, &token[..], &c[..], (-1, -1), 9);
    let rows = rows.await.unwrap();
    assert_eq!(rows.len(), n, "the index's rows of C");
    for r in rows {
        let of = scaas_node::abi::ISecondAuditor::secondAuditorOfCall {
            r#ref: B256::from_slice(&r.entry_ref),
        };
        let rec = view(rpc, token, of).await;
        assert_eq!(
            (
                rec.secondAuditorUA,
                rec.index as i64,
                rec.stateCopy,
                rec.pool
            ),
            (c, r.idx, r.state_copy, r.pool)
        );
    }
}

/// SAU-0072 and CTR-PQZ-0082 on an `OFFCHAIN` kind-12 token that carries the proof's hash: a transfer that names a second auditor C, its
/// proof named by the hash alone, goes through the node under `secondAuditorPsid()` and is mined, the hash and C's record in
/// state; without `proof_hash` the same job is `PROOF_FIELD_MISMATCH`, nothing sent. The proof is a dummy: only the verdict is
/// checked here. UNAUDITED.
#[tokio::test]
#[ignore]
async fn pqz_transfer_with_a_second_auditor_on_anvil() {
    let st = offchain_stack_of(31972, 0, 12, false, 1).await;
    let (state, mut s) = st.lane(Default::default()).await;
    let pay_id = B256::repeat_byte(0x3e);
    let good = st.second_job(2, 0, pay_id).await;
    let mut old = good.clone();
    old["id"] = json!(1);
    let args = old["op"]["args"].as_object_mut().unwrap();
    args.remove("proof_hash");
    args.insert("proof".into(), json!(hx(&[0x9f; 96])));
    state.lock().unwrap().jobs = vec![old];
    run_outbox(&mut s).await;
    let r = report(&state, 1);
    assert!(
        r["chain_state"] == "dead" && r["tx_hash"].is_null(),
        "the old shape: {r}"
    );
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("PROOF_FIELD_MISMATCH"),
        "{r}"
    );
    state.lock().unwrap().jobs = vec![good];
    run_outbox(&mut s).await;
    let r = report(&state, 2);
    assert_eq!(r["chain_state"], "mined", "{r}");
    let c = st.tax.as_ref().unwrap().ua;
    second_auditor_indexed(&st.rpc, st.chain_id, st.token, c, 1).await;
    let rec = pqz3f::pqzDebitRecordCall {
        ua: st.from.ua,
        counter: 0,
    };
    let rec = view(&st.rpc, st.token, rec).await;
    assert_eq!(rec.proofHash, keccak256([0x9f; 96]), "the proof's hash");
}

/// Group 3h (pqz-proof-path spec §3.2, §10, T63), on anvil (the 3f `OFFCHAIN` stack: no PQZ precompile here): a PQZ debit job
/// naming a non-zero `ownTag` goes through the node and is mined; the op blob's tail is `ownTag ‖ kv ‖ origin ‖ u8(n)` with that
/// tag, the receiver's version 0 and the debit it is of (PFS-0003); the token is on `NONE` and the debit's record is a narrow
/// first one; no `PqzDebitProof` log is emitted and no such row is indexed. UNAUDITED.
#[tokio::test]
#[ignore]
async fn pqz_debit_with_own_tag_on_anvil() {
    let st = offchain_stack(31949).await;
    let (url, _) = fake_pqz_verifier(&st).await;
    let (state, mut s) = st
        .lane(scaas_node::config::PqzVerifierCfg {
            endpoints: vec![url],
            ..Default::default()
        })
        .await;
    let last = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .cloned()
            .unwrap_or_default()
    };
    let tag = B256::repeat_byte(0x7a);
    let (j, _, proof) = st.transfer_job_tagged(1, 0, tag).await;
    assert_eq!(
        j["op"]["args"]["args"]["ownTag"],
        json!(format!("{tag:#x}")),
        "a named field of the job"
    );
    state.lock().unwrap().jobs.push(j);
    run_outbox(&mut s).await;
    assert_eq!(last(1)["chain_state"], "mined", "{}", last(1));
    let rows = st.rows().await;
    let row = rows
        .iter()
        .find(|r| r["event"] == "ConfidentialTransfer")
        .unwrap_or_else(|| panic!("no ConfidentialTransfer: {rows:?}"));
    let blob: Address = row["blob"].as_str().unwrap().parse().unwrap();
    let pr =
        ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), st.rpc.parse().unwrap());
    let code = pr.get_code_at(blob).await.unwrap();
    let d = &code[1..]; // SSTORE2: a STOP byte, then the data
    let n = usize::from(d[d.len() - 1]);
    assert_eq!(n, 1, "op 1 without the auditor: one key version");
    // `PqzCore._tailLen`: `ownTag(32) ‖ kv(8·n) ‖ origin(41) ‖ u8(n)`
    let at = d.len() - (33 + 8 * n + 41);
    assert_eq!(
        (&d[at..at + 32], &d[at + 32..at + 40]),
        (tag.as_slice(), &[0u8; 8][..]),
        "ownTag, then the receiver's version 0"
    );
    let origin = [st.from.ua.as_slice(), &0u64.to_be_bytes(), &[1]].concat();
    assert_eq!(
        &d[at + 40..d.len() - 1],
        origin,
        "the origin: the sender, its counter before this first debit, a payment from a balance"
    );
    assert_eq!(
        view(
            &st.rpc,
            st.token,
            scaas_node::abi::IPqzToken::proofStoreCall {}
        )
        .await,
        0,
        "NONE"
    );
    let rec = view(
        &st.rpc,
        st.token,
        pqz3f::pqzDebitRecordCall {
            ua: st.from.ua,
            counter: 0,
        },
    )
    .await;
    assert_eq!(
        (rec.proofStore, rec.hasPrev, rec.shieldIn, rec.keyVersion),
        (0, false, 0, 0),
        "a narrow first record under NONE"
    );
    assert_eq!(rec.proofHash, keccak256(&proof), "CTR-PQZ-0083");
    let head = pr.get_block_number().await.unwrap();
    let logs = pr
        .get_logs(
            &alloy::rpc::types::Filter::new()
                .address(st.token)
                .from_block(0)
                .to_block(head),
        )
        .await
        .unwrap();
    let proof_event =
        <scaas_node::abi::IPqzToken::PqzDebitProof as alloy::sol_types::SolEvent>::SIGNATURE_HASH;
    assert!(
        logs.iter().all(|l| l.topic0() != Some(&proof_event)),
        "NONE: no PqzDebitProof"
    );
    assert!(rows.iter().all(|r| r["event"] != "PqzDebitProof"));
}

/// `0x` and the bytes.
fn hx(b: &[u8]) -> String {
    format!("0x{}", alloy::hex::encode(b))
}

/// The holder side with real PQZ keys, ciphertexts and proofs at the stack's set: `tests/pqz_holder.py` over the reference
/// `pqz_kat.py` and pqz-ffi's example `pqz_prove` (`PQZ_PROVE`, else its release build in `pqz-core/ffi`). Test seeds only.
struct RealPqz {
    set: String,
}

/// A payment whose auditor `named` is (UA, key version, `auditorCheck`), for [`OffchainStack::pay_job`].
struct Audited<'a> {
    pqz: &'a RealPqz,
    named: (B256, u64, u8),
    amount: u64,
    pk_to: Vec<u8>,
    pk_auditor: Vec<u8>,
}

impl RealPqz {
    fn ask(&self, q: Value) -> Value {
        use std::io::Write as _;
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
        let prover = std::env::var("PQZ_PROVE")
            .unwrap_or_else(|_| format!("{root}/pqz-core/ffi/target/release/examples/pqz_prove"));
        assert!(
            std::path::Path::new(&prover).is_file(),
            "no {prover}: cargo build --release --features prove --example pqz_prove in pqz-core/ffi"
        );
        let mut c = Command::new("python3")
            .arg(format!("{root}/scaas-node/tests/pqz_holder.py"))
            .env("PQZ_SET", &self.set)
            .env("PQZ_PROVE", prover)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("python3 in PATH");
        let mut i = c.stdin.take().unwrap();
        i.write_all(q.to_string().as_bytes()).unwrap();
        drop(i);
        let o = c.wait_with_output().unwrap();
        assert!(o.status.success(), "pqz_holder.py {}", q["do"]);
        serde_json::from_slice(&o.stdout).unwrap()
    }

    /// The test's seed of `ua`'s scoped key at `version`.
    fn seed(&self, ua: B256, version: u64) -> String {
        hx(&keccak256((ua, version).abi_encode())[..])
    }

    /// `h`'s class-3 key of the token at `version` with its real `R_REG` proof (K3-0003): the public key.
    async fn scoped(&self, st: &OffchainStack, h: &PqHolder, version: u64) -> Vec<u8> {
        let seed = self.seed(h.ua, version);
        let pk = self.ask(json!({"do": "key", "seed": seed}))["pk"].clone();
        let pk = alloy::hex::decode(pk.as_str().unwrap()).unwrap();
        let (kind, tag) = (0x0142, keccak256(b"scaas.ua.purpose.pqz-scoped-key.v1"));
        let key_data = pk.clone().into();
        let key_hash = view(
            &st.rpc,
            st.registry,
            pqz3f::keyHashOfCall {
                kind,
                keyData: key_data,
            },
        )
        .await;
        let d = pqz3f::pqzScopedKeyDigestCall {
            ua: h.ua,
            keyClass: 3,
            chainUid: st.uid,
            token: st.token,
            version,
            pqzKeyHash: key_hash,
        };
        let digest = view(&st.rpc, st.registry, d).await;
        let m = uaMessageCall {
            kind,
            purposeTag: tag,
            digest,
        };
        let m = view(&st.rpc, st.registry, m).await;
        let a = self.ask(
            json!({"do": "register", "seed": seed, "message": format!("{m:#x}"), "rnd": hx(&m[..])}),
        );
        let proof = alloy::hex::decode(a["proof"].as_str().unwrap()).unwrap();
        let at = (st.token, version);
        h.register_scoped(&st.rpc, st.registry, &key(DEPLOYER), at, pk.clone(), proof)
            .await;
        pk
    }
}

/// The reference verifier itself (`scaas-pqz-verifier`'s binary, `PQZ_VERIFIER`, else its debug build), a process of its own on
/// `port`, signing as the token's verifier (`secp256k1`, the control key: the setting tests may use) from a keystore made here.
struct RealVerifier {
    child: std::process::Child,
    url: String,
    dir: std::path::PathBuf,
}

impl Drop for RealVerifier {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl RealVerifier {
    async fn start(st: &OffchainStack, port: u16) -> Self {
        let bin = std::env::var("PQZ_VERIFIER").unwrap_or_else(|_| {
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../scaas-pqz-verifier/target/debug/scaas-pqz-verifier"
            )
            .into()
        });
        assert!(
            std::path::Path::new(&bin).is_file(),
            "no {bin}: cargo build --bin scaas-pqz-verifier in scaas-pqz-verifier"
        );
        let dir = std::env::temp_dir().join(format!("scaas-e2e-verifier-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sk = hx(&st.verifier.to_bytes()[..]);
        let made = Command::new("cast")
            .args(["wallet", "import", "v", "--private-key", &sk])
            .args(["--unsafe-password", "e2e", "--keystore-dir"])
            .arg(&dir)
            .stdout(Stdio::null())
            .status()
            .expect("cast in PATH");
        assert!(made.success(), "the keystore");
        let cfg = dir.join("verifier.toml");
        let text = format!(
            "bind = \"127.0.0.1:{port}\"\nrpc_urls = [\"{}\"]\nchain_id = {}\nchain_uid = \"{:#x}\"\nregistry = \"{:#x}\"\n\
             registry_generation = 1\nkeystore = \"{}\"\nkeystore_password_env = \"E2E_VERIFIER_PASSWORD\"\n\
             key_kind = \"secp256k1\"\nallow_non_post_quantum_key = true\nvalid_minutes = 5\nconcurrency = 1\nqueue = 4\n\
             rate_per_minute = 1000\nentries = [\"mtxConfidentialTransferSingle\"]\nvalid_max_secs = 1200\n\
             sig_max = 7856\nrecord_store = \"{}\"\nkey_claims_max = 1000\nlist_max = 100\n[releases]\n\"{:#x}\" = \"{}\"\n",
            st.rpc, st.chain_id, st.uid, st.registry, dir.join("v").display(),
            dir.join("records.sqlite").display(), st.release, st.set
        );
        std::fs::write(&cfg, text).unwrap();
        let child = Command::new(bin)
            .arg(&cfg)
            .env("E2E_VERIFIER_PASSWORD", "e2e")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut me = Self {
            child,
            url: format!("http://127.0.0.1:{port}"),
            dir,
        };
        for _ in 0..600 {
            if let Some(x) = me.child.try_wait().unwrap() {
                panic!("the verifier did not start: {x}");
            }
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return me;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        panic!("the verifier does not listen");
    }
}

/// The auditor the sender names (ABS-0001, 0007, 0010; ARCH-POS-0013), an `OFFCHAIN` token with a list on anvil, the reference
/// verifier as its own process and real op-1 proofs over real keys: a payment naming the shared auditor and one naming the
/// list's, assigned to the sender (flag 1), are each signed by the verifier and mined. The list's auditor disabled: the verifier
/// answers `AUDITOR_REFUSED` and the node keeps the job; enabled again, the same signed job lands. Its key moved: the
/// verifier answers `AUDITOR_KEY_MOVED` and the node's job is `dead`, nothing sent. UNAUDITED.
#[tokio::test]
#[ignore]
async fn pqz_offchain_list_auditor_on_anvil() {
    use scaas_node::abi::IPqzToken;
    let st = offchain_stack_of(31964, 0, 4, true, 0).await;
    let (deployer, pqz) = (
        key(DEPLOYER),
        RealPqz {
            set: st.set.clone(),
        },
    );
    let shared = st.auditor.as_ref().unwrap();
    let listed = PqHolder::register(&st.rpc, st.registry, &deployer, vec![], vec![]).await;
    pqz.scoped(&st, &st.from, 0).await;
    let pk_to = pqz.scoped(&st, &st.to, 0).await;
    let (pk_shared, pk_listed) = (
        pqz.scoped(&st, shared, 0).await,
        pqz.scoped(&st, &listed, 0).await,
    );
    let owner = |data: Vec<u8>| send(&st.rpc, &deployer, st.token, data);
    let holder = deployer.address().into_word();
    let (bit, uid) = (32, st.uid);
    owner(
        pqz3f::grantRoleCall {
            bit,
            holder,
            chainUid_: uid,
        }
        .abi_encode(),
    )
    .await;
    // ABS-0006: the auditor's own consent to the list, over the key version it enrols with
    let consent = keccak256(
        (
            keccak256(b"AuditorListConsent(address token,bytes32 auditor,uint64 keyVersion,bytes32 chainUid)"),
            st.token,
            listed.ua,
            0u64,
            st.uid,
        )
            .abi_encode(),
    );
    let sep = scaas_node::dex::domain("SCaaS PqzToken", st.chain_id, st.token, st.uid).separator();
    let consent = keccak256([&[0x19, 0x01][..], &sep[..], &consent[..]].concat());
    let signature = listed
        .sign(
            &st.rpc,
            st.registry,
            b"scaas.ua.purpose.auditor-consent.v1",
            consent,
        )
        .await;
    let consent = pqz3f::Consent {
        keyData: Bytes::new(),
        signature: signature.into(),
        members: vec![],
    };
    let auditor = listed.ua;
    owner(
        pqz3f::enrolAuditorUACall {
            auditor,
            consent,
            chainUid_: uid,
        }
        .abi_encode(),
    )
    .await;
    let ua = st.from.ua;
    owner(
        pqz3f::setUaAuditorCall {
            ua,
            auditorUA: auditor,
            chainUid_: uid,
        }
        .abi_encode(),
    )
    .await;
    owner(
        pqz3f::mtxShieldCall {
            toUA: st.from.ua,
            amount: U256::from(1000u64),
        }
        .abi_encode(),
    )
    .await;
    // the verifier, behind a tap that keeps each request and its answer
    let real = RealVerifier::start(&st, 31965).await;
    let seen: Arc<Mutex<Vec<(Value, u16, Value)>>> = Default::default();
    let ask = {
        let (url, seen) = (format!("{}/v1/pqz-verdict", real.url), seen.clone());
        move |req: Value| {
            let (url, seen) = (url.clone(), seen.clone());
            async move {
                let r = scaas_rpc::tls::client().post(url).json(&req).send().await;
                let r = r.unwrap();
                let (code, a): (u16, Value) = (r.status().as_u16(), r.json().await.unwrap());
                seen.lock().unwrap().push((req, code, a.clone()));
                (code, a)
            }
        }
    };
    let tap = ask.clone();
    let app = Router::new().route(
        "/v1/pqz-verdict",
        post(move |Json(req): Json<Value>| {
            let tap = tap.clone();
            async move {
                let (code, a) = tap(req).await;
                (axum::http::StatusCode::from_u16(code).unwrap(), Json(a))
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let (state, mut s) = st
        .lane(scaas_node::config::PqzVerifierCfg {
            endpoints: vec![url],
            ..Default::default()
        })
        .await;
    let last = |id: i64| {
        let g = state.lock().unwrap();
        let r = g.reports.iter().rev().find(|r| r["job_id"] == id);
        r.cloned().unwrap_or_default()
    };
    let pay = |named, pk: &Vec<u8>, amount| Audited {
        pqz: &pqz,
        named,
        amount,
        pk_to: pk_to.clone(),
        pk_auditor: pk.clone(),
    };
    // both auditors: the control (the shared one, flag 0), then the list's (flag 1)
    let rows = [
        (1i64, pay((shared.ua, 0, 0), &pk_shared, 10), shared.ua),
        (2, pay((listed.ua, 0, 1), &pk_listed, 20), listed.ua),
    ];
    for (id, p, auditor) in &rows {
        let (j, _, _) = st.pay_job(*id, *id as u64 - 1, B256::ZERO, Some(p)).await;
        state.lock().unwrap().jobs.push(j);
        run_outbox(&mut s).await;
        let (_, code, answer) = seen.lock().unwrap().last().cloned().expect("asked");
        assert_eq!(code, 200, "job {id}: the real verifier signs: {answer}");
        assert_eq!(last(*id)["chain_state"], "mined", "{}", last(*id));
        // `PqzCore.entryRefOf`
        let entry_ref = keccak256(
            (
                keccak256(b"SCAAS-PQZ-ENTRY-V1"),
                U256::from(st.chain_id),
                st.uid,
                st.token,
                st.from.ua,
                *id as u64 - 1,
            )
                .abi_encode(),
        );
        let got = view(
            &st.rpc,
            st.token,
            scaas_node::abi::IAuditorList::auditorUAOfCall {
                entryRef: entry_ref,
            },
        )
        .await;
        assert_eq!(got, *auditor, "job {id}: the entry's auditor");
    }
    assert_eq!(seen.lock().unwrap().len(), 2, "one verdict each");
    let sent = || async {
        let pr = ProviderBuilder::new()
            .connect_reqwest(scaas_rpc::tls::client(), st.rpc.parse().unwrap());
        let n = pr.get_transaction_count(key(RELAYER).address()).await;
        n.unwrap()
    };
    // a third payment signed now; the request its verdict needs, from the second's
    let p = pay((listed.ua, 0, 1), &pk_listed, 30);
    let (j3, stmt, proof) = st.pay_job(3, 2, B256::ZERO, Some(&p)).await;
    let mut req = seen.lock().unwrap()[1].0.clone();
    for (k, v) in j3["op"]["args"]["args"].as_object().unwrap() {
        let old = &req["op"]["args"][k];
        req["op"]["args"][k] = match old.is_number() {
            true => json!(v.as_str().unwrap().parse::<u64>().unwrap()),
            false => v.clone(),
        };
    }
    let e = &j3["op"]["envelope"];
    let m = scaas_node::abi::UAMetaTransaction {
        from: st.from.ua,
        data: Bytes::new(),
        batch: U256::ZERO,
        nonce: U256::from(2u8),
        validUntil: e["validUntil"].as_str().unwrap().parse().unwrap(),
        mode: 0,
        relayer: Address::ZERO,
        fee: U256::ZERO,
        feeRecipient: Address::ZERO,
    };
    let binding = view(&st.rpc, st.token, IPqzToken::envelopeBindingCall { m }).await;
    req["op"]["binding"] = json!(format!("{binding:#x}"));
    (req["statement"], req["proof"]) = (json!(hx(&stmt)), json!(hx(&proof)));
    let (code, a) = ask(req.clone()).await;
    assert_eq!(code, 200, "control: this request is signed: {a}");
    // disabled: refused by name, the job kept; the same bytes land once the auditor is back
    owner(
        pqz3f::disableAuditorCall {
            auditorUA: auditor,
            chainUid_: uid,
        }
        .abi_encode(),
    )
    .await;
    let n = sent().await;
    let (code, a) = ask(req.clone()).await;
    assert_eq!((code, &a["error"]), (422, &json!("AUDITOR_REFUSED")), "{a}");
    state.lock().unwrap().jobs.push(j3.clone());
    run_outbox(&mut s).await;
    let r = last(3);
    assert!(
        r["chain_state"] == "queued" && r["error"].to_string().contains("AUDITOR_REFUSED"),
        "{r}"
    );
    assert_eq!(sent().await, n, "zero sends");
    owner(
        pqz3f::enableAuditorCall {
            auditorUA: auditor,
            chainUid_: uid,
        }
        .abi_encode(),
    )
    .await;
    state.lock().unwrap().jobs.push(j3);
    run_outbox(&mut s).await;
    assert_eq!(last(3)["chain_state"], "mined", "{}", last(3));
    // the key moved: final, because the signed version is below the current one
    let p = pay((listed.ua, 0, 1), &pk_listed, 40);
    let (j4, stmt, proof) = st.pay_job(4, 3, B256::ZERO, Some(&p)).await;
    pqz.scoped(&st, &listed, 1).await;
    (req["statement"], req["proof"]) = (json!(hx(&stmt)), json!(hx(&proof)));
    let (code, a) = ask(req).await;
    assert_eq!(
        (code, &a["error"]),
        (422, &json!("AUDITOR_KEY_MOVED")),
        "{a}"
    );
    let n = sent().await;
    state.lock().unwrap().jobs.push(j4);
    run_outbox(&mut s).await;
    let r = last(4);
    assert!(
        r["chain_state"] == "dead" && r["error"].to_string().contains("AUDITOR_KEY_MOVED"),
        "{r}"
    );
    assert_eq!(sent().await, n, "zero sends");
}

/// Group 3f (spec §4.3, §11.1, T47), on anvil: the owner revokes the token's verifier at once; a debit with a verdict of the old
/// epoch is back in the queue by name (`PqzVerifierRevoked`, never `dead`, zero sends); the indexer's `PqzVerifierRevoked` row is
/// an alert and the health signal reads revoked; with `refuse_shield_when_unserved` a shield into the token is refused
/// `PQZ_VERIFIER_UNREACHABLE`, without it the same shield is mined. UNAUDITED.
#[tokio::test]
#[ignore]
async fn pqz_revoked_verifier_on_anvil() {
    let st = offchain_stack(31948).await;
    let deployer = key(DEPLOYER);
    let (j1, stmt, proof) = st.transfer_job(1, 0).await;
    let mut j1 = j1;
    j1["op"]["args"]["pqz_verdict"] = st.verdict(&stmt, &proof).await;
    send(
        &st.rpc,
        &deployer,
        st.token,
        pqz3f::pqzRevokeVerifierCall { chainUid_: st.uid }.abi_encode(),
    )
    .await;
    let cfg = view(
        &st.rpc,
        st.token,
        scaas_node::abi::IPqzToken::pqzVerifyConfigCall {},
    )
    .await;
    assert_eq!(cfg.verifier, B256::ZERO, "revoked at once");
    let (url, seen) = fake_pqz_verifier(&st).await;
    let on = scaas_node::config::PqzVerifierCfg {
        endpoints: vec![url.clone()],
        refuse_shield_when_unserved: true,
        ..Default::default()
    };
    let (state, mut s) = st.lane(on).await;
    let last = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .cloned()
            .unwrap_or_default()
    };
    state.lock().unwrap().jobs.push(j1);
    // the deployer's shield of its public units into `from`: `UAShield`, its own key (a native id)
    let shield = |id: i64, nonce: u64| {
        let until = (now() + 600).to_string();
        json!({"id": id, "kind": "ua_metatx", "op": {"entry": "mtxShield", "contract": "pqz", "token": format!("{:#x}", st.token),
            "envelope": {"from": format!("{:#x}", deployer.address().into_word()), "batch": "0", "nonce": nonce.to_string(), "validUntil": until,
                "mode": 0, "relayer": format!("{:#x}", Address::ZERO), "fee": "0", "feeRecipient": format!("{:#x}", Address::ZERO)},
            "args": {"toUA": format!("{:#x}", st.from.ua), "amount": "5"}, "auth": {"keyData": "0x", "signature": "0x", "members": []}}})
    };
    let signed = |mut j: Value| {
        let (w, _) = scaas_node::submit::work_of_op(Some(1), &j["op"], None).unwrap();
        let d = w.typed.unwrap().digest_on(st.chain_id, st.uid).unwrap();
        j["op"]["auth"]["signature"] = json!(format!(
            "0x{}",
            alloy::hex::encode(deployer.sign_hash_sync(&d).unwrap().as_bytes())
        ));
        j
    };
    state.lock().unwrap().jobs.push(signed(shield(2, 0)));
    run_outbox(&mut s).await;
    let (r1, r2) = (last(1), last(2));
    assert!(
        r1["chain_state"] == "queued"
            && r1["error"]
                .as_str()
                .unwrap_or_default()
                .contains("PqzVerifierRevoked"),
        "{r1}"
    );
    assert!(
        r2["chain_state"] == "dead"
            && r2["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("PQZ_VERIFIER_UNREACHABLE"),
        "{r2}"
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing fetched for a revoked verifier"
    );
    let pr =
        ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), st.rpc.parse().unwrap());
    assert_eq!(
        pr.get_transaction_count(key(RELAYER).address())
            .await
            .unwrap(),
        0,
        "zero sends"
    );
    let (state2, mut s2) = st
        .lane(scaas_node::config::PqzVerifierCfg {
            endpoints: vec![url],
            ..Default::default()
        })
        .await;
    state2.lock().unwrap().jobs.push(signed(shield(3, 0)));
    run_outbox(&mut s2).await;
    let r3 = state2
        .lock()
        .unwrap()
        .reports
        .iter()
        .rev()
        .find(|r| r["job_id"] == 3)
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        r3["chain_state"], "mined",
        "the switch off: the shield is sent: {r3}"
    );
    let rows = st.rows().await;
    let rv = rows
        .iter()
        .find(|r| r["event"] == "PqzVerifierRevoked")
        .unwrap_or_else(|| panic!("{rows:?}"));
    assert_eq!(
        (
            rv["alert"].as_bool(),
            rv["pqz_verifier_revoked"].as_bool(),
            rv["previous"].as_str()
        ),
        (
            Some(true),
            Some(true),
            Some(format!("{:#x}", st.verifier.address().into_word()).as_str())
        ),
        "{rv}"
    );
}

// ------------------------------------------------------------------ mtxLiquidity's pre-checks on a chain (ua-mtx-liquidity L6c)

mod liq {
    alloy::sol! {
        function mint(address to) external returns (uint256 liquidity);
    }
}

/// `test/liquidity/LiquidityMocks.sol`'s contract `name`: its init code, or its runtime code (`runtime`), built here as
/// [`deploy_outside_token`] builds its mock.
fn liquidity_mock(name: &str, runtime: bool) -> Vec<u8> {
    let built = Command::new("forge")
        .current_dir(sc())
        .args(["build", "test/liquidity/LiquidityMocks.sol"])
        .env("FOUNDRY_PROFILE", "scaas-testnet")
        .status();
    assert!(
        built.expect("forge in PATH").success(),
        "forge build test/liquidity/LiquidityMocks.sol failed"
    );
    let raw = std::fs::read_to_string(format!("{}/out/LiquidityMocks.sol/{name}.json", sc()))
        .expect("forge build output");
    let v: Value = serde_json::from_str(&raw).unwrap();
    alloy::hex::decode(
        v[if runtime {
            "deployedBytecode"
        } else {
            "bytecode"
        }]["object"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
}

/// A `mtxLiquidity` job on `dex` of `(chain_id, chain_uid, dex)` (spec 2026-11-10-dex-liquidity.md §11's shape): `who`'s native
/// order of `inputs` (each pulled whole) for at least `min_lp` of `lp` to `to` (`out`), fee 0, bound to the lane, lane 7 at nonce
/// `id`; signed by `who` over the node's `h` in `dex`'s domain ([`sign_liquidity`]).
fn liquidity_job(
    id: i64,
    (chain_id, uid, dex): (u64, B256, Address),
    who: &PrivateKeySigner,
    inputs: &[(Address, u64)],
    (lp, min_lp, to): (Address, u64, Address),
    interactions: Value,
) -> Value {
    let toks = |v: &[(Address, u64)]| {
        v.iter()
            .map(|(t, a)| json!({"token": format!("{t:#x}"), "amount": a.to_string()}))
            .collect::<Vec<_>>()
    };
    let until = (now() + 600).to_string();
    let mut j = json!({"id": id, "kind": "call", "op": {"entry": "mtxLiquidity", "contract": "dex", "token": format!("{dex:#x}"),
        "validUntil": until,
        "args": {"p": {"ref": format!("{:#x}", B256::left_padding_from(&(id as u64).to_be_bytes())), "order": {
                "from": format!("{:#x}", who.address().into_word()), "inputs": toks(inputs), "outputs": toks(&[(lp, min_lp)]),
                "positionManager": format!("{:#x}", Address::ZERO), "positionReader": format!("{:#x}", Address::ZERO), "positionIn": "0",
                "positionPool": format!("{:#x}", B256::ZERO), "tickLower": 0, "tickUpper": 0, "minLiquidity": "0",
                "recipient": format!("{:#x}", to.into_word()), "fee": "0", "relayer": format!("{:#x}", key(RELAYER).address()), "flags": 0,
                "batch": "7", "nonce": id.to_string(), "validUntil": until},
            "auth": {"keyData": "0x", "signature": "0x", "members": []},
            "pull": inputs.iter().map(|(_, a)| a.to_string()).collect::<Vec<_>>(), "positionId": "0", "extraTokens": []},
            "interactions": interactions}}});
    sign_liquidity(&mut j, (chain_id, uid, dex), who);
    j
}

/// `who`'s signature over the node's `h` of the job's order in `dex`'s domain, again after an edit of the order.
fn sign_liquidity(
    j: &mut Value,
    (chain_id, uid, dex): (u64, B256, Address),
    who: &PrivateKeySigner,
) {
    let (w, _) = scaas_node::submit::work_of_op(None, &j["op"], None).unwrap();
    let o = scaas_node::abi::ISCaaSDex::mtxLiquidityCall::abi_decode(&w.data)
        .unwrap()
        .p
        .order;
    let h = scaas_node::dex::liquidity_order_hash(&domain("SCaaS Dex", chain_id, dex, uid), &o);
    j["op"]["args"]["p"]["auth"]["signature"] = json!(sign_hash(who, h));
}

/// A submitter on the `RELAYER` lane for a chain whose profile lists `dex` as its DEX.
async fn liquidity_lane(
    chain_id: u64,
    rpc: &str,
    external_pull: &ExternalPull,
    dex: Address,
    name: &str,
) -> Submitter {
    let cfg = chain_cfg(chain_id, rpc, Some(dex));
    Submitter::start(
        Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
        external_pull.clone(),
        cfg,
        name.into(),
        Default::default(),
    )
    .await
    .unwrap()
}

/// Spec 2026-11-10-dex-liquidity.md §11 through the RPC (review P1-2 (b), P2-6, re-check P3): the deployed liquidity DEX takes a
/// v2 add of two SCaaS inputs (mined: the positive control); a DEX bound to the chain whose `modules()` lacks group 11 is
/// `DEX_NOT_LIQUIDITY`; a listed SCaaS input whose code answers no `ILiquidityPullToken` (a token of an earlier release, its
/// code set by `anvil_setCode` after the listing) is `LIQUIDITY_TOKEN_UNSUPPORTED`; a marked DEX whose simulation answers
/// `NotLiquidityDex(dex)` (T7 starved) is requeued, never `dead`; `LIQUIDITY_TOO_LARGE` under a lane's `max_gas_per_tx` of 1 M
/// (the block 200 M; two inputs, 1.1 M) and under a 1 M block (`max_gas_per_tx` 3 M; one input, 1.05 M). L6d, the order's own
/// pre-checks on the deployed DEX, each one change from a mined add: the same order again is `consumed`
/// (`LIQUIDITY_ORDER_CLOSED`, pulled), a signature over
/// another digest `BAD_SIGNATURE`, another relayer `LIQUIDITY_WRONG_RELAYER`, a signed `validUntil` past while the job's is
/// ahead `expired before submit`, a marked DEX answering another `liquidityOrderDigest` `LIQUIDITY_DIGEST_MISMATCH`. Every
/// refusal sends nothing.
#[tokio::test]
#[ignore]
async fn liquidity_pre_checks_on_a_chain() {
    let chain_id = 31917;
    let (_anvil, rpc) = start_anvil(chain_id, 31917).await;
    let alice = small_key(0xA11CE);
    let carol = Address::repeat_byte(0xca);
    let dep = deploy(&rpc, chain_id, alice.address());
    let at = |k: &str| -> Address { dep[k].as_str().unwrap().parse().unwrap() };
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let (a, b, factory) = (at("demo_token"), at("demo_token_2"), at("token_factory"));
    let deployer = key(DEPLOYER);
    let dex = create(
        &rpc,
        &deployer,
        factory,
        createDexCall {
            version: 1,
            initArgs: DexConfig {
                owner: deployer.address().into_word(),
                relayerSharePpm: 0,
                treasury: Address::repeat_byte(0x7a),
                listedOnly: false,
                grantDelay: 0,
                rescueTo: Address::ZERO,
                features: U256::ZERO,
                lockedFeatures: U256::ZERO,
            }
            .abi_encode()
            .into(),
            salt: B256::repeat_byte(0x11),
        }
        .abi_encode(),
    )
    .await;
    send(
        &rpc,
        &deployer,
        dex,
        setMarketCall {
            base: a,
            quote: b,
            listed: true,
            chainUid_: uid,
        }
        .abi_encode(),
    )
    .await;
    let ms = view(&rpc, dex, scaas_node::abi::ISCaaSDex::modulesCall {}).await;
    assert_eq!(ms.len(), 2, "the governance and the liquidity module");
    let mut pair_code = liquidity_mock("MockV2LiquidityPair", false);
    pair_code.extend((a, b).abi_encode_params());
    let pair = deploy_code(&rpc, &deployer, pair_code).await;
    let node_dex = |ms: Vec<Address>, wrong: bool| {
        let mut c = liquidity_mock("MockNodeDex", false);
        c.extend((uid, ms, wrong).abi_encode_params());
        c
    };
    let old_dex = deploy_code(&rpc, &deployer, node_dex(vec![ms[0]], false)).await;
    let starved_dex = deploy_code(&rpc, &deployer, node_dex(ms.clone(), false)).await;
    let wrong_dex = deploy_code(&rpc, &deployer, node_dex(ms.clone(), true)).await;

    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{a:#x}"), format!("{b:#x}")],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let pr = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let sends = || async {
        pr.get_transaction_count(key(RELAYER).address())
            .await
            .unwrap()
    };
    let reports = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .filter(|r| r["job_id"] == id)
            .cloned()
            .collect::<Vec<_>>()
    };
    let ix = |t: Address, d: Vec<u8>| json!({"target": format!("{t:#x}"), "data": format!("0x{}", alloy::hex::encode(d))});
    let add_n = |x: u64| {
        json!([
            ix(
                a,
                IToken::transferCall {
                    to: pair,
                    value: U256::from(x)
                }
                .abi_encode()
            ),
            ix(
                b,
                IToken::transferCall {
                    to: pair,
                    value: U256::from(x)
                }
                .abi_encode()
            ),
            ix(pair, liq::mintCall { to: dex }.abi_encode())
        ])
    };
    let add = add_n(100_000);

    // the positive control: the deployed DEX, two SCaaS inputs, mined; the node's `h` is the DEX's
    let mut s = liquidity_lane(chain_id, &rpc, &external_pull, dex, "e2e-liq-dex").await;
    let j1 = liquidity_job(
        1,
        (chain_id, uid, dex),
        &alice,
        &[(a, 100_000), (b, 100_000)],
        (pair, 98_000, carol),
        add.clone(),
    );
    let (w1, _) = scaas_node::submit::work_of_op(Some(1), &j1["op"], None).unwrap();
    let o1 = scaas_node::abi::ISCaaSDex::mtxLiquidityCall::abi_decode(&w1.data)
        .unwrap()
        .p
        .order;
    assert_eq!(
        view(
            &rpc,
            dex,
            scaas_node::abi::ISCaaSDex::liquidityOrderDigestCall { o: o1.clone() }
        )
        .await,
        scaas_node::dex::liquidity_order_hash(&domain("SCaaS Dex", chain_id, dex, uid), &o1),
        "the node's h is the DEX's"
    );
    state.lock().unwrap().jobs.push(j1.clone());
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 1)["chain_state"],
        "mined",
        "{}",
        report(&state, 1)
    );
    assert!(
        balance(&rpc, pair, carol).await >= U256::from(98_000u64),
        "the LP to the recipient"
    );
    // L6d's positive control: a second add of 1 000 each, mined; jobs 7-9 and 11 are this shape with one change
    let two = [(a, 1_000), (b, 1_000)];
    let dom = (chain_id, uid, dex);
    state.lock().unwrap().jobs.push(liquidity_job(
        12,
        dom,
        &alice,
        &two,
        (pair, 1, carol),
        add_n(1_000),
    ));
    run_outbox(&mut s).await;
    assert_eq!(
        report(&state, 12)["chain_state"],
        "mined",
        "{}",
        report(&state, 12)
    );
    let n0 = sends().await;

    // L6d: the order's own pre-checks (spec §11), each one change from a passing job; every miss listed at once
    let mut red: Vec<String> = vec![];
    let mut want = |id: i64, st: &str, code: &str| {
        let r = reports(id).pop().unwrap_or_default();
        if !(r["chain_state"] == st && r["error"].as_str().unwrap_or_default().contains(code)) {
            red.push(format!("job {id}: want {st} {code}, got {r}"));
        }
    };
    let mut j6 = j1.clone();
    j6["id"] = json!(6);
    let mut j7 = liquidity_job(7, dom, &alice, &two, (pair, 1, carol), add_n(1_000));
    j7["op"]["args"]["p"]["auth"]["signature"] = json!(sign_hash(&alice, B256::repeat_byte(7)));
    let mut j8 = liquidity_job(8, dom, &alice, &two, (pair, 1, carol), add_n(1_000));
    j8["op"]["args"]["p"]["order"]["relayer"] = json!(format!("{:#x}", Address::repeat_byte(0xbe)));
    sign_liquidity(&mut j8, dom, &alice);
    let mut j9 = liquidity_job(9, dom, &alice, &two, (pair, 1, carol), add_n(1_000));
    j9["op"]["args"]["p"]["order"]["validUntil"] = json!((now() - 1).to_string());
    sign_liquidity(&mut j9, dom, &alice);
    state.lock().unwrap().jobs.extend([j6, j7, j8, j9]);
    // NODE-LANE-0009: job 9 is "expired" only at a block past its deadline, and anvil makes none without a transaction
    let _: Value = ProviderBuilder::new()
        .connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap())
        .raw_request("evm_mine".into(), ())
        .await
        .unwrap();
    run_outbox(&mut s).await;
    want(6, "consumed", "LIQUIDITY_ORDER_CLOSED");
    want(7, "dead", "BAD_SIGNATURE");
    want(8, "dead", "LIQUIDITY_WRONG_RELAYER");
    want(9, "dead", "expired before submit");
    let mut s = liquidity_lane(chain_id, &rpc, &external_pull, wrong_dex, "e2e-liq-wrong").await;
    state.lock().unwrap().jobs.push(liquidity_job(
        10,
        (chain_id, uid, wrong_dex),
        &alice,
        &two,
        (pair, 1, carol),
        add_n(1_000),
    ));
    run_outbox(&mut s).await;
    want(10, "dead", "LIQUIDITY_DIGEST_MISMATCH");
    // the budget against the lane's per-transaction cap, below the block's 200 M: two inputs need 1.1 M, the lane allows 1 M
    let cfg = ChainCfg {
        max_gas_per_tx: 1_000_000,
        ..chain_cfg(chain_id, &rpc, Some(dex))
    };
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
        external_pull.clone(),
        cfg,
        "e2e-liq-pertx".into(),
        Default::default(),
    )
    .await
    .unwrap();
    state.lock().unwrap().jobs.push(liquidity_job(
        11,
        dom,
        &alice,
        &two,
        (pair, 1, carol),
        add_n(1_000),
    ));
    run_outbox(&mut s).await;
    want(11, "dead", "LIQUIDITY_TOO_LARGE");
    assert!(red.is_empty(), "{red:#?}");

    // a DEX of the release before the liquidity module: bound, on the profile, no group 11
    let mut s = liquidity_lane(chain_id, &rpc, &external_pull, old_dex, "e2e-liq-old").await;
    state.lock().unwrap().jobs.push(liquidity_job(
        2,
        (chain_id, uid, old_dex),
        &alice,
        &[(a, 1_000)],
        (pair, 1, carol),
        add.clone(),
    ));
    run_outbox(&mut s).await;
    let r2 = report(&state, 2);
    assert!(
        r2["chain_state"] == "dead"
            && r2["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("DEX_NOT_LIQUIDITY"),
        "{r2}"
    );

    // a token of an earlier release as a SCaaS input: the DEX's factory still answers a version for it (CTR-DEX-0032: the shape the
    // guard reads), its code answers no ILiquidityPullToken
    let earlier = format!(
        "0x{}",
        alloy::hex::encode(liquidity_mock("MockEarlierToken", true))
    );
    let _: Value = pr
        .raw_request("anvil_setCode".into(), (b, earlier))
        .await
        .unwrap();
    let factory = view(&rpc, dex, scaas_node::abi::ISCaaSDex::factoryCall {}).await;
    assert_ne!(
        view(
            &rpc,
            factory,
            scaas_node::abi::IOpenFactory::versionOfCall { token: b }
        )
        .await
        .version,
        0,
        "still a SCaaS input to the DEX"
    );
    let mut s = liquidity_lane(chain_id, &rpc, &external_pull, dex, "e2e-liq-earlier").await;
    state.lock().unwrap().jobs.push(liquidity_job(
        3,
        (chain_id, uid, dex),
        &alice,
        &[(a, 1_000), (b, 1_000)],
        (pair, 1, carol),
        add.clone(),
    ));
    run_outbox(&mut s).await;
    let r3 = report(&state, 3);
    assert!(
        r3["chain_state"] == "dead"
            && r3["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("LIQUIDITY_TOKEN_UNSUPPORTED"),
        "{r3}"
    );

    // T7 starved on a marked DEX: requeued, never dead
    let mut s = liquidity_lane(
        chain_id,
        &rpc,
        &external_pull,
        starved_dex,
        "e2e-liq-starved",
    )
    .await;
    state.lock().unwrap().jobs.push(liquidity_job(
        4,
        (chain_id, uid, starved_dex),
        &alice,
        &[(a, 1_000)],
        (pair, 1, carol),
        add.clone(),
    ));
    run_outbox(&mut s).await;
    let r4 = reports(4);
    assert!(
        !r4.is_empty() && r4.iter().all(|r| r["chain_state"] == "queued"),
        "requeued, never dead: {r4:?}"
    );
    assert!(
        r4.iter().all(|r| r["error"]
            .as_str()
            .unwrap_or_default()
            .contains("NotLiquidityDex(")),
        "{r4:?}"
    );

    // the verify budget against this chain's block: a native signer's one input needs 1.05 M, the block holds 1 M, the lane's
    // max_gas_per_tx 3 M
    let _: Value = pr
        .raw_request("evm_setBlockGasLimit".into(), (U256::from(1_000_000u64),))
        .await
        .unwrap();
    let _: Value = pr.raw_request("evm_mine".into(), ()).await.unwrap();
    let mut s = liquidity_lane(chain_id, &rpc, &external_pull, dex, "e2e-liq-large").await;
    state.lock().unwrap().jobs.push(liquidity_job(
        5,
        (chain_id, uid, dex),
        &alice,
        &[(a, 1_000)],
        (pair, 1, carol),
        add,
    ));
    run_outbox(&mut s).await;
    let r5 = report(&state, 5);
    assert!(
        r5["chain_state"] == "dead"
            && r5["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("LIQUIDITY_TOO_LARGE"),
        "{r5}"
    );
    assert_eq!(sends().await, n0, "no refusal sends");
}

/// PqVault plan V8: the records of a vault as the contract's EIP-712 structs (alloy computes their typed digests), its views.
mod pqvault_types {
    alloy::sol! {
        struct MemberKey { bytes32 ua; uint64 keyId; bytes32 via; }
        struct Wrap { bytes32 member; uint64 keyId; bytes mlkemCt; bytes32 x25519Eph; bytes sealedKey; }
        struct PqVaultCreate {
            bytes32 creator; uint64 nonce; uint8 mode; bytes32 homeChain; address homeVaultContract; bytes32[] admins;
            MemberKey[] members; bytes32[] wrapHashes; uint16 passKdf; bytes32 passSalt; bytes sealedInfo;
            uint8 groupMode;
        }
        struct PqVaultItem { bytes32 vaultId; bytes32 epochId; bytes32 author; uint64 nonce; bytes ciphertext; }
        struct PqVaultEdit { bytes32 itemId; bytes32 epochId; bytes32 author; uint64 nonce; uint32 version; bytes ciphertext; }
        struct PqVaultBatch { bytes32 vaultId; bytes32 epochId; bytes32 author; uint64 nonce; PqVaultItem[] items; }
        struct ItemView { bytes32 vaultId; uint32 versionCount; bytes32 batchId; }
        struct VersionView { bytes32 epochId; bytes32 author; uint64 nonce; uint32 version; bytes ciphertext; bytes32 sigHash; }
        struct LatestView { bytes32 itemId; uint32 versionCount; bytes32 epochId; bytes32 author; bytes ciphertext; }
        interface IPqVaultViews {
            function vaultsOf(bytes32 ua, uint256 offset, uint256 limit) external view returns (bytes32[] memory);
            function epochComplete(bytes32 epochId) external view returns (bool);
            function latestEpoch(bytes32 vaultId) external view returns (bytes32);
            function itemCount(bytes32 vaultId) external view returns (uint256);
            function itemsOf(bytes32 vaultId, uint256 offset, uint256 limit) external view returns (bytes32[] memory);
            function itemOf(bytes32 itemId) external view returns (ItemView memory);
            function versionAt(bytes32 itemId, uint32 version) external view returns (VersionView memory);
            function latestRange(bytes32 vaultId, uint256 offset, uint256 limit) external view returns (LatestView[] memory);
        }
    }
}

/// PqVault plan V8: an `fndsa512` UA (a fresh Falcon key; the deploy's FN-DSA-512 verifier checks it) with a KEM key at version 0
/// (stand-in key bytes: the contract checks that the key exists, never runs the KEM), registered by `deployer` with its PoP.
struct VaultMember {
    ua: B256,
    sk: pqcrypto_falcon::falconpadded512::SecretKey,
}

impl VaultMember {
    async fn register(rpc: &str, registry: Address, deployer: &PrivateKeySigner, x: u8) -> Self {
        use pqcrypto_falcon::falconpadded512 as falcon;
        use pqcrypto_traits::sign::PublicKey as _;
        let (pk, sk) = falcon::keypair();
        let pk = pk.as_bytes().to_vec();
        let ua = view(
            rpc,
            registry,
            uaOfCall {
                kind: UA_FNDSA512,
                keyData: pk.clone().into(),
            },
        )
        .await;
        let kem = KemKey {
            scheme: 1,
            mlkemEk: vec![0u8; 1568].into(),
            x25519: B256::repeat_byte(x),
        };
        let krh = view(
            rpc,
            registry,
            kemRecordHashCall {
                ua,
                version: 0,
                kem: kem.clone(),
            },
        )
        .await;
        let rd = view(
            rpc,
            registry,
            registrationDigestCall {
                ua,
                kind: UA_FNDSA512,
                pqzKeyHash: B256::ZERO,
                kemRecordHash: krh,
                pqzPopHash: B256::ZERO,
            },
        )
        .await;
        let me = Self { ua, sk };
        let pop = me
            .sign(rpc, registry, keccak256(b"scaas.ua.purpose.pop.v2"), rd)
            .await;
        send(
            rpc,
            deployer,
            registry,
            registerCall {
                kind: UA_FNDSA512,
                keyData: pk.into(),
                attrs: UAAttrs {
                    pqzKey: Default::default(),
                    pqzPopHash: B256::ZERO,
                    kem,
                    kemPkHash: B256::ZERO,
                    paymentKems: vec![],
                },
                pop: pop.into(),
                pqzPop: Default::default(),
            }
            .abi_encode(),
        )
        .await;
        me
    }

    async fn sign(&self, rpc: &str, registry: Address, purpose: B256, digest: B256) -> Vec<u8> {
        use pqcrypto_falcon::falconpadded512 as falcon;
        use pqcrypto_traits::sign::DetachedSignature as _;
        let m = view(
            rpc,
            registry,
            uaMessageCall {
                kind: UA_FNDSA512,
                purposeTag: purpose,
                digest,
            },
        )
        .await;
        falcon::detached_sign(m.as_slice(), &self.sk)
            .as_bytes()
            .to_vec()
    }

    /// Its `UASig` (a stored kind: the signature only).
    async fn auth(&self, rpc: &str, registry: Address, purpose: B256, digest: B256) -> Value {
        let sig = self.sign(rpc, registry, purpose, digest).await;
        json!({"keyData": "0x", "signature": format!("0x{}", alloy::hex::encode(sig)), "members": []})
    }
}

/// PqVault plan V8 (CTR-PQV-0011, CTR-PQV-0013, CTR-PQV-0010; spec §11 "Node"): `DEPLOY_PQVAULT` registers class 4 and one instance;
/// two derived UAs with a KEM key (stand-in key bytes, stand-in wraps and ciphertexts: the contract checks shapes, hashes and
/// signatures, never decrypts) create a chain-bound vault (mode 1: `DS_B(instance)`, `requireAuthorized` under `P_V`), write an
/// item, edit it, write a batch of two, each a `call` job of named fields relayed at fee 0; then every byte is read back from
/// the views alone (`vaultsOf`, `latestEpoch`, `itemsOf`, `latestRange`, `versionAt`). A job naming a record as hex is
/// `HEX_ARGS_REFUSED`, `consumed` as unknown with nothing sent. Fable code review F11: the same in mode 0 (`DS_V`, `requirePortableApp`
/// under PqVault's app id), the default of every client.
#[tokio::test]
#[ignore]
async fn pqvault_vault_items_and_recovery() {
    // a chain id of its own: 31920 is `ua_line_two_generations_on_anvil`'s, and two tests on one id share its anvil port,
    // its deploy book and forge's broadcast cache (the parallel run's red of 2026-11-22)
    pqvault_flow(1, 31900).await;
}

#[tokio::test]
#[ignore]
async fn pqvault_vault_items_and_recovery_mode0() {
    pqvault_flow(0, 31921).await;
}

async fn pqvault_flow(mode: u8, chain_id: u64) {
    use alloy::sol_types::SolStruct;
    use pqvault_types::*;
    let (_anvil, rpc) = start_anvil(chain_id, chain_id as u16).await;
    let holder = small_key(0x9a17);
    let dep = deploy_env(
        &rpc,
        chain_id,
        holder.address(),
        false,
        &[("DEPLOY_PQVAULT", "true")],
    );
    let inst: Address = dep["pqvault_instance"]
        .as_str()
        .expect("PqVault's instance (notice period 0)")
        .parse()
        .unwrap();
    let registry: Address = dep["ua_registry"].as_str().unwrap().parse().unwrap();
    let factory: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let deployer = key(DEPLOYER);
    let (ma, mb) = (
        VaultMember::register(&rpc, registry, &deployer, 0x0a).await,
        VaultMember::register(&rpc, registry, &deployer, 0x0b).await,
    );
    let (a, b) = (ma.ua, mb.ua);
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let domain = if mode == 0 {
        alloy::sol_types::eip712_domain! {
            name: "SCaaS PqVault",
            version: "1",
            salt: keccak256(b"scaas.pqvault.v1"),
        }
    } else {
        alloy::sol_types::eip712_domain! {
            name: "SCaaS PqVault",
            version: "1",
            chain_id: chain_id,
            verifying_contract: inst,
        }
    };
    let p_v = keccak256(
        (
            keccak256(b"scaas.ua.purpose.app.v1"),
            keccak256(b"scaas.pqvault.v1"),
        )
            .abi_encode(),
    );
    let rpc2 = rpc.clone();
    let sign = |ua: B256, digest: B256| {
        let m = if ua == a { &ma } else { &mb };
        let rpc = rpc2.clone();
        async move { m.auth(&rpc, registry, p_v, digest).await }
    };
    let h = |b: &[u8]| format!("0x{}", alloy::hex::encode(b));
    let hb = |b: B256| format!("{b:#x}");

    // the vault: both members, `a` creator and admin, mode 1 homed at the instance, the passphrase on
    let nonce = 0x5eed_u64;
    let vid = keccak256(
        (
            keccak256(b"scaas/pqvault/v1/vault"),
            a,
            nonce,
            U256::from(mode),
            uid,
            inst,
        )
            .abi_encode(),
    );
    let members = vec![
        MemberKey {
            ua: lo,
            keyId: 0,
            via: B256::ZERO,
        },
        MemberKey {
            ua: hi,
            keyId: 0,
            via: B256::ZERO,
        },
    ];
    let wraps: Vec<Wrap> = members
        .iter()
        .map(|m| Wrap {
            member: m.ua,
            keyId: 0,
            mlkemCt: vec![0x11; 1568].into(),
            x25519Eph: keccak256(m.ua),
            sealedKey: vec![0x22; 48].into(),
        })
        .collect();
    let v = PqVaultCreate {
        creator: a,
        nonce,
        mode,
        homeChain: uid,
        homeVaultContract: inst,
        admins: vec![a],
        members: members.clone(),
        wrapHashes: wraps.iter().map(|w| w.eip712_hash_struct()).collect(),
        passKdf: 1,
        passSalt: B256::repeat_byte(0x5a),
        sealedInfo: vec![0x5e; 1052].into(), // a nonce, the 1,024-B bucket, a tag (F12)
        groupMode: 0,
    };
    let jm = |m: &MemberKey| json!({"ua": hb(m.ua), "keyId": "0", "via": hb(m.via)});
    let jw = |w: &Wrap| {
        json!({"member": hb(w.member), "keyId": "0", "mlkemCt": h(&w.mlkemCt), "x25519Eph": hb(w.x25519Eph),
        "sealedKey": h(&w.sealedKey)})
    };
    let v_args = json!({
        "v": {"creator": hb(v.creator), "nonce": nonce.to_string(), "mode": mode, "homeChain": hb(uid),
            "homeVaultContract": format!("{inst:#x}"), "admins": [hb(a)], "members": members.iter().map(jm).collect::<Vec<_>>(),
            "wrapHashes": v.wrapHashes.iter().map(|x| hb(*x)).collect::<Vec<_>>(), "passKdf": 1, "passSalt": hb(v.passSalt),
            "sealedInfo": h(&v.sealedInfo), "groupMode": 0},
        "wraps": wraps.iter().map(jw).collect::<Vec<_>>(),
        "sig": sign(a, v.eip712_signing_hash(&domain)).await,
    });
    let it = |author: B256, n: u64, fill: u8| PqVaultItem {
        vaultId: vid,
        epochId: vid,
        author,
        nonce: n,
        ciphertext: vec![fill; 288].into(),
    };
    let ji = |x: &PqVaultItem| {
        json!({"vaultId": hb(x.vaultId), "epochId": hb(x.epochId), "author": hb(x.author),
        "nonce": x.nonce.to_string(), "ciphertext": h(&x.ciphertext)})
    };
    let item = it(b, 1, 0x31);
    let iid = keccak256((keccak256(b"scaas/pqvault/v1/item"), vid, b, 1u64).abi_encode());
    let item_args =
        json!({"it": ji(&item), "sig": sign(b, item.eip712_signing_hash(&domain)).await});
    let edit = PqVaultEdit {
        itemId: iid,
        epochId: vid,
        author: a,
        nonce: 2,
        version: 2,
        ciphertext: vec![0x32; 288].into(),
    };
    let edit_args = json!({"d": {"itemId": hb(iid), "epochId": hb(vid), "author": hb(a), "nonce": "2", "version": 2,
        "ciphertext": h(&edit.ciphertext)}, "sig": sign(a, edit.eip712_signing_hash(&domain)).await});
    let batch = PqVaultBatch {
        vaultId: vid,
        epochId: vid,
        author: a,
        nonce: 3,
        items: vec![it(a, 4, 0x34), it(a, 5, 0x35)],
    };
    let batch_args = json!({"b": {"vaultId": hb(vid), "epochId": hb(vid), "author": hb(a), "nonce": "3",
        "items": batch.items.iter().map(ji).collect::<Vec<_>>()}, "sig": sign(a, batch.eip712_signing_hash(&domain)).await});

    let state = Arc::new(Mutex::new(FakeExternalPull::default()));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let mut cfg = chain_cfg(chain_id, &rpc, None);
    cfg.token_factory = Some(factory);
    cfg.max_gas_per_tx = 30_000_000;
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
        external_pull,
        cfg.clone(),
        "e2e-pqvault".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let until = (now() + 300).to_string();
    let last = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .cloned()
            .unwrap_or_default()
    };
    let mut id = 0;
    let mut job = |entry: &str, args: Value| {
        id += 1;
        state.lock().unwrap().jobs.push(
            json!({"id": id, "kind": "call", "op": {"entry": entry, "contract": "pqvault",
            "token": format!("{inst:#x}"), "validUntil": until, "args": args}}),
        );
        id
    };
    let mut hexed = v_args.clone();
    hexed["v"] = json!(format!("0x{}", "00".repeat(64)));
    let bad = job("createVault", hexed);
    run_outbox(&mut s).await;
    unreadable(&last(bad), "HEX_ARGS_REFUSED");
    for (entry, args) in [
        ("createVault", v_args),
        ("createItem", item_args),
        ("editItem", edit_args),
        ("createItems", batch_args),
    ] {
        let j = job(entry, args);
        run_outbox(&mut s).await;
        assert_eq!(last(j)["chain_state"], "mined", "{entry}: {}", last(j));
    }
    // recovery from the views alone
    use pqvault_types::IPqVaultViews as Q;
    assert_eq!(
        view(
            &rpc,
            inst,
            Q::vaultsOfCall {
                ua: b,
                offset: U256::ZERO,
                limit: U256::from(8)
            }
        )
        .await,
        vec![vid]
    );
    assert!(view(&rpc, inst, Q::epochCompleteCall { epochId: vid }).await);
    assert_eq!(
        view(&rpc, inst, Q::latestEpochCall { vaultId: vid }).await,
        vid
    );
    assert_eq!(
        view(&rpc, inst, Q::itemCountCall { vaultId: vid }).await,
        U256::from(3)
    );
    let ids = view(
        &rpc,
        inst,
        Q::itemsOfCall {
            vaultId: vid,
            offset: U256::ZERO,
            limit: U256::from(128),
        },
    )
    .await;
    assert_eq!(ids[0], iid);
    let l = view(
        &rpc,
        inst,
        Q::latestRangeCall {
            vaultId: vid,
            offset: U256::ZERO,
            limit: U256::from(16),
        },
    )
    .await;
    assert_eq!(l.len(), 3);
    assert_eq!(
        (l[0].itemId, l[0].versionCount, l[0].author),
        (iid, 2, a),
        "the edit is the latest"
    );
    assert_eq!(l[0].ciphertext, edit.ciphertext);
    assert_eq!(l[2].ciphertext, batch.items[1].ciphertext);
    let first = view(
        &rpc,
        inst,
        Q::versionAtCall {
            itemId: iid,
            version: 1,
        },
    )
    .await;
    assert_eq!(
        (first.author, first.ciphertext.clone()),
        (b, item.ciphertext.clone()),
        "version 1 stays"
    );
    let bid = keccak256((keccak256(b"scaas/pqvault/v1/batch"), vid, a, 3u64).abi_encode());
    assert_eq!(
        view(&rpc, inst, Q::itemOfCall { itemId: ids[1] })
            .await
            .batchId,
        bid
    );
}

/// `PqChat`'s records as EIP-712 structs, and the calls of the gone member's test.
mod pqchat_types {
    alloy::sol! {
        struct MemberKey { bytes32 ua; uint64 keyId; bytes32 via; }
        struct Wrap { bytes32 member; uint64 keyId; bytes mlkemCt; bytes32 x25519Eph; bytes sealedKey; }
        struct PqChatSession {
            bytes32 creator; uint64 nonce; bytes32 homeChain; address homeChatContract; bytes32[] admins; MemberKey[] members;
            bytes32[] wrapHashes; bytes sealedInfo; uint8 groupMode; uint32 pathRefreshBound; bytes32 confirmTag; uint16 treeLeaves;
        }
        struct PqChatLeave { bytes32 sessionId; bytes32 epochId; bytes32 member; uint64 nonce; }
        struct PqChatMessage {
            bytes32 sessionId; bytes32 epochId; bytes32 sender; bytes16 device; uint64 counter; bytes32[] parents; bytes ciphertext;
        }
        struct InnerSig { uint16 index; bytes sig; }
        struct MemberSig { uint16 index; InnerSig[] members; bytes sig; }
        struct UASig { bytes keyData; bytes signature; MemberSig[] members; }
        struct ReleaseId { uint16 contractClass; uint16 kind; uint64 version; }
        function createInstance(ReleaseId id, bytes32 salt, bytes initCall) external returns (address instance);
        function initialize(bytes32 ownerUA, uint8 sigStore) external;
        function createSession(PqChatSession s, Wrap[] wraps, UASig sig) external returns (bytes32 sid);
        function leave(PqChatLeave l, UASig sig) external;
        function postMessage(PqChatMessage m, UASig sig) external returns (uint256 index);
        function messageCount(bytes32 sessionId) external view returns (uint256);
        function leftIn(bytes32 epochId, bytes32 member) external view returns (bool);
    }
}

/// CTR-CHAT-0011 (docs/contracts/pqchat.md#gone-member-post, owner 2027-01-01) at the lane, on the real contract: a member that
/// left a flat session's epoch asks a `postMessage` job under it: `dead` at the simulation by the contract's decoded
/// `PqChatNotMember(<sender>)`, zero transactions sent (the lane's nonce does not move), nothing stored. The controls: the same
/// member's job before its exit, and another member's after it, are `mined`.
#[tokio::test]
#[ignore]
async fn pqchat_gone_member_refused_at_the_simulation() {
    use alloy::sol_types::SolStruct;
    use pqchat_types::*;
    let chain_id = 31923;
    let (_anvil, rpc) = start_anvil(chain_id, chain_id as u16).await;
    let deployer = key(DEPLOYER);
    let dep = deploy_env(
        &rpc,
        chain_id,
        deployer.address(),
        false,
        &[("DEPLOY_PQCHAT", "true")],
    );
    let registry: Address = dep["ua_registry"].as_str().unwrap().parse().unwrap();
    let factory: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let salt = B256::repeat_byte(0x7a);
    let init = initializeCall {
        ownerUA: B256::ZERO,
        sigStore: 2,
    };
    let create = createInstanceCall {
        id: ReleaseId {
            contractClass: 3,
            kind: 0,
            version: 1,
        },
        salt,
        initCall: init.abi_encode().into(),
    };
    send(&rpc, &deployer, factory, create.abi_encode()).await;
    let at = predictAddressCall {
        creatorId: deployer.address().into_word(),
        contractClass: 3,
        kind: 0,
        salt,
    };
    let chat = view(&rpc, factory, at).await;
    let mut who = [
        VaultMember::register(&rpc, registry, &deployer, 0x0a).await,
        VaultMember::register(&rpc, registry, &deployer, 0x0b).await,
    ];
    who.sort_by_key(|m| m.ua);
    let domain = alloy::sol_types::eip712_domain! { name: "SCaaS PqChat", version: "1", };
    let sign = |i: usize, digest: B256| {
        let (m, rpc) = (&who[i], rpc.clone());
        async move {
            let purpose = keccak256(b"scaas.ua.purpose.pqchat.v1");
            UASig {
                keyData: Default::default(),
                signature: m.sign(&rpc, registry, purpose, digest).await.into(),
                members: vec![],
            }
        }
    };

    // the session: both members, `who[0]` creator and admin, homed at the instance
    let members: Vec<MemberKey> = who
        .iter()
        .map(|m| MemberKey {
            ua: m.ua,
            keyId: 0,
            via: B256::ZERO,
        })
        .collect();
    let wraps: Vec<Wrap> = who
        .iter()
        .map(|m| Wrap {
            member: m.ua,
            keyId: 0,
            mlkemCt: vec![0x11; 1568].into(),
            x25519Eph: keccak256(m.ua),
            sealedKey: vec![0x22; 48].into(),
        })
        .collect();
    let s = PqChatSession {
        creator: who[0].ua,
        nonce: 1,
        homeChain: uid,
        homeChatContract: chat,
        admins: vec![who[0].ua],
        members,
        wrapHashes: wraps.iter().map(|w| w.eip712_hash_struct()).collect(),
        sealedInfo: vec![0x5e; 400].into(),
        groupMode: 0,
        pathRefreshBound: 0,
        confirmTag: B256::ZERO,
        treeLeaves: 0,
    };
    let sid = keccak256((keccak256(b"scaas/pqchat/v1/session"), who[0].ua, 1u64).abi_encode());
    let sig = sign(0, s.eip712_signing_hash(&domain)).await;
    let create = createSessionCall { s, wraps, sig };
    send(&rpc, &deployer, chat, create.abi_encode()).await;

    let state = Arc::new(Mutex::new(FakeExternalPull::default()));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let mut cfg = chain_cfg(chain_id, &rpc, None);
    cfg.token_factory = Some(factory);
    cfg.max_gas_per_tx = 30_000_000;
    let mut lane = Submitter::start(
        Chain::with_signer(&cfg, key(RELAYER)).unwrap(),
        external_pull,
        cfg.clone(),
        "e2e-pqchat-gone".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    // the lane's transactions so far, the session's messages
    let counts = || async {
        let sent = p.get_transaction_count(key(RELAYER).address()).await;
        let stored = view(&rpc, chat, messageCountCall { sessionId: sid }).await;
        (sent.unwrap(), stored.to::<u64>())
    };
    // (job, sender, counter, its end); `who[1]` leaves before job 2
    for (id, i, counter, want) in [(1, 1, 0, "mined"), (2, 1, 1, "dead"), (3, 0, 0, "mined")] {
        if id == 2 {
            let l = PqChatLeave {
                sessionId: sid,
                epochId: sid,
                member: who[1].ua,
                nonce: 9,
            };
            let sig = sign(1, l.eip712_signing_hash(&domain)).await;
            send(&rpc, &deployer, chat, leaveCall { l, sig }.abi_encode()).await;
            let left = leftInCall {
                epochId: sid,
                member: who[1].ua,
            };
            assert!(view(&rpc, chat, left).await, "the leave landed");
        }
        let m = PqChatMessage {
            sessionId: sid,
            epochId: sid,
            sender: who[i].ua,
            device: [7; 16].into(),
            counter,
            parents: vec![],
            ciphertext: vec![0x33; 1040].into(),
        };
        let sig = sign(i, m.eip712_signing_hash(&domain)).await;
        let data = postMessageCall { m, sig }.abi_encode();
        let until = (now() + 300).to_string();
        let op = scaas_node::typed::call_op("pqchat", chat, &data, &until).unwrap();
        let (sent, stored) = counts().await;
        let job = json!({"id": id, "kind": "call", "op": op});
        state.lock().unwrap().jobs.push(job);
        run_outbox(&mut lane).await;
        let r = state.lock().unwrap().reports.last().cloned().unwrap();
        assert!(r["job_id"] == id && r["chain_state"] == want, "{r}");
        let one = u64::from(want == "mined");
        assert_eq!(counts().await, (sent + one, stored + one), "job {id}: {r}");
        if want == "dead" {
            let e = r["error"].as_str().unwrap_or_default();
            assert!(
                e.starts_with("PqChatNotMember(") && e.contains(&format!("{:#x}", who[1].ua)),
                "the contract's error as the reason: {e}"
            );
        }
    }
}

/// CTR-UA-0065 (plan 2026-11-19-registry-verify-only-kinds Task 16): a registry line of two generations on anvil, generation 2 deployed
/// over the book by `script/DeployUAGen.s.sol` (spec §9). The node's start check orders `[gen2, gen1]` by the links and refuses
/// generation 2 alone (`UA_LINE_ROOT`); a `register` of `fndsa512` sent to generation 2 is `dead` `UA_VERIFY_ONLY` naming
/// generation 1 (`kindHome`), nothing sent; on generation 1 it lands; a key write for that record on generation 2 is `dead`
/// `UA_WRONG_GENERATION` naming generation 1 (`holderOf`); the indexer's filter reads both and keeps generation 1's
/// `UARegistered`. UNAUDITED.
#[tokio::test]
#[ignore]
async fn ua_line_two_generations_on_anvil() {
    let chain_id = 31920;
    let (_anvil, rpc) = start_anvil(chain_id, 31920).await;
    let dep = deploy_env(
        &rpc,
        chain_id,
        key(DEPLOYER).address(),
        false,
        &[("MLDSA_PRECOMPILE", "off")],
    );
    let gen1: Address = dep["ua_registry"].as_str().unwrap().parse().unwrap();
    let sc = sc();
    let status = Command::new("forge")
        .current_dir(sc)
        .args([
            "script",
            "script/DeployUAGen.s.sol",
            "--rpc-url",
            &rpc,
            "--broadcast",
            "--slow",
            "--silent",
            "--disable-code-size-limit",
            "--sender",
            DEPLOYER_ADDRESS,
        ])
        .env("PRIVATE_KEY", DEPLOYER)
        .env("FOUNDRY_PROFILE", "scaas-testnet")
        .env("TX_GAS_CAP", "16777216")
        .env("MLDSA_PRECOMPILE", "off")
        .env("DEPLOY_NAME", book_name(chain_id))
        .env(
            "UA_GEN_BOOK",
            format!("deployments/{}.json", book_name(chain_id)),
        )
        .env(
            "SMART_KEY_ACCOUNT_IMPL",
            dep["smart_key_account_implementation"].as_str().unwrap(),
        )
        .status()
        .expect("forge in PATH");
    assert!(status.success(), "DeployUAGen failed");
    let books = [
        format!("{sc}/deployments/{}.json", book_name(chain_id)),
        format!("{sc}/deployments/{}-ua-gen2.json", book_name(chain_id)),
    ];
    let raw = std::fs::read_to_string(&books[1]).expect("gen 2 book");
    books.iter().for_each(|b| _ = std::fs::remove_file(b)); // a local anvil's books
    let gen2: Address = serde_json::from_str::<Value>(&raw).unwrap()["ua_registry"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(gen1, gen2);

    let mut cfg = chain_cfg(chain_id, &rpc, None);
    let chain = Chain::with_signer(&cfg, key(RELAYER)).unwrap();
    let line = scaas_node::config::read_ua_line(&chain, &[gen2, gen1])
        .await
        .unwrap();
    assert_eq!(
        line.iter()
            .map(|g| (g.registry, g.generation))
            .collect::<Vec<_>>(),
        [(gen1, 1), (gen2, 2)],
        "ordered by the links"
    );
    assert_eq!(line[1].tx_gas_cap, 1 << 24);
    let e = scaas_node::config::read_ua_line(&chain, &[gen2])
        .await
        .unwrap_err()
        .to_string();
    assert!(e.starts_with(scaas_node::config::UA_LINE_ROOT), "{e}");

    let p: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{sc}/../vectors/ua/portable.json")).unwrap(),
    )
    .unwrap();
    let reg = p["registrations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "fndsa512")
        .unwrap()
        .clone();
    let ua: B256 = reg["ua"].as_str().unwrap().parse().unwrap();
    let state = Arc::new(Mutex::new(FakeExternalPull::default()));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    cfg.ua_registries = line.iter().map(|g| g.registry).collect();
    cfg.ua_pqz_registries = line.iter().filter(|g| g.pqz).map(|g| g.registry).collect();
    cfg.ua_tx_gas_cap = line.last().map(|g| g.tx_gas_cap);
    cfg.max_gas_per_tx = 64_000_000;
    let mut s = Submitter::start(
        chain,
        external_pull,
        cfg.clone(),
        "e2e-ualine".into(),
        Default::default(),
    )
    .await
    .unwrap();
    let until = (now() + 300).to_string();
    let mut id = 0;
    let mut job = |entry: &str, to: Address, args: Value| {
        id += 1;
        let mut a = args;
        a.as_object_mut().unwrap().remove("entry");
        state.lock().unwrap().jobs.push(
            json!({"id": id, "kind": "call", "op": {"entry": entry, "token": format!("{to:#x}"),
            "validUntil": until, "args": a}}),
        );
        id
    };
    let last = |id: i64| {
        state
            .lock()
            .unwrap()
            .reports
            .iter()
            .rev()
            .find(|r| r["job_id"] == id)
            .cloned()
            .unwrap_or_default()
    };
    let r2 = job("register", gen2, reg["args"].clone());
    run_outbox(&mut s).await;
    let l = last(r2);
    assert!(
        l["chain_state"] == "dead"
            && l["error"].as_str().is_some_and(
                |e| e.starts_with("UA_VERIFY_ONLY: ") && e.contains(&format!("{gen1:#x}"))
            ),
        "register on generation 2: {l}"
    );
    let r1 = job("register", gen1, reg["args"].clone());
    run_outbox(&mut s).await;
    assert_eq!(
        last(r1)["chain_state"],
        "mined",
        "register on generation 1: {}",
        last(r1)
    );
    let mut kem = p["kemRecords"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "fndsa512")
        .unwrap()["args"]
        .clone();
    kem["version"] = json!(kem["version"].to_string()); // the node's uint64 is a decimal string
    let k = job("setKemKey", gen2, kem);
    run_outbox(&mut s).await;
    let l = last(k);
    assert!(
        l["chain_state"] == "dead"
            && l["error"].as_str().is_some_and(
                |e| e.starts_with("UA_WRONG_GENERATION: ") && e.contains(&format!("{gen1:#x}"))
            ),
        "setKemKey on generation 2: {l}"
    );
    // the indexer reads both generations and keeps generation 1's `UARegistered`
    let pr = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let head = pr.get_block_number().await.unwrap();
    let logs = pr
        .get_logs(&scaas_node::indexer::pay_filter_with(
            0,
            head,
            &mut vec![],
            None,
            &cfg.ua_registries,
        ))
        .await
        .unwrap();
    let rows = scaas_node::indexer::pqz_key_origin(
        scaas_node::indexer::pay_events(&logs, None),
        &scaas_node::indexer::Line {
            all: cfg.ua_registries.clone(),
            pqz: cfg.ua_pqz_registries.clone(),
        },
    );
    assert!(
        rows.iter().any(|r| r["event"] == "UARegistered"
            && r["ua"] == json!(format!("{ua:#x}"))
            && r["contract"] == json!(format!("{gen1:#x}"))),
        "{rows:?}"
    );
}

alloy::sol! {
    interface IPublicWrapsView {
        function publicWraps(address underlying) external view returns (address[6] memory wraps);
    }
    /// `test/v2/mocks/PublicWrapStub.sol`'s `implArgs`
    struct StubArgs { uint8 kind; uint256 reserve; uint8 mode; uint8 emptyMask; bool priced; bytes32 word; }
}

/// One lane of the public-wraps tests: the lane's own store, as `main` gives every lane (a public-wraps send is journaled
/// there, PWR-0014), and its `Submitter` on the fake pull, `relay_unsigned_public_wraps` at `on`. The store's directory is
/// returned for removal.
async fn public_wraps_lane(
    cfg: &ChainCfg,
    relayer: &PrivateKeySigner,
    state: Arc<Mutex<FakeExternalPull>>,
    name: &str,
    on: bool,
) -> (Submitter, std::path::PathBuf) {
    let mut c = cfg.clone();
    c.params = [(
        "relay_unsigned_public_wraps".to_string(),
        toml::Value::Boolean(on),
    )]
    .into_iter()
    .collect();
    let dir = std::env::temp_dir().join(format!("scaas-e2e-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let st = scaas_node::store::create(
        &format!("sqlite://{}", dir.join("node.db").display()),
        "e2e",
    )
    .await
    .unwrap();
    let label = format!("{:#x}", relayer.address());
    scaas_node::store::bootstrap(
        st.as_ref(),
        &scaas_node::store::ConfigSet {
            chains: vec![c.chain_row()],
            lanes: vec![scaas_node::store::LaneRow {
                chain_key: c.chain_key(),
                label: label.clone(),
                account_index: 0,
                journal_max: None,
            }],
            ..Default::default()
        },
        1,
    )
    .await
    .unwrap();
    let s = Submitter::start_with(
        Chain::with_signer(&c, relayer.clone()).unwrap(),
        external_pull_at(start_fake(state).await),
        c.clone(),
        name.to_string(),
        Default::default(),
        Some((st, label)),
    )
    .await
    .unwrap();
    (s, dir)
}

/// A direct `createPublicWraps` job of the node's `open_factory` row (wrap kind 0, Zether).
fn public_wraps_job(id: i64, factory: Address, underlying: Address) -> Value {
    json!({"id": id, "kind": "call", "op": {"entry": "createPublicWraps", "contract": "open_factory",
        "token": format!("{factory:#x}"), "validUntil": (now() + 300).to_string(),
        "args": {"underlying": format!("{underlying:#x}"), "wrapKind": 0}}})
}

fn last_report(state: &Arc<Mutex<FakeExternalPull>>, id: i64) -> Value {
    state
        .lock()
        .unwrap()
        .reports
        .iter()
        .rev()
        .find(|r| r["job_id"] == id)
        .cloned()
        .unwrap_or_default()
}

/// Public wraps plan Task A9 (PWR-0014, PWR-0016), its hookless regression kept on a fixture (plan B6, Codex review
/// A-10: the releases the deploy publishes carry the hook since B3 / B4). A deployment of its own (no Zether stack, so
/// kind 3 has no release) catalogues the stub release in its "no `publicWrapGas`" mode as kind 3 (an env copied from
/// kind 0's env 1, the release, the kind enabled: direct sends of the deployer, the registrar on this anvil) and leaves
/// `publicWraps` at six zeros; `createPublicWraps` through the node's row with `relay_unsigned_public_wraps` on reverts
/// `PublicWrapUnsupported` in its simulation: the job `dead` by that name, nothing sent (the lane's nonce unchanged),
/// still six zeros. Its control in the same run: the flag off refuses the job `UNSIGNED_WRITE_NOT_PAID` before any read.
/// The creation on the hook release is [`public_wraps_row_on_hook_release_creates_the_zether_wraps`].
#[tokio::test]
#[ignore]
async fn public_wraps_row_on_hookless_fixture_release_is_refused_by_name() {
    let chain_id = 31960;
    let (_anvil, rpc) = start_anvil(chain_id, 31960).await;
    let deployer = key(DEPLOYER);
    let dep = deploy_with(&rpc, chain_id, deployer.address(), false);
    let factory: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let chain_uid: B256 = dep["chain_uid"].as_str().unwrap().parse().unwrap();
    let underlying = deploy_outside_token(&rpc, &deployer).await;
    // the fixture: PublicWrapStub as kind 3, mode NO_GAS_VIEW (8: `publicWrapGas()` fails with no data)
    let built = Command::new("forge")
        .current_dir(sc())
        .args(["build", "test/v2/mocks/PublicWrapStub.sol"])
        .env("FOUNDRY_PROFILE", "scaas-testnet")
        .status();
    assert!(
        built.expect("forge in PATH").success(),
        "forge build test/v2/mocks/PublicWrapStub.sol failed"
    );
    let code = linked(chain_id, "PublicWrapStub.sol", "PublicWrapStub");
    assert_eq!(
        view(&rpc, factory, pqz3f::latestVersionCall { kind: 3 }).await,
        0,
        "the deployment of its own publishes no kind 3 release"
    );
    let env = view(
        &rpc,
        factory,
        tokenEnvOfCall {
            kind: 0,
            envVersion: 1,
        },
    )
    .await;
    let ev = view(&rpc, factory, pqz3f::latestTokenEnvVersionCall { kind: 3 }).await + 1;
    send(
        &rpc,
        &deployer,
        factory,
        publishTokenEnvCall {
            kind: 3,
            envVersion: ev,
            chainUid: chain_uid,
            env,
        }
        .abi_encode(),
    )
    .await;
    let args = StubArgs {
        kind: 3,
        reserve: U256::from(1_000_000u64),
        mode: 8,
        emptyMask: 0,
        priced: false,
        word: B256::ZERO,
    };
    send(
        &rpc,
        &deployer,
        factory,
        deployTokenImplementationCall {
            kind: 3,
            version: 1,
            envVersion: ev,
            initcode: code.into(),
            implArgs: args.abi_encode().into(),
            chainUid: chain_uid,
        }
        .abi_encode(),
    )
    .await;
    send(
        &rpc,
        &deployer,
        factory,
        pqz3f::setTokenKindEnabledCall {
            kind: 3,
            on: true,
            chainUid: chain_uid,
        }
        .abi_encode(),
    )
    .await;
    let six = || async {
        view(
            &rpc,
            factory,
            IPublicWrapsView::publicWrapsCall { underlying },
        )
        .await
    };
    assert_eq!(six().await, [Address::ZERO; 6], "no public wrap yet");
    let state = Arc::new(Mutex::new(FakeExternalPull::default()));
    let mut cfg = chain_cfg(chain_id, &rpc, None);
    cfg.token_factory = Some(factory);
    let relayer = key(RELAYER);
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    for (id, on, expect) in [
        (1, false, "UNSIGNED_WRITE_NOT_PAID"),
        (2, true, "PublicWrapUnsupported"),
    ] {
        let name = format!("public-wraps-hookless-{id}");
        let (mut s, dir) = public_wraps_lane(&cfg, &relayer, state.clone(), &name, on).await;
        let before = p.get_transaction_count(relayer.address()).await.unwrap();
        state
            .lock()
            .unwrap()
            .jobs
            .push(public_wraps_job(id, factory, underlying));
        run_outbox(&mut s).await;
        let r = last_report(&state, id);
        assert_eq!(r["chain_state"], "dead", "flag {on}: {r}");
        assert!(
            r["error"].as_str().unwrap_or_default().contains(expect),
            "flag {on}: {r}"
        );
        assert_eq!(
            p.get_transaction_count(relayer.address()).await.unwrap(),
            before,
            "flag {on}: nothing sent"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert_eq!(six().await, [Address::ZERO; 6]);
}

/// Public wraps plan Task B6 (PWR-0013, PWR-0014; Codex review A-10's success case): a fresh deployment of the hook
/// releases (the Zether stack on: today's kind 3 release carries the hook, B3) and a plain ERC-20 of 6 decimals (the
/// reference underlying's shape). One direct `createPublicWraps` job through the node's row with
/// `relay_unsigned_public_wraps` on: the lane sends at the direct-send limit until the simulation reverts
/// `PublicWrapsComplete`, the job waiting `queued` under `PUBLIC_WRAPS_PENDING` between its sends (the fake pull serves it
/// again each round); then `consumed` with the three places, and `publicWraps` answers three non-zero Zether places and
/// three zero PQZ places. At most three sends (PWR-0014 step 3), each counted on the lane's nonce.
#[tokio::test]
#[ignore]
async fn public_wraps_row_on_hook_release_creates_the_zether_wraps() {
    let chain_id = 31961;
    let (_anvil, rpc) = start_anvil(chain_id, 31961).await;
    let deployer = key(DEPLOYER);
    let dep = deploy_with(&rpc, chain_id, deployer.address(), true);
    let factory: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let underlying = deploy_outside_token(&rpc, &deployer).await;
    let six = || async {
        view(
            &rpc,
            factory,
            IPublicWrapsView::publicWrapsCall { underlying },
        )
        .await
    };
    assert_eq!(
        six().await,
        [Address::ZERO; 6],
        "the deploy creates no public wrap"
    );
    let state = Arc::new(Mutex::new(FakeExternalPull::default()));
    let mut cfg = chain_cfg(chain_id, &rpc, None);
    cfg.token_factory = Some(factory);
    // the lane's cap enters PWR-0013's direct-send limit: chain_cfg's 3 M is under one reserve (7,880,000), which the
    // node refuses by the simulated `PublicWrapGasLow` (as designed); a lane that creates public wraps allows 2^24
    cfg.max_gas_per_tx = 1 << 24;
    let relayer = key(RELAYER);
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let before = p.get_transaction_count(relayer.address()).await.unwrap();
    let (mut s, dir) =
        public_wraps_lane(&cfg, &relayer, state.clone(), "public-wraps-hook", true).await;
    let mut r = Value::Null;
    // three sends at most, then the round whose simulation reverts PublicWrapsComplete
    for _ in 0..4 {
        state
            .lock()
            .unwrap()
            .jobs
            .push(public_wraps_job(1, factory, underlying));
        run_outbox(&mut s).await;
        r = last_report(&state, 1);
        if r["chain_state"] != "queued" {
            break;
        }
        assert!(
            r["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("PUBLIC_WRAPS_PENDING"),
            "{r}"
        );
    }
    assert_eq!(r["chain_state"], "consumed", "{r}");
    assert!(
        r["error"]
            .as_str()
            .unwrap_or_default()
            .contains("public wraps complete (Zether)"),
        "{r}"
    );
    let w = six().await;
    assert!(
        w[..3].iter().all(|a| *a != Address::ZERO),
        "the three Zether places: {w:?}"
    );
    assert_eq!(w[3..], [Address::ZERO; 3], "no PQZ place: {w:?}");
    let sent = p.get_transaction_count(relayer.address()).await.unwrap() - before;
    assert!((1..=3).contains(&sent), "sends on the lane: {sent}");
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Public wraps plan B6's relay case (PWR-0014 on the inner call, plan A7's inner-target rule): a fresh deployment of the
/// hook releases; the demo token's holder (an EOA with no ETH) signs a relay fee of 10 whose call is the node's
/// `createPublicWraps` row on the deploy's `token_factory`, the lane's `relay_fee` on the real router and
/// `relay_unsigned_public_wraps` off (paid this way it needs no flag), the underlying a plain ERC-20 of 0 decimals (one
/// place). The job is `mined`, the fee reaches the lane, and the Zether place d = 0 exists. Its refusal beside it: the same signed fee with the inner call on another
/// address is refused by the inner-target rule before any send (`dead`, the lane's nonce unchanged). The SDK's relay-fee
/// flow, its fee quote and the node's exact-`gas_limit` rule are PLANNED (plan open point 2): the send takes the lane's
/// estimate.
#[tokio::test]
#[ignore]
async fn public_wraps_relayed_with_a_fee_creates_on_the_token_factory() {
    let chain_id = 31962;
    let (_anvil, rpc) = start_anvil(chain_id, 31962).await;
    let deployer = key(DEPLOYER);
    let payer = small_key(0xFEE5);
    let dep = deploy_with(&rpc, chain_id, payer.address(), true);
    let factory: Address = dep["token_factory"].as_str().unwrap().parse().unwrap();
    let token: Address = dep["demo_token"].as_str().unwrap().parse().unwrap();
    let router: Address = dep["relay_fee_router"].as_str().unwrap().parse().unwrap();
    let d = token_domain(&dep, chain_id, token);
    // 0 decimals: one place (d = 0), so the lane's estimate of the relayed call fits 2^24; three places (6 decimals)
    // estimate 17,853,260 on this anvil, above it (the exact-`gas_limit` rule that would cut it is PLANNED)
    let underlying = deploy_outside_token_of(&rpc, &deployer, 0).await;
    let relayer = key(RELAYER);
    let fee = |id: u64, target: Address| {
        let inner = json!({"entry": "createPublicWraps", "contract": "open_factory", "token": format!("{target:#x}"),
            "validUntil": (now() + 300).to_string(),
            "args": {"underlying": format!("{underlying:#x}"), "wrapKind": 0}});
        let op = signed_op(
            &payer,
            json!({"entry": "mtxRelayFee", "contract": "token", "token": format!("{token:#x}"), "call": inner,
            "args": {"from": format!("{:#x}", payer.address().into_word()), "payee": format!("{:#x}", router.into_word()),
                "value": "10", "batch": "21", "nonce": "0", "validUntil": (now() + 300).to_string(),
                "relayer": format!("{router:#x}")}}),
            chain_id,
            d.salt,
        );
        json!({"id": id, "kind": "ua_metatx", "op": op})
    };
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![format!("{token:#x}")],
        ..Default::default()
    }));
    let mut cfg = chain_cfg(chain_id, &rpc, None);
    cfg.token_factory = Some(factory);
    // one creation needs a reserve of 7,880,000 inside the relayed call: chain_cfg's 3 M would refuse it
    cfg.max_gas_per_tx = 1 << 24;
    cfg.params = toml::toml! { relay_fee = {} };
    let rf = cfg.params["relay_fee"].as_table_mut().unwrap();
    rf.insert("router".into(), format!("{router:#x}").into());
    rf.insert(
        format!("{token:#x}"),
        toml::toml! { min_amount = 10 }.into(),
    );
    let p = ProviderBuilder::new().connect_reqwest(scaas_rpc::tls::client(), rpc.parse().unwrap());
    let mut s = Submitter::start(
        Chain::with_signer(&cfg, relayer.clone()).unwrap(),
        external_pull_at(start_fake(state.clone()).await),
        cfg.clone(),
        "public-wraps-relay".into(),
        Default::default(),
    )
    .await
    .unwrap();
    // the refusal: the inner call on another address, before any send (its nonce 0 stays the paid job's)
    let nonce0 = p.get_transaction_count(relayer.address()).await.unwrap();
    state
        .lock()
        .unwrap()
        .jobs
        .push(fee(0, Address::repeat_byte(0xb0)));
    run_outbox(&mut s).await;
    let r = last_report(&state, 0);
    assert_eq!(r["chain_state"], "dead", "{r}");
    assert!(
        r["error"]
            .as_str()
            .unwrap_or_default()
            .contains("not the chain's token_factory"),
        "{r}"
    );
    assert_eq!(
        p.get_transaction_count(relayer.address()).await.unwrap(),
        nonce0,
        "nothing sent"
    );
    // the paid creation on the token_factory
    let before = balance(&rpc, token, relayer.address()).await;
    state.lock().unwrap().jobs.push(fee(1, factory));
    run_outbox(&mut s).await;
    let r = last_report(&state, 1);
    assert_eq!(r["chain_state"], "mined", "{r}");
    assert_eq!(
        balance(&rpc, token, relayer.address()).await,
        before + U256::from(10u64),
        "the fee reached the lane"
    );
    let w = view(
        &rpc,
        factory,
        IPublicWrapsView::publicWrapsCall { underlying },
    )
    .await;
    assert_ne!(w[0], Address::ZERO, "the one Zether place: {w:?}");
    assert_eq!(w[3..], [Address::ZERO; 3], "no PQZ place: {w:?}");
}
