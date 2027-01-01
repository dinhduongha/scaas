//! Mô-đun `gateway`: relayer mở (SRS §4.9.4). Xác thực là lớp bọc ngoài (`gwauth`, R54); ở đây chỉ giới hạn
//! kích thước và đồng thời (mỗi request tốn một `eth_call`). Đặt sau reverse proxy cho rate-limit theo IP.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use alloy::primitives::{Address, Bytes, B256, U256};
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tower::limit::GlobalConcurrencyLimitLayer;

use crate::breaker::Breaker;
use crate::chain::{Chain, SimError};
use crate::dex::venue::{Venue, VenueError};
use crate::dex::WireOrder;
use crate::external_pull::OwnQueue;
use crate::submit::{now, work_from_job, work_of_op, Work};

#[derive(Clone)]
pub struct GwChain {
    pub chain: Arc<Chain>,
    /// The chain's own queue (NODE-GW-0011), the one its lanes take rows from.
    pub queue: Arc<OwnQueue>,
    pub tokens: Arc<RwLock<Vec<Address>>>,
    /// Sổ lệnh + thanh toán của `SCaaSDex` trên chain này (R35); None = chain không có DEX.
    pub dex: Option<Arc<Venue>>,
    /// Cầu dao của lane nhận việc gateway (R55): mở ⇒ 503 trước khi mô phỏng, không nhận rồi bỏ rơi.
    pub breaker: Option<Arc<Mutex<Breaker>>>,
    /// `[[chains]] fee_recipient` (R84): đích của phí khi người ký không ràng buộc `feeRecipient`.
    pub fee_recipient: Option<Address>,
    /// The lanes' guard (PAY-FIX2, NODE-GW-0007, NODE-JOB-0020), run before the simulation (review P5 m2).
    pub guard: Arc<crate::guard::Guard>,
}

/// Plan T28 (`POST /v1/ops`): a family chain the gateway serves, by its key (`sui:testnet`): its adapter (the build and the
/// simulation the lanes run), the node store its `~gateway` jobs go to, the registered tokens.
#[derive(Clone)]
pub struct GwFamily {
    pub adapter: Arc<dyn crate::adapter::ChainAdapter>,
    pub store: crate::store::Store,
    /// the chain's registered tokens in the family's canonical form, refreshed as the lanes' (none while the chain is paused)
    pub tokens: Arc<RwLock<Vec<String>>>,
    /// the lanes' breaker: open ⇒ 503 before the simulation (R55)
    pub breaker: Option<Arc<Mutex<Breaker>>>,
}

#[derive(Clone, Default)]
pub struct AppState {
    pub chains: Arc<HashMap<u64, GwChain>>,
    /// plan T28: the family chains of `POST /v1/ops`, by chain key
    pub families: Arc<HashMap<String, GwFamily>>,
}

/// `POST /v1/metatx {chain, token, contract?, m, signature}`: an address `MetaTransfer`. No token and no mandate wallet has that
/// entry left (CTR-MTX-0030, Q6): refused by name, the rest of the body never read (legacy/ua-mtx-merge/gateway.rs built it).
#[derive(Deserialize)]
pub struct SignedReq {
    pub chain: u64,
    pub token: Address,
    #[serde(default)]
    pub contract: Option<String>,
}

/// `POST /v1/ua-metatx {chain, token, contract?, struct?, m, auth}` (R44, Q7): a `UAMetaTransfer` on ids, `auth` its `UASig`
/// object; the job API's `ua_metatx` struct job with the same checks (`struct = call` and a `data` field refused by name).
#[derive(Deserialize)]
pub struct UaReq {
    pub chain: u64,
    pub token: Address,
    #[serde(default, rename = "struct")]
    pub struct_: Option<String>,
    #[serde(default)]
    pub contract: Option<String>,
    pub m: Value,
    pub auth: Value,
}

/// `POST /v1/op {chain, op}`: a named entry on a registered token, as explicit JSON (job-api.md); door A, nothing else.
#[derive(Deserialize)]
pub struct OpReq {
    pub chain: u64,
    pub op: Value,
}

/// `POST /v1/ops {chain, op}` (gateway.md): `chain` a family chain key, `op` the job API's `signed_op` payload.
#[derive(Deserialize)]
pub struct OpsReq {
    pub chain: String,
    pub op: Value,
}

/// `POST /v1/dex/orders`: the order and its sell token, in the leg's form (CTR-DEX-0026, ua-mtx-merge T17): a SCaaS sell
/// token's `UATradeOrder` (`from`, `destination` ids) with `auth` (a `UASig`, the token's domain, purpose `trade`); an
/// outside token's `TradeOrder` with `signature` (a `DexOrder` in the DEX's domain).
#[derive(Deserialize)]
pub struct OrderReq {
    pub chain: u64,
    #[serde(rename = "sellToken")]
    pub sell_token: Address,
    pub order: WireOrder,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub auth: Option<Value>,
}

/// `POST /v1/dex/cancel`: `CancelUAOrder` with `auth` (a SCaaS order) or `CancelDexOrder` with `signature` (an outside one).
#[derive(Deserialize)]
pub struct CancelReqBody {
    pub chain: u64,
    #[serde(rename = "orderHash")]
    pub order_hash: alloy::primitives::B256,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub auth: Option<Value>,
}

/// `POST /v1/dex/cancel-all`: `UAInvalidateNonces(from, batch, minNonce)` with `auth` in the sell token's domain (its SCaaS
/// orders, `from` an id) or `InvalidateNonces` with `signature` in the DEX's (outside-token orders, `from` an address).
#[derive(Deserialize)]
pub struct CancelAllReq {
    pub chain: u64,
    #[serde(rename = "sellToken")]
    pub sell_token: Address,
    pub from: String,
    pub batch: String,
    #[serde(rename = "minNonce")]
    pub min_nonce: String,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub auth: Option<Value>,
}

#[derive(Deserialize)]
pub struct MarketQuery {
    pub chain: u64,
    #[serde(default)]
    pub market: i64,
    #[serde(default)]
    pub levels: Option<usize>,
    /// An id (32-byte hex) or an address (its zero-padded id: both shapes of its orders).
    #[serde(default)]
    pub maker: Option<String>,
}

type Reply = (StatusCode, Json<Value>);

/// Fable E N-8: every gateway error text is free of endpoint URLs ([`crate::chain::redact_urls`]).
fn bad(msg: impl ToString) -> Reply {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": crate::chain::redact_urls(&msg.to_string())})),
    )
}

/// A PQZ fill's refusal as a reply: `PQZ_FEE_MISMATCH` is the job's own, 422 (job-api.md; Fable E N-11), though the lane keeps
/// such a job queued (a decrease may restore the word); another rule 400, the chain 503.
fn fill_reply(e: crate::guard::Refusal) -> Reply {
    match e {
        // NODE-JOB-0022: no verdict source, the lane's job waits; the door holds nothing and refuses it, 400 as before the wait
        crate::guard::Refusal::Transport(r) if r.ends_with(crate::pqz::NO_SOURCE) => bad(r),
        // NODE-JOB-0034 (the re-review's F1-1): a pool entry without a usable verdict of its own: no source serves it, 400
        // CTR-PQZ-0082: a `HASH` debit with neither proof nor usable verdict the same
        crate::guard::Refusal::Transport(r)
            if r.starts_with(crate::pqz::POOL_OWN_VERDICT)
                || r.starts_with(crate::pqz::HASH_OWN_VERDICT) =>
        {
            bad(r)
        }
        crate::guard::Refusal::Transport(r) if r.starts_with("PQZ_FEE_MISMATCH") => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"error": crate::chain::redact_urls(&r)})),
        ),
        e => match SimError::from(e) {
            SimError::Revert(r) => bad(r),
            t => sim_reply(t),
        },
    }
}

fn unavailable(msg: impl ToString) -> Reply {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error": crate::chain::redact_urls(&msg.to_string())})),
    )
}

/// The body cap of every gateway route but `/v1/op`.
pub const BODY_MAX: usize = 64 * 1024;

/// NODE-GW-0008: the body cap of a job submission (`POST /v1/op`), on every chain: the largest PQZ debit as JSON with headroom.
/// A debit's proof and ciphertexts are at most pqz-stmt's `MAX_INPUT` (524,288 B, every set: 5 + statement + proof), 1,048,576
/// hex characters; with the largest single-key `auth` and `pqzAuth` (7,872 B each, 31,488 hex) and the named fields the body is
/// under 1,088,000 B. 1.25 MiB leaves ≈ 20 % above that. The decode stays bounded: this length, and serde_json's nesting limit
/// (128) for the depth.
pub const OP_BODY_MAX: usize = 1_310_720;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/gateway", get(get_gateway))
        .route("/v1/metatx", post(post_metatx))
        .route("/v1/ua-metatx", post(post_ua_metatx))
        .route(
            "/v1/op",
            post(post_op).layer(DefaultBodyLimit::max(OP_BODY_MAX)),
        )
        .route("/v1/ops", post(post_ops))
        .route("/v1/intents/{intent_id}", get(get_intent))
        .merge(dex_routes())
        .layer(DefaultBodyLimit::max(BODY_MAX))
        .layer(GlobalConcurrencyLimitLayer::new(32))
        .with_state(state)
}

/// How long `GET /v1/gateway` waits for the identity of a chain that was not read yet.
const IDENTITY_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// NODE-GW-0005 `GET /v1/gateway`: the chains whose identity this process read from their own endpoints (once read it is kept, an
/// endpoint down later included), each with the routes that take work for it. A chain not read, or not the configured one, is left
/// out. Nothing of an endpoint, a key or a lane is in it, but for the relayer a DEX order is bound to.
// ponytail: every token in one answer; scaas-rpc reads at most 1 MiB of it, about 22,000 tokens, then pages
async fn get_gateway(State(s): State<AppState>) -> Json<Value> {
    let mut all = tokio::task::JoinSet::new();
    for (id, c) in s.chains.iter() {
        let (id, c) = (*id, c.clone());
        all.spawn(async move { evm_announce(id, &c).await });
    }
    for (key, c) in s.families.iter() {
        let (key, c) = (key.clone(), c.clone());
        all.spawn(async move { family_announce(&key, &c).await });
    }
    let mut chains: Vec<Value> = all.join_all().await.into_iter().flatten().collect();
    chains.sort_by(|a, b| a["chain_key"].as_str().cmp(&b["chain_key"].as_str()));
    Json(json!({"api": 1, "chains": chains}))
}

/// A chain's identity, waited for no longer than [`IDENTITY_WAIT`]: the one read of an announce that may ask an RPC.
async fn identity_of<T>(read: impl std::future::Future<Output = anyhow::Result<T>>) -> Option<T> {
    tokio::time::timeout(IDENTITY_WAIT, read).await.ok()?.ok()
}

/// What both kinds of chain announce; `None`: the tokens or the breaker are unreadable.
fn announce<T: serde::Serialize>(
    key: &str,
    uid: B256,
    routes: &[&str],
    tokens: &RwLock<Vec<T>>,
    breaker: &Option<Arc<Mutex<Breaker>>>,
) -> Option<Value> {
    let open = match breaker {
        Some(k) => k.lock().ok()?.open(now()).is_some(),
        None => false,
    };
    Some(json!({
        "chain_key": key,
        "chain_uid": uid,
        "family": key.split(':').next(),
        "routes": routes,
        "tokens": *tokens.read().ok()?,
        "breaker_open": open,
    }))
}

async fn evm_announce(id: u64, c: &GwChain) -> Option<Value> {
    let key = &c.queue.chain_key;
    // what a lane requires of the chain before it starts (NODE-GW-0007)
    let uid = identity_of(c.chain.uid()).await?;
    crate::config::check_resolved_pair(key, id, uid).ok()?;
    let mut routes = vec!["op", "ua-metatx"];
    if c.dex.is_some() {
        routes.push("dex");
    }
    let mut out = announce(key, uid, &routes, &c.tokens, &c.breaker)?;
    out["chain"] = json!(id);
    if let Some(to) = c.fee_recipient {
        out["fee_recipient"] = json!(to);
    }
    if let Some(v) = &c.dex {
        let markets: Vec<Value> = v
            .markets()
            .iter()
            .map(|m| {
                json!({"id": m.id, "min_base_amount": m.min_base_amount, "maker_fee_ppm": m.maker_fee_ppm,
                    "taker_fee_ppm": m.taker_fee_ppm})
            })
            .collect();
        out["dex"] = json!({
            "address": v.dex,
            "relayer": v.relayer(),
            "markets": markets,
            "max_open_per_maker": crate::dex::MAX_OPEN_PER_MAKER,
            "min_ttl_secs": crate::dex::MIN_TTL_SECS,
            "max_ttl_secs": crate::dex::MAX_TTL_SECS,
        });
    }
    Some(out)
}

async fn family_announce(key: &str, c: &GwFamily) -> Option<Value> {
    let uid = identity_of(c.adapter.ops_chain_uid()).await??;
    let mut out = announce(key, uid, &["ops"], &c.tokens, &c.breaker)?;
    // the one door that holds an op to it
    out["max_valid_for_secs"] =
        json!(crate::mesh::accept::MeshParams::default().max_valid_for_secs);
    Some(out)
}

fn chain_of(s: &AppState, id: u64, token: Address) -> Result<&GwChain, Reply> {
    let c = open_chain(s, id)?;
    if !c.tokens.read().map(|t| t.contains(&token)).unwrap_or(false) {
        return Err(bad("token not served by this relayer"));
    }
    Ok(c)
}

fn open_chain(s: &AppState, id: u64) -> Result<&GwChain, Reply> {
    let c = s.chains.get(&id).ok_or_else(|| bad("unknown chain"))?;
    let open = c
        .breaker
        .as_ref()
        .and_then(|k| k.lock().ok().and_then(|mut k| k.open(now())));
    if let Some(b) = open {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": format!("circuit breaker open: {b}")})),
        ));
    }
    Ok(c)
}

fn sig_bytes(s: &str) -> Result<Bytes, Reply> {
    let raw = alloy::hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .map_err(|_| bad("signature is not hex"))?;
    if raw.len() < 65 || raw.len() > 2048 {
        return Err(bad("signature length"));
    }
    Ok(raw.into())
}

fn sim_reply(e: SimError) -> Reply {
    match e {
        SimError::Revert(r) => bad(format!("simulation: {r}")),
        SimError::Transport(r) => unavailable(format!("rpc: {r}")),
    }
}

/// The one place a `/v1/ua-metatx` request becomes `Work`: the job path's `ua_metatx` struct job (R84 normalization, the hex
/// refusals, `auth` decoded as `UASig`), before the simulation.
fn ua_work_of(r: UaReq, fee_recipient: Option<Address>) -> Result<Work, Reply> {
    let job = json!({"id": 0, "kind": "ua_metatx", "token": r.token, "struct": r.struct_, "contract": r.contract, "m": r.m, "auth": r.auth});
    let job: crate::external_pull::Job = serde_json::from_value(job).map_err(bad)?;
    let mut w = work_from_job(&job, fee_recipient).map_err(|e| bad(format!("{e:#}")))?;
    w.job_id = None;
    fresh(U256::from(w.valid_until))?;
    Ok(w)
}

fn fresh(valid_until: U256) -> Result<u64, Reply> {
    if valid_until <= U256::from(now()) {
        return Err(bad("expired"));
    }
    Ok(valid_until.saturating_to())
}

/// What the door stores of an item: the route's job form (NODE-GW-0011).
struct Item<'a> {
    kind: &'static str,
    payload: Value,
    /// the object that holds `mode` and `relayer`
    envelope: &'a Value,
    /// a `PqChat` topic record's op (NODE-GW-0009)
    topic: Option<&'a Value>,
}

/// The relayer an item is bound to, and the label of that lane.
type Bound<'a> = Option<(Address, &'a String)>;

/// NODE-JOB-0008: the lane a bound item is for; `None` for an open one, relayer 0 included. A relayer that is no lane of the chain is
/// `RELAYER_NOT_OURS`; a lane list that is empty or names no address says nothing about the relayer, and has its own name.
fn bound_lane<'a>(c: &'a GwChain, e: &Value) -> Result<Bound<'a>, Reply> {
    let mode = &e["mode"];
    let mode = mode.as_u64().or_else(|| mode.as_str()?.parse().ok());
    let restricted = mode.unwrap_or(0) & u64::from(crate::metatx::MODE_RESTRICT_RELAYER) != 0;
    let relayer = e["relayer"].as_str().and_then(|r| r.parse().ok());
    let relayer: Address = relayer.unwrap_or_default();
    if !restricted || relayer == Address::ZERO {
        return Ok(None);
    }
    let lanes: Option<Vec<(Address, &String)>> = (c.queue.labels.values())
        .map(|l| Some((l.parse().ok()?, l)))
        .collect();
    let Some(lanes) = lanes.filter(|l| !l.is_empty()) else {
        return Err(refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "LANES_UNKNOWN",
            "the node's lanes on this chain are not known",
        ));
    };
    match lanes.into_iter().find(|l| l.0 == relayer) {
        Some(l) => Ok(Some(l)),
        None => Err(bad(format!("RELAYER_NOT_OURS: {relayer:#x}"))),
    }
}

/// NODE-GW-0011: the item admitted, then its row committed, then the answer. The lane finds the row in the store.
///
/// Fable recheck 5 R5-4: a refusal (4xx) read while a failover endpoint answered is no verdict: 503, the client retries.
async fn relay(c: &GwChain, mut w: Work, item: Item<'_>) -> Reply {
    use crate::store::{now_ms, Accept};
    let (mark, until) = (c.chain.failover_answers(), w.envelope_until);
    let bound = bound_lane(c, item.envelope);
    let id = match admit(c, &mut w, &item, &bound).await {
        Ok(id) => id,
        Err(r) if r.0.is_client_error() && c.chain.failover_answers() != mark => {
            return unavailable(crate::adapters::evm::failover_answer(
                r.1["error"].as_str().unwrap_or_default(),
            ))
        }
        Err(r) => return r,
    };
    let (store, intent) = (&c.queue.store, format!("{id:#x}"));
    let payload = serde_json::to_vec(&item.payload).expect("a Value serialises");
    let new = crate::store::NewJob {
        namespace: crate::external_pull::GATEWAY_NAMESPACE.into(),
        origin: gateway_origin(&intent),
        client_ref: None,
        chain_key: c.queue.chain_key.clone(),
        kind: item.kind.into(),
        digest: w.digest().map(|d| d.0),
        payload_hash: alloy::primitives::keccak256(&payload).0,
        payload,
        valid_until: i64::try_from(until).unwrap_or(i64::MAX),
        valid_until_block: None,
        lane_hint: bound.ok().flatten().map(|b| b.1.clone()),
        bus_scope: "restricted".into(),
        private_window_secs: 0,
    };
    let taken = match store.accept(&new, now_ms()).await {
        // one digest signed twice (a PQ signature is not unique), or two posts racing: the stored row stands
        Ok(Accept::IdempotencyMismatch { uid }) => store
            .job(uid)
            .await
            .map(|r| r.map_or(Accept::DuplicateDigest, Accept::Existing)),
        Ok(Accept::Expired) => return bad("expired"),
        a => a,
    };
    let out = accepted(taken, &intent);
    if let (Some(op), StatusCode::ACCEPTED) = (item.topic, out.0) {
        let _ = c.guard.topic_intake(op, &w.data, now(), true);
    }
    out
}

/// The answer to an insert, on every durable door.
fn accepted(a: crate::store::Result<crate::store::Accept>, intent: &str) -> Reply {
    use crate::store::Accept;
    let ok = |code, state: &str| (code, Json(json!({"status": state, "intent_id": intent})));
    match a {
        Ok(Accept::Created(_)) => ok(StatusCode::ACCEPTED, "queued"),
        Ok(Accept::Existing(row)) => ok(StatusCode::OK, row.state.as_str()),
        Ok(Accept::DuplicateDigest) => ok(StatusCode::OK, "queued"),
        Ok(Accept::Quota) => refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "QUOTA",
            "the gateway's live jobs on this chain are at their cap",
        ),
        Ok(Accept::Expired) => refuse(StatusCode::BAD_REQUEST, "EXPIRED", "valid_until passed"),
        Ok(a) => payload_refused(format!("{a:?}")),
        Err(e) => store_busy(e),
    }
}

fn store_busy(e: impl std::fmt::Display) -> Reply {
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "SUBMIT_BUSY",
        format!("store: {e}"),
    )
}

/// The item's intent id once it may be stored; `Err` is the answer. A stored row answers before the guard's reads and the simulation;
/// then the guard (the same one the lane runs again): a refusal is the client's 400 before any simulation, never a 202; then the
/// simulation, from the lane a bound item is for, the only sender the contract takes.
async fn admit(
    c: &GwChain,
    w: &mut Work,
    item: &Item<'_>,
    bound: &Result<Bound<'_>, Reply>,
) -> Result<alloy::primitives::B256, Reply> {
    let digest = crate::guard::fill_digest(&c.chain, w).await;
    let id = w.digest().unwrap_or_else(|| w.call_key());
    if digest.is_ok() {
        let origin = gateway_origin(&format!("{id:#x}"));
        let ns = crate::external_pull::GATEWAY_NAMESPACE;
        match c.queue.store.job_by_origin(ns, &origin).await {
            Ok(None) => {}
            Ok(Some(row)) => {
                let stored = crate::store::Accept::Existing(row);
                return Err(accepted(Ok(stored), &format!("{id:#x}")));
            }
            Err(e) => return Err(store_busy(e)),
        }
    }
    // NODE-GW-0009: the operator's switch, the signing key's hourly bucket, a call taken this hour answered as queued
    if let Some(op) = item.topic {
        match c.guard.topic_intake(op, &w.data, now(), false) {
            Ok(true) => {}
            Ok(false) => {
                let dup = crate::store::Accept::DuplicateDigest;
                return Err(accepted(Ok(dup), &format!("{id:#x}")));
            }
            Err(e) => return Err(bad(e)),
        }
    }
    if let Err(e) = c.guard.check(&c.chain, w).await {
        return Err(match SimError::from(e) {
            SimError::Revert(r) => bad(r),
            t => sim_reply(t),
        });
    }
    // group 3f (spec §11.1): a PQZ debit's verdict, rebuilt as on the lane (which reuses it), before the simulation; round 3t: a
    // `PQZ_FEE_MISMATCH` is the job's own (422 here), though the lane keeps such a job queued (a decrease may restore the word)
    c.guard.pqz_fill(&c.chain, w).await.map_err(fill_reply)?;
    let from = match bound {
        Err(r) => return Err(r.clone()),
        Ok(Some((r, _))) => *r,
        Ok(None) => c.chain.address(),
    };
    let sim = c.chain.simulate_from(from, w.to, w.data.clone()).await;
    sim.map_err(sim_reply)?;
    digest.map_err(sim_reply)?;
    Ok(id)
}

async fn post_metatx(State(s): State<AppState>, Json(r): Json<SignedReq>) -> Reply {
    let c = match open_chain(&s, r.chain) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // R43 / R44 (CTR-MTX-0030): the address `mtxExecuteTransfer(MetaTransfer, bytes)` is no token's and no mandate wallet's entry
    if r.contract.as_deref() == Some("wallet")
        || c.tokens
            .read()
            .map(|t| t.contains(&r.token))
            .unwrap_or(false)
    {
        return bad("OP_KIND_MISMATCH: an address MetaTransfer names no token or mandate wallet entry since the merged entries: \
            POST /v1/ua-metatx with m (UAMetaTransfer, from / to bytes32 ids) and auth (UASig), or a named entry to POST /v1/op");
    }
    bad("token not served by this relayer")
}

async fn post_ua_metatx(State(s): State<AppState>, Json(r): Json<UaReq>) -> Reply {
    let c = match chain_of(&s, r.chain, r.token) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // the UA ledger (`registry() ≠ 0`) only for a derived `from` or `to`: the guard's (R44, step 7a)
    let mut payload = json!({"token": r.token, "m": r.m, "auth": r.auth});
    for (k, v) in [("struct", &r.struct_), ("contract", &r.contract)] {
        if let Some(v) = v {
            payload[k] = json!(v);
        }
    }
    let envelope = r.m.clone();
    match ua_work_of(r, c.fee_recipient) {
        Ok(w) => {
            let item = Item {
                kind: "ua_metatx",
                payload,
                envelope: &envelope,
                topic: None,
            };
            relay(c, w, item).await
        }
        Err(e) => e,
    }
}

/// NODE-GW-0009: the six signed `PqChat` topic records door A takes besides a token's entries (CLI-PQC-0018 F3: a topic write is
/// relayed by default, fee 0 allowed). Every other `PqChat` write stays a job of a namespace with the grant.
pub const PQCHAT_TOPIC_ENTRIES: [&str; 6] = [
    "createTopic",
    "updateTopic",
    "setTopicWriter",
    "postEntry",
    "editEntry",
    "voteEntry",
];

fn pqchat_topic(op: &Value) -> bool {
    op.get("contract").and_then(Value::as_str) == Some("pqchat")
        && op
            .get("entry")
            .and_then(Value::as_str)
            .is_some_and(|e| PQCHAT_TOPIC_ENTRIES.contains(&e))
}

/// NODE-GW-0003's pool intake (the rate, the admission, the work budget of NODE-JOB-0030) is the node's round: until it is built, a
/// pool entry with no envelope (a plain row of a Zether or PQZ token: PQP-0124, ZAP-0084) is no door-A op.
fn pool_without_envelope(w: &Work) -> bool {
    let kind = w.typed.as_ref().map_or("", |t| t.contract);
    matches!(kind, "pqz" | "zether")
        && w.data
            .first_chunk::<4>()
            .and_then(|sel| crate::guard::row(*sel, kind))
            .is_some_and(|r| !r.typed)
}

async fn post_op(State(s): State<AppState>, Json(r): Json<OpReq>) -> Reply {
    let c = match open_chain(&s, r.chain) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let (w, ua) = match work_of_op(None, &r.op, c.fee_recipient) {
        Ok(x) => x,
        Err(e) => return bad(format!("{e:#}")),
    };
    if pool_without_envelope(&w) {
        return bad("POOL_INTAKE_NOT_BUILT: this gateway takes no pool entry without an envelope yet: send it yourself, or as a \
            call job of a namespace with the grant");
    }
    // door A: a registered token (NODE-GW-0001, NODE-GW-0003), its merged entries (`auth` a `UASig`, R44) and the address ones left;
    // and a `PqChat` topic record (NODE-GW-0009, CLI-PQC-0018 F3), its instance judged by the guard (a class-3 factory listing).
    // A deploy, a registry write, a DEX settlement, a wallet, a relay fee or a router op goes as a job of a namespace with the grant
    let topic = pqchat_topic(&r.op);
    if !topic {
        if let Err(e) = chain_of(&s, r.chain, w.to) {
            return e;
        }
    } else if c.queue.paused() {
        return bad("chain not active");
    }
    // the bound of `/v1/metatx` on an address entry's `signature`
    if let Some(Err(e)) = r.op.get("signature").and_then(Value::as_str).map(sig_bytes) {
        return e;
    }
    if let Err(e) = fresh(U256::from(w.valid_until)) {
        return e;
    }
    let signed = w.typed.as_ref().is_some_and(|t| t.struct_hash.is_some());
    let item = Item {
        kind: match (ua, signed) {
            (true, _) => "ua_metatx",
            (_, true) => "metatx",
            _ => "call",
        },
        payload: r.op.clone(),
        envelope: &r.op["envelope"],
        topic: topic.then_some(&r.op),
    };
    relay(c, w, item).await
}

// ------------------------------------------------------------------- `/v1/ops` (plan T28, gateway.md)

/// NODE-GW-0006's error contract: `{error, code, detail}`, `error` the code, the detail bounded and free of endpoint URLs.
fn refuse(status: StatusCode, code: &str, detail: impl ToString) -> Reply {
    let d: String = crate::chain::redact_urls(&detail.to_string())
        .chars()
        .take(300)
        .collect();
    (
        status,
        Json(json!({"error": code, "code": code, "detail": d})),
    )
}

fn payload_refused(detail: impl ToString) -> Reply {
    refuse(StatusCode::BAD_REQUEST, "BAD_PAYLOAD", detail)
}

/// `POST /v1/ops`: the accept checks of gateway.md in order, each refusal by its code, then a `signed_op` job in `~gateway`
/// (origin key = the node's digest = `intent_id`), which the family's lanes lease through the same queue calls as the pull path
/// (`external_pull::OwnQueue`). A duplicate answers `200` with the stored state.
async fn post_ops(State(s): State<AppState>, Json(r): Json<OpsReq>) -> Reply {
    use crate::adapter::Family;
    // 1. the chain is served
    let Some(c) = s.families.get(&r.chain) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "UNKNOWN_CHAIN",
            "chain not served by this gateway",
        );
    };
    let open = c
        .breaker
        .as_ref()
        .and_then(|k| k.lock().ok().and_then(|mut k| k.open(now())));
    if let Some(b) = open {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "BREAKER_OPEN",
            format!("circuit breaker open: {b}"),
        );
    }
    let family = c.adapter.family();
    // NET-TON-0014: the lane's build caps one job's forward and its budget counts the sum of many; this door stays closed until the node
    // computes a GRAM op's digest (step 3)
    if family == Family::Ton {
        return refuse(
            StatusCode::BAD_REQUEST,
            "FAMILY_NOT_SUPPORTED",
            "GRAM: no gateway path reaches a lane until the node computes the op's digest (NET-TON-0014); the pull path only",
        );
    }
    // 2. the op's family is the chain's
    if Family::parse(r.op["family"].as_str().unwrap_or_default()) != Some(family) {
        return payload_refused("op.family is not the chain's family");
    }
    // 3. the payload decodes as the lanes read it; the digest is the node's, rebuilt from the named fields, and a family that
    // computes none is refused by name (fail closed: the client's `op.digest` is never the key); a client digest that differs
    // from the node's is refused
    let job: crate::external_pull::Job =
        match serde_json::from_value(json!({"id": 0, "kind": "signed_op", "op": r.op})) {
            Ok(j) => j,
            Err(e) => return payload_refused(e),
        };
    let digest = match c.adapter.ops_digest(&job).await {
        Ok(Some(d)) => d,
        Ok(None) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "FAMILY_NOT_SUPPORTED",
                "this family's node computes no op digest yet: `/v1/ops` takes none of its ops (its T41 slice, after the freeze)",
            )
        }
        Err(SimError::Revert(e)) => return payload_refused(e),
        Err(SimError::Transport(e)) => {
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "RPC_UNAVAILABLE", e)
        }
    };
    if let Some(d) = r.op["digest"].as_str() {
        if !d.eq_ignore_ascii_case(&format!("{digest:#x}")) {
            return payload_refused("op.digest is not the node's");
        }
    }
    // 4. the token or asset is registered
    let contract = r.op["contract"].as_str().unwrap_or_default();
    if !c
        .tokens
        .read()
        .map(|t| t.iter().any(|x| x == contract))
        .unwrap_or(false)
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "TOKEN_NOT_SERVED",
            "contract not served by this relayer",
        );
    }
    // 5. now < valid_until <= now + max_valid_for_secs
    let valid_until = c.adapter.job_valid_until(&job);
    let max = crate::mesh::accept::MeshParams::default().max_valid_for_secs;
    if valid_until <= now() || valid_until > now().saturating_add(max) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "EXPIRED",
            format!("valid_until must be in (now, now + {max} s]"),
        );
    }
    // 6.–8. the family's verify, the bound relayer and the simulation: the lane's own build (a signature the node cannot check
    // is the simulation's to judge, NET-ALL-0014), on lane 0
    let built = c.adapter.build(&job, 0).await;
    match built {
        Ok(_) => {}
        Err(SimError::Transport(e)) => {
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "RPC_UNAVAILABLE", e)
        }
        Err(SimError::Revert(e)) => {
            let code = [
                "BAD_SIGNATURE",
                "RELAYER_NOT_OURS",
                "VALUE_OUT_TOO_HIGH",
                "TOKEN_NOT_SERVED",
                "BAD_PAYLOAD",
            ]
            .into_iter()
            .find(|k| e.starts_with(k))
            .unwrap_or("SIMULATION_REVERT");
            return refuse(StatusCode::UNPROCESSABLE_ENTITY, code, e);
        }
    }
    // 9. the job, durable (G2: one live job per digest)
    let intent = format!("{digest:#x}");
    // the client's `op.digest` is not stored: the row carries the node's, so one op is one row with or without the field
    let mut stored = job.op.clone().unwrap_or_default();
    if let Some(o) = stored.as_object_mut() {
        o.remove("digest");
    }
    let payload = serde_json::to_vec(&stored).expect("a Value serialises");
    let new = crate::store::NewJob {
        namespace: crate::external_pull::GATEWAY_NAMESPACE.into(),
        origin: gateway_origin(&intent),
        client_ref: None,
        chain_key: r.chain.clone(),
        kind: "signed_op".into(),
        digest: Some(digest.0),
        payload_hash: alloy::primitives::keccak256(&payload).0,
        payload,
        valid_until: i64::try_from(valid_until).unwrap_or(i64::MAX),
        valid_until_block: None,
        lane_hint: None,
        bus_scope: "restricted".into(),
        private_window_secs: 0,
    };
    let now = crate::store::now_ms();
    accepted(c.store.accept(&new, now).await, &intent)
}

fn gateway_origin(intent: &str) -> crate::store::Origin {
    crate::store::Origin {
        scope: "gateway".into(),
        producer: "gateway".into(),
        key: intent.to_ascii_lowercase(),
        generation: 0,
    }
}

/// `GET /v1/intents/{intent_id}`: a `~gateway` row only (gateway.md); any other id, unknown or purged, is 404.
async fn get_intent(
    State(s): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Reply {
    let not_found = || {
        refuse(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "no gateway intent with this id",
        )
    };
    // every chain shares one store; the first answers
    let evm = s.chains.values().map(|c| &c.queue.store);
    let Some(store) = s.families.values().map(|c| &c.store).chain(evm).next() else {
        return not_found();
    };
    match store
        .job_by_origin(
            crate::external_pull::GATEWAY_NAMESPACE,
            &gateway_origin(&id),
        )
        .await
    {
        Ok(Some(r)) => {
            let mut v = json!({"intent_id": id.to_ascii_lowercase(), "state": r.state.as_str(), "updated_at": r.updated_at});
            if let Some(h) = r.tx_hash {
                v["tx_hash"] = json!(h);
            }
            (StatusCode::OK, Json(v))
        }
        Ok(None) => not_found(),
        Err(e) => store_busy(e),
    }
}

// ---------------------------------------------------------------------------------- DEX (R35)

/// Route DEX, gộp vào `router`. Không tự xác thực: lớp auth của gateway (R54) bọc router ngoài cùng.
pub fn dex_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/dex/orders", post(dex_place).get(dex_orders))
        .route("/v1/dex/cancel", post(dex_cancel))
        .route("/v1/dex/cancel-all", post(dex_cancel_all))
        .route("/v1/dex/markets", get(dex_markets))
        .route("/v1/dex/depth", get(dex_depth))
        .route("/v1/dex/trades", get(dex_trades))
        .route("/v1/dex/ticker", get(dex_ticker))
}

fn venue(s: &AppState, chain: u64) -> Result<Arc<Venue>, Reply> {
    s.chains
        .get(&chain)
        .and_then(|c| c.dex.clone())
        .ok_or_else(|| bad("no DEX on this chain"))
}

fn venue_err(e: VenueError) -> Reply {
    match e {
        VenueError::Bad(m) => bad(m),
        VenueError::Unavailable(m) => unavailable(m),
    }
}

async fn dex_place(State(s): State<AppState>, Json(r): Json<OrderReq>) -> Reply {
    // an order brings new lane work; cancels and reads stay open under an open breaker (docs/node/dex-venue.md, intake)
    if let Err(e) = open_chain(&s, r.chain) {
        return e;
    }
    let v = match venue(&s, r.chain) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match v
        .place(
            r.sell_token,
            &r.order,
            r.signature.as_deref(),
            r.auth.as_ref(),
        )
        .await
    {
        Ok(p) => (
            StatusCode::ACCEPTED,
            Json(serde_json::to_value(p).unwrap_or_default()),
        ),
        Err(e) => venue_err(e),
    }
}

async fn dex_cancel(State(s): State<AppState>, Json(r): Json<CancelReqBody>) -> Reply {
    let v = match venue(&s, r.chain) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match v
        .cancel(r.order_hash, r.signature.as_deref(), r.auth.as_ref())
        .await
    {
        Ok(()) => (StatusCode::ACCEPTED, Json(json!({"status": "cancelled"}))),
        Err(e) => venue_err(e),
    }
}

async fn dex_cancel_all(State(s): State<AppState>, Json(r): Json<CancelAllReq>) -> Reply {
    let v = match venue(&s, r.chain) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (Ok(batch), Ok(min)) = (
        crate::metatx::uint(&r.batch),
        crate::metatx::uint(&r.min_nonce),
    ) else {
        return bad("batch and minNonce are decimal uint256");
    };
    match v
        .cancel_all(
            r.sell_token,
            &r.from,
            batch,
            min,
            r.signature.as_deref(),
            r.auth.as_ref(),
        )
        .await
    {
        Ok(n) => (
            StatusCode::ACCEPTED,
            Json(json!({"status": "cancelled", "orders": n})),
        ),
        Err(e) => venue_err(e),
    }
}

async fn dex_markets(State(s): State<AppState>, Query(q): Query<MarketQuery>) -> Reply {
    match venue(&s, q.chain) {
        Ok(v) => (
            StatusCode::OK,
            Json(json!({"dex": format!("{:#x}", v.dex), "markets": v.markets()})),
        ),
        Err(e) => e,
    }
}

async fn dex_depth(State(s): State<AppState>, Query(q): Query<MarketQuery>) -> Reply {
    let v = match venue(&s, q.chain) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match v.depth(q.market, q.levels.unwrap_or(20).min(200)).await {
        Some(d) => (StatusCode::OK, Json(d)),
        None => bad("unknown market"),
    }
}

async fn dex_trades(State(s): State<AppState>, Query(q): Query<MarketQuery>) -> Reply {
    match venue(&s, q.chain) {
        Ok(v) => (StatusCode::OK, Json(json!({"trades": v.trades(q.market)}))),
        Err(e) => e,
    }
}

async fn dex_ticker(State(s): State<AppState>, Query(q): Query<MarketQuery>) -> Reply {
    let v = match venue(&s, q.chain) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match v.ticker(q.market).await {
        Some(t) => (StatusCode::OK, Json(t)),
        None => bad("unknown market"),
    }
}

async fn dex_orders(State(s): State<AppState>, Query(q): Query<MarketQuery>) -> Reply {
    let v = match venue(&s, q.chain) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(maker) = q.maker else {
        return bad("maker is required");
    };
    let Ok(id) =
        crate::metatx::b32(&maker).or_else(|_| crate::metatx::addr(&maker).map(|a| a.into_word()))
    else {
        return bad("maker is an id (32-byte hex) or an address");
    };
    (
        StatusCode::OK,
        Json(json!({"orders": v.orders_of(id).await})),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::UAMetaTransfer;
    use crate::external_pull::tests::Rows;
    use axum::body::Body;
    use axum::http::Request;

    /// Fable E N-8: a gateway error carries no endpoint URL (an RPC's host, a key in its path).
    #[test]
    fn gateway_errors_carry_no_endpoint_url() {
        assert_eq!(
            bad("simulation: http://10.0.0.7:8545/KEY down").1 .0["error"],
            "simulation: <url> down"
        );
        assert_eq!(
            sim_reply(SimError::Transport("x https://h/k".into())).1 .0["error"],
            "rpc: x <url>"
        );
        assert_eq!(
            venue_err(VenueError::Unavailable("y (http://h)".into()))
                .1
                 .0["error"],
            "y (<url>)"
        );
    }

    /// Fable E N-11: a PQZ fill's `PQZ_FEE_MISMATCH` answers 422 as job-api.md documents; another transport error 503, a rule 400.
    #[test]
    fn pqz_fee_mismatch_is_422() {
        use crate::guard::Refusal;
        let m = crate::pqz::fee_mismatch(
            1,
            alloy::primitives::U256::from(2),
            alloy::primitives::U256::ZERO,
            2,
            alloy::primitives::U256::ZERO,
        );
        assert_eq!(
            fill_reply(Refusal::Transport(m)).0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            fill_reply(Refusal::Transport("proofSystemId(): timeout".into())).0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            fill_reply(Refusal::Policy("BAD_PAYLOAD: no pqz_fee".into())).0,
            StatusCode::BAD_REQUEST
        );
        // NODE-JOB-0022: no source configured, 400 (the lane's job waits); a configured source that gives none, 503
        let none = format!(
            "PQZ_VERDICT_MISSING: the job names no pqz_verdict; {}",
            crate::pqz::NO_SOURCE
        );
        assert_eq!(
            fill_reply(Refusal::Transport(none)).0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            fill_reply(Refusal::Transport(
                "PQZ_VERDICT_MISSING: no endpoint answered (endpoint 1: refused)".into()
            ))
            .0,
            StatusCode::SERVICE_UNAVAILABLE
        ); // NODE-JOB-0034 (the re-review's F1-1): a pool entry without its own verdict, 400 (no source can serve it)
        let pool = format!(
            "{} until NODE-JOB-0034 (the job's: none); nothing is asked of /v1/pqz-verdict",
            crate::pqz::POOL_OWN_VERDICT
        );
        assert_eq!(
            fill_reply(Refusal::Transport(pool)).0,
            StatusCode::BAD_REQUEST
        );
        // CTR-PQZ-0082: a `HASH` debit without its proof, the same
        let hash = format!("{} (the job's: none)", crate::pqz::HASH_OWN_VERDICT);
        assert_eq!(
            fill_reply(Refusal::Transport(hash)).0,
            StatusCode::BAD_REQUEST
        );
    }
    use crate::metatx::{Domain, UaMtx, MODE_RESTRICT_FEE_RECIPIENT, MODE_RESTRICT_RELAYER};
    use alloy::primitives::B256;
    use alloy::signers::SignerSync;
    use tower::ServiceExt;

    /// Block 0 with `hash` (the recorded Hedera testnet block; only its hash is read).
    fn block0(hash: B256) -> Value {
        let mut b =
            serde_json::from_str::<Value>(include_str!("../tests/vectors/hedera_testnet.json"))
                .unwrap()["block"]
                .clone();
        b["hash"] = json!(format!("{hash:#x}"));
        b
    }

    /// A chain `id` by its own RPC (`eth_chainId`, block 0 of `genesis`), which answers while the flag is up; `pin`: the configured
    /// `chain_uid`. The gateway's objects of it.
    async fn identity(
        id: u64,
        genesis: B256,
        pin: Option<B256>,
    ) -> (GwChain, Arc<std::sync::atomic::AtomicBool>) {
        let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let on = up.clone();
        let app = axum::Router::new().route(
            "/",
            post(move |Json(r): Json<Value>| {
                let up = on.load(std::sync::atomic::Ordering::SeqCst);
                async move {
                    let result = match r["method"].as_str() {
                        Some("eth_chainId") if up => json!(format!("{id:#x}")),
                        Some("eth_getBlockByNumber") if up => block0(genesis),
                        _ => return Err(StatusCode::SERVICE_UNAVAILABLE),
                    };
                    Ok(Json(
                        json!({"jsonrpc": "2.0", "id": r["id"], "result": result}),
                    ))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/SECRET-KEY", l.local_addr().unwrap());
        let app = axum::Router::new().nest("/SECRET-KEY", app);
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let cfg = crate::config::ChainCfg {
            evm_chain_number: id,
            rpc_urls: vec![url],
            chain_uid: pin,
            ..Default::default()
        };
        let tokens: Arc<RwLock<Vec<Address>>> = Default::default();
        let key = alloy::signers::local::PrivateKeySigner::from_bytes(&B256::repeat_byte(0x42));
        let gw = GwChain {
            chain: Arc::new(Chain::with_signer(&cfg, key.unwrap()).unwrap()),
            queue: Rows::new(&format!("evm:{id}")).await.queue.clone(),
            tokens: tokens.clone(),
            dex: None,
            breaker: None,
            fee_recipient: None,
            guard: Arc::new(crate::guard::Guard::new(&cfg, tokens).unwrap()),
        };
        (gw, up)
    }

    fn gateway_of(chains: Vec<GwChain>) -> Router {
        router(AppState {
            chains: Arc::new(chains.into_iter().map(|c| (c.chain.number, c)).collect()),
            ..Default::default()
        })
    }

    async fn announced(app: &Router) -> Value {
        let req = Request::builder()
            .uri("/v1/gateway")
            .body(Body::empty())
            .unwrap();
        let r = app.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    /// NODE-GW-0005: the whole answer of a configured node, `chain_uid` derived here and not configured, is the sample the SDK's own check
    /// reads (scaas-sdk `the_nodes_own_announce_passes_the_gateway_check`). No fee recipient, no venue: neither field. It names no
    /// endpoint, key or lane.
    #[tokio::test]
    async fn the_gateway_announces_what_it_serves() {
        let mut sample: Value =
            serde_json::from_str(include_str!("../tests/vectors/gateway_announce.json")).unwrap();
        sample["chains"].as_array_mut().unwrap().truncate(1); // the second has a venue: `a_venue_is_announced`
        let (mut gw, _) = identity(31337, B256::repeat_byte(0x60), None).await;
        gw.fee_recipient = Some(Address::repeat_byte(0xfe));
        *gw.tokens.write().unwrap() = vec!["0x5ca00000000000000000000000000000000000a1"
            .parse()
            .unwrap()];
        let mut k = Breaker::new(crate::config::BreakerCfg {
            min_relayer_balance: Some(10),
            ..Default::default()
        });
        k.balance(100);
        let k = Arc::new(Mutex::new(k));
        gw.breaker = Some(k.clone());
        let lane = format!("{:#x}", gw.chain.address());
        let app = gateway_of(vec![gw]);
        let got = announced(&app).await;
        assert_eq!(got, sample);
        let text = got.to_string();
        assert!(!text.contains("SECRET") && !text.contains("http") && !text.contains(&lane[2..]));
        k.lock().unwrap().balance(1);
        assert_eq!(announced(&app).await["chains"][0]["breaker_open"], true);
        let (bare, _) = identity(31338, B256::repeat_byte(0x62), None).await;
        let got = announced(&gateway_of(vec![bare])).await;
        let c = &got["chains"][0];
        assert_eq!(c["chain"], 31338);
        assert!(c.get("fee_recipient").is_none() && c.get("dex").is_none());
    }

    /// NODE-GW-0007 in the announce: a chain is there once its own RPC showed it is the configured one. Another word than the pin, a
    /// private chain's genesis under another chain id, an RPC that never answered: left out, the good chain beside them stays. Read
    /// once, a chain stays while its RPC is down.
    #[tokio::test]
    async fn an_unbound_chain_is_not_announced() {
        let ids = |v: Value| -> Vec<u64> {
            let all = v["chains"].as_array().unwrap().iter();
            all.map(|c| c["chain"].as_u64().unwrap()).collect()
        };
        let genesis = B256::repeat_byte(0x63);
        let word = |id| B256::from(scaas_ua::chain_uid(&genesis.0, id));
        let (good, good_up) = identity(41001, genesis, Some(word(41001))).await;
        let (wrong, _) = identity(41002, genesis, Some(word(41003))).await;
        let testnet = "0xa9962a6f3fa82855de575ef258272b5265b709d3c104100b930623a15986d87d";
        let (private, _) = identity(41004, testnet.parse().unwrap(), None).await;
        let (down, down_up) = identity(41005, genesis, None).await;
        down_up.store(false, std::sync::atomic::Ordering::SeqCst);
        let app = gateway_of(vec![good, wrong, private, down]);
        assert_eq!(ids(announced(&app).await), [41001]);
        good_up.store(false, std::sync::atomic::Ordering::SeqCst);
        down_up.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            ids(announced(&app).await),
            [41001, 41005],
            "one read before, one that answers now"
        );
    }

    /// NODE-GW-0002 on the announce: with auth on, no answer without the secret (control: with it).
    #[tokio::test]
    async fn the_announce_keeps_the_gateways_auth() {
        let secret = b"0123456789abcdef-secret".to_vec();
        let auth = crate::gwauth::Auth::from_mode("bearer", Some(secret)).unwrap();
        let app = crate::gwauth::wrap(router(AppState::default()), auth);
        for (header, want) in [
            (None, StatusCode::UNAUTHORIZED),
            (
                Some("Bearer 0123456789abcdef-secreT"),
                StatusCode::UNAUTHORIZED,
            ),
            (Some("Bearer 0123456789abcdef-secret"), StatusCode::OK),
        ] {
            let mut req = Request::builder().uri("/v1/gateway");
            if let Some(h) = header {
                req = req.header("authorization", h);
            }
            let req = req.body(Body::empty()).unwrap();
            let r = app.clone().oneshot(req).await.unwrap();
            assert_eq!(r.status(), want, "{header:?}");
        }
    }

    /// NODE-GW-0008: `/v1/op` takes a body of `OP_BODY_MAX` bytes (read and decoded: here an unknown chain, 400) and refuses one
    /// byte more unread (413); every other route keeps `BODY_MAX`; a body nested past serde_json's depth limit is a 4xx, not a
    /// crash.
    #[tokio::test]
    async fn op_body_cap_is_the_job_submission_cap() {
        // the figure: `MAX_INPUT` (524,288 B) as hex, and 256 KiB for the signatures and named fields
        assert_eq!(OP_BODY_MAX, 2 * 524_288 + 262_144);
        let app = router(AppState::default());
        let post = |uri: &str, body: Vec<u8>| {
            let req = Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let app = app.clone();
            async move { app.oneshot(req).await.unwrap().status() }
        };
        let sized = |len: usize| {
            let head = br#"{"chain":1,"op":{"pad":""#.to_vec();
            let tail = br#""}}"#;
            let mut b = head;
            b.resize(len - tail.len(), b'x');
            b.extend_from_slice(tail);
            assert_eq!(b.len(), len);
            b
        };
        assert_eq!(
            post("/v1/op", sized(OP_BODY_MAX)).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            post("/v1/op", sized(OP_BODY_MAX + 1)).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_ne!(
            post("/v1/ua-metatx", sized(BODY_MAX)).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            post("/v1/ua-metatx", sized(BODY_MAX + 1)).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let deep = [
            &br#"{"chain":1,"op":"#[..],
            &[b'['; 4096],
            &[b']'; 4096],
            b"}",
        ]
        .concat();
        assert!(post("/v1/op", deep).await.is_client_error());
    }

    /// R55 (review S1-7): lane đứng ⇒ gateway trả 503 ngay, không nhận rồi để hết hạn trong kênh.
    #[tokio::test]
    async fn open_breaker_refuses_before_simulation() {
        let cfg = crate::config::ChainCfg {
            evm_chain_number: 7,
            rpc_urls: vec!["http://127.0.0.1:9".into()],
            ..Default::default()
        };
        let signer = alloy::signers::local::PrivateKeySigner::random();
        let token = Address::repeat_byte(0xcd);
        let mut k = Breaker::new(crate::config::BreakerCfg {
            min_relayer_balance: Some(10),
            ..Default::default()
        });
        k.balance(1);
        let rx = Rows::new(&cfg.chain_key()).await;
        let gw = GwChain {
            chain: Arc::new(Chain::with_signer(&cfg, signer).unwrap()),
            queue: rx.queue.clone(),
            tokens: Arc::new(RwLock::new(vec![token])),
            dex: None,
            breaker: Some(Arc::new(Mutex::new(k))),
            fee_recipient: None,
            guard: Arc::new(
                crate::guard::Guard::new(&cfg, Arc::new(RwLock::new(vec![token]))).unwrap(),
            ),
        };
        let app = router(AppState {
            chains: Arc::new([(7, gw)].into_iter().collect()),
            ..Default::default()
        });
        let body = json!({"chain": 7, "token": format!("{token:#x}"), "auth": {"keyData": "0x", "signature": "0x00", "members": []}, "m": {
            "from": format!("{:#x}", B256::ZERO), "to": format!("{:#x}", B256::ZERO), "value": "1",
            "entryRef": format!("{:#x}", B256::ZERO), "batch": "0", "nonce": "0", "validUntil": "99999999999", "mode": 0,
            "relayer": format!("{:#x}", Address::ZERO), "fee": "0", "feeRecipient": format!("{:#x}", Address::ZERO)}});
        let req = Request::builder()
            .method("POST")
            .uri("/v1/ua-metatx")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let r = app.oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        let b = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert!(
            String::from_utf8_lossy(&b).contains("circuit breaker open: balance_floor"),
            "not the RPC error"
        );
    }

    /// Review P5 m2: the guard runs before the simulation: a meta-tx on a contract of another chain is the client's 400
    /// (`CHAIN_UID_MISMATCH`), never a 202 refused later at the lane. The fake RPC fails every simulation.
    #[tokio::test]
    async fn the_guard_refuses_before_the_simulation() {
        let app = axum::Router::new().route("/", post(|Json(r): Json<Value>| async move {
            Json(match r["method"].as_str().unwrap() {
                // scaas-rpc T13 point 6 (fixture correction): endpoint 0 is identity-checked now: chain 7's `eth_chainId`
                "eth_chainId" => json!({"jsonrpc": "2.0", "id": r["id"], "result": "0x7"}),
                // scaas-rpc T13 S16: block 0 derives the pinned chain_uid (a fixture correction: a node that serves no block 0 is
                // refused now, never trusted on the pin alone)
                "eth_getBlockByNumber" if r["params"][0] == "0x0" => json!({"jsonrpc": "2.0", "id": r["id"], "result":
                    block0(B256::repeat_byte(0x24))}),
                "eth_getBlockByNumber" => json!({"jsonrpc": "2.0", "id": r["id"], "result": null}),
                "eth_call" => json!({"jsonrpc": "2.0", "id": r["id"], "result": format!("0x{:064x}", 1)}),
                _ => json!({"jsonrpc": "2.0", "id": r["id"], "error": {"code": -32603, "message": "no simulation here"}}),
            })
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let cfg = crate::config::ChainCfg {
            evm_chain_number: 7,
            rpc_urls: vec![url],
            chain_uid: Some(B256::from(scaas_ua::chain_uid(&[0x24; 32], 7))), // the fake's block 0 (NET-ALL-0022)
            ..Default::default()
        };
        let token = Address::repeat_byte(0xcd);
        let tokens = Arc::new(RwLock::new(vec![token]));
        let mut rx = Rows::new(&cfg.chain_key()).await;
        let gw = GwChain {
            chain: Arc::new(
                Chain::with_signer(&cfg, alloy::signers::local::PrivateKeySigner::random())
                    .unwrap(),
            ),
            queue: rx.queue.clone(),
            tokens: tokens.clone(),
            dex: None,
            breaker: None,
            fee_recipient: None,
            guard: Arc::new(crate::guard::Guard::new(&cfg, tokens).unwrap()),
        };
        let app = router(AppState {
            chains: Arc::new([(7, gw)].into_iter().collect()),
            ..Default::default()
        });
        let body = json!({"chain": 7, "token": format!("{token:#x}"), "auth": {"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)),
            "members": []}, "m": {
            "from": format!("{:#x}", Address::repeat_byte(1).into_word()), "to": format!("{:#x}", Address::repeat_byte(2).into_word()), "value": "1",
            "entryRef": format!("{:#x}", B256::ZERO), "batch": "0", "nonce": "0", "validUntil": "99999999999", "mode": 0,
            "relayer": format!("{:#x}", Address::ZERO), "fee": "0", "feeRecipient": format!("{:#x}", Address::ZERO)}});
        let req = Request::builder()
            .method("POST")
            .uri("/v1/ua-metatx")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let r = app.oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let b = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        assert!(
            String::from_utf8_lossy(&b).contains("CHAIN_UID_MISMATCH"),
            "{}",
            String::from_utf8_lossy(&b)
        );
        assert!(rx.try_recv().await.is_err(), "nothing queued");
    }

    /// Fable recheck 5 R5-4: the same refusal read on a failover endpoint (the first down) is no verdict: 503 with
    /// `FAILOVER_ANSWER`, nothing queued. Control: `the_guard_refuses_before_the_simulation` (400 on the first endpoint).
    #[tokio::test]
    async fn a_refusal_on_a_failover_answer_is_503() {
        let app = axum::Router::new().route("/", post(|Json(r): Json<Value>| async move {
            let mut block: Value = serde_json::from_str::<Value>(include_str!("../tests/vectors/hedera_testnet.json")).unwrap()["block"].clone();
            block["hash"] = json!(format!("{:#x}", B256::repeat_byte(0x24)));
            Json(match r["method"].as_str().unwrap() {
                "eth_chainId" => json!({"jsonrpc": "2.0", "id": r["id"], "result": "0x7"}),
                "eth_blockNumber" => json!({"jsonrpc": "2.0", "id": r["id"], "result": "0x10"}),
                "eth_getBlockByNumber" => json!({"jsonrpc": "2.0", "id": r["id"], "result": block}),
                "eth_call" => json!({"jsonrpc": "2.0", "id": r["id"], "result": format!("0x{:064x}", 1)}),
                _ => json!({"jsonrpc": "2.0", "id": r["id"], "error": {"code": -32603, "message": "no simulation here"}}),
            })
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let cfg = crate::config::ChainCfg {
            evm_chain_number: 7,
            rpc_urls: vec!["http://127.0.0.1:9".into(), url],
            chain_uid: Some(B256::from(scaas_ua::chain_uid(&[0x24; 32], 7))), // the fake's block 0 (NET-ALL-0022)
            ..Default::default()
        };
        let token = Address::repeat_byte(0xcd);
        let tokens = Arc::new(RwLock::new(vec![token]));
        let mut rx = Rows::new(&cfg.chain_key()).await;
        let gw = GwChain {
            chain: Arc::new(
                Chain::with_signer(&cfg, alloy::signers::local::PrivateKeySigner::random())
                    .unwrap(),
            ),
            queue: rx.queue.clone(),
            tokens: tokens.clone(),
            dex: None,
            breaker: None,
            fee_recipient: None,
            guard: Arc::new(crate::guard::Guard::new(&cfg, tokens).unwrap()),
        };
        let app = router(AppState {
            chains: Arc::new([(7, gw)].into_iter().collect()),
            ..Default::default()
        });
        let body = json!({"chain": 7, "token": format!("{token:#x}"), "auth": {"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)),
            "members": []}, "m": {
            "from": format!("{:#x}", Address::repeat_byte(1).into_word()), "to": format!("{:#x}", Address::repeat_byte(2).into_word()), "value": "1",
            "entryRef": format!("{:#x}", B256::ZERO), "batch": "0", "nonce": "0", "validUntil": "99999999999", "mode": 0,
            "relayer": format!("{:#x}", Address::ZERO), "fee": "0", "feeRecipient": format!("{:#x}", Address::ZERO)}});
        let req = Request::builder()
            .method("POST")
            .uri("/v1/ua-metatx")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let r = app.oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        let b = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        let b = String::from_utf8_lossy(&b);
        assert!(
            b.contains("FAILOVER_ANSWER") && b.contains("CHAIN_UID_MISMATCH"),
            "{b}"
        );
        assert!(rx.try_recv().await.is_err(), "nothing queued");
    }

    /// A `/v1/ua-metatx` request with a FIXED fee (ids).
    fn req(mode: u32) -> UaReq {
        let m = UaMtx::Transfer(UAMetaTransfer {
            from: Address::repeat_byte(0xab).into_word(),
            to: Address::repeat_byte(0x5e).into_word(),
            value: U256::from(1),
            entryRef: B256::ZERO,
            batch: U256::from(7),
            nonce: U256::ZERO,
            validUntil: U256::from(99_999_999_999u64),
            mode,
            relayer: Address::repeat_byte(0x66),
            fee: U256::from(1000),
            feeRecipient: Address::repeat_byte(0x77),
        });
        let (kind, wire) = m.to_wire();
        UaReq {
            chain: 7,
            token: Address::repeat_byte(0xcd),
            struct_: Some(kind.into()),
            contract: None,
            m: wire,
            auth: json!({"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)), "members": []}),
        }
    }

    fn sent(w: &Work) -> UaMtx {
        UaMtx::from_calldata(&w.data).unwrap().0
    }

    fn wire(r: &UaReq) -> UaMtx {
        UaMtx::from_wire(r.struct_.as_deref(), &r.m).unwrap()
    }

    /// R84 (review C1): bit tắt ⇒ giá trị trên dây không được ký, ai cũng ghi đè được ⇒ không bao giờ gửi nó.
    #[test]
    fn unbound_fee_recipient_and_relayer_are_normalized() {
        let d = Domain {
            name: "T".into(),
            version: "1".into(),
            chain_id: 7,
            verifying_contract: Address::repeat_byte(0xcd),
            salt: B256::repeat_byte(0x24),
        };
        let ours = Address::repeat_byte(0x99);
        let r = req(0x20);
        let signed = wire(&r);
        let m = sent(&ua_work_of(r, Some(ours)).unwrap());
        let unbound = |m: &UaMtx| match m {
            UaMtx::Transfer(t) => (t.feeRecipient, t.relayer),
            UaMtx::Call(c) => (c.feeRecipient, c.relayer),
        };
        assert_eq!(unbound(&m), (ours, Address::ZERO));
        assert_eq!(m.digest(&d), signed.digest(&d));
        let m = sent(&ua_work_of(req(0x20), None).unwrap());
        assert_eq!(
            unbound(&m),
            (Address::ZERO, Address::ZERO),
            "unset ⇒ the contract pays msg.sender"
        );
    }

    #[test]
    fn bound_fields_are_untouched() {
        let r = req(MODE_RESTRICT_RELAYER | MODE_RESTRICT_FEE_RECIPIENT | 0x20);
        let signed = wire(&r);
        assert_eq!(
            sent(&ua_work_of(r, Some(Address::repeat_byte(0x99))).unwrap()),
            signed
        );
    }

    /// Expired at arrival (`validUntil <= now`): refused before any simulation.
    #[test]
    fn an_expired_request_is_refused() {
        let mut r = req(0x20);
        r.m["validUntil"] = json!(now().to_string());
        assert_eq!(ua_work_of(r, None).unwrap_err().1 .0["error"], "expired");
        let mut r = req(0x20);
        r.m["validUntil"] = json!((now() + 60).to_string());
        assert!(ua_work_of(r, None).is_ok());
    }

    /// `struct` absent = `transfer`; `struct = call` and a `data` field are refused by name, a transfer passes.
    #[test]
    fn hex_data_is_refused_at_the_gateway() {
        ua_work_of(req(0x20), None).unwrap();
        let mut r = req(0);
        r.struct_ = None;
        assert!(ua_work_of(r, None).is_ok());
        let mut r = req(0);
        r.struct_ = Some("call".into());
        assert!(ua_work_of(r, None).unwrap_err().1 .0["error"]
            .as_str()
            .unwrap()
            .starts_with("HEX_DATA_REFUSED"));
        let mut r = req(0);
        r.m["data"] = json!("0x1234");
        assert!(ua_work_of(r, None).unwrap_err().1 .0["error"]
            .as_str()
            .unwrap()
            .starts_with("HEX_DATA_REFUSED"));
    }

    const FACTORY: Address = Address::repeat_byte(0xf1);
    const REGISTRY: Address = Address::repeat_byte(0xf2);
    const DEX: Address = Address::repeat_byte(0xf3);

    /// A chain for the doors: bound to `uid`, its token's `registry()` 0 (the UA ledger off, R9), `code` = what `eth_getCode`
    /// answers; `(gateway, lane receiver, RPC methods)`.
    async fn gateway(
        code: &'static str,
        tokens: Vec<Address>,
    ) -> (Router, Rows, Arc<Mutex<Vec<String>>>) {
        gateway_with(code, tokens, |_| {}).await
    }

    async fn gateway_with(
        code: &'static str,
        tokens: Vec<Address>,
        change: impl FnOnce(&mut OwnQueue),
    ) -> (Router, Rows, Arc<Mutex<Vec<String>>>) {
        let log: Arc<Mutex<Vec<String>>> = Default::default();
        let l2 = log.clone();
        let uid = crate::typed::testkit::vectors()["ops"]["Wrap"]["domains"]["token"]["domain"]
            ["salt"]
            .clone();
        let chain_id: u64 = crate::typed::testkit::vectors()["ops"]["Wrap"]["domains"]["token"]
            ["domain"]["chainId"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let reg = format!(
            "0x{}",
            alloy::hex::encode(
                <crate::abi::IUALedger::registryCall as alloy::sol_types::SolCall>::SELECTOR
            )
        );
        let app = axum::Router::new().route("/", post(move |Json(r): Json<Value>| {
            let (l2, uid, reg) = (l2.clone(), uid.clone(), reg.clone());
            async move {
                // scaas-rpc T13 point 6 (fixture correction): endpoint 0 is identity-checked now: the chain's `eth_chainId`, not logged
                if r["method"] == "eth_chainId" {
                    return Json(json!({"jsonrpc": "2.0", "id": r["id"], "result": format!("{chain_id:#x}")}));
                }
                let m = r["method"].as_str().unwrap().to_string();
                l2.lock().unwrap().push(m.clone());
                let input = r["params"][0]["input"].as_str().or(r["params"][0]["data"].as_str()).unwrap_or("0x").to_string();
                Json(match m.as_str() {
                    // plan 2026-12-02-chain-uid-derived T4 (vector-pinned): the pin is the vector's salt, which no block 0
                    // derives: no block 0, the checkpoint block the endpoint names
                    "eth_getBlockByNumber" => json!({"jsonrpc": "2.0", "id": r["id"], "result":
                        crate::chain::tests::checkpoint_answer(&r).unwrap_or(Value::Null)}),
                    "eth_call" if input.starts_with(&reg) => json!({"jsonrpc": "2.0", "id": r["id"], "result": format!("{:#x}", B256::ZERO)}),
                    "eth_call" if crate::typed::testkit::domain_answer(&input, r["params"][0]["to"].as_str().unwrap_or_default().parse().unwrap_or_default()).is_some() =>
                        json!({"jsonrpc": "2.0", "id": r["id"], "result": crate::typed::testkit::domain_answer(&input,
                            r["params"][0]["to"].as_str().unwrap_or_default().parse().unwrap_or_default())}),
                    "eth_call" => json!({"jsonrpc": "2.0", "id": r["id"], "result": uid}),
                    "eth_getCode" => json!({"jsonrpc": "2.0", "id": r["id"], "result": code}),
                    "eth_estimateGas" => {
                        let from = r["params"][0]["from"].as_str().unwrap_or("none").to_lowercase();
                        l2.lock().unwrap().push(format!("from {from}"));
                        json!({"jsonrpc": "2.0", "id": r["id"], "result": "0x5208"})
                    }
                    _ => json!({"jsonrpc": "2.0", "id": r["id"], "error": {"code": -32603, "message": "no"}}),
                })
            }
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let v = crate::typed::testkit::vectors();
        let d = &v["ops"]["Wrap"]["domains"]["token"]["domain"];
        let cfg = crate::config::ChainCfg {
            evm_chain_number: d["chainId"].as_str().unwrap().parse().unwrap(),
            rpc_urls: vec![url],
            chain_uid: Some(d["salt"].as_str().unwrap().parse().unwrap()),
            account_factory: Some(FACTORY),
            ua_registries: vec![REGISTRY],
            dex: Some(DEX),
            ..Default::default()
        };
        let tokens = Arc::new(RwLock::new(tokens));
        let mut rx = Rows::new(&cfg.chain_key()).await;
        change(Arc::get_mut(&mut rx.queue).expect("not shared yet"));
        let gw = GwChain {
            chain: Arc::new(
                crate::chain::tests::pinned_chain(
                    &cfg,
                    alloy::signers::local::PrivateKeySigner::random(),
                )
                .unwrap(),
            ),
            queue: rx.queue.clone(),
            tokens: tokens.clone(),
            dex: None,
            breaker: None,
            fee_recipient: None,
            guard: Arc::new(crate::guard::Guard::new(&cfg, tokens).unwrap()),
        };
        (
            router(AppState {
                chains: Arc::new([(cfg.evm_chain_number, gw)].into_iter().collect()),
                ..Default::default()
            }),
            rx,
            log,
        )
    }

    async fn post_op_body(app: Router, chain: u64, op: &Value) -> (StatusCode, String) {
        post_to(app, "/v1/op", &json!({"chain": chain, "op": op})).await
    }

    async fn post_to(app: Router, uri: &str, body: &Value) -> (StatusCode, String) {
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let r = app.oneshot(req).await.unwrap();
        let s = r.status();
        (
            s,
            String::from_utf8_lossy(&axum::body::to_bytes(r.into_body(), 4096).await.unwrap())
                .into_owned(),
        )
    }

    /// A vector row on `token` under a deadline the clock never reaches, bound to the node's own lane where it is bound, signed again by the vector's key where the row carries
    /// its signature (`signature`, or `auth.signature` of a merged entry's `UASig`), so these tests do not expire.
    fn live(name: &str, v: &Value) -> Value {
        let d = &v["ops"][name]["domains"]["token"]["domain"];
        let mut op = crate::typed::testkit::op_of(name, "token", v).unwrap();
        op.as_object_mut().unwrap().remove("validUntil");
        op["envelope"]["validUntil"] = json!("4000000000");
        if op["envelope"]["mode"].as_str().is_some_and(|m| m != "0")
            || op["envelope"]["mode"].as_u64().is_some_and(|m| m != 0)
        {
            op["envelope"]["relayer"] = json!(Rows::LANE);
        }
        let chain: u64 = d["chainId"].as_str().unwrap().parse().unwrap();
        let digest = crate::typed::Op::parse(&op, None)
            .unwrap()
            .typed
            .digest_on(chain, d["salt"].as_str().unwrap().parse().unwrap())
            .unwrap();
        let key: alloy::signers::local::PrivateKeySigner =
            v["key"]["private"].as_str().unwrap().parse().unwrap();
        let sig = json!(format!(
            "0x{}",
            alloy::hex::encode(key.sign_hash_sync(&digest).unwrap().as_bytes())
        ));
        if op.get("auth").is_some() {
            op["auth"]["signature"] = sig
        } else {
            op["signature"] = sig
        }
        op
    }

    /// Review C-2 (NODE-GW-0003): the pool entries without an envelope are no door-A op until the node's pool intake is built:
    /// all fourteen of the PQZ kinds and the five of the Zether kinds (SAU-0072: four and two with a second auditor) are refused by name, no RPC call made, nothing queued. Control:
    /// a transfer of the same PQZ token is not refused for that (its own guard answers).
    #[tokio::test]
    async fn op_door_refuses_a_pool_entry_without_an_envelope() {
        let (chain, token, _, _) = served();
        let mut n = [0, 0];
        for r in crate::typed::rows().iter().filter(|r| !r.typed) {
            for (i, kind) in ["pqz", "zether"].into_iter().enumerate() {
                if !r.contracts.contains(&kind) {
                    continue;
                }
                n[i] += 1;
                let op = crate::typed::testkit::factory_kind_op(kind, r.entry, token);
                crate::typed::Op::parse(&op, None)
                    .unwrap_or_else(|e| panic!("{kind} {}: the op itself parses: {e:#}", r.entry));
                let (app, mut rx, log) = gateway("0x", vec![token]).await;
                let (st, body) = post_op_body(app, chain, &op).await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "{kind} {}: {body}", r.entry);
                assert!(
                    body.contains("POOL_INTAKE_NOT_BUILT"),
                    "{kind} {}: {body}",
                    r.entry
                );
                assert!(rx.try_recv().await.is_err(), "{kind} {}: queued", r.entry);
                assert!(log.lock().unwrap().is_empty(), "{kind} {}", r.entry);
            }
        }
        assert_eq!(n, [14, 5], "the pool rows with no envelope, pqz and zether");
        let v = crate::typed::testkit::vectors();
        let mut op =
            crate::typed::testkit::op_of("UAPqzTransferSingle", "pqz", &v).expect("a vector op");
        op.as_object_mut().unwrap().remove("validUntil");
        op["envelope"]["validUntil"] = json!("4000000000");
        op["token"] = json!(format!("{token:#x}"));
        let (app, _rx, log) = gateway("0x", vec![token]).await;
        let (_, body) = post_op_body(app, chain, &op).await;
        assert!(!body.contains("POOL_INTAKE_NOT_BUILT"), "{body}");
        assert!(!log.lock().unwrap().is_empty(), "the guard was asked");
    }

    /// `(chain, token, uid, the vector's key)`: the token the doors' chain serves.
    fn served() -> (u64, Address, B256, alloy::signers::local::PrivateKeySigner) {
        let v = crate::typed::testkit::vectors();
        let d = &v["ops"]["Wrap"]["domains"]["token"]["domain"];
        (
            d["chainId"].as_str().unwrap().parse().unwrap(),
            d["verifyingContract"].as_str().unwrap().parse().unwrap(),
            d["salt"].as_str().unwrap().parse().unwrap(),
            v["key"]["private"].as_str().unwrap().parse().unwrap(),
        )
    }

    /// A `POST /v1/ua-metatx` body: a `UAMetaTransfer` `from` → `to` (ids) on the served token, `auth` a native `UASig` signed by
    /// the vector's key over the token's digest; a placeholder signature where `from` is not the key's.
    fn ua_body(from: B256, to: B256) -> Value {
        ua_body_with(from, to, |_| {})
    }

    fn ua_body_with(from: B256, to: B256, change: impl FnOnce(&mut Value)) -> Value {
        let (chain, token, uid, key) = served();
        let z = format!("{:#x}", Address::ZERO);
        let mut m = json!({"from": format!("{from:#x}"), "to": format!("{to:#x}"), "value": "1", "entryRef": format!("{:#x}", B256::ZERO),
            "batch": "0", "nonce": "0", "validUntil": "4000000000", "mode": 0, "relayer": z, "fee": "0", "feeRecipient": z});
        change(&mut m);
        let mut sig = format!("0x{}", "11".repeat(65));
        if from == key.address().into_word() {
            let h = crate::metatx::UaMtx::from_wire(None, &m)
                .unwrap()
                .struct_hash();
            let d = crate::submit::transfer_typed(None, token, h, None)
                .unwrap()
                .digest_on(chain, uid)
                .unwrap();
            sig = format!(
                "0x{}",
                alloy::hex::encode(key.sign_hash_sync(&d).unwrap().as_bytes())
            );
        }
        json!({"chain": chain, "token": format!("{token:#x}"), "struct": "transfer", "m": m,
               "auth": {"keyData": "0x", "signature": sig, "members": []}})
    }

    fn calls(log: &Arc<Mutex<Vec<String>>>, m: &str) -> usize {
        log.lock().unwrap().iter().filter(|x| *x == m).count()
    }

    /// R44 / Q7 (reverses `ua_entries_stay_off_the_gateway_door`): `POST /v1/op` takes the merged named entries, `auth` the
    /// `UASig` object, on a registered token whose `registry()` is 0 (all native, R9): queued, the calldata `Op::parse`'s (the
    /// `UASig` tuple, never `bytes`), the digest the lane's.
    #[tokio::test]
    async fn op_door_takes_a_merged_entry_with_uasig() {
        let v = crate::typed::testkit::vectors();
        for name in ["UABurn", "UAUnwrap", "UACancelNonce"] {
            let d = &v["ops"][name]["domains"]["token"]["domain"];
            let token: Address = d["verifyingContract"].as_str().unwrap().parse().unwrap();
            let (chain, uid): (u64, B256) = (
                d["chainId"].as_str().unwrap().parse().unwrap(),
                d["salt"].as_str().unwrap().parse().unwrap(),
            );
            let op = live(name, &v);
            assert!(
                op["auth"].is_object(),
                "{name}: a merged entry signs with a UASig"
            );
            let (app, mut rx, _) = gateway("0x", vec![token]).await;
            let (st, body) = post_op_body(app, chain, &op).await;
            assert_eq!(st, StatusCode::ACCEPTED, "{name}: {body}");
            let w = rx.try_recv().await.unwrap();
            let p = crate::typed::Op::parse(&op, None).unwrap();
            assert!(p.row.ua(), "{name}");
            assert_eq!(w.data, p.data, "{name}");
            assert_eq!(
                rx.digest,
                p.typed.digest_on(chain, uid),
                "{name}: the digest reached the lane"
            );
            assert!(
                w.meta.is_some_and(|m| m.ua),
                "{name}: the lane reads the UA nonce and event"
            );
        }
    }

    /// R44, R9: `POST /v1/ua-metatx` relays an EOA's `UAMetaTransfer` to an EOA on a token whose `registry()` is 0: no registry
    /// asked, `mtxExecuteTransfer(UAMetaTransfer, UASig)` queued with the signer's struct.
    #[tokio::test]
    async fn ua_metatx_door_runs_an_eoa_at_registry_zero() {
        let (_, token, _, key) = served();
        let (from, to) = (
            key.address().into_word(),
            Address::repeat_byte(0x5e).into_word(),
        );
        let (app, mut rx, log) = gateway("0x", vec![token]).await;
        let (st, body) = post_to(app, "/v1/ua-metatx", &ua_body(from, to)).await;
        assert_eq!(st, StatusCode::ACCEPTED, "{body}");
        let w = rx.try_recv().await.unwrap();
        let (m, auth) = crate::metatx::UaMtx::from_calldata(&w.data).unwrap();
        assert!(
            matches!(m, crate::metatx::UaMtx::Transfer(ref t) if t.from == from && t.to == to),
            "{m:?}"
        );
        assert!(
            auth.keyData.is_empty() && auth.members.is_empty() && auth.signature.len() == 65,
            "a native UASig"
        );
        assert_eq!(w.to, token);
        assert!(w.meta.is_some_and(|r| r.ua && r.from == from) && rx.digest.is_some());
        assert_eq!(calls(&log, "eth_estimateGas"), 1, "simulated once");
    }

    /// R44: a derived `from` or `to` needs the UA ledger: at `registry() == 0` the door refuses it by name, zero simulations,
    /// nothing queued.
    #[tokio::test]
    async fn ua_metatx_door_refuses_a_derived_side_at_registry_zero_by_name() {
        let (_, token, _, key) = served();
        let (native, derived) = (key.address().into_word(), B256::repeat_byte(0xaa));
        for (from, to) in [(derived, native), (native, derived)] {
            let (app, mut rx, log) = gateway("0x", vec![token]).await;
            let (st, body) = post_to(app, "/v1/ua-metatx", &ua_body(from, to)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
            assert!(
                body.contains("FEATURE_UNSUPPORTED") && body.contains("registry() = 0"),
                "{body}"
            );
            assert!(rx.try_recv().await.is_err(), "nothing queued");
            assert_eq!(calls(&log, "eth_estimateGas"), 0, "zero simulations");
        }
    }

    /// The old `/v1/metatx` request (an address `MetaTransfer` on a registered token): no token has that entry left
    /// (CTR-MTX-0030), refused by name toward `/v1/ua-metatx`, before any chain read, nothing queued.
    #[tokio::test]
    async fn metatx_door_refuses_a_token_by_name() {
        let (chain, token, _, _) = served();
        let mut body = req_body(chain, token);
        body["contract"] = json!("token");
        let (app, mut rx, log) = gateway("0x", vec![token]).await;
        let (st, b) = post_to(app, "/v1/metatx", &body).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{b}");
        assert!(
            b.contains("OP_KIND_MISMATCH") && b.contains("/v1/ua-metatx"),
            "{b}"
        );
        assert!(
            rx.try_recv().await.is_err() && log.lock().unwrap().is_empty(),
            "no chain read, nothing queued"
        );
    }

    /// Q6: a mandate wallet has no address entry left either: refused by name, no chain read. The control, one change: the same
    /// body claiming a `SmartKeyAccount` is not a merged-entry refusal; this door serves no account (its named entries are
    /// `metatx` op jobs of the job API, NODE-GW-0003), so it is not served.
    #[tokio::test]
    async fn metatx_door_refuses_a_mandate_wallet_by_name() {
        let (chain, token, _, _) = served();
        let wallet = Address::repeat_byte(0x77);
        for (contract, why) in [
            ("wallet", "OP_KIND_MISMATCH"),
            ("account", "token not served"),
        ] {
            let mut body = req_body(chain, wallet);
            body["contract"] = json!(contract);
            let (app, mut rx, log) = gateway("0x", vec![token]).await;
            let (st, b) = post_to(app, "/v1/metatx", &body).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{contract}: {b}");
            assert!(b.contains(why), "{contract}: {b}");
            assert!(
                rx.try_recv().await.is_err() && log.lock().unwrap().is_empty(),
                "{contract}: no chain read"
            );
        }
    }

    /// NODE-GW-0009 (CLI-PQC-0018 F3): door A takes the six signed `PqChat` topic records on an instance the chain's factory lists
    /// as class 3, fee 0, through the guard and the simulation, and queues them; the body the SDK's `relay_app_call` posts
    /// (its test's literal: an `int8` as a JSON number, a `uint64` as a string, `sig.members` empty) is taken; every other
    /// `PqChat` write stays a namespace's job ("token not served", nothing read); a topic record on an address the factory
    /// does not list is the guard's `CALL_TARGET_REFUSED`. The intake (review C-1 = E-3, C-2): the operator's switch
    /// (`params.relay_pqchat_topics`, off: `PQCHAT_TOPICS_NOT_RELAYED`; default off on a `public` chain), the signing key's
    /// hourly bucket (`params.pqchat_topics_per_hour`: `PQCHAT_TOPICS_RATE` past it, another key still taken), and a call
    /// queued this hour answered `200 queued` without a second queueing. Nothing queued on a refusal.
    #[tokio::test]
    async fn door_a_takes_a_pqchat_topic_write() {
        let (uid, factory, chat, other) = (
            B256::repeat_byte(0x31),
            Address::repeat_byte(0xfa),
            Address::repeat_byte(0xc3),
            Address::repeat_byte(0xb0),
        );
        let (cfg, _) = crate::guard::tests::factory_rpc(uid, factory, vec![(chat, 3, 1)]).await;
        async fn door(cfg: &crate::config::ChainCfg) -> (Router, Rows) {
            let rx = Rows::new(&cfg.chain_key()).await;
            let gw = GwChain {
                // vector-pinned fixture (`guard::tests::factory_rpc`): the chain by its checkpoint (NET-ALL-0022)
                chain: Arc::new(
                    crate::chain::tests::pinned_chain(
                        cfg,
                        alloy::signers::local::PrivateKeySigner::random(),
                    )
                    .unwrap(),
                ),
                queue: rx.queue.clone(),
                tokens: Default::default(),
                dex: None,
                breaker: None,
                fee_recipient: None,
                guard: Arc::new(crate::guard::Guard::new(cfg, Default::default()).unwrap()),
            };
            (
                router(AppState {
                    chains: Arc::new([(cfg.evm_chain_number, gw)].into_iter().collect()),
                    ..Default::default()
                }),
                rx,
            )
        }
        let with = |k: &str, v: toml::Value| {
            let mut c = cfg.clone();
            c.params.insert(k.into(), v);
            c
        };
        let op = |entry: &str, to: Address| {
            let mut o = crate::typed::testkit::pqchat_op(entry, to);
            o["validUntil"] = json!((now() + 300).to_string());
            o
        };
        let n = cfg.evm_chain_number;
        for entry in PQCHAT_TOPIC_ENTRIES {
            let (app, mut rx) = door(&cfg).await;
            let (st, body) = post_op_body(app, n, &op(entry, chat)).await;
            assert_eq!(st, StatusCode::ACCEPTED, "{entry}: {body}");
            let w = rx.try_recv().await.unwrap();
            assert_eq!(w.to, chat, "{entry}: queued for the instance");
        }
        // the SDK's body (scaas-sdk tests/app_core.rs `relay_app_call_posts_the_job_to_the_gateways`), one router for the rest
        let (app, mut rx) = door(&cfg).await;
        let sdk = json!({"entry": "voteEntry", "contract": "pqchat", "token": format!("{chat:#x}"),
            "validUntil": (now() + 300).to_string(),
            "args": {"v": {"entryId": format!("0x{}", "11".repeat(32)), "voter": format!("0x{}", "a1".repeat(32)),
                "value": -1, "seq": "3"}, "sig": {"keyData": "0x01", "signature": "0xabcd", "members": []}}});
        let (st, body) = post_op_body(app.clone(), n, &sdk).await;
        assert_eq!(st, StatusCode::ACCEPTED, "the SDK's body: {body}");
        assert!(rx.try_recv().await.is_ok());
        // the same call again within the hour: answered queued, not queued twice (C-2)
        let (st, body) = post_op_body(app, n, &sdk).await;
        assert_eq!(
            (st, body.contains("leased")),
            (StatusCode::OK, true),
            "the stored state: {body}"
        );
        assert!(rx.try_recv().await.is_err(), "queued once");
        // every other PqChat write: a namespace's job, refused unread
        let others: Vec<&str> = crate::typed::rows()
            .iter()
            .filter(|r| r.contracts.contains(&"pqchat") && !PQCHAT_TOPIC_ENTRIES.contains(&r.entry))
            .map(|r| r.entry)
            .collect();
        assert_eq!(others.len(), 13, "the nineteen less the six");
        for e in others {
            let (app, mut rx) = door(&cfg).await;
            let (st, body) = post_op_body(app, n, &op(e, chat)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{e}: {body}");
            assert!(body.contains("token not served"), "{e}: {body}");
            assert!(rx.try_recv().await.is_err(), "{e}: nothing queued");
        }
        // an unlisted instance; the switch off; a public chain by default; a key past its hourly bucket
        let public = crate::config::ChainCfg {
            profile: "public".into(),
            ..cfg.clone()
        };
        for (what, c, o, why) in [
            (
                "an unlisted instance",
                cfg.clone(),
                op("postEntry", other),
                "CALL_TARGET_REFUSED",
            ),
            (
                "the switch off",
                with("relay_pqchat_topics", toml::Value::Boolean(false)),
                op("postEntry", chat),
                "PQCHAT_TOPICS_NOT_RELAYED",
            ),
            (
                "a public chain",
                public,
                op("postEntry", chat),
                "PQCHAT_TOPICS_NOT_RELAYED",
            ),
        ] {
            let (app, mut rx) = door(&c).await;
            let (st, body) = post_op_body(app, n, &o).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{what}: {body}");
            assert!(body.contains(why), "{what}: {body}");
            assert!(rx.try_recv().await.is_err(), "{what}: nothing queued");
        }
        let (app, mut rx) = door(&with("pqchat_topics_per_hour", toml::Value::Integer(2))).await;
        let keyed = |entry: &str, key: &str| {
            let mut o = op(entry, chat);
            o["args"]["sig"]["keyData"] = json!(key);
            o
        };
        for (i, entry) in ["postEntry", "editEntry", "voteEntry"]
            .into_iter()
            .enumerate()
        {
            let (st, body) = post_op_body(app.clone(), n, &keyed(entry, "0x0101")).await;
            if i < 2 {
                assert_eq!(st, StatusCode::ACCEPTED, "{entry}: {body}");
                assert!(rx.try_recv().await.is_ok());
            } else {
                assert_eq!(st, StatusCode::BAD_REQUEST, "{entry}: {body}");
                assert!(body.contains("PQCHAT_TOPICS_RATE"), "{body}");
                assert!(
                    rx.try_recv().await.is_err(),
                    "past the bucket: nothing queued"
                );
            }
        }
        // another signing key: its own bucket
        let (st, body) = post_op_body(app, n, &keyed("voteEntry", "0x0102")).await;
        assert_eq!(st, StatusCode::ACCEPTED, "another key: {body}");
    }

    /// The pre-merge `/v1/metatx` body: an address `MetaTransfer` with a placeholder signature.
    fn req_body(chain: u64, token: Address) -> Value {
        let z = format!("{:#x}", Address::ZERO);
        json!({"chain": chain, "token": format!("{token:#x}"), "signature": format!("0x{}", "11".repeat(65)), "m": {
            "from": format!("{:#x}", Address::repeat_byte(0xab)), "to": format!("{:#x}", Address::repeat_byte(0x5e)), "value": "1",
            "entryRef": format!("{:#x}", B256::ZERO), "batch": "0", "nonce": "0", "validUntil": "4000000000", "mode": 0,
            "relayer": z, "fee": "0", "feeRecipient": z}})
    }

    /// Door A is not the job API: every entry below would pass the guard on its configured target (the factory, the registry, the
    /// listed DEX, a bound wallet), and each has no fee for this lane: refused at the door, zero simulations, nothing queued. An
    /// expired signed deadline stays expired whatever `op.validUntil` says.
    #[tokio::test]
    async fn door_a_takes_registered_tokens_only() {
        let v = crate::typed::testkit::vectors();
        let d = &v["ops"]["Wrap"]["domains"]["token"];
        let token: Address = d["domain"]["verifyingContract"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let chain: u64 = d["domain"]["chainId"].as_str().unwrap().parse().unwrap();
        let until = (now() + 300).to_string();
        let z = format!("{:#x}", B256::ZERO);
        let zero = format!("{:#x}", Address::ZERO);
        let none = json!({"pqzKey": "0x", "pqzPopHash": z, "kem": {"scheme": 0, "mlkemEk": "0x", "x25519": z}, "kemPkHash": z,
            "paymentKems": []});
        let deploy = json!({"entry": "deploy", "token": format!("{FACTORY:#x}"), "validUntil": until, "args": {
            "firstKey": {"kind": 0, "x": z, "y": z, "rpIdHash": z, "originHash": z}, "guardian": zero}});
        let register = json!({"entry": "register", "token": format!("{REGISTRY:#x}"), "validUntil": until, "args": {
            "kind": 1, "keyData": "0x", "attrs": none, "pop": "0x", "pqzPop": "0x"}});
        let settle = json!({"entry": "mtxSettle", "contract": "dex", "token": format!("{DEX:#x}"), "validUntil": until, "args": {"s": []}});
        let owner = json!({"entry": "mtxExecuteAsOwner", "contract": "account", "token": format!("{:#x}", Address::repeat_byte(0x77)),
            "validUntil": until, "args": {"data": "0x", "nonce": "0", "validUntil": until, "sig": "0x"}});
        let mut unregistered = crate::typed::testkit::op_of("Wrap", "token", &v).unwrap();
        unregistered["token"] = json!(format!("{:#x}", Address::repeat_byte(0x99)));
        // on a registered fee token, but the call goes to the router: a relay fee is a job
        let relay = json!({"entry": "mtxRelayFee", "contract": "token", "token": format!("{token:#x}"),
            "call": crate::typed::testkit::op_of("UABurn", "token", &v).unwrap(),
            "auth": {"keyData": "0x", "signature": format!("0x{}", "11".repeat(65)), "members": []},
            "args": {"from": z, "payee": z, "value": "1", "batch": "7", "nonce": "0", "validUntil": until,
                "relayer": format!("{:#x}", Address::repeat_byte(0xf4))}});
        // a GovernanceRouter op (spec 2026-11-02-governance §12.7) is a job of a namespace with the grant, never a door-A request
        let governance = crate::typed::testkit::op_of("UAGrantRole", "gov_router", &v).unwrap();
        // ua-mtx-merge T15: the door takes merged entries (R44), so the relay fee and the router op meet the token rule again
        let served = "token not served";
        for (what, op, why) in [
            ("deploy", deploy, served),
            ("register", register, served),
            ("mtxSettle", settle, served),
            ("a wallet", owner, served),
            ("a relay fee", relay, served),
            ("an unregistered contract", unregistered, served),
            ("a router op", governance, served),
        ] {
            let (app, mut rx, log) = gateway("0x", vec![token]).await;
            let (st, body) = post_op_body(app, chain, &op).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{what}: {body}");
            assert!(body.contains(why), "{what}: {body}");
            assert!(rx.try_recv().await.is_err(), "{what}: nothing queued");
            assert!(
                log.lock().unwrap().is_empty(),
                "{what}: zero simulations, no chain read at all"
            );
        }
        // the signed deadline holds: the vector's `validUntil` passed by now in the envelope below
        let mut late = crate::typed::testkit::op_of("Wrap", "token", &v).unwrap();
        late["envelope"]["validUntil"] = json!((now() - 1).to_string());
        late["validUntil"] = json!(until);
        let (app, mut rx, log) = gateway("0x", vec![token]).await;
        let (st, body) = post_op_body(app, chain, &late).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("expired"), "{body}");
        assert!(rx.try_recv().await.is_err());
        assert!(log.lock().unwrap().is_empty());
        // the signature bound of `/v1/metatx`, one length each side of it; `the_gateway_checks_…` is the control at 65
        for n in [64, 2049] {
            let mut op = live("Wrap", &v);
            op["signature"] = json!(format!("0x{}", "ab".repeat(n)));
            let (app, mut rx, log) = gateway("0x", vec![token]).await;
            let (st, body) = post_op_body(app, chain, &op).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{n}: {body}");
            assert!(body.contains("signature length"), "{n}: {body}");
            assert!(
                rx.try_recv().await.is_err() && log.lock().unwrap().is_empty(),
                "{n}"
            );
        }
    }

    /// The pre-check: the positive control queues; one changed thing each: a signature of another op on an account
    /// without code is `BAD_SIGNATURE`, nothing simulated, nothing queued; the same bytes from a contract signer go on to the
    /// simulation (ERC-1271).
    #[tokio::test]
    async fn the_gateway_checks_the_typed_signature_before_the_simulation() {
        let v = crate::typed::testkit::vectors();
        let d = &v["ops"]["Wrap"]["domains"]["token"];
        let token: Address = d["domain"]["verifyingContract"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let chain: u64 = d["domain"]["chainId"].as_str().unwrap().parse().unwrap();
        let op = live("Wrap", &v);
        let (app, mut rx, log) = gateway("0x", vec![token]).await;
        let (st, body) = post_op_body(app, chain, &op).await;
        assert_eq!(st, StatusCode::ACCEPTED, "{body}");
        let w = rx.try_recv().await.unwrap();
        let p = crate::typed::Op::parse(&op, None).unwrap();
        assert_eq!(w.data, p.data);
        let uid = d["domain"]["salt"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            rx.digest,
            p.typed.digest_on(chain, uid),
            "the digest reached the lane"
        );
        assert!(
            log.lock().unwrap().iter().all(|m| m != "eth_getCode"),
            "a good signature needs no chain read"
        );
        // another row's signature, same key: the digest differs, so the signer does
        let mut bad_op = op.clone();
        bad_op["signature"] = v["ops"]["WrapLeg"]["domains"]["token"]["signature"].clone();
        let (app, mut rx, log) = gateway("0x", vec![token]).await;
        let (st, body) = post_op_body(app, chain, &bad_op).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body.contains("BAD_SIGNATURE"), "{body}");
        assert!(rx.try_recv().await.is_err(), "nothing queued");
        let calls = |m: &str| log.lock().unwrap().iter().filter(|x| *x == m).count();
        assert_eq!(
            (calls("eth_estimateGas"), calls("eth_call")),
            (0, 2),
            "nothing simulated: the two eth_calls are the guard's chainUid() and eip712Domain()"
        );
        let (app, mut rx, _) = gateway("0x60", vec![token]).await;
        let (st, body) = post_op_body(app, chain, &bad_op).await;
        assert_eq!(st, StatusCode::ACCEPTED, "a contract signer: {body}");
        assert!(rx.try_recv().await.is_ok());
        // a wrong kind claim would change the digest: refused by name before the signature (Fable E N-6)
        let mut lie = op.clone();
        lie["contract"] = json!("zether");
        let (app, _, _) = gateway("0x", vec![token]).await;
        assert!(post_op_body(app, chain, &lie)
            .await
            .1
            .contains("CONTRACT_KIND_MISMATCH"));
    }

    /// The served token's gateway and a good `/v1/ua-metatx` body of the vector's key, batch `n`.
    async fn door_of(n: u64) -> (Router, Rows, Arc<Mutex<Vec<String>>>, Value) {
        let (_, token, _, key) = served();
        let (app, rx, log) = gateway("0x", vec![token]).await;
        let (from, to) = (key.address().into_word(), Address::repeat_byte(0x5e));
        let body = ua_body_with(from, to.into_word(), |m| m["batch"] = json!(n.to_string()));
        (app, rx, log, body)
    }

    async fn ua_post(app: &Router, body: &Value) -> (StatusCode, Value) {
        let (st, b) = post_to(app.clone(), "/v1/ua-metatx", body).await;
        (st, serde_json::from_str(&b).unwrap_or(Value::Null))
    }

    async fn intent(app: &Router, id: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .uri(format!("/v1/intents/{id}"))
            .body(Body::empty())
            .unwrap();
        let r = app.clone().oneshot(req).await.unwrap();
        let st = r.status();
        let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    /// NODE-GW-0011: an accepted item is the job API's row of the same payload under its typed digest, there when the `202` is; a
    /// second post is `200` with the row's state at any state, nothing simulated and nothing inserted.
    #[tokio::test]
    async fn evm_door_item_is_a_gateway_row_and_a_second_post_answers_its_state() {
        use crate::store::{Fields, State};
        let (app, rx, log, body) = door_of(1).await;
        let (st, b) = ua_post(&app, &body).await;
        assert_eq!(
            (st, &b["status"]),
            (StatusCode::ACCEPTED, &json!("queued")),
            "{b}"
        );
        let id = b["intent_id"].as_str().unwrap().to_string();
        let row = rx.row(&id).await.expect("a row under the intent id");
        let digest = format!("0x{}", alloy::hex::encode(row.digest.as_ref().unwrap()));
        assert_eq!(
            (row.kind.as_str(), digest.as_str(), row.valid_until),
            ("ua_metatx", id.as_str(), 4_000_000_000)
        );
        assert_eq!(
            (row.lane_hint.as_deref(), row.bus_scope.as_str()),
            (None, "restricted")
        );
        let stored: Value = serde_json::from_slice(row.payload.as_ref().unwrap()).unwrap();
        let (mut keys, mut want) = (body.clone(), stored.clone());
        keys.as_object_mut().unwrap().remove("chain");
        want["token"] = json!(want["token"].as_str().unwrap().to_lowercase());
        assert_eq!(
            keys, want,
            "the request's fields and nothing the door computed"
        );
        let sims = calls(&log, "eth_estimateGas");
        assert_eq!(sims, 1);
        let q = &rx.queue;
        let state = |b: &Value| b["status"].as_str().unwrap().to_string();
        let again = ua_post(&app, &body).await;
        assert_eq!(
            (again.0, state(&again.1)),
            (StatusCode::OK, "queued".into())
        );
        let mut from = State::Queued;
        for (to, f) in [
            (
                State::Leased,
                Fields {
                    lane_label: Some(Rows::LANE.into()),
                    ..Default::default()
                },
            ),
            (
                State::Signed,
                Fields {
                    outer_nonce: Some(0),
                    tx_hash: Some("0x01".into()),
                    ..Default::default()
                },
            ),
            (State::Mined, Fields::default()),
        ] {
            q.store.transition(row.uid, from, to, &f, 1).await.unwrap();
            let again = ua_post(&app, &body).await;
            assert_eq!(
                (again.0, state(&again.1)),
                (StatusCode::OK, to.as_str().into())
            );
            assert_eq!(again.1["intent_id"], json!(id));
            let read = intent(&app, &id).await;
            assert_eq!(
                (read.0, &read.1["state"]),
                (StatusCode::OK, &json!(to.as_str()))
            );
            from = to;
        }
        assert_eq!(
            calls(&log, "eth_estimateGas"),
            sims,
            "zero simulations more"
        );
        assert!(q
            .store
            .queued_jobs("~gateway", &q.chain_key, "", 0, 9)
            .await
            .unwrap()
            .is_empty());
    }

    /// NODE-GW-0011 "Deduplication": one digest signed twice (the bytes differ) leaves one row, the second post `200`, one after the
    /// other and racing.
    #[tokio::test]
    async fn same_digest_other_bytes_racing_one_row_second_200() {
        let (app, rx, _, body) = door_of(1).await;
        // the same digest and signer, other bytes: the object names one field more by its default
        let mut other = body.clone();
        other["contract"] = json!("token");
        let (a, b) = tokio::join!(ua_post(&app, &body), ua_post(&app, &other));
        let mut codes = [a.0.as_u16(), b.0.as_u16()];
        codes.sort_unstable();
        assert_eq!(codes, [200, 202], "{} {}", a.1, b.1);
        assert_eq!(a.1["intent_id"], b.1["intent_id"]);
        let q = &rx.queue;
        let rows = q
            .store
            .queued_jobs("~gateway", &q.chain_key, "", 0, 9)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        for body in [&body, &other] {
            assert_eq!(ua_post(&app, body).await.0, StatusCode::OK);
        }
    }

    /// NODE-GW-0011 "When": an insert the store refuses is `503 SUBMIT_BUSY` with nothing queued; the same post is taken once the
    /// store writes again. A chain that is not `active` takes no item (NODE-STO-0002).
    #[tokio::test]
    async fn evm_door_store_failure_answers_503_nothing_queued() {
        use crate::external_pull::tests::sql;
        let (app, mut rx, _, body) = door_of(1).await;
        sql(
            &rx.url,
            "CREATE TRIGGER full BEFORE INSERT ON job BEGIN SELECT RAISE(ABORT, 'full'); END",
        )
        .await;
        let (st, b) = ua_post(&app, &body).await;
        assert_eq!(
            (st, &b["code"]),
            (StatusCode::SERVICE_UNAVAILABLE, &json!("SUBMIT_BUSY")),
            "{b}"
        );
        assert!(rx.try_recv().await.is_err(), "nothing queued");
        sql(&rx.url, "DROP TRIGGER full").await;
        assert_eq!(
            ua_post(&app, &body).await.0,
            StatusCode::ACCEPTED,
            "the control"
        );
    }

    /// NODE-GW-0011 "The bound of the queue": at the namespace's cap a chain's door answers `429 QUOTA` with nothing inserted, and
    /// another chain's live rows do not count.
    #[tokio::test]
    async fn evm_door_at_the_live_job_cap_answers_quota_nothing_inserted() {
        use crate::external_pull::tests::sql;
        let (app, rx, _, body) = door_of(1).await;
        let (_, _, _, second) = door_of(2).await;
        sql(
            &rx.url,
            "UPDATE namespace SET max_live_jobs = 1 WHERE name = '~gateway'",
        )
        .await;
        let q = &rx.queue;
        let mut far = q
            .store
            .queued_jobs("~gateway", "evm:2", "", 0, 9)
            .await
            .unwrap();
        assert!(far.is_empty());
        let new = crate::store::NewJob {
            namespace: "~gateway".into(),
            origin: gateway_origin("0xfa"),
            client_ref: None,
            chain_key: "evm:2".into(),
            kind: "ua_metatx".into(),
            digest: Some([9; 32]),
            payload: b"{}".to_vec(),
            payload_hash: [9; 32],
            valid_until: 4_000_000_000,
            valid_until_block: None,
            lane_hint: None,
            bus_scope: "restricted".into(),
            private_window_secs: 0,
        };
        q.store.accept(&new, 1).await.unwrap();
        assert_eq!(
            ua_post(&app, &body).await.0,
            StatusCode::ACCEPTED,
            "another chain is full"
        );
        let (st, b) = ua_post(&app, &second).await;
        assert_eq!(
            (st, &b["code"]),
            (StatusCode::TOO_MANY_REQUESTS, &json!("QUOTA")),
            "{b}"
        );
        assert_eq!(
            ua_post(&app, &body).await.0,
            StatusCode::OK,
            "a repeat is no insert"
        );
        far = q
            .store
            .queued_jobs("~gateway", &q.chain_key, "", 0, 9)
            .await
            .unwrap();
        assert_eq!(far.len(), 1, "nothing inserted at the cap");
    }

    /// NODE-GW-0011, NODE-JOB-0008: an item bound to a relayer is hinted to that lane and simulated from it at intake; one bound to an
    /// address that is no lane is `RELAYER_NOT_OURS`, with no simulation; relayer 0, restricted or not, is open; with the lane list
    /// empty or unreadable the refusal has its own name, and an open item is still taken.
    #[tokio::test]
    async fn bound_item_is_simulated_from_its_hinted_lane() {
        let (_, _, _, key) = served();
        let (from, to) = (
            key.address().into_word(),
            Address::repeat_byte(0x5e).into_word(),
        );
        let other = format!("{:#x}", Address::repeat_byte(0xbb));
        let zero = format!("{:#x}", Address::ZERO);
        let ours = vec![Rows::LANE];
        for (mode, relayer, lanes, want) in [
            (1, Rows::LANE, ours.clone(), "hinted"),
            (1, &other, ours.clone(), "RELAYER_NOT_OURS"),
            (1, &zero, ours.clone(), "open"),
            (0, &zero, ours, "open"),
            (1, &other, vec![], "LANES_UNKNOWN"),
            (1, Rows::LANE, vec!["not an address"], "LANES_UNKNOWN"),
            (0, &zero, vec![], "open"),
        ] {
            let (app, rx, log) = gateway_with("0x", vec![served().1], |q| {
                let l = lanes.iter().enumerate();
                q.labels = l.map(|(i, l)| (format!("n#{i}"), l.to_string())).collect();
            })
            .await;
            let body = ua_body_with(from, to, |m| {
                (m["mode"], m["relayer"]) = (json!(mode), json!(relayer));
            });
            let (st, b) = ua_post(&app, &body).await;
            let ok = matches!(want, "hinted" | "open");
            assert_eq!(st == StatusCode::ACCEPTED, ok, "{want} {relayer}: {b}");
            assert_eq!(calls(&log, "eth_estimateGas"), usize::from(ok), "{want}");
            if !ok {
                assert!(b.to_string().contains(want), "{want}: {b}");
                continue;
            }
            let row = rx.row(b["intent_id"].as_str().unwrap()).await.unwrap();
            let hinted = want == "hinted";
            assert_eq!(row.lane_hint.as_deref(), hinted.then_some(Rows::LANE));
            let sims = calls(&log, &format!("from {}", Rows::LANE));
            assert_eq!(sims, usize::from(hinted), "{want}: the sender");
        }
    }

    /// NODE-GW-0011: a live row of another namespace holds the digest: `200` `queued`, nothing inserted; the status route shows no
    /// row of another origin.
    #[tokio::test]
    async fn evm_door_digest_live_elsewhere_answers_200_and_no_foreign_row() {
        use crate::external_pull::tests::sql;
        let (app, rx, _, body) = door_of(1).await;
        let (_, b) = ua_post(&app, &body).await;
        let id = b["intent_id"].as_str().unwrap().to_string();
        assert_eq!(intent(&app, &id).await.0, StatusCode::OK, "the control");
        sql(&rx.url, "UPDATE job SET namespace = (SELECT name FROM namespace WHERE name <> '~gateway' LIMIT 1)").await;
        let (st, b) = ua_post(&app, &body).await;
        assert_eq!(
            (st, &b["status"]),
            (StatusCode::OK, &json!("queued")),
            "{b}"
        );
        assert!(rx.row(&id).await.is_none(), "nothing inserted");
        assert_eq!(intent(&app, &id).await.0, StatusCode::NOT_FOUND);
        assert_eq!(
            intent(&app, &format!("0x{}", "00".repeat(32))).await.0,
            StatusCode::NOT_FOUND
        );
    }
}

/// Plan T28: `POST /v1/ops` and `GET /v1/intents/{id}` against a family adapter that builds as told, on a store of its own.
#[cfg(test)]
mod ops_tests {
    use super::*;
    use crate::adapter::{Built, ChainAdapter, Family, Head, Lane, Signed, TxStatus};
    use crate::external_pull::Job;
    use alloy::primitives::B256;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    const TOKEN: &str = "wasm1token";

    /// A family chain whose build answers `build` (`None`: built), whose node digest is `digest` (`None`: the family computes
    /// none, so `/v1/ops` refuses it); its G2 key is the job's field (the pull path's).
    struct Fam {
        family: Family,
        digest: Option<B256>,
        build: Option<SimError>,
    }

    #[async_trait::async_trait]
    impl ChainAdapter for Fam {
        fn family(&self) -> Family {
            self.family
        }
        fn chain_key(&self) -> &str {
            "soroban:t"
        }
        fn lanes(&self) -> &[Lane] {
            &[]
        }
        fn unreadable(&self, _: &Job, _: usize) -> Option<String> {
            None
        }
        async fn digest(&self, job: &Job) -> std::result::Result<Option<B256>, SimError> {
            Ok(crate::submit::job_digest(job))
        }
        async fn ops_digest(&self, _: &Job) -> std::result::Result<Option<B256>, SimError> {
            Ok(self.digest)
        }
        async fn ops_chain_uid(&self) -> anyhow::Result<Option<B256>> {
            match &self.build {
                Some(SimError::Transport(e)) => Err(anyhow::anyhow!("{e}")),
                _ => Ok(self.digest),
            }
        }
        async fn build(&self, job: &Job, _: usize) -> std::result::Result<Built, SimError> {
            match &self.build {
                None => Ok(Built {
                    job_id: job.id,
                    body: vec![],
                    valid_until: now() + 600,
                    meta: Value::Null,
                }),
                Some(SimError::Revert(r)) => Err(SimError::Revert(r.clone())),
                Some(SimError::Transport(r)) => Err(SimError::Transport(r.clone())),
            }
        }
        async fn sign(&self, _: Built, _: usize, _: u64) -> anyhow::Result<Signed> {
            unreachable!()
        }
        async fn submit(&self, _: &Signed) -> anyhow::Result<()> {
            unreachable!()
        }
        async fn tx_status(&self, _: &str) -> anyhow::Result<TxStatus> {
            unreachable!()
        }
        async fn sequence(&self, _: usize) -> anyhow::Result<u64> {
            unreachable!()
        }
        async fn final_head(&self) -> anyhow::Result<Option<Head>> {
            unreachable!()
        }
        async fn block_hash(&self, _: u64) -> anyhow::Result<String> {
            unreachable!()
        }
        async fn events(&self, _: u64, _: u64, _: &[String]) -> anyhow::Result<Vec<Value>> {
            unreachable!()
        }
    }

    fn digest() -> String {
        format!("0x{}", "77".repeat(32))
    }

    /// The passing op: every check below changes one field of it. One deadline a run: the same op posted again has the same bytes.
    fn op() -> Value {
        static UNTIL: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        let until = *UNTIL.get_or_init(|| now() + 1_800);
        json!({"family": "soroban", "contract": TOKEN, "from": "wasm1from", "op_kind": "pay", "payload": "0x01",
            "signature": "0x02", "public_key": null, "auth_kind": "seed", "digest": digest(), "valid_until": until})
    }

    async fn app_with(fams: Vec<(&str, Fam)>) -> (Router, crate::store::Store) {
        let (app, st, _) = app_at(fams).await;
        (app, st)
    }

    /// [`app_with`] and its store's URL.
    async fn app_at(fams: Vec<(&str, Fam)>) -> (Router, crate::store::Store, String) {
        let (st, url) =
            crate::external_pull::tests::own_store_at("soroban:t", "soroban", "pk:aa").await;
        let families = fams
            .into_iter()
            .map(|(k, a)| {
                (
                    k.to_string(),
                    GwFamily {
                        adapter: Arc::new(a),
                        store: st.clone(),
                        tokens: Arc::new(RwLock::new(vec![TOKEN.to_string()])),
                        breaker: None,
                    },
                )
            })
            .collect();
        let s = AppState {
            families: Arc::new(families),
            ..Default::default()
        };
        (router(s), st, url)
    }

    /// A family whose node computes the op digest (the passing op's, `digest()`).
    fn fam(family: Family) -> Fam {
        Fam {
            family,
            digest: Some(B256::repeat_byte(0x77)),
            build: None,
        }
    }

    async fn send(app: &Router, method: &str, uri: &str, body: Vec<u8>) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let r = app.clone().oneshot(req).await.unwrap();
        let st = r.status();
        let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    async fn ops(app: &Router, chain: &str, op: &Value) -> (StatusCode, Value) {
        send(
            app,
            "POST",
            "/v1/ops",
            json!({"chain": chain, "op": op}).to_string().into_bytes(),
        )
        .await
    }

    fn code(r: &(StatusCode, Value)) -> &str {
        r.1["code"].as_str().unwrap_or("-")
    }

    /// NODE-GW-0005 on a family chain: its key, its checked word, the one door with the validity it enforces; a family whose ops
    /// `/v1/ops` refuses, and a chain whose network no endpoint named, are left out.
    #[tokio::test]
    async fn a_family_chain_is_announced_by_its_door() {
        let none = Fam {
            digest: None,
            ..fam(Family::Sui)
        };
        let unread = Fam {
            build: Some(SimError::Transport("down".into())),
            ..fam(Family::Soroban)
        };
        let (app, _) = app_with(vec![
            ("soroban:t", fam(Family::Soroban)),
            ("sui:t", none),
            ("soroban:u", unread),
        ])
        .await;
        let (st, got) = send(&app, "GET", "/v1/gateway", vec![]).await;
        let want = json!({"api": 1, "chains": [{"chain_key": "soroban:t", "chain_uid": digest(), "family": "soroban",
            "routes": ["ops"], "tokens": [TOKEN], "breaker_open": false, "max_valid_for_secs": 3600}]});
        assert_eq!((st, got), (StatusCode::OK, want));
    }

    /// gateway.md's accept checks in order, each refusal by its code (the passing op is the control of each), then `202
    /// {status, intent_id}`, the duplicate `200` with the stored state, and the intent read; nothing is stored on a refusal.
    #[tokio::test]
    async fn ops_accept_checks_in_order_each_by_its_code() {
        let (app, st) = app_with(vec![("soroban:t", fam(Family::Soroban))]).await;
        let with = |f: &str, v: Value| {
            let mut o = op();
            o[f] = v;
            o
        };
        assert_eq!(
            code(&ops(&app, "soroban:none", &op()).await),
            "UNKNOWN_CHAIN"
        );
        assert_eq!(
            code(&ops(&app, "soroban:t", &with("family", json!("sui"))).await),
            "BAD_PAYLOAD"
        );
        assert_eq!(
            code(&ops(&app, "soroban:t", &with("contract", json!("wasm1other"))).await),
            "TOKEN_NOT_SERVED"
        );
        assert_eq!(
            code(&ops(&app, "soroban:t", &with("valid_until", json!(now() - 1))).await),
            "EXPIRED"
        );
        assert_eq!(
            code(&ops(&app, "soroban:t", &with("valid_until", json!(now() + 7200))).await),
            "EXPIRED",
            "too long"
        );
        // the order: an earlier check answers first
        let two = with("contract", json!("wasm1other"));
        let mut first = two.clone();
        first["family"] = json!("sui");
        assert_eq!(code(&ops(&app, "soroban:t", &first).await), "BAD_PAYLOAD");
        let mut late = two.clone();
        late["valid_until"] = json!(now() - 1);
        assert_eq!(
            code(&ops(&app, "soroban:t", &late).await),
            "TOKEN_NOT_SERVED"
        );
        assert!(
            st.queued_jobs("~gateway", "soroban:t", "", 0, 10)
                .await
                .unwrap()
                .is_empty(),
            "no refusal stores a job"
        );
        // accepted, then the duplicate, then the intent
        let r = ops(&app, "soroban:t", &op()).await;
        assert_eq!(
            (r.0, r.1["status"].as_str(), r.1["intent_id"].as_str()),
            (
                StatusCode::ACCEPTED,
                Some("queued"),
                Some(digest().as_str())
            )
        );
        let rows = st
            .queued_jobs("~gateway", "soroban:t", "", 0, 10)
            .await
            .unwrap();
        assert_eq!(
            (rows.len(), rows[0].kind.as_str(), rows[0].digest.as_deref()),
            (1, "signed_op", Some(&[0x77; 32][..]))
        );
        let again = ops(&app, "soroban:t", &op()).await;
        assert_eq!(
            (again.0, again.1["status"].as_str()),
            (StatusCode::OK, Some("queued"))
        );
        let got = send(&app, "GET", &format!("/v1/intents/{}", digest()), vec![]).await;
        assert_eq!(
            (got.0, got.1["state"].as_str()),
            (StatusCode::OK, Some("queued"))
        );
        let none = send(
            &app,
            "GET",
            &format!("/v1/intents/0x{}", "78".repeat(32)),
            vec![],
        )
        .await;
        assert_eq!(none.0, StatusCode::NOT_FOUND);
    }

    /// NODE-GW-0011: the cap of `/v1/ops` is each chain's own: a family chain at it answers `429 QUOTA`, another chain's post is taken.
    #[tokio::test]
    async fn ops_door_cap_is_per_chain() {
        // a digest names its chain, so the two chains' differ
        let cosmos = Fam {
            digest: Some(B256::repeat_byte(0x78)),
            ..fam(Family::Cosmos)
        };
        let (app, _, url) = app_at(vec![
            ("soroban:t", fam(Family::Soroban)),
            ("cosmos:t", cosmos),
        ])
        .await;
        crate::external_pull::tests::sql(
            &url,
            "UPDATE namespace SET max_live_jobs = 0 WHERE name = '~gateway'",
        )
        .await;
        assert_eq!(code(&ops(&app, "soroban:t", &op()).await), "QUOTA");
        crate::external_pull::tests::sql(
            &url,
            "UPDATE namespace SET max_live_jobs = 1 WHERE name = '~gateway'",
        )
        .await;
        assert_eq!(ops(&app, "soroban:t", &op()).await.0, StatusCode::ACCEPTED);
        let mut c = op();
        c["family"] = json!("cosmos");
        c["digest"] = json!(format!("0x{}", "78".repeat(32)));
        let r = ops(&app, "cosmos:t", &c).await;
        assert_eq!(r.0, StatusCode::ACCEPTED, "another chain: {}", r.1);
    }

    /// Check 3: the node's digest is the key; a client digest that differs is refused, the same one and none are taken, and
    /// the duplicate check keys on the node's digest: the same op with and without the client's field is one intent, one row.
    #[tokio::test]
    async fn a_client_digest_other_than_the_nodes_is_bad_payload() {
        let node = B256::repeat_byte(0x55);
        let (app, st) = app_with(vec![(
            "soroban:t",
            Fam {
                digest: Some(node),
                ..fam(Family::Soroban)
            },
        )])
        .await;
        assert_eq!(code(&ops(&app, "soroban:t", &op()).await), "BAD_PAYLOAD");
        let mut same = op();
        same["digest"] = json!(format!("{node:#x}"));
        let r = ops(&app, "soroban:t", &same).await;
        assert_eq!(
            (r.0, r.1["intent_id"].as_str()),
            (StatusCode::ACCEPTED, Some(format!("{node:#x}").as_str()))
        );
        let mut none = op();
        none.as_object_mut().unwrap().remove("digest");
        let again = ops(&app, "soroban:t", &none).await;
        assert_eq!(
            (again.0, again.1["intent_id"].as_str()),
            (StatusCode::OK, Some(format!("{node:#x}").as_str())),
            "the duplicate of the node's digest"
        );
        let rows = st
            .queued_jobs("~gateway", "soroban:t", "", 0, 10)
            .await
            .unwrap();
        assert_eq!(
            (rows.len(), rows[0].digest.as_deref()),
            (1, Some(&[0x55; 32][..]))
        );
    }

    /// Fail closed: a family whose node computes no op digest (every family but Soroban today) is refused by name, before
    /// anything is stored, whatever digest the client names; the Soroban twin is taken.
    #[tokio::test]
    async fn a_family_without_a_node_digest_is_refused() {
        let (app, st) = app_with(vec![
            (
                "cosmos:t",
                Fam {
                    digest: None,
                    ..fam(Family::Cosmos)
                },
            ),
            ("soroban:t", fam(Family::Soroban)),
        ])
        .await;
        let mut c = op();
        c["family"] = json!("cosmos");
        assert_eq!(
            code(&ops(&app, "cosmos:t", &c).await),
            "FAMILY_NOT_SUPPORTED"
        );
        assert!(st
            .queued_jobs("~gateway", "cosmos:t", "", 0, 10)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            ops(&app, "soroban:t", &op()).await.0,
            StatusCode::ACCEPTED,
            "the Soroban twin"
        );
    }

    /// Checks 6–8: the build's refusal by its code (the named ones kept, any other `SIMULATION_REVERT`), an RPC failure 503.
    #[tokio::test]
    async fn the_build_refusal_is_named_and_a_transport_failure_is_503() {
        for (build, want) in [
            (
                SimError::Revert("BAD_SIGNATURE: ed25519".into()),
                "BAD_SIGNATURE",
            ),
            (
                SimError::Revert("RELAYER_NOT_OURS: wasm1x".into()),
                "RELAYER_NOT_OURS",
            ),
            (
                SimError::Revert(
                    "BAD_PAYLOAD: op.valid_until 9 is later than the signed valid_until 8".into(),
                ),
                "BAD_PAYLOAD",
            ),
            (
                SimError::Revert("VALUE_OUT_TOO_HIGH: forward 2".into()),
                "VALUE_OUT_TOO_HIGH",
            ),
            (SimError::Revert("out of gas".into()), "SIMULATION_REVERT"),
            (SimError::Transport("timeout".into()), "RPC_UNAVAILABLE"),
        ] {
            let (app, st) = app_with(vec![(
                "soroban:t",
                Fam {
                    build: Some(build),
                    ..fam(Family::Soroban)
                },
            )])
            .await;
            assert_eq!(code(&ops(&app, "soroban:t", &op()).await), want);
            assert!(st
                .queued_jobs("~gateway", "soroban:t", "", 0, 10)
                .await
                .unwrap()
                .is_empty());
        }
    }

    /// NET-TON-0014 (blocking): a GRAM chain is served but refused by name, before anything is read; every other family's
    /// control passes.
    #[tokio::test]
    async fn ton_is_refused_by_name() {
        let (app, _) = app_with(vec![
            ("ton:t", fam(Family::Ton)),
            ("soroban:t", fam(Family::Soroban)),
        ])
        .await;
        let mut t = op();
        t["family"] = json!("ton");
        assert_eq!(code(&ops(&app, "ton:t", &t).await), "FAMILY_NOT_SUPPORTED");
        assert_eq!(
            ops(&app, "soroban:t", &op()).await.0,
            StatusCode::ACCEPTED,
            "control"
        );
    }

    /// The body cap (64 KiB, read past it never) and a body nested past serde_json's depth limit: 4xx, never a crash.
    #[tokio::test]
    async fn ops_body_cap_and_depth() {
        let (app, _) = app_with(vec![("soroban:t", fam(Family::Soroban))]).await;
        let sized = |len: usize| {
            let head = br#"{"chain":"soroban:none","op":{"pad":""#.to_vec();
            let tail = br#""}}"#;
            let mut b = head;
            b.resize(len - tail.len(), b'x');
            b.extend_from_slice(tail);
            b
        };
        assert_eq!(
            send(&app, "POST", "/v1/ops", sized(BODY_MAX)).await.0,
            StatusCode::BAD_REQUEST,
            "read: unknown chain"
        );
        assert_eq!(
            send(&app, "POST", "/v1/ops", sized(BODY_MAX + 1)).await.0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let deep = [
            &br#"{"chain":"soroban:t","op":"#[..],
            &[b'['; 4096],
            &[b']'; 4096],
            b"}",
        ]
        .concat();
        assert!(send(&app, "POST", "/v1/ops", deep)
            .await
            .0
            .is_client_error());
    }
}
