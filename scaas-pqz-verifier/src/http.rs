// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The HTTP door (spec §11.2): `POST /v1/pqz-verdict`, `POST /v1/pqz-verdict/probe`; `POST /v1/pqz-verify` and
//! `GET /v1/pqz-verify/{requestId}` (VS-0020); `GET /v1/pqz-link-proof/{token}/{linkKey}/{proofHash}` (VS-0027);
//! `GET /v1/pqz-kept-proof/{token}/{recordKey}/{proofHash}`, `POST /v1/pqz-kept-proof?block={number}` and `GET /v1/pqz-keeping` (VS-0081).
//! Per client address a rate limit; the body read within `BODY_TIMEOUT`,
//! bounded by length and depth before it is decoded; only then a place in a bounded queue (Fable C-4: a slow body never
//! holds one); named fields only. A refusal is a named JSON error, never a signature.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy::primitives::B256;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, RawQuery, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

use crate::lean::{self, Encoding};
use crate::records::Record;
use crate::{body_limit, refuse, Config, Refusal, Service, Signed, MAX_DEPTH};

/// The time a client has to send its whole body, before it may take a queue place (Fable C-4).
pub const BODY_TIMEOUT: Duration = Duration::from_secs(15);

struct App {
    svc: Arc<Service>,
    queue: Arc<Semaphore>,
    per_minute: u32,
    rate: Mutex<(Instant, HashMap<IpAddr, u32>)>,
    sig_max: usize,
    sync_wait: Duration,
}

pub fn router(svc: Arc<Service>, cfg: &Config) -> Router {
    let app = App {
        svc,
        queue: Arc::new(Semaphore::new(cfg.queue)),
        per_minute: cfg.rate_per_minute,
        rate: Mutex::new((Instant::now(), HashMap::new())),
        sig_max: cfg.sig_max as usize,
        sync_wait: Duration::from_millis(cfg.sync_wait_ms),
    };
    Router::new()
        .route("/v1/pqz-verdict", post(verdict))
        .route("/v1/pqz-verdict/probe", post(probe))
        .route("/v1/pqz-verify", post(verify))
        .route("/v1/pqz-verify/{id}", get(fetch))
        .route("/v1/pqz-link-proof/{token}/{link}/{proof}", get(link_proof))
        .route(
            "/v1/pqz-kept-proof/{token}/{record}/{proof}",
            get(kept_proof),
        )
        .route("/v1/pqz-kept-proof", post(hand_over))
        .route("/v1/pqz-keeping", get(keeping))
        .with_state(Arc::new(app))
}

impl Refusal {
    fn status(&self) -> StatusCode {
        match self.error {
            "BODY_TOO_LARGE" => StatusCode::PAYLOAD_TOO_LARGE,
            "BODY_TIMEOUT" => StatusCode::REQUEST_TIMEOUT,
            "RATE_LIMITED" | "HAND_OVER_LIMITED" => StatusCode::TOO_MANY_REQUESTS,
            "BUSY" | "RPC_UNAVAILABLE" | "RPC_NO_MAJORITY" | "VERIFIER_FAULT"
            | "KEY_RECORD_FULL" => StatusCode::SERVICE_UNAVAILABLE,
            "JSON_TOO_DEEP" | "BAD_REQUEST" | "UNKNOWN_ENTRY" => StatusCode::BAD_REQUEST,
            "UNKNOWN_REQUEST" | "UNKNOWN_LINK_PROOF" | "UNKNOWN_KEPT_PROOF" => {
                StatusCode::NOT_FOUND
            }
            _ => StatusCode::UNPROCESSABLE_ENTITY,
        }
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        (self.status(), Json(self)).into_response()
    }
}

/// A refusal on the lean routes: VS-0007's `Refusal`, which names its code twice; the old route keeps its body.
struct Refused(Refusal);

impl From<Refusal> for Refused {
    fn from(r: Refusal) -> Self {
        Refused(r)
    }
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        let json = [(CONTENT_TYPE, Encoding::Json.content_type())];
        let body = lean::error_body(self.0.error, &self.0.detail);
        (self.0.status(), json, body).into_response()
    }
}

impl App {
    /// A fixed one-minute window per client address.
    fn rate(&self, ip: IpAddr) -> Result<(), Refusal> {
        {
            let mut r = self.rate.lock().unwrap();
            if r.0.elapsed() >= Duration::from_secs(60) {
                *r = (Instant::now(), HashMap::new());
            }
            let n = r.1.entry(ip).or_insert(0);
            if *n >= self.per_minute {
                return Err(refuse(
                    "RATE_LIMITED",
                    format!("{ip}: {} per minute", self.per_minute),
                ));
            }
            *n += 1;
        }
        Ok(())
    }

    /// A place in the queue (`BUSY` when full), taken once the body is read.
    fn slot(&self) -> Result<OwnedSemaphorePermit, Refusal> {
        self.queue
            .clone()
            .try_acquire_owned()
            .map_err(|_| refuse("BUSY", "the queue is full"))
    }
}

/// The most values of a JSON body, by the commas outside its strings; the largest request in a store's row has under
/// 2,000, most of them its two `UASig`s of 16 slots of 16 (`largest_requests_are_within_every_bound`).
const MAX_VALUES: usize = 4_096;

/// The shape of the JSON `b` on its raw bytes, before anything is built of it: the containers nested over `max` below `outer`, and its
/// values, whose tree would take many times their bytes.
pub(crate) fn shape(b: &[u8], max: usize, outer: &str) -> Result<(), Refusal> {
    let (mut depth, mut values, mut in_str, mut esc) = (0usize, 0usize, false, false);
    for &c in b {
        if in_str {
            match (esc, c) {
                (true, _) => esc = false,
                (false, b'\\') => esc = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max + 1 {
                    let what = format!("nested over {max} below {outer}");
                    return Err(refuse("JSON_TOO_DEEP", what));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b',' => {
                values += 1;
                if values > MAX_VALUES {
                    return Err(refuse("BAD_REQUEST", format!("over {MAX_VALUES} values")));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Named fields only (VS-0003): serde reads a struct from an array of its fields too, and an optional field from `null`. The
/// request's only arrays are op 7's `u` (strings) and `legs` (objects) and the `vSecondAuditor` of a transfer with a second auditor
/// (strings), and it holds no `null`. Its depth is bounded before.
pub(crate) fn named(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.iter().all(|(k, v)| match (k.as_str(), v) {
            ("u" | "vSecondAuditor", Value::Array(a)) => a.iter().all(Value::is_string),
            ("legs" | "members", Value::Array(a)) => a.iter().all(|x| x.is_object() && named(x)),
            _ => named(v),
        }),
        Value::Array(_) | Value::Null => false,
        _ => true,
    }
}

/// The body within `BODY_TIMEOUT` and `limit` bytes.
async fn whole(b: Body, limit: usize) -> Result<Bytes, Refusal> {
    tokio::time::timeout(BODY_TIMEOUT, axum::body::to_bytes(b, limit))
        .await
        .map_err(|_| {
            refuse(
                "BODY_TIMEOUT",
                format!("the body took over {} s", BODY_TIMEOUT.as_secs()),
            )
        })?
        .map_err(|_| refuse("BODY_TOO_LARGE", format!("over {limit} B")))
}

/// The body within its bounds and `MAX_DEPTH`, all checked before any decoding; then the named fields.
async fn decode<T: serde::de::DeserializeOwned>(b: Body) -> Result<T, Refusal> {
    decode_bytes(&whole(b, body_limit()).await?)
}

/// A JSON value no object of which, at any depth, gives a name twice. Neither a `Value` nor a struct read from one shows it:
/// each keeps the last, so two readers of one body could take two meanings.
struct Once;

impl<'de> serde::Deserialize<'de> for Once {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Once)
    }
}

impl<'de> serde::de::Visitor<'de> for Once {
    type Value = Once;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<Once, A::Error> {
        let mut names = std::collections::HashSet::new();
        while let Some(k) = m.next_key::<String>()? {
            m.next_value::<Once>()?;
            if let Some(k) = names.replace(k) {
                return Err(serde::de::Error::custom(format!("duplicate field `{k}`")));
            }
        }
        Ok(Once)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut s: A) -> Result<Once, A::Error> {
        while s.next_element::<Once>()?.is_some() {}
        Ok(Once)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Once, E> {
        Ok(Once)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Once, E> {
        Ok(Once)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Once, E> {
        Ok(Once)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Once, E> {
        Ok(Once)
    }
    fn visit_str<E>(self, _: &str) -> Result<Once, E> {
        Ok(Once)
    }
    fn visit_unit<E>(self) -> Result<Once, E> {
        Ok(Once)
    }
}

/// [`decode`]'s steps on a body already read: the depth, each name once, the named fields, the request.
pub(crate) fn decode_bytes<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Refusal> {
    shape(bytes, MAX_DEPTH, "the request object")?;
    let bad = |e: serde_json::Error| refuse("BAD_REQUEST", e.to_string());
    serde_json::from_slice::<Once>(bytes).map_err(bad)?;
    if !named(&serde_json::from_slice(bytes).map_err(bad)?) {
        return Err(refuse(
            "BAD_REQUEST",
            "named fields only: a struct as an array, or a null",
        ));
    }
    serde_json::from_slice(bytes).map_err(bad)
}

async fn verdict(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    b: Body,
) -> Result<Json<Signed>, Refusal> {
    app.rate(peer.ip())?;
    let req = decode(b).await?;
    let _slot = app.slot()?;
    Ok(Json(app.svc.verdict(req).await?))
}

async fn probe(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    b: Body,
) -> Result<Json<Signed>, Refusal> {
    app.rate(peer.ip())?;
    let req = decode(b).await?;
    let _slot = app.slot()?;
    Ok(Json(app.svc.probe(req).await?))
}

/// The request's encoding by its content type (VS-0007), parameters aside.
fn encoding_of(h: &HeaderMap) -> Result<Encoding, Refusal> {
    let named = h.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let named = named.and_then(|v| v.split(';').next()).unwrap_or("").trim();
    let mut both = [Encoding::Json, Encoding::Abi].into_iter();
    both.find(|e| named.eq_ignore_ascii_case(e.content_type()))
        .ok_or_else(|| {
            refuse(
                "BAD_REQUEST",
                "the content type is neither JSON nor the ABI form",
            )
        })
}

/// A record's answer: final, its result as it is kept, whatever its outcome; pending, the same JSON for every encoding.
fn answer(r: Record) -> Response {
    match r.result {
        Some(result) => ([(CONTENT_TYPE, r.encoding.content_type())], result).into_response(),
        None => (StatusCode::ACCEPTED, Json(lean::pending())).into_response(),
    }
}

async fn verify(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    b: Body,
) -> Result<Response, Refused> {
    app.rate(peer.ip())?;
    let encoding = encoding_of(&h)?;
    let body = whole(b, lean::body_limit(encoding, app.sig_max)).await?;
    let request = lean::read(&body, encoding, app.sig_max)?;
    let slot = app.slot()?;
    let (created, mut admitted) = watch::channel(false);
    let svc = app.svc.clone();
    // a task of its own: admitted work ends in its record and holds its place till then, whether the client waits or not
    let mut work = tokio::spawn(async move {
        let _slot = slot;
        svc.run_telling(&request, encoding, &created).await
    });
    // nothing is pending before its record is there; from then on the answer waits `sync_wait_ms`
    let ended = tokio::select! {
        biased;
        r = &mut work => r,
        _ = async { drop(admitted.wait_for(|c| *c).await) } => match tokio::time::timeout(app.sync_wait, work).await {
            Ok(r) => r,
            Err(_) => return Ok((StatusCode::ACCEPTED, Json(lean::pending())).into_response()),
        },
    };
    let record = ended.map_err(|_| refuse("VERIFIER_FAULT", "the work stopped"))?;
    Ok(answer(record?))
}

/// The record by its id: no authentication, no chain, no proof, no signature (VS-0021).
async fn fetch(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
) -> Result<Response, Refused> {
    app.rate(peer.ip())?;
    let bad = |_| refuse("BAD_REQUEST", "requestId: 32 bytes in hex");
    let kept = app.svc.record(&id.parse::<B256>().map_err(bad)?).await?;
    let unknown = || refuse("UNKNOWN_REQUEST", "no record of this id");
    Ok(answer(kept.ok_or_else(unknown)?))
}

/// The kept proof of a pool link (VS-0027): no authentication, no chain, no proof check, no signature. None is a normal answer.
async fn link_proof(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((token, link, proof)): Path<(String, String, String)>,
) -> Result<Response, Refused> {
    app.rate(peer.ip())?;
    let (Ok(token), Ok(link), Ok(proof)) = (token.parse(), link.parse(), proof.parse()) else {
        let what =
            "the token, the link's state key and the proof's hash: 20, 32 and 32 bytes in hex";
        return Err(refuse("BAD_REQUEST", what).into());
    };
    let item = app.svc.link_proof(&token, &link, &proof).await;
    let item =
        item.ok_or_else(|| refuse("UNKNOWN_LINK_PROOF", "no item of this link and proof"))?;
    Ok(([(CONTENT_TYPE, Encoding::Abi.content_type())], item).into_response())
}

/// The kept proof of any landing, by the key of the record of state that names its hash (VS-0081): as [`link_proof`], for every entry.
async fn kept_proof(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((token, record, proof)): Path<(String, String, String)>,
) -> Result<Response, Refused> {
    app.rate(peer.ip())?;
    let (Ok(token), Ok(record), Ok(proof)) = (token.parse(), record.parse(), proof.parse()) else {
        let what = "the token, the record's key and the proof's hash: 20, 32 and 32 bytes in hex";
        return Err(refuse("BAD_REQUEST", what).into());
    };
    let item = app.svc.kept_proof(&token, &record, &proof).await;
    let none = || refuse("UNKNOWN_KEPT_PROOF", "no item of this record and proof");
    let item = item.ok_or_else(none)?;
    Ok(([(CONTENT_TYPE, Encoding::Abi.content_type())], item).into_response())
}

/// A landed proof handed over again (VS-0081): the body the request it was sent in, in either encoding, its authentication unchecked.
async fn hand_over(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    RawQuery(query): RawQuery,
    h: HeaderMap,
    b: Body,
) -> Result<Response, Refused> {
    app.rate(peer.ip())?;
    let number = |q: &str| {
        let n = q.strip_prefix("block=")?;
        let digits = n.bytes().all(|b| b.is_ascii_digit());
        n.parse::<u64>().ok().filter(|_| digits)
    };
    let block = match query.as_deref() {
        None | Some("") => None,
        Some(q) => {
            let bad = || refuse("BAD_REQUEST", "the query: block, a block's number, alone");
            Some(number(q).ok_or_else(bad)?)
        }
    };
    let encoding = encoding_of(&h)?;
    let body = whole(b, lean::body_limit(encoding, app.sig_max)).await?;
    let request = lean::read(&body, encoding, app.sig_max)?;
    let _slot = app.slot()?;
    let held = app.svc.hand_over(&request, block).await?;
    let json = [(CONTENT_TYPE, Encoding::Json.content_type())];
    Ok((json, lean::held_json(held)).into_response())
}

/// What the operator states it keeps of the proofs the chain may not carry (VS-0081): a statement, signed by nobody, that no contract
/// checks.
async fn keeping(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Result<Json<Value>, Refused> {
    app.rate(peer.ip())?;
    let (kept, secs) = app.svc.keeping();
    Ok(Json(
        json!({"keepProofs": kept, "keepProofsSecs": secs.to_string()}),
    ))
}
