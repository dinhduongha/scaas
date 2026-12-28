// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The HTTP door (spec §11.2): `POST /v1/pqz-verdict`, `POST /v1/pqz-verdict/probe`. Per client address a rate limit;
//! the body read within `BODY_TIMEOUT`, bounded by length and depth before it is decoded; only then a place in a bounded
//! queue (Fable C-4: a slow body never holds one); named fields only. A refusal is a named JSON error, never a signature.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{body_limit, refuse, Config, Refusal, Service, Signed, MAX_DEPTH};

/// The time a client has to send its whole body, before it may take a queue place (Fable C-4).
pub const BODY_TIMEOUT: Duration = Duration::from_secs(15);

struct App {
    svc: Arc<Service>,
    queue: Arc<Semaphore>,
    per_minute: u32,
    rate: Mutex<(Instant, HashMap<IpAddr, u32>)>,
}

pub fn router(svc: Arc<Service>, cfg: &Config) -> Router {
    let app = App {
        svc,
        queue: Arc::new(Semaphore::new(cfg.queue)),
        per_minute: cfg.rate_per_minute,
        rate: Mutex::new((Instant::now(), HashMap::new())),
    };
    Router::new()
        .route("/v1/pqz-verdict", post(verdict))
        .route("/v1/pqz-verdict/probe", post(probe))
        .with_state(Arc::new(app))
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let status = match self.error {
            "BODY_TOO_LARGE" => StatusCode::PAYLOAD_TOO_LARGE,
            "BODY_TIMEOUT" => StatusCode::REQUEST_TIMEOUT,
            "RATE_LIMITED" => StatusCode::TOO_MANY_REQUESTS,
            "BUSY" | "RPC_UNAVAILABLE" | "RPC_NO_MAJORITY" | "VERIFIER_FAULT"
            | "KEY_RECORD_FULL" => StatusCode::SERVICE_UNAVAILABLE,
            "JSON_TOO_DEEP" | "BAD_REQUEST" | "UNKNOWN_ENTRY" => StatusCode::BAD_REQUEST,
            _ => StatusCode::UNPROCESSABLE_ENTITY,
        };
        (status, Json(self)).into_response()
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

/// Containers nested in `b`, the request object included, outside strings; false once over `MAX_DEPTH` below it.
fn depth_ok(b: &[u8]) -> bool {
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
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
                if depth > MAX_DEPTH + 1 {
                    return false;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

/// Named fields only (VS-0003): serde reads a struct from an array of its fields too, and an optional field from `null`. The
/// request's only arrays are op 7's `u` (strings) and `legs` (objects), and it holds no `null`. Its depth is bounded before.
fn named(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.iter().all(|(k, v)| match (k.as_str(), v) {
            ("u", Value::Array(a)) => a.iter().all(Value::is_string),
            ("legs", Value::Array(a)) => a.iter().all(|x| x.is_object() && named(x)),
            _ => named(v),
        }),
        Value::Array(_) | Value::Null => false,
        _ => true,
    }
}

/// The body within `BODY_TIMEOUT`, `body_limit()` and `MAX_DEPTH`, all checked before any decoding; then the named fields.
async fn decode<T: serde::de::DeserializeOwned>(b: Body) -> Result<T, Refusal> {
    let limit = body_limit();
    let bytes = tokio::time::timeout(BODY_TIMEOUT, axum::body::to_bytes(b, limit))
        .await
        .map_err(|_| {
            refuse(
                "BODY_TIMEOUT",
                format!("the body took over {} s", BODY_TIMEOUT.as_secs()),
            )
        })?
        .map_err(|_| refuse("BODY_TOO_LARGE", format!("over {limit} B")))?;
    decode_bytes(&bytes)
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
    if !depth_ok(bytes) {
        return Err(refuse(
            "JSON_TOO_DEEP",
            format!("nested over {MAX_DEPTH} below the request object"),
        ));
    }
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
