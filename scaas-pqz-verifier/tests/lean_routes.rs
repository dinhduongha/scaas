// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 8: the direct routes (VS-0020 … VS-0024), `POST /v1/pqz-verify` and `GET /v1/pqz-verify/{requestId}`.
#![recursion_limit = "256"]

mod common;
#[path = "common/lean.rs"]
mod lean;
#[path = "common/world.rs"]
mod world;

use std::time::Duration;

use lean::*;
use scaas_pqz_verifier::lean::{body_limit, Encoding, CODES, SIG_MAX_LEAST};
use scaas_pqz_verifier::records::Sqlite;
use serde_json::{json, Value};
use world::*;

const ROUTE: &str = "/v1/pqz-verify";

/// An endpoint with its door.
struct Door {
    l: Lean,
    app: axum::Router,
}

/// An answer: its status, its content type, its body.
type Answer = (u16, String, Vec<u8>);

impl Door {
    fn over(l: Lean, config: &str) -> Self {
        let app = http::router(l.svc.clone(), &Config::parse(config).unwrap());
        Self { l, app }
    }
    fn new(w: World, pqz: Pqz, config: &str) -> Self {
        Self::over(Lean::new(w, pqz, config), config)
    }
    /// A request of the client address `127.0.0.1`; an answer that does not come in 20 s is a failure of the test.
    async fn send(&self, method: &str, path: &str, ctype: &str, body: impl Into<Body>) -> Answer {
        let q = Request::builder().method(method).uri(path);
        let q = q
            .header("content-type", ctype)
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 9))))
            .body(body.into())
            .unwrap();
        let sent = self.app.clone().oneshot(q);
        let r = tokio::time::timeout(Duration::from_secs(20), sent).await;
        let r = r.expect("an answer").unwrap();
        let ctype = r.headers()["content-type"].to_str().unwrap().to_string();
        let status = r.status().as_u16();
        let b = axum::body::to_bytes(r.into_body(), usize::MAX).await;
        (status, ctype, b.unwrap().to_vec())
    }
    async fn post(&self, q: &Value) -> Answer {
        self.send("POST", ROUTE, "application/json", q.to_string())
            .await
    }
    async fn post_abi(&self, q: &Value) -> Answer {
        let body = decoded(q).unwrap().abi().to_vec();
        self.send("POST", ROUTE, ABI, body).await
    }
    async fn get(&self, q: &Value) -> Answer {
        let path = format!("{ROUTE}/{}", decoded(q).unwrap().id);
        self.send("GET", &path, "", Body::empty()).await
    }
    /// The record's final answer, asked for until it is there.
    async fn final_of(&self, q: &Value) -> Answer {
        let asked = async {
            loop {
                match self.get(q).await {
                    a if a.0 == 202 => tokio::task::yield_now().await,
                    a => return a,
                }
            }
        };
        let r = tokio::time::timeout(Duration::from_secs(20), asked).await;
        r.expect("a final record")
    }
}

const ABI: &str = "application/x-scaas-pqzv-abi";

fn json_of(a: &Answer) -> Value {
    assert_eq!(a.1, "application/json");
    serde_json::from_slice(&a.2).unwrap()
}

/// The answer is the error body of `code`, with its status in VS-0020's list.
fn assert_error(a: &Answer, code: &str) {
    let v = json_of(a);
    assert_eq!(
        (v["error"].as_str(), v["code"].as_str()),
        (Some(code), Some(code)),
        "{v}"
    );
    let detail = v["detail"].as_str().unwrap();
    assert!(detail.chars().count() <= 300 && !detail.contains("://"));
    assert_eq!(
        v.as_object().unwrap().len(),
        3,
        "a client refuses another field"
    );
    assert!(v.get("outcome").is_none() && v.get("pqzVerdict").is_none());
    let status = CODES.iter().find(|c| c.0 == code).map(|c| c.1);
    assert_eq!(a.0, status.unwrap_or(400), "{code}");
}

fn assert_pending(a: &Answer) {
    assert_eq!((a.0, json_of(a)), (202, json!({"status": "pending"})));
}

fn payment() -> (Value, World) {
    let (st, proof) = vector("TRANSFER", None);
    let q = asking_op(&single(A, 0, B), &st, &proof);
    (q, world(&st, &[A, B, AUD]))
}

/// The configuration with `sync_wait_ms`, and `queue` places.
fn config(sync_wait_ms: u64, queue: usize) -> String {
    CONFIG
        .replace(
            "valid_max_secs",
            &format!("sync_wait_ms = {sync_wait_ms}\nvalid_max_secs"),
        )
        .replace("queue = 8", &format!("queue = {queue}"))
        .replace("concurrency = 2", "concurrency = 1")
}

// ------------------------------------------------------------------ the answers

#[tokio::test]
async fn post_200_within_sync_wait() {
    let (q, w) = payment();
    let d = Door::new(w, all_valid(), &CONFIG);
    let a = d.post(&q).await;
    assert_eq!(a.0, 200);
    let v = json_of(&a);
    assert_eq!(v["outcome"], "verdict");
    assert_verdict(&v, &q);
    // the same bytes to a repeat, and to whoever knows the id
    assert_eq!(d.post(&q).await, a);
    assert_eq!(d.get(&q).await, a);
}

#[tokio::test]
async fn post_202_then_get_pending_then_ok() {
    let (q, w) = payment();
    let (gate, pqz) = Gate::new(1);
    let d = Door::new(w, pqz, &config(1, 8));
    assert_pending(&d.post(&q).await);
    assert_pending(&d.get(&q).await);
    assert_pending(&d.post(&q).await);
    gate.go.send(()).unwrap();
    let a = d.final_of(&q).await;
    assert_eq!(a.0, 200);
    assert_verdict(&json_of(&a), &q);
}

/// R29-3: whatever the copy's encoding, a pending answer is JSON and a final one the record's.
#[tokio::test]
async fn abi_request_pending_answers_json_final_answers_abi() {
    let (q, w) = payment();
    let (gate, pqz) = Gate::new(1);
    let d = Door::new(w, pqz, &config(1, 8));
    assert_pending(&d.post_abi(&q).await);
    assert_pending(&d.get(&q).await);
    gate.go.send(()).unwrap();
    let a = d.final_of(&q).await;
    assert_eq!((a.0, &*a.1), (200, ABI));
    let kept = d.l.left(&q).await.unwrap();
    assert_eq!(
        (kept.encoding, kept.result),
        (Encoding::Abi, Some(a.2.clone()))
    );
    // a JSON copy is given the same bytes
    assert_eq!(d.post(&q).await, a);
}

/// VS-0010: a refusal of steps 5 to 9 is the record's outcome, not an error of this route.
#[tokio::test]
async fn final_refusal_is_200_with_its_outcome_inside() {
    let full = CONFIG.replace("key_claims_max = 1000", "key_claims_max = 1");
    let invalid: Pqz = Arc::new(|i: &[u8]| {
        let key = i[0] == stmt::OP_REGISTER;
        Ok(if key { VALID } else { pqz_ffi::INVALID })
    });
    for (config, code) in [(&*full, "KEY_RECORD_FULL"), (&*CONFIG, "VERDICT_ZERO")] {
        let (q, w) = payment();
        let d = Door::new(w, invalid.clone(), config);
        for a in [d.post(&q).await, d.get(&q).await] {
            assert_eq!(a.0, 200);
            let v = json_of(&a);
            assert_eq!(
                (&v["outcome"], &v["refusal"]["code"]),
                (&json!("refusal"), &json!(code))
            );
        }
    }
}

/// R30-3.
#[tokio::test]
async fn abi_request_refused_at_step_2_and_at_step_4_answers_the_json_error_body() {
    let (q, w) = payment();
    let d = Door::new(w, no_proof(), &CONFIG);
    let mut other = q.clone();
    other["chainId"] = json!(1);
    assert_error(&d.post_abi(&other).await, "CHAIN_MISMATCH");
    assert_eq!(d.l.asked(), 0);
    let mut unsigned = q.clone();
    unsigned["pqzAuth"]["signature"] = json!("0x01");
    assert_error(&d.post_abi(&unsigned).await, "SUBJECT_SIG_INVALID");
}

#[tokio::test]
async fn refusal_at_step_4_kept_nowhere() {
    let (q, w) = payment();
    let d = Door::new(w, all_valid(), &CONFIG);
    let mut unsigned = q.clone();
    unsigned["pqzAuth"]["signature"] = json!("0x01");
    assert_error(&d.post(&unsigned).await, "SUBJECT_SIG_INVALID");
    assert_error(&d.get(&unsigned).await, "UNKNOWN_REQUEST");
    // the same request, signed, is a new one
    assert_eq!(d.post(&q).await.0, 200);
}

/// VS-0021: whoever knows the id, without a word of who asks, and with no work done for it.
#[tokio::test]
async fn get_after_expires_at() {
    let (q, w) = payment();
    let d = Door::new(w, all_valid(), &CONFIG);
    let a = d.post(&q).await;
    d.l.now.store(NOW + 700, SeqCst);
    let asked = d.l.asked();
    assert_eq!(d.get(&q).await, a);
    assert_eq!(d.l.asked(), asked);
    assert_error(&d.post(&q).await, "REQUEST_EXPIRED");
}

/// The later of the two expiries is `NOW + 600`; the record is gone at its end, whether or not its row is deleted yet.
#[tokio::test]
async fn get_past_retention_is_404() {
    let (q, w) = payment();
    let d = Door::new(w, all_valid(), &CONFIG);
    let a = d.post(&q).await;
    d.l.now.store(NOW + 600 + 86_399, SeqCst);
    d.l.svc.upkeep().await.unwrap();
    assert_eq!(d.get(&q).await, a);
    d.l.now.store(NOW + 600 + 86_400, SeqCst);
    assert_error(&d.get(&q).await, "UNKNOWN_REQUEST");
    d.l.svc.upkeep().await.unwrap();
    assert_error(&d.get(&q).await, "UNKNOWN_REQUEST");
}

/// VS-0023: admitted work ends in its record, its client gone and its expiries past.
#[tokio::test]
async fn acknowledged_work_completes_whatever_the_expiry() {
    let (q, w) = payment();
    let (gate, pqz) = Gate::new(1);
    let d = Door::new(w, pqz, &CONFIG);
    {
        let post = d.post(&q);
        tokio::select! {
            _ = gate.arrived() => {}
            a = post => panic!("answered before its proof: {a:?}"),
        }
    }
    d.l.now.store(NOW + 700, SeqCst);
    gate.go.send(()).unwrap();
    let a = d.final_of(&q).await;
    assert_eq!(a.0, 200);
    assert_verdict(&json_of(&a), &q);
}

// ------------------------------------------------------------------ the statuses

#[tokio::test]
async fn status_of_body_too_large() {
    let (q, w) = payment();
    let d = Door::new(w, no_proof(), &CONFIG);
    for (ctype, e) in [("application/json", Encoding::Json), (ABI, Encoding::Abi)] {
        let mut body = match e {
            Encoding::Json => q.to_string().into_bytes(),
            Encoding::Abi => decoded(&q).unwrap().abi().to_vec(),
        };
        body.resize(body_limit(e, SIG_MAX_LEAST) + 1, b' ');
        assert_error(&d.send("POST", ROUTE, ctype, body).await, "BODY_TOO_LARGE");
    }
    assert_eq!(d.l.asked(), 0);
}

#[tokio::test]
async fn status_of_rate_limited() {
    let (q, w) = payment();
    let two = CONFIG.replace("rate_per_minute = 1000", "rate_per_minute = 2");
    let d = Door::new(w, all_valid(), &two);
    assert_eq!(d.post(&q).await.0, 200);
    assert_eq!(d.get(&q).await.0, 200);
    assert_error(&d.get(&q).await, "RATE_LIMITED");
    assert_error(&d.post(&q).await, "RATE_LIMITED");
}

/// A place is held to the work's end, not to its answer: what was acknowledged fills the queue too.
#[tokio::test]
async fn status_of_busy() {
    let (q, w) = payment();
    let (gate, pqz) = Gate::new(1);
    let d = Door::new(w, pqz, &config(1, 1));
    assert_pending(&d.post(&q).await);
    assert_error(&d.post(&q).await, "BUSY");
    // reading a record takes no place
    assert_pending(&d.get(&q).await);
    gate.go.send(()).unwrap();
    assert_eq!(d.final_of(&q).await.0, 200);
}

#[tokio::test]
async fn status_of_rpc_unavailable_and_rpc_no_majority() {
    let (q, mut w) = payment();
    w.down.insert(0, 0);
    let d = Door::new(w, no_proof(), &CONFIG);
    assert_error(&d.post(&q).await, "RPC_UNAVAILABLE");
    let (q, mut w) = payment();
    w.nodes = 3;
    w.rejects.insert(2);
    w.lie.insert(0, D);
    let d = Door::new(w, no_proof(), &strict_config());
    assert_error(&d.post(&q).await, "RPC_NO_MAJORITY");
}

#[tokio::test]
async fn status_of_verifier_fault() {
    let (q, w) = payment();
    let dir = Arc::new(Dir::new());
    let nowhere = Sqlite::open(&dir.0.join("none/records.sqlite"));
    let l = Lean::at(&dir, w, no_proof(), &CONFIG, signer(), |s| {
        s.with_records(Arc::new(nowhere))
    });
    let d = Door::over(l, &CONFIG);
    assert_error(&d.post(&q).await, "VERIFIER_FAULT");
    assert_error(&d.get(&q).await, "VERIFIER_FAULT");
}

#[tokio::test]
async fn status_of_json_too_deep_bad_request_and_unknown_entry() {
    let (q, w) = payment();
    let d = Door::new(w, no_proof(), &CONFIG);
    let send = |body: String| d.send("POST", ROUTE, "application/json", body);
    let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
    assert_error(&send(deep).await, "JSON_TOO_DEEP");
    assert_error(&send("{}".into()).await, "BAD_REQUEST");
    let mut other = q.clone();
    other["op"]["entry"] = json!("mtxNothing");
    assert_error(&send(other.to_string()).await, "UNKNOWN_ENTRY");
    // neither encoding's content type; JSON's with a parameter is JSON
    for ctype in ["text/plain", "", "application/jsonp"] {
        let a = d.send("POST", ROUTE, ctype, q.to_string()).await;
        assert_error(&a, "BAD_REQUEST");
    }
    assert_eq!(d.l.asked(), 0);
    let ctype = "Application/JSON; charset=utf-8";
    let mut unsigned = q.clone();
    unsigned["pqzAuth"]["signature"] = json!("0x01");
    let a = d.send("POST", ROUTE, ctype, unsigned.to_string()).await;
    assert_error(&a, "SUBJECT_SIG_INVALID");
    // an id that is none
    for id in ["0x01", "id"] {
        let a = d
            .send("GET", &format!("{ROUTE}/{id}"), "", Body::empty())
            .await;
        assert_error(&a, "BAD_REQUEST");
    }
}

/// Fable C-4 on the new route: a body that does not come holds no place, and is `BODY_TIMEOUT` at its time.
#[tokio::test]
async fn slow_body_holds_no_queue_place() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (q, w) = payment();
    let d = Door::new(w, all_valid(), &CONFIG);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let app = d
        .app
        .clone()
        .into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let start = tokio::time::Instant::now();
    let mut slow = Vec::new();
    for _ in 0..Config::parse(&CONFIG).unwrap().queue {
        let mut c = tokio::net::TcpStream::connect(at).await.unwrap();
        c.write_all(b"POST /v1/pqz-verify HTTP/1.1\r\nhost: v\r\ncontent-type: application/json\r\ncontent-length: 64\r\n\r\n{")
            .await
            .unwrap();
        slow.push(c);
    }
    // real time for the server to accept them and enter each handler (reading its body), then the paused clock
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(d.post(&q).await.0, 200);
    tokio::time::pause();
    for mut c in slow {
        let mut b = vec![0; 4096];
        let n = c.read(&mut b).await.unwrap();
        let answer = String::from_utf8_lossy(&b[..n]);
        let timed_out = answer.starts_with("HTTP/1.1 408") && answer.contains("BODY_TIMEOUT");
        assert!(timed_out, "{answer}");
    }
    assert!(start.elapsed() >= http::BODY_TIMEOUT);
}
