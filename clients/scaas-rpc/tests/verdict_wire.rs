// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! VWF-0006 to VWF-0008 in this crate: the verifier client over `smartcontracts/vectors/pqz/verdict_wire.json`: a request row's
//! body leaves byte for byte, an answer row's text comes back as its value, an error-body row as the refusal of its code.
//! UNAUDITED.
#[path = "../../scaas-sdk/tests/common/fake_verifier.rs"]
mod fake_verifier;

use fake_verifier::rows;
use scaas_rpc::node::VerifierClient;
use scaas_rpc::{Class, Endpoint, NodeList, Policy, RpcError};
use serde_json::Value;
use std::sync::{Arc, Mutex};

type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// One endpoint answering `(status, text)` to everything, a client of it alone, and what it saw.
async fn one(status: u16, text: String) -> (VerifierClient, Seen) {
    let seen: Seen = Default::default();
    let s = seen.clone();
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri, b: axum::body::Bytes| {
        s.lock().unwrap().push((uri.path().to_string(), b.to_vec()));
        let text = text.clone();
        async move { (axum::http::StatusCode::from_u16(status).unwrap(), text) }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let e = Endpoint::new(&url, Class::Named, None, None).unwrap();
    let list = NodeList::new(vec![e], Policy::Failover, 5_000, 5_000, 10_000).unwrap();
    (VerifierClient::new(list).unwrap(), seen)
}

async fn post(c: &VerifierClient, route: &Value, body: &Value) -> Result<Value, RpcError> {
    if route == "/v1/pqz-verdict/probe" {
        c.probe(body).await
    } else {
        c.verdict(body).await
    }
}

/// The counts, stated here and not taken from the file: a row gone is seen.
#[test]
fn section_counts_asserted() {
    for (s, n) in [
        ("requests", 18),
        ("requestRefusals", 9),
        ("answers", 3),
        ("errorBodies", 34),
    ] {
        assert_eq!(rows(s).len(), n, "{s}");
    }
}

#[tokio::test]
async fn request_rows_sent_and_answer_rows_read() {
    for a in rows("answers") {
        let text = a["text"].as_str().unwrap();
        let (c, seen) = one(200, text.into()).await;
        let on: Vec<_> = rows("requests")
            .into_iter()
            .filter(|r| r["route"] == a["route"])
            .collect();
        assert!(!on.is_empty());
        for r in &on {
            let got = post(&c, &r["route"], &r["body"]).await.unwrap();
            assert_eq!(got, serde_json::from_str::<Value>(text).unwrap());
            let (path, sent) = seen.lock().unwrap().last().unwrap().clone();
            assert_eq!(
                (path.as_str(), sent),
                (
                    r["route"].as_str().unwrap(),
                    serde_json::to_vec(&r["body"]).unwrap()
                )
            );
        }
        assert_eq!(seen.lock().unwrap().len(), on.len());
    }
}

/// A 4xx is the row's code and status; a 5xx is this endpoint not answering (CLI-RPC-0010: the next one is asked), its status kept.
#[tokio::test]
async fn error_body_rows_read_as_their_code() {
    let body = rows("requests")[0]["body"].clone();
    let mut busy = 0;
    for r in rows("errorBodies") {
        let code = r["error"].as_str().unwrap();
        let (status, b) = fake_verifier::error(code);
        let (c, _) = one(status, b.to_string()).await;
        match c.verdict(&body).await.unwrap_err() {
            RpcError::NodeRefused {
                status: s, code: k, ..
            } => {
                assert_eq!((s, k.as_str()), (status, code));
                assert!(status < 500);
            }
            RpcError::EndpointAllFailed { last: Some(f), .. } => {
                assert!(status >= 500, "{code}: {f:?}");
                assert!(format!("{f:?}").contains(&status.to_string()), "{f:?}");
                busy += 1;
            }
            e => panic!("{code}: {e:?}"),
        }
    }
    assert_eq!(
        busy, 5,
        "BUSY, KEY_RECORD_FULL, RPC_NO_MAJORITY, RPC_UNAVAILABLE, VERIFIER_FAULT"
    );
}
