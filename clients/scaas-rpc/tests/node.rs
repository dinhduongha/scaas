// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T10 / T11: the scaas-node client against fake gateways on 127.0.0.1:0 (CLI-RPC-0010, F8). The node's own conformance test
//! is `scaas-node/tests/rpc_client.rs`.
#[path = "../../scaas-sdk/tests/common/fake_verifier.rs"]
mod fake_verifier;

use scaas_rpc::node::{
    pqz_pool_token, zether_pool_token, IntentStatus, NodeClient, NodeOutcome, UaMetaTxReq,
    ANSWER_MAX, BODY_MAX, OP_BODY_MAX,
};
use scaas_rpc::{Class, Endpoint, EndpointAuth, FailureKind, NodeList, Policy, RpcError, Secret};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// What a fake gateway saw: method, path?query, headers, body.
#[derive(Clone, Debug)]
struct Seen {
    path: String,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

type Answer = Arc<dyn Fn(&str, &[u8]) -> (u16, Value) + Send + Sync>;

async fn gateway(answer: Answer) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let seen: Arc<Mutex<Vec<Seen>>> = Default::default();
    let s2 = seen.clone();
    let app = axum::Router::new().fallback(
        move |uri: axum::http::Uri, headers: axum::http::HeaderMap, body: axum::body::Bytes| {
            let (s2, answer) = (s2.clone(), answer.clone());
            async move {
                let path = uri
                    .path_and_query()
                    .map(|p| p.to_string())
                    .unwrap_or_default();
                s2.lock().unwrap().push(Seen {
                    path: path.clone(),
                    headers,
                    body: body.to_vec(),
                });
                let (status, v) = answer(&path, &body);
                let mut r = axum::response::Response::new(axum::body::Body::from(
                    serde_json::to_vec(&v).unwrap(),
                ));
                *r.status_mut() = axum::http::StatusCode::from_u16(status).unwrap();
                if status / 100 == 3 {
                    r.headers_mut()
                        .insert("location", "http://127.0.0.1:9/".parse().unwrap());
                }
                r
            }
        },
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, seen)
}

fn queued() -> Answer {
    Arc::new(|_, _| (202, json!({"status": "queued"})))
}

fn client(urls: &[(&str, Option<EndpointAuth>)]) -> NodeClient {
    let e = urls
        .iter()
        .map(|(u, a)| Endpoint::new(u, Class::Named, None, a.clone()).unwrap())
        .collect();
    NodeClient::new(NodeList::new(e, Policy::Failover, 5_000, 5_000, 10_000).unwrap()).unwrap()
}

fn op() -> Value {
    json!({"kind": "UATransfer", "token": "0x00000000000000000000000000000000000000aa", "args": {"to": "0x01", "amount": "5"},
        "envelope": {"nonce": "0", "validUntil": "99"}, "auth": {"keyData": "0x", "signature": "0x01", "members": []}})
}

#[tokio::test]
async fn bodies_are_sent_byte_for_byte() {
    let (g, seen) = gateway(queued()).await;
    let c = client(&[(&g, None)]);
    let o = op();
    c.submit_op_at(0, 22779, &o).await.unwrap();
    let want = format!(
        r#"{{"chain":22779,"op":{}}}"#,
        serde_json::to_string(&o).unwrap()
    );
    let s = seen.lock().unwrap()[0].clone();
    assert_eq!(
        (s.path.as_str(), String::from_utf8(s.body).unwrap()),
        ("/v1/op", want)
    );
    let m = UaMetaTxReq {
        chain: 22779,
        token: "0xaa".into(),
        contract: None,
        struct_: Some("transfer".into()),
        m: json!({"from": "0x01", "to": "0x02"}),
        auth: json!({"signature": "0x01"}),
    };
    c.submit_ua_metatx_at(0, &m).await.unwrap();
    let s = seen.lock().unwrap()[1].clone();
    assert_eq!(s.path, "/v1/ua-metatx");
    assert_eq!(s.body, serde_json::to_vec(&m).unwrap());
    let body: Value = serde_json::from_slice(&s.body).unwrap();
    assert_eq!(body["struct"], "transfer");
    assert!(
        body.get("contract").is_none(),
        "an absent field is not sent"
    );
}

#[tokio::test]
async fn an_op_that_is_not_an_object_is_argument() {
    let (g, seen) = gateway(queued()).await;
    let c = client(&[(&g, None)]);
    for bad in [json!("0xdeadbeef"), json!([1, 2]), json!(null)] {
        assert_eq!(
            c.submit_op_at(0, 1, &bad).await.unwrap_err().code(),
            "Argument",
            "{bad}"
        );
    }
    assert!(seen.lock().unwrap().is_empty());
    assert!(c.submit_op_at(0, 1, &op()).await.is_ok(), "control");
}

/// NODE-GW-0008: `/v1/op` takes a body of `OP_BODY_MAX` bytes and refuses one byte more unsent; `/v1/ua-metatx` keeps
/// `BODY_MAX` (64 KiB). Each bound with its positive control.
#[tokio::test]
async fn each_route_refuses_a_body_above_its_cap_unsent() {
    let (g, seen) = gateway(queued()).await;
    let c = client(&[(&g, None)]);
    // `{"chain":1,"op":` + the op + `}`: the op's own JSON is the body less 17 bytes
    let sized = |len: usize| {
        let mut o = op();
        o["pad"] = json!("");
        let base = serde_json::to_string(&o).unwrap().len() + 17;
        o["pad"] = json!("x".repeat(len - base));
        o
    };
    assert!(matches!(
        c.submit_op_at(0, 1, &sized(OP_BODY_MAX + 1)).await,
        Err(RpcError::BodyTooLarge {
            cap: 1_310_720,
            len: 1_310_721
        })
    ));
    assert!(seen.lock().unwrap().is_empty(), "nothing sent");
    assert!(
        c.submit_op_at(0, 1, &sized(OP_BODY_MAX)).await.is_ok(),
        "control: at the cap"
    );
    let req = |pad: usize| UaMetaTxReq {
        chain: 22779,
        token: "0xaa".into(),
        contract: None,
        struct_: Some("transfer".into()),
        m: json!({"from": "0x01", "to": "0x02"}),
        auth: json!({"signature": "0x01", "pad": "x".repeat(pad)}),
    };
    let n = serde_json::to_vec(&req(0)).unwrap().len();
    assert!(matches!(
        c.submit_ua_metatx_at(0, &req(BODY_MAX + 1 - n)).await,
        Err(RpcError::BodyTooLarge { cap: 65536, .. })
    ));
    assert!(
        c.submit_ua_metatx_at(0, &req(BODY_MAX - n)).await.is_ok(),
        "control: at the cap"
    );
}

#[tokio::test]
async fn queued_202_and_duplicate_200() {
    let (q, _) = gateway(Arc::new(|_, _| {
        (202, json!({"status": "queued", "intent_id": "i-1"}))
    }))
    .await;
    let (d, _) = gateway(Arc::new(|_, _| (200, json!({"status": "queued"})))).await;
    let c = client(&[(&q, None), (&d, None)]);
    assert_eq!(
        c.submit_op_at(0, 1, &op()).await.unwrap(),
        NodeOutcome::Queued {
            status: 202,
            intent_id: Some("i-1".into())
        }
    );
    assert_eq!(
        c.submit_op_at(1, 1, &op()).await.unwrap(),
        NodeOutcome::Queued {
            status: 200,
            intent_id: None
        }
    );
}

#[tokio::test]
async fn an_error_is_read_by_code_else_by_error_string() {
    let (coded, _) = gateway(Arc::new(|_, _| {
        (
            400,
            json!({"error": "free text", "code": "HEX_ARGS_REFUSED", "detail": "args"}),
        )
    }))
    .await;
    let (legacy, _) = gateway(Arc::new(|_, _| {
        (400, json!({"error": "token not served by this relayer"}))
    }))
    .await;
    let (busy, _) = gateway(Arc::new(|_, _| (503, json!({"error": "submit busy"})))).await;
    let c = client(&[(&coded, None), (&legacy, None), (&busy, None)]);
    match c.submit_op_at(0, 1, &op()).await.unwrap() {
        NodeOutcome::Refused(RpcError::NodeRefused {
            status: 400,
            code,
            detail,
            ..
        }) => {
            assert_eq!(
                (code.as_str(), detail.as_deref()),
                ("HEX_ARGS_REFUSED", Some("args"))
            );
        }
        o => panic!("{o:?}"),
    }
    match c.submit_op_at(1, 1, &op()).await.unwrap() {
        NodeOutcome::Refused(RpcError::NodeRefused { code, .. }) => {
            assert_eq!(code, "token not served by this relayer")
        }
        o => panic!("{o:?}"),
    }
    assert!(
        matches!(
            c.submit_op_at(2, 1, &op()).await.unwrap(),
            NodeOutcome::Unreachable(_)
        ),
        "a 5xx is unreachable"
    );
}

#[tokio::test]
async fn revert_data_is_kept() {
    let (g, _) = gateway(Arc::new(|_, _| (400, json!({"error": "simulation: MetaTxBadNonce", "code": "SIM_REVERTED", "revert_data": "0xdeadbeef"})))).await;
    match client(&[(&g, None)])
        .submit_op_at(0, 1, &op())
        .await
        .unwrap()
    {
        NodeOutcome::Refused(RpcError::NodeRefused { revert_data, .. }) => {
            assert_eq!(revert_data.as_deref(), Some("0xdeadbeef"))
        }
        o => panic!("{o:?}"),
    }
}

/// T13 S4 (CLI-RPC-0011): a gateway's `intent_id` is endpoint text (cut to 256 bytes, control characters removed); its
/// `revert_data` is kept only as hex of at most 4 KiB (else none). Controls: `queued_202_and_duplicate_200`,
/// `revert_data_is_kept`.
#[tokio::test]
async fn a_gateways_intent_id_and_revert_data_are_bounded() {
    let (q, _) = gateway(Arc::new(|_, _| {
        (
            202,
            json!({"status": "queued", "intent_id": format!("i\u{1b}[2J{}", "z".repeat(1 << 16))}),
        )
    }))
    .await;
    match client(&[(&q, None)])
        .submit_op_at(0, 1, &op())
        .await
        .unwrap()
    {
        NodeOutcome::Queued {
            intent_id: Some(id),
            ..
        } => {
            assert!(
                id.len() <= 256 && id.starts_with("i[2Jzzz"),
                "{} bytes",
                id.len()
            )
        }
        o => panic!("{o:?}"),
    }
    for bad in ["0xzz".to_string(), format!("0x{}", "ab".repeat(4097))] {
        let (g, _) = gateway(Arc::new(move |_, _| {
            (
                400,
                json!({"code": "SIM_REVERTED", "revert_data": bad.clone()}),
            )
        }))
        .await;
        match client(&[(&g, None)])
            .submit_op_at(0, 1, &op())
            .await
            .unwrap()
        {
            NodeOutcome::Refused(RpcError::NodeRefused { revert_data, .. }) => {
                assert_eq!(revert_data, None)
            }
            o => panic!("{o:?}"),
        }
    }
    let (g, _) = gateway(Arc::new(|_, _| {
        (
            400,
            json!({"code": "SIM_REVERTED", "revert_data": format!("0x{}", "ab".repeat(4096))}),
        )
    }))
    .await;
    match client(&[(&g, None)])
        .submit_op_at(0, 1, &op())
        .await
        .unwrap()
    {
        NodeOutcome::Refused(RpcError::NodeRefused { revert_data, .. }) => {
            assert_eq!(revert_data.map(|d| d.len()), Some(2 + 8192))
        }
        o => panic!("{o:?}"),
    }
}

/// NODE-GW-0002's HMAC: `X-Scaas-Timestamp`, a 16-byte base64url `X-Scaas-Nonce`, `X-Scaas-Signature = hex(HMAC-SHA256(secret, ts
/// "." nonce "." METHOD " " path?query "\n" body))`, recomputed here; another body gives another signature.
#[tokio::test]
async fn hmac_headers_follow_node_gw_02() {
    use hmac::{Hmac, KeyInit, Mac};
    let (g, seen) = gateway(queued()).await;
    let secret = "0123456789abcdef-secret";
    let c = client(&[(&g, Some(EndpointAuth::Hmac(Secret::new(secret))))]);
    c.submit_op_at(0, 1, &op()).await.unwrap();
    c.submit_op_at(0, 2, &op()).await.unwrap();
    let all = seen.lock().unwrap().clone();
    let mac = |s: &Seen| {
        let h = |k: &str| s.headers.get(k).unwrap().to_str().unwrap().to_string();
        let (ts, nonce) = (h("x-scaas-timestamp"), h("x-scaas-nonce"));
        assert_eq!(nonce.len(), 22, "16 bytes in base64url without padding");
        assert!(nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(ts.parse::<u64>().unwrap().abs_diff(now) <= 5);
        let mut m = <Hmac<sha2::Sha256>>::new_from_slice(secret.as_bytes()).unwrap();
        m.update(format!("{ts}.{nonce}.POST {}\n", s.path).as_bytes());
        m.update(&s.body);
        (
            alloy::hex::encode(m.finalize().into_bytes()),
            h("x-scaas-signature"),
            nonce,
        )
    };
    let (want, got, n0) = mac(&all[0]);
    assert_eq!(got, want);
    let (want1, got1, n1) = mac(&all[1]);
    assert_eq!(got1, want1);
    assert_ne!(got, got1, "another body, another signature");
    assert_ne!(n0, n1, "a fresh nonce");
    assert!(all[0].headers.get("authorization").is_none());
}

#[tokio::test]
async fn a_second_gateway_receives_no_credential_of_the_first() {
    let (a, a_seen) = gateway(Arc::new(|_, _| (503, json!({"error": "submit busy"})))).await;
    let (b, b_seen) = gateway(Arc::new(|_, _| (200, json!({"markets": []})))).await;
    let c = client(&[
        (
            &a,
            Some(EndpointAuth::Bearer(Secret::new("FIRST-SECRET-0123"))),
        ),
        (&b, None),
    ]);
    assert_eq!(
        c.dex_markets(22779).await.unwrap(),
        json!({"markets": []}),
        "the read fails over"
    );
    assert_eq!(
        a_seen.lock().unwrap()[0]
            .headers
            .get("authorization")
            .unwrap(),
        "Bearer FIRST-SECRET-0123",
        "control: its own"
    );
    let h = &b_seen.lock().unwrap()[0].headers;
    assert!(
        h.get("authorization").is_none() && h.get("x-scaas-signature").is_none(),
        "{h:?}"
    );
}

#[tokio::test]
async fn a_redirect_from_a_gateway_is_unreachable_and_not_followed() {
    let (target, target_seen) = gateway(queued()).await;
    let t2 = target.clone();
    let (r, _) = gateway(Arc::new(move |_, _| (307, json!({"location": t2})))).await;
    assert!(matches!(
        client(&[(&r, None)])
            .submit_op_at(0, 1, &op())
            .await
            .unwrap(),
        NodeOutcome::Unreachable(_)
    ));
    assert!(target_seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn secrets_never_in_debug() {
    let c = client(&[
        (
            "https://gw.example/PATHSECRET",
            Some(EndpointAuth::Bearer(Secret::new("BEARERSECRET"))),
        ),
        (
            "https://gw2.example",
            Some(EndpointAuth::Hmac(Secret::new("HMACSECRET-0123456"))),
        ),
    ]);
    let d = format!("{c:?}");
    for s in ["PATHSECRET", "BEARERSECRET", "HMACSECRET", "gw.example"] {
        assert!(!d.contains(s), "{s} in {d}");
    }
}

#[tokio::test]
async fn dex_reads_name_their_query() {
    let (g, seen) = gateway(Arc::new(|_, _| (200, json!({})))).await;
    let c = client(&[(&g, None)]);
    c.dex_depth(7, 2, Some(5)).await.unwrap();
    c.dex_trades(7, 2).await.unwrap();
    c.dex_ticker(7, 2).await.unwrap();
    c.dex_orders(7, "0xab").await.unwrap();
    let paths: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.path.clone())
        .collect();
    assert_eq!(
        paths,
        [
            "/v1/dex/depth?chain=7&market=2&levels=5",
            "/v1/dex/trades?chain=7&market=2",
            "/v1/dex/ticker?chain=7&market=2",
            "/v1/dex/orders?chain=7&maker=0xab"
        ]
    );
    assert_eq!(
        c.dex_orders(7, "0xab&x=1").await.unwrap_err().code(),
        "Argument"
    );
}

// ---------------------------------------------------------------- plan T11: several nodes

use scaas_rpc::node::{Fanout, IntentState, MergedState, SubmitOutcome};

#[tokio::test]
async fn the_same_bytes_to_every_selected_node() {
    let (a, sa) = gateway(queued()).await;
    let (b, sb) = gateway(queued()).await;
    let (c, sc) = gateway(queued()).await;
    let cl = client(&[(&a, None), (&b, None), (&c, None)]);
    cl.submit_op(22779, &op(), Fanout::All).await.unwrap();
    let bodies: Vec<Vec<u8>> = [sa, sb, sc]
        .iter()
        .map(|s| s.lock().unwrap()[0].body.clone())
        .collect();
    assert!(bodies.iter().all(|b| *b == bodies[0]), "byte for byte");
    let (d, sd) = gateway(queued()).await;
    let (e, se) = gateway(queued()).await;
    client(&[(&d, None), (&e, None)])
        .submit_op(22779, &op(), Fanout::First)
        .await
        .unwrap();
    assert_eq!(
        (sd.lock().unwrap().len(), se.lock().unwrap().len()),
        (1, 0),
        "First: endpoint 0 only"
    );
}

#[tokio::test]
async fn one_queued_is_queued() {
    let (a, _) = gateway(Arc::new(|_, _| (400, json!({"error": "RELAYER_NOT_OURS"})))).await;
    let (b, _) = gateway(queued()).await;
    let cl = client(&[(&a, None), (&b, None), ("http://127.0.0.1:9", None)]);
    match cl.submit_op(1, &op(), Fanout::All).await.unwrap() {
        SubmitOutcome::Queued {
            by,
            refused,
            unreachable,
        } => {
            assert_eq!(by, vec![1]);
            assert_eq!(refused.iter().map(|r| r.0).collect::<Vec<_>>(), vec![0]);
            assert_eq!(unreachable.iter().map(|r| r.0).collect::<Vec<_>>(), vec![2]);
        }
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn all_refused_is_not_queued_and_not_final() {
    let (a, _) = gateway(Arc::new(|_, _| (400, json!({"error": "expired"})))).await;
    let (b, _) = gateway(Arc::new(|_, _| (400, json!({"error": "expired"})))).await;
    let o = client(&[(&a, None), (&b, None)])
        .submit_op(1, &op(), Fanout::All)
        .await
        .unwrap();
    assert!(
        matches!(o, SubmitOutcome::NotQueued { ref outcomes } if outcomes.len() == 2),
        "{o:?}"
    );
    assert!(!o.is_terminal());
}

#[test]
fn a_node_that_timed_out_on_submit_keeps_it_in_flight() {
    // A queued it, B's answer was lost (unreachable at submit) but B queued it; A now reports dead, B still works on it
    let sent_to = [0, 1];
    let s = NodeClient::merged_state(
        &sent_to,
        &[
            (0, Some(IntentState::Dead)),
            (1, Some(IntentState::InFlight)),
        ],
    );
    assert_eq!(s, MergedState::InFlight);
    let s = NodeClient::merged_state(&sent_to, &[(0, Some(IntentState::Dead)), (1, None)]);
    assert_eq!(
        s,
        MergedState::InFlight,
        "an unreachable node keeps it in flight"
    );
}

#[test]
fn all_dead_is_given_up_not_failed() {
    let s = NodeClient::merged_state(
        &[0, 1, 2],
        &[
            (0, Some(IntentState::Dead)),
            (1, Some(IntentState::Unknown)),
            (2, Some(IntentState::Dead)),
        ],
    );
    assert_eq!(s, MergedState::GivenUpByEveryNode);
    assert!(!s.is_terminal());
    let s = NodeClient::merged_state(
        &[0, 1, 2],
        &[
            (0, Some(IntentState::Dead)),
            (1, Some(IntentState::Unknown)),
        ],
    );
    assert_eq!(s, MergedState::InFlight, "control: one node not heard");
}

#[test]
fn one_mined_is_landed() {
    let s = NodeClient::merged_state(
        &[0, 1],
        &[(0, Some(IntentState::Dead)), (1, Some(IntentState::Mined))],
    );
    assert_eq!(s, MergedState::Landed { by: vec![1] });
    assert!(!s.is_terminal());
}

#[tokio::test]
async fn reads_fail_over() {
    let (b, _) = gateway(Arc::new(|_, _| (200, json!({"trades": []})))).await;
    let cl = client(&[("http://127.0.0.1:9", None), (&b, None)]);
    assert_eq!(cl.dex_trades(1, 0).await.unwrap(), json!({"trades": []}));
    let (refuse, _) = gateway(Arc::new(|_, _| (400, json!({"error": "unknown market"})))).await;
    let cl = client(&[(&refuse, None), (&b, None)]);
    assert_eq!(
        cl.dex_trades(1, 0).await.unwrap_err().code(),
        "NodeRefused",
        "a refusal is the node's answer, not a failover"
    );
}

/// T13 S14: a route goes under the gateway's path prefix with the gateway's query kept, so two gateways under one host with
/// different prefixes reach their own routes; a submit route's 2xx without the job's `status` is no answer of the node's.
/// Controls: a duplicate's 200 with its stored state is `Queued`; `queued_202_and_duplicate_200`.
#[tokio::test]
async fn a_route_keeps_the_gateways_prefix_and_a_submit_2xx_needs_the_status() {
    let (g, seen) = gateway(queued()).await;
    let (a, b) = (format!("{g}/a/"), format!("{g}/b?k=1"));
    let c = client(&[(&a, None), (&b, None)]);
    c.submit_op_at(0, 1, &op()).await.unwrap();
    c.submit_op_at(1, 1, &op()).await.unwrap();
    let paths: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.path.clone())
        .collect();
    assert_eq!(paths, ["/a/v1/op", "/b/v1/op?k=1"]);
    let (r, seen) = gateway(Arc::new(|_, _| (200, json!({"markets": []})))).await;
    client(&[(&format!("{r}/p?k=1"), None)])
        .dex_markets(7)
        .await
        .unwrap();
    assert_eq!(
        seen.lock().unwrap()[0].path,
        "/p/v1/dex/markets?k=1&chain=7"
    );
    let (h, _) = gateway(Arc::new(|_, _| (200, json!({"ok": true})))).await;
    let o = client(&[(&h, None)])
        .submit_op_at(0, 1, &op())
        .await
        .unwrap();
    assert!(matches!(o, NodeOutcome::Unreachable(_)), "{o:?}");
    let (d, _) = gateway(Arc::new(|_, _| (200, json!({"status": "mined"})))).await;
    let o = client(&[(&d, None)])
        .submit_op_at(0, 1, &op())
        .await
        .unwrap();
    assert!(
        matches!(o, NodeOutcome::Queued { status: 200, .. }),
        "control: {o:?}"
    );
}

// ---------------------------------------------------------------- the PQZ verifier client (owner 2026-11-19, C1)

fn verifiers(urls: &[&str], policy: Policy) -> scaas_rpc::node::VerifierClient {
    let e = urls
        .iter()
        .map(|u| Endpoint::new(u, Class::Named, None, None).unwrap())
        .collect();
    scaas_rpc::node::VerifierClient::new(NodeList::new(e, policy, 5_000, 5_000, 10_000).unwrap())
        .unwrap()
}

/// A verifier's signed answer: an answer row's text (VWF-0008) with these values.
fn signed(epoch: u64, valid_until: u64, sig: &str) -> Value {
    let m = json!({
        "token": "0x5cA00000000000000000000000000000000000C2",
        "chainId": 31337,
        "proofSystemId": format!("0x{}", "9c".repeat(32)),
        "statementHash": format!("0x{}", "11".repeat(32)),
        "proofHash": format!("0x{}", "22".repeat(32)),
        "pqzVerifierEpoch": epoch,
        "validUntil": valid_until,
    });
    fake_verifier::answer(&m, "0x", sig)
}

/// Both routes answer `a`.
fn answers(a: Value) -> Answer {
    Arc::new(move |path, _| match path {
        "/v1/pqz-verdict" | "/v1/pqz-verdict/probe" => (200, a.clone()),
        _ => (404, json!({"error": "UNKNOWN_ROUTE"})),
    })
}

fn verdict(epoch: u64) -> Answer {
    answers(signed(epoch, 99, &format!("0x{epoch:02x}")))
}

#[tokio::test]
async fn verifier_routes_bodies_and_failover() {
    // the first verifier unreachable (503 BUSY), the second answers: failover takes the second, the body byte for byte
    let (busy, seen_busy) = gateway(Arc::new(|_, _| fake_verifier::error("BUSY"))).await;
    let (good, seen) = gateway(verdict(7)).await;
    let c = verifiers(&[&busy, &good], Policy::Failover);
    let req = json!({"token": "0x00000000000000000000000000000000000000aa", "entry": "UAPqzTransferSingle", "proof": "0x01"});
    let v = c.verdict(&req).await.unwrap();
    assert_eq!(v["pqzVerdict"]["pqzVerifierEpoch"], 7);
    let first = seen.lock().unwrap()[0].clone();
    assert_eq!(first.path, "/v1/pqz-verdict");
    assert_eq!(first.body, serde_json::to_vec(&req).unwrap());
    assert_eq!(seen_busy.lock().unwrap().len(), 1);
    assert_eq!(
        c.probe(&req).await.unwrap()["pqzVerdict"]["pqzVerifierEpoch"],
        7
    );
    assert_eq!(seen.lock().unwrap()[1].path, "/v1/pqz-verdict/probe");
    // not an object: Argument, nothing sent
    assert_eq!(c.verdict(&json!([1])).await.unwrap_err().code(), "Argument");
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_verifier_refusal_is_final_under_failover() {
    // a 4xx is the verifier's named refusal: never asked of the next one
    let (no, _) = gateway(Arc::new(|_, _| fake_verifier::error("VERDICT_ZERO"))).await;
    let (good, seen) = gateway(verdict(1)).await;
    let c = verifiers(&[&no, &good], Policy::Failover);
    let e = c.verdict(&json!({"a": 1})).await.unwrap_err();
    assert!(
        matches!(&e, RpcError::NodeRefused { code, .. } if code == "VERDICT_ZERO"),
        "{e:?}"
    );
    assert!(seen.lock().unwrap().is_empty());
    // every one unreachable: EndpointAllFailed
    let (down, _) = gateway(Arc::new(|_, _| (500, json!({})))).await;
    let c = verifiers(&[&down], Policy::Failover);
    assert_eq!(
        c.verdict(&json!({"a": 1})).await.unwrap_err().code(),
        "EndpointAllFailed"
    );
}

const ROUTES: [&str; 2] = ["verdict", "probe"];

/// The strict-majority answer of `urls` on `route`; its error, or a panic naming `at`.
async fn ask(urls: &[&String], route: &str) -> Result<Value, RpcError> {
    let urls: Vec<&str> = urls.iter().map(|u| u.as_str()).collect();
    let c = verifiers(&urls, Policy::StrictMajority);
    if route == "probe" {
        c.probe(&json!({"a": 1})).await
    } else {
        c.verdict(&json!({"a": 1})).await
    }
}

async fn agreed(urls: &[&String], route: &str, at: &str) -> Value {
    ask(urls, route)
        .await
        .unwrap_or_else(|e| panic!("{at}, {route}: no majority: {e:?}"))
}

async fn refused(urls: &[&String], route: &str, at: &str) -> RpcError {
    match ask(urls, route).await {
        Err(e) => e,
        Ok(v) => panic!("{at}, {route}: a majority: {v}"),
    }
}

#[tokio::test]
async fn verifier_strict_majority_compares_the_verdict() {
    // the control: three equal answers reach a majority, on each route
    let (a, _) = gateway(verdict(3)).await;
    let (a2, _) = gateway(verdict(3)).await;
    let (a3, _) = gateway(verdict(3)).await;
    for route in ROUTES {
        let v = agreed(&[&a, &a2, &a3], route, "control").await;
        assert_eq!(v["pqzVerdict"]["pqzVerifierEpoch"], 3, "control, {route}");
    }
    // three verifiers of one key: two equal verdicts (their signatures differ) are a majority
    let (b, _) = gateway(answers(signed(3, 99, "0xff"))).await;
    let (c3, _) = gateway(verdict(4)).await;
    for route in ROUTES {
        let v = agreed(&[&a, &b, &c3], route, "two signatures").await;
        assert_eq!(v["pqzVerdict"]["pqzVerifierEpoch"], 3, "{route}");
    }
    // F14: two verifiers whose clocks differ set another `validUntil`: still a majority; M3: the group's median answer
    let (d, _) = gateway(answers(signed(3, 98, "0xee"))).await;
    for route in ROUTES {
        let v = agreed(&[&d, &a], route, "two clocks").await;
        assert_eq!(
            v["pqzVerdict"]["validUntil"], 99,
            "of two the later (the median of an even group is its upper), {route}"
        );
    }
    // Q14: three honest replicas of one mldsa65 key and three clocks (an ML-DSA signature is randomized): a majority, the
    // answer returned the one with the middle `validUntil`, whatever the order; M3: a replica whose clock is behind (a
    // verdict already expired) does not decide
    let (late, _) = gateway(answers(signed(3, 10, "0xdd"))).await;
    let (b3, _) = gateway(verdict(3)).await;
    for route in ROUTES {
        for order in [[&late, &d, &b3], [&d, &late, &b3], [&b3, &d, &late]] {
            let v = agreed(&order, route, "three clocks").await;
            assert_eq!(
                (
                    &v["pqzVerdict"]["validUntil"],
                    &v["pqzVerdictSig"]["signature"]
                ),
                (&json!(98), &json!("0xee")),
                "the median, whatever the order, {route}"
            );
        }
    }
    // a replica whose other verdict fields differ does not count: two of three disagree and the third refuses
    let (no, _) = gateway(Arc::new(|_, _| fake_verifier::error("VERDICT_ZERO"))).await;
    let mut other = signed(3, 99, "0x03");
    other["pqzVerdict"]["statementHash"] = format!("0x{}", "33".repeat(32)).into();
    let (o, _) = gateway(answers(other)).await;
    for route in ROUTES {
        for (x, y, at) in [(&a, &c3, "another epoch"), (&a, &o, "another statement")] {
            let e = refused(&[x, y, &no], route, at).await;
            assert!(
                matches!(
                    e,
                    RpcError::EndpointNoMajority {
                        n: 3,
                        need: 2,
                        largest: 1,
                        ..
                    }
                ),
                "{at}, {route}: {e:?}"
            );
        }
    }
}

/// `EndpointNoMajority` with `largest` one and exactly `malformed` failures `AnswerMalformed`.
fn no_majority(e: RpcError, malformed: usize, at: &str) {
    match e {
        RpcError::EndpointNoMajority {
            largest, failures, ..
        } => {
            let m = failures
                .iter()
                .filter(|f| f.kind == scaas_rpc::FailureKind::AnswerMalformed)
                .count();
            assert_eq!((largest, m), (1, malformed), "{at}: {failures:?}");
        }
        e => panic!("{at}: {e:?}"),
    }
}

#[tokio::test]
async fn a_verifier_answer_without_a_well_formed_verdict_is_no_vote() {
    let (good, _) = gateway(verdict(3)).await;
    // Q14: two 2xx answers without `pqzVerdict` (different bodies), and two whose `pqzVerdict` holds only `validUntil`
    // (different expiries) beside a well-formed `pqzVerdictSig`, so only the verdict's content refuses them; each beside
    // one good answer
    let bare = |n: u64| answers(json!({"serves": true, "epoch": n}));
    let expiry = |t: u64| {
        let mut a = signed(3, t, "0x01");
        a["pqzVerdict"] = json!({"validUntil": t});
        answers(a)
    };
    let (x1, _) = gateway(bare(1)).await;
    let (x2, _) = gateway(bare(2)).await;
    let (y1, _) = gateway(expiry(98)).await;
    let (y2, _) = gateway(expiry(99)).await;
    for route in ROUTES {
        for (p, q, what) in [(&x1, &x2, "no pqzVerdict"), (&y1, &y2, "only validUntil")] {
            let e = refused(&[p, q, &good], route, what).await;
            no_majority(e, 2, &format!("{what}, {route}"));
        }
    }
    // an answer missing any one verdict field, or with one unreadable as its type, is not counted: two such and one good
    let bad: [(&str, Value); 7] = [
        ("token", json!("0x5ca0")),
        ("chainId", json!("0xzz")),
        ("proofSystemId", json!(format!("0x{}", "9c".repeat(31)))),
        ("statementHash", json!(7)),
        ("proofHash", json!(format!("0x{}", "2g".repeat(32)))),
        ("pqzVerifierEpoch", json!(u64::from(u32::MAX) + 1)),
        ("validUntil", json!("soon")),
    ];
    for route in ROUTES {
        for (f, v) in &bad {
            for missing in [true, false] {
                let mut m = signed(3, 99, "0x05");
                if missing {
                    m["pqzVerdict"].as_object_mut().unwrap().remove(*f);
                } else {
                    m["pqzVerdict"][*f] = v.clone();
                }
                let (g1, _) = gateway(answers(m.clone())).await;
                let (g2, _) = gateway(answers(m)).await;
                let at = format!("{f} {}", if missing { "missing" } else { "unreadable" });
                let e = refused(&[&g1, &g2, &good], route, &at).await;
                no_majority(e, 2, &format!("{at}, {route}"));
            }
        }
    }
    // the control: the same three with the two answers well formed
    let (g1, _) = gateway(answers(signed(3, 98, "0x06"))).await;
    let (g2, _) = gateway(answers(signed(3, 97, "0x07"))).await;
    for route in ROUTES {
        let v = agreed(&[&g1, &g2, &good], route, "control").await;
        assert_eq!(v["pqzVerdict"]["pqzVerifierEpoch"], 3, "control, {route}");
    }
}

#[tokio::test]
async fn a_verifier_redirect_is_not_followed_and_answers_are_bounded() {
    let (r, _) = gateway(Arc::new(|_, _| (302, json!({})))).await;
    let c = verifiers(&[&r], Policy::Failover);
    assert_eq!(
        c.verdict(&json!({"a": 1})).await.unwrap_err().code(),
        "EndpointAllFailed"
    );
    let big = "x".repeat(scaas_rpc::node::ANSWER_MAX + 1);
    let (g, _) = gateway(Arc::new(move |_, _| (200, json!({"pqzVerdict": big})))).await;
    let c = verifiers(&[&g], Policy::Failover);
    assert_eq!(
        c.verdict(&json!({"a": 1})).await.unwrap_err().code(),
        "EndpointAllFailed"
    );
    // a body above the cap: refused, nothing sent
    let (g, seen) = gateway(verdict(1)).await;
    let c = verifiers(&[&g], Policy::Failover);
    let huge = json!({"proof": "0".repeat(scaas_rpc::node::VERDICT_BODY_MAX)});
    assert_eq!(c.verdict(&huge).await.unwrap_err().code(), "BodyTooLarge");
    assert!(seen.lock().unwrap().is_empty());
}

// ---------------------------------------------------------------- `POST /v1/ops` (plan T28)

fn family_op() -> Value {
    json!({"family": "sui", "contract": "0x2", "from": "0x3", "op_kind": "pay", "payload": "0x01", "signature": "0x02",
        "public_key": null, "auth_kind": "seed", "valid_until": 99})
}

/// Plan T28: `submit_ops` sends `{chain, op}` to `/v1/ops` byte for byte, the same bytes to every selected gateway, merged as
/// `submit_op`'s: one `queued` is queued, a refusal and an unreachable gateway kept apart, never counted as accepting; an op that
/// is not an object is `Argument`, nothing sent.
#[tokio::test]
async fn submit_ops_sends_the_same_bytes_and_merges() {
    let (a, sa) = gateway(Arc::new(|_, _| {
        (
            400,
            json!({"error": "TOKEN_NOT_SERVED", "code": "TOKEN_NOT_SERVED"}),
        )
    }))
    .await;
    let (b, sb) = gateway(Arc::new(|_, _| {
        (202, json!({"status": "queued", "intent_id": "0x77"}))
    }))
    .await;
    let cl = client(&[(&a, None), (&b, None), ("http://127.0.0.1:9", None)]);
    let o = family_op();
    match cl.submit_ops("sui:testnet", &o, Fanout::All).await.unwrap() {
        SubmitOutcome::Queued {
            by,
            refused,
            unreachable,
        } => {
            assert_eq!(by, vec![1]);
            assert_eq!(refused.iter().map(|r| r.0).collect::<Vec<_>>(), vec![0]);
            assert_eq!(unreachable.iter().map(|r| r.0).collect::<Vec<_>>(), vec![2]);
        }
        x => panic!("{x:?}"),
    }
    let want = serde_json::to_vec(&json!({"chain": "sui:testnet", "op": o})).unwrap();
    for s in [sa, sb] {
        let s = s.lock().unwrap()[0].clone();
        assert_eq!((s.path.as_str(), &s.body), ("/v1/ops", &want));
    }
    // only unreachable gateways: not queued, not final
    let o2 = client(&[("http://127.0.0.1:9", None)])
        .submit_ops("sui:testnet", &family_op(), Fanout::All)
        .await
        .unwrap();
    assert!(matches!(o2, SubmitOutcome::NotQueued { .. }), "{o2:?}");
    assert!(!o2.is_terminal());
    let (g, seen) = gateway(queued()).await;
    assert_eq!(
        client(&[(&g, None)])
            .submit_ops_at(0, "sui:testnet", &json!([1]))
            .await
            .unwrap_err()
            .code(),
        "Argument"
    );
    assert!(seen.lock().unwrap().is_empty(), "nothing sent");
    // a 2xx without the job's status is no node answer
    let (h, _) = gateway(Arc::new(|_, _| (200, json!({"ok": true})))).await;
    let x = client(&[(&h, None)])
        .submit_ops_at(0, "sui:testnet", &family_op())
        .await
        .unwrap();
    assert!(matches!(x, NodeOutcome::Unreachable(_)), "{x:?}");
}

/// Review CX-5 (= F-1, C-3): a vote needs the signed answer's shape, `pqzVerdictSig` beside the verdict (`keyData` hex,
/// `signature` non-empty hex, `members` an array), its bytes never compared: a replica that copies the honest content with
/// no signature, and a `validUntil` between the honest two, is no vote and never the answer returned.
#[tokio::test]
async fn a_verifier_answer_without_its_signature_is_no_vote() {
    let (h1, _) = gateway(answers(signed(3, 98, "0xaa"))).await;
    let (h2, _) = gateway(answers(signed(3, 100, "0xbb"))).await;
    let bad: [(&str, Option<Value>); 6] = [
        ("no pqzVerdictSig", None),
        (
            "no signature",
            Some(json!({"keyData": "0x", "members": []})),
        ),
        (
            "an empty signature",
            Some(json!({"keyData": "0x", "signature": "0x", "members": []})),
        ),
        (
            "a signature not hex",
            Some(json!({"keyData": "0x", "signature": "0xzz", "members": []})),
        ),
        (
            "no keyData",
            Some(json!({"signature": "0x01", "members": []})),
        ),
        (
            "no members",
            Some(json!({"keyData": "0x", "signature": "0x01"})),
        ),
    ];
    for route in ROUTES {
        for (what, sig) in &bad {
            let mut liar = signed(3, 99, "0x01");
            match sig {
                None => {
                    liar.as_object_mut().unwrap().remove("pqzVerdictSig");
                }
                Some(s) => liar["pqzVerdictSig"] = s.clone(),
            }
            let (l, _) = gateway(answers(liar)).await;
            let v = agreed(&[&h1, &l, &h2], route, what).await;
            assert_ne!(
                v["pqzVerdict"]["validUntil"], 99,
                "{what}, {route}: the liar returned"
            );
            // two such beside one honest answer: no majority, both malformed
            let (l2, _) = gateway(answers({
                let mut x = signed(3, 97, "0x02");
                match sig {
                    None => {
                        x.as_object_mut().unwrap().remove("pqzVerdictSig");
                    }
                    Some(s) => x["pqzVerdictSig"] = s.clone(),
                }
                x
            }))
            .await;
            no_majority(refused(&[&l, &h1, &l2], route, what).await, 2, what);
        }
    }
}

/// Review C-2: a `uint256` field is read up to its largest value (78 decimal digits), and refused above it.
#[tokio::test]
async fn a_verifier_uint256_is_read_to_its_width() {
    let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    let over = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
    let mut m = signed(3, 99, "0x01");
    m["pqzVerdict"]["chainId"] = max.into();
    let (a, _) = gateway(answers(m.clone())).await;
    let (b, _) = gateway(answers(m.clone())).await;
    for route in ROUTES {
        agreed(&[&a, &b], route, "chainId 2^256 - 1").await;
    }
    m["pqzVerdict"]["chainId"] = over.into();
    let (c, _) = gateway(answers(m.clone())).await;
    let (d, _) = gateway(answers(m)).await;
    for route in ROUTES {
        let e = refused(&[&c, &d], route, "chainId 2^256").await;
        assert!(
            matches!(e, RpcError::EndpointNoMajority { largest: 0, .. }),
            "{route}: {e:?}"
        );
    }
}

// ---------------------------------------------------------------- the Zether pool's door (zether-pool L4 Task 18)

const POOL: [u8; 20] = [0xaa; 20];

fn pool_object() -> Value {
    json!({"token": format!("0x{}", "aa".repeat(20)), "design": "zether",
        "relayer": format!("0x{}{}", "00".repeat(12), "11".repeat(20)),
        "fee_min": {"withdraw": "2", "withdraw_hidden": "5", "deposit_hidden": "0"},
        "fee0_entries": ["mtxPoolRagequit"]})
}

fn announced(objects: Value) -> Value {
    json!({"chain": 22779, "pool_tokens": objects})
}

/// ZAP-0089: every field of the token's object read by name, the relayer a native id, each minimum its own.
#[test]
fn pool_announce_read_by_name() {
    let mut relayer = [0u8; 32];
    relayer[12..].fill(0x11);
    let other = json!({"token": format!("0x{}", "bb".repeat(20)), "design": "zether"});
    let pqz = json!({"token": format!("0x{}", "aa".repeat(20)), "design": "pqz", "relayers": []});
    let t = zether_pool_token(&announced(json!([other, pqz, pool_object()])), &POOL)
        .unwrap()
        .unwrap();
    assert_eq!(t.relayer, relayer);
    assert_eq!(
        (
            t.fee_min.withdraw,
            t.fee_min.withdraw_hidden,
            t.fee_min.deposit_hidden
        ),
        (Some(2), Some(5), Some(0))
    );
    assert_eq!(t.fee0_entries, ["mtxPoolRagequit"]);
    // an entry that is no fee token: its key absent, the others announced
    let mut one = pool_object();
    one["fee_min"].as_object_mut().unwrap().remove("withdraw");
    let t = zether_pool_token(&announced(json!([one])), &POOL)
        .unwrap()
        .unwrap();
    assert_eq!(
        (t.fee_min.withdraw, t.fee_min.withdraw_hidden),
        (None, Some(5))
    );
    // a fee recipient that is unset: 32 zero bytes
    let mut unset = pool_object();
    unset["relayer"] = json!(format!("0x{}", "00".repeat(32)));
    let t = zether_pool_token(&announced(json!([unset])), &POOL)
        .unwrap()
        .unwrap();
    assert_eq!(t.relayer, [0; 32]);
    // a gateway that serves no pool token, or not this one
    assert_eq!(zether_pool_token(&json!({"chain": 1}), &POOL), Ok(None));
    assert_eq!(
        zether_pool_token(&announced(json!([pool_object()])), &[1; 20]),
        Ok(None)
    );
}

/// ZPX-0015: the taxed payment's minimum is token base units (above a `u64`) and its hidden fee's account any UA, zero and
/// absent alike none; a form of neither is refused.
#[test]
fn zpool_tax_announce_fields() {
    let read = |min: Option<Value>, ua: Option<Value>| {
        let mut o = pool_object();
        if let Some(v) = min {
            o["fee_min"]["pay_with_tax"] = v;
        }
        if let Some(v) = ua {
            o["hidden_fee_ua"] = v;
        }
        zether_pool_token(&announced(json!([o])), &POOL)
            .map(|t| t.map(|t| (t.fee_min.pay_with_tax, t.hidden_fee_ua)))
    };
    let id = |b: &str| Some(json!(format!("0x{}", b.repeat(32))));
    assert_eq!(read(None, None), Ok(Some((None, None))));
    let above = u128::from(u64::MAX) + 1;
    assert_eq!(
        read(Some(json!(above.to_string())), id("7c")),
        Ok(Some((Some(above), Some([0x7c; 32]))))
    );
    assert_eq!(read(None, id("00")), Ok(Some((None, None))));
    let max = u128::MAX.to_string();
    assert_eq!(
        read(Some(json!(max)), None),
        Ok(Some((Some(u128::MAX), None)))
    );
    let over = "340282366920938463463374607431768211456";
    for min in [json!(over), json!(7), json!("-1"), json!("0x7"), json!("")] {
        let e = read(Some(min.clone()), None);
        assert_eq!(e, Err(FailureKind::AnswerMalformed), "{min}");
    }
    let short = format!("0x{}", "7c".repeat(20));
    for ua in [json!(short), json!("7c".repeat(32)), json!(1)] {
        let e = read(None, Some(ua.clone()));
        assert_eq!(e, Err(FailureKind::AnswerMalformed), "{ua}");
    }
}

/// A missing required field, an unknown one and a value out of form are each refused; the object as it was is the control.
#[test]
fn pool_announce_refuses_a_malformed_object() {
    let read = |o: Value| zether_pool_token(&announced(json!([o])), &POOL);
    assert!(read(pool_object()).unwrap().is_some(), "control");
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut o = pool_object();
        f(&mut o);
        read(o)
    };
    for k in ["design", "relayer", "fee_min", "fee0_entries"] {
        let r = edit(&|o| {
            o.as_object_mut().unwrap().remove(k);
        });
        assert_eq!(r, Err(FailureKind::AnswerMalformed), "without {k}");
    }
    type Edit<'a> = (&'a str, &'a dyn Fn(&mut Value));
    let bad: [Edit; 9] = [
        ("an unknown field", &|o| o["lane"] = json!("0x01")),
        ("an unknown minimum", &|o| o["fee_min"]["fee"] = json!("1")),
        ("a minimum as a number", &|o| {
            o["fee_min"]["withdraw"] = json!(2)
        }),
        ("a signed minimum", &|o| {
            o["fee_min"]["withdraw"] = json!("+2")
        }),
        ("an empty minimum", &|o| {
            o["fee_min"]["withdraw"] = json!("")
        }),
        ("a minimum above 64 bits", &|o| {
            o["fee_min"]["withdraw"] = json!("18446744073709551616")
        }),
        ("an address in place of the native id", &|o| {
            o["relayer"] = json!(format!("0x{}", "11".repeat(20)))
        }),
        ("an id that is no native one", &|o| {
            o["relayer"] = json!(format!("0x{}", "11".repeat(32)))
        }),
        ("an entry that is no string", &|o| {
            o["fee0_entries"] = json!([1])
        }),
    ];
    for (what, f) in bad {
        assert_eq!(edit(f), Err(FailureKind::AnswerMalformed), "{what}");
    }
    assert_eq!(
        zether_pool_token(&announced(json!([pool_object(), pool_object()])), &POOL),
        Err(FailureKind::AnswerMalformed),
        "the token twice"
    );
    assert_eq!(
        zether_pool_token(&announced(json!({})), &POOL),
        Err(FailureKind::AnswerMalformed),
        "no list"
    );
}

fn pqz_object() -> Value {
    json!({"token": format!("0x{}", "aa".repeat(20)), "design": "pqz",
        "relayers": [format!("0x{}", "11".repeat(20)), format!("0x{}", "12".repeat(20))],
        "fee_min": {"fee": "2", "feeHidden": "5", "feeA": "3", "feeB": "1", "feeL": "4"},
        "release_margin_blocks": 6, "fee0_entries": ["mtxPoolDepositComplete"]})
}

/// PQP-0128: every field by its name, beside the other design's object of the same token; each fault alone refused.
#[test]
fn pqz_pool_announce_read_by_name_or_refused() {
    let read = |o: Value| pqz_pool_token(&announced(json!([pool_object(), o])), &POOL);
    let t = read(pqz_object()).unwrap().unwrap();
    assert_eq!(t.relayers, [[0x11; 20], [0x12; 20]]);
    let m = t.fee_min;
    assert_eq!(
        [m.fee, m.fee_hidden, m.fee_a, m.fee_b, m.fee_l],
        [Some(2), Some(5), Some(3), Some(1), Some(4)]
    );
    assert_eq!(t.release_margin_blocks, 6);
    assert_eq!(t.fee0_entries, ["mtxPoolDepositComplete"]);
    let mut one = pqz_object();
    one["fee_min"].as_object_mut().unwrap().remove("feeB");
    assert_eq!(read(one).unwrap().unwrap().fee_min.fee_b, None);
    // the other design's object alone, and none named
    let other = announced(json!([pool_object()]));
    assert_eq!(pqz_pool_token(&other, &POOL), Ok(None));
    for k in [
        "relayers",
        "fee_min",
        "release_margin_blocks",
        "fee0_entries",
    ] {
        let mut o = pqz_object();
        o.as_object_mut().unwrap().remove(k);
        assert_eq!(read(o), Err(FailureKind::AnswerMalformed), "without {k}");
    }
    type Edit<'a> = (&'a str, &'a dyn Fn(&mut Value));
    let bad: [Edit; 6] = [
        ("an unknown field", &|o| o["relayer"] = json!("0x01")),
        ("an unknown minimum", &|o| {
            o["fee_min"]["withdraw"] = json!("1")
        }),
        ("a minimum as a number", &|o| {
            o["fee_min"]["feeL"] = json!(4)
        }),
        ("a relayer of 32 bytes", &|o| {
            o["relayers"] = json!([format!("0x{}", "11".repeat(32))])
        }),
        ("the zero relayer", &|o| {
            o["relayers"] = json!([format!("0x{}", "00".repeat(20))])
        }),
        ("a negative margin", &|o| {
            o["release_margin_blocks"] = json!(-1)
        }),
    ];
    for (what, f) in bad {
        let mut o = pqz_object();
        f(&mut o);
        assert_eq!(read(o), Err(FailureKind::AnswerMalformed), "{what}");
    }
    let twice = announced(json!([pqz_object(), pqz_object()]));
    assert_eq!(
        pqz_pool_token(&twice, &POOL),
        Err(FailureKind::AnswerMalformed)
    );
}

/// An announce above the answer cap is refused before it is parsed.
#[tokio::test]
async fn pool_announce_over_the_cap_refused() {
    let sized = |n: usize| -> Answer {
        Arc::new(move |_, _| {
            let mut o = pool_object();
            o["fee0_entries"] = json!(["x".repeat(n)]);
            (200, json!({"chains": [announced(json!([o]))]}))
        })
    };
    let (small, _) = gateway(sized(16)).await;
    let (large, _) = gateway(sized(ANSWER_MAX)).await;
    let c = client(&[(&small, None), (&large, None)]);
    assert!(c.gateway_at(0).await.is_ok(), "control");
    match c.gateway_at(1).await.unwrap_err() {
        RpcError::EndpointAllFailed { last: Some(f), .. } => {
            assert_eq!(f.kind, FailureKind::AnswerTooLarge)
        }
        e => panic!("{e:?}"),
    }
}

/// ZAP-0090: the body carries the id beside the op, to the gateways named and to no other.
#[tokio::test]
async fn pool_op_posted_with_its_id_to_the_named_gateways() {
    let (a, sa) = gateway(queued()).await;
    let (b, sb) = gateway(queued()).await;
    let c = client(&[(&a, None), (&b, None)]);
    let id = format!("0x{}", "cd".repeat(32));
    let out = c.submit_pool_op(22779, &op(), &id, &[1]).await.unwrap();
    assert!(matches!(out, SubmitOutcome::Queued { by, .. } if by == [1]));
    assert!(sa.lock().unwrap().is_empty(), "the other gateway");
    let s = sb.lock().unwrap()[0].clone();
    assert_eq!(
        (s.path.as_str(), String::from_utf8(s.body).unwrap()),
        (
            "/v1/op",
            format!(
                r#"{{"chain":22779,"intent_id":"{id}","op":{}}}"#,
                serde_json::to_string(&op()).unwrap()
            )
        )
    );
    // both: the same bytes
    c.submit_pool_op(22779, &op(), &id, &[0, 1]).await.unwrap();
    assert_eq!(sa.lock().unwrap()[0].body, sb.lock().unwrap()[1].body);
    // no gateway, one not in the list, an id out of form: refused, nothing sent
    for (to, id) in [
        (&[][..], id.as_str()),
        (&[2][..], &id),
        (&[0][..], "i1"),
        (&[0][..], "0x\",\"op\":{}"),
    ] {
        let e = c.submit_pool_op(22779, &op(), id, to).await.unwrap_err();
        assert_eq!(e.code(), "Argument", "{to:?} {id}");
    }
    assert_eq!(
        (sa.lock().unwrap().len(), sb.lock().unwrap().len()),
        (1, 2),
        "nothing more sent"
    );
}

/// ZAP-0091: the job's state and its reason, by the id asked; an unknown id is none; an answer of another id or of no state is
/// malformed.
#[tokio::test]
async fn intent_status_read_with_its_reason() {
    let id = format!("0x{}", "cd".repeat(32));
    let other = format!("0x{}", "ce".repeat(32));
    let answers = [
        (
            200,
            json!({"intent_id": id, "state": "queued", "reason": "POOL_ROOT_STALE", "updated_at": 1}),
        ),
        (200, json!({"intent_id": id, "state": "mined"})),
        (404, json!({"code": "NOT_FOUND"})),
        (200, json!({"intent_id": other, "state": "dead"})),
        (200, json!({"intent_id": id})),
        (503, json!({"error": "BUSY"})),
    ];
    let mut urls = vec![];
    for (s, v) in answers {
        let want = format!("/v1/intents/{id}");
        let (u, _) = gateway(Arc::new(move |p, _| {
            assert_eq!(p, want);
            (s, v.clone())
        }))
        .await;
        urls.push(u);
    }
    let refs: Vec<_> = urls.iter().map(|u| (u.as_str(), None)).collect();
    let c = client(&refs);
    let got = |s: &str, r: Option<&str>| {
        Some(IntentStatus {
            state: s.into(),
            reason: r.map(String::from),
        })
    };
    assert_eq!(
        c.intent_at(0, &id).await.unwrap(),
        got("queued", Some("POOL_ROOT_STALE"))
    );
    assert_eq!(c.intent_at(1, &id).await.unwrap(), got("mined", None));
    assert_eq!(c.intent_at(2, &id).await.unwrap(), None, "unknown");
    for i in [3, 4, 5] {
        let e = c.intent_at(i, &id).await.unwrap_err();
        assert_eq!(e.code(), "EndpointAllFailed", "{i}");
    }
    assert_eq!(
        c.intent_at(0, "../gateway").await.unwrap_err().code(),
        "Argument"
    );
}
