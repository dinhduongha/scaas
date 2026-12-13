// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T21 (a): Cosmos on the family client (spec §5.3): the adapter's CometBFT reads (a `result`, an error kept whole)
//! and its REST GET and POST (each answer's status and JSON, an empty body `null`) copied onto `scaas_rpc::cosmos::Cosmos`,
//! the bounds; (b) the REST gateways' failover identity (`node_info`'s network) and floor (the latest block's height).
#![cfg(feature = "cosmos")]
mod common;
use common::*;
use scaas_rpc::cosmos::Cosmos;
use scaas_rpc::family::{Client, FamilyError};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// A CometBFT RPC and REST gateway in one, at height `height` of chain `chain`: `status`, a failing `block`, the REST
/// `node_info` and latest block, a smart query that answers 400 with its code, a simulate whose body is empty.
async fn node(height: u64, chain: &'static str) -> String {
    serve(axum::Router::new().fallback(move |uri: axum::http::Uri| async move {
        let p = uri.path().to_string();
        let ok = |v: Value| (axum::http::StatusCode::OK, serde_json::to_vec(&v).unwrap());
        match p.as_str() {
            "/status" => ok(json!({"result": {"node_info": {"network": chain}, "sync_info": {"latest_block_height": height.to_string()}}})),
            "/block" => ok(json!({"error": {"code": -32603, "message": "height 99 must be less than or equal to the current blockchain height"}})),
            // review T26 B-10: a 200 with neither `result` nor `error`, and one whose `result` is null
            "/block_results" => ok(json!({})),
            "/validators" => ok(json!({"jsonrpc": "2.0", "result": null})),
            "/cosmos/base/tendermint/v1beta1/node_info" => ok(json!({"default_node_info": {"network": chain}})),
            "/cosmos/base/tendermint/v1beta1/blocks/latest" => ok(json!({"block": {"header": {"height": height.to_string()}}})),
            "/cosmos/tx/v1beta1/simulate" => (axum::http::StatusCode::OK, Vec::new()),
            // the gateway's answer to a refused simulate: a 500 with its code
            "/cosmos/tx/v1beta1/txs" => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, serde_json::to_vec(&json!({"code": 2, "message": "payload expired"})).unwrap()),
            _ => (axum::http::StatusCode::BAD_REQUEST, serde_json::to_vec(&json!({"code": 2, "message": "query wasm contract failed"})).unwrap()),
        }
    }))
    .await
}

fn cosmos(rpc: &[&str], rest: &[&str]) -> Cosmos {
    let l = |u: &[&str]| {
        Client::of_urls(&u.iter().map(|s| s.to_string()).collect::<Vec<_>>(), None).unwrap()
    };
    Cosmos::new(l(rpc), l(rest), "scaas-1")
}

/// The adapter's reads: a CometBFT `result`, its error object whole; a REST answer's status and JSON (a 4xx is an answer),
/// an empty body `null`.
#[tokio::test]
async fn the_cometbft_and_rest_reads() {
    let u = node(7, "scaas-1").await;
    let n = cosmos(&[&u], &[&u]);
    assert_eq!(
        n.rpc_at(0, "status").await.unwrap()["sync_info"]["latest_block_height"],
        "7"
    );
    match n.rpc_at(0, "block?height=99").await.unwrap_err() {
        FamilyError::Rpc { error, .. } => assert_eq!(error["code"], -32603),
        e => panic!("{e:?}"),
    }
    // review T26 B-10 (CLI-RPC-0007): an answer without its `result` is the endpoint's malformed answer, never a null result
    for path in ["block_results?height=7", "validators"] {
        match n.rpc_at(0, path).await.unwrap_err() {
            FamilyError::Failure(f) => {
                assert_eq!(f.kind, scaas_rpc::FailureKind::AnswerMalformed, "{path}")
            }
            e => panic!("{path}: {e:?}"),
        }
    }
    let (s, v) = n
        .rest
        .get(0, "/cosmwasm/wasm/v1/contract/x/smart/e30=")
        .await
        .unwrap();
    assert_eq!((s, v["code"].as_u64()), (400, Some(2)));
    assert_eq!(
        n.rest
            .post(0, "/cosmos/tx/v1beta1/simulate", &json!({}))
            .await
            .unwrap(),
        (200, Value::Null)
    );
    let (s, v) = n
        .rest
        .post(0, "/cosmos/tx/v1beta1/txs", &json!({}))
        .await
        .unwrap();
    assert_eq!(
        (s, v["code"].as_u64()),
        (500, Some(2)),
        "a 5xx's JSON is the gateway's answer (a refused simulate)"
    );
}

/// F5 over Cosmos's shapes: a REST answer of 16 MiB + 1 is the endpoint's failure. Control: a small one is read.
#[tokio::test]
async fn a_cosmos_answer_above_16_mib_is_refused() {
    async fn big(len: usize) -> String {
        serve(axum::Router::new().fallback(move || async move {
            let mut b = serde_json::to_vec(&json!({"account": {}})).unwrap();
            b.resize(len, b' ');
            b
        }))
        .await
    }
    // T24.8 (fixture correction): endpoint 0 passes its identity before its reads; the bound is read on endpoint 1
    let u = big((16 << 20) + 1).await;
    let e = cosmos(&[&u], &[DOWN, &u])
        .rest
        .get(1, "/x")
        .await
        .unwrap_err();
    assert!(
        e.to_string().contains("AnswerTooLarge") || e.to_string().contains("above"),
        "{e}"
    );
    let u = big(100).await;
    assert_eq!(
        cosmos(&[&u], &[DOWN, &u])
            .rest
            .get(1, "/x")
            .await
            .unwrap()
            .0,
        200,
        "control"
    );
}

/// (b) the REST gateways' failover: one of another chain id is dropped, one behind the height endpoint 0 showed is skipped.
#[tokio::test]
async fn the_failover_drops_another_network_and_skips_an_endpoint_behind() {
    let (other, behind, good) = (
        node(100, "other-1").await,
        node(10, "scaas-1").await,
        node(100, "scaas-1").await,
    );
    let n = cosmos(&[&good], &[DOWN, &other, &behind, &good]);
    n.rest.client.pool().saw_block(100);
    let seen: Arc<Mutex<Vec<usize>>> = Default::default();
    let a = n
        .rest
        .client
        .failover(&n.rest, |i| {
            let seen = seen.clone();
            async move {
                seen.lock().unwrap().push(i);
                Ok::<usize, scaas_rpc::pool::ReadError>(i)
            }
        })
        .await
        .unwrap();
    assert_eq!((a.endpoint, seen.lock().unwrap().clone()), (3, vec![3]));
    assert_eq!(n.rest.client.pool().identity_of(1), Some(false));
}

/// SDK plan T24.cosmos: `get_at_height` sends `x-cosmos-block-height` (the gateway answers from that block's state); `get`
/// sends none (control).
#[tokio::test]
async fn a_rest_read_at_a_height_sends_the_height_header() {
    let u = serve(axum::Router::new().fallback(
        |uri: axum::http::Uri, h: axum::http::HeaderMap| async move {
            let v = match uri.path() {
                "/cosmos/base/tendermint/v1beta1/node_info" => {
                    json!({"default_node_info": {"network": "scaas-1"}})
                }
                _ => json!({"height": h.get("x-cosmos-block-height").map(|v| v.to_str().unwrap())}),
            };
            serde_json::to_vec(&v).unwrap()
        },
    ))
    .await;
    let n = cosmos(&[&u], &[&u]);
    let (s, v) = n.rest.get_at_height(0, "/x", 4242).await.unwrap();
    assert_eq!((s, v["height"].as_str()), (200, Some("4242")));
    assert_eq!(
        n.rest.get(0, "/x").await.unwrap().1["height"],
        Value::Null,
        "control"
    );
}

// ------------------------------------------------------------ the first block's hash (chain-uid-derived T7b, NET-ALL-0022)
//
// Recorded 2026-12-03 from Cosmos Hub (`cosmoshub-4`, genesis `initial_height` 5200791, CometBFT 0.38), read-only GETs, trimmed
// to the fields read, under `tests/fixtures/cosmos/`:
// - `comet_block_initial.json`, `rest_block_initial.json`: a public archive node's two lists, CometBFT
//   `https://rpc.cosmoshub-4-archive.citizenweb3.com/block?height=5200791` and REST
//   `https://api.cosmoshub-4-archive.citizenweb3.com/cosmos/base/tendermint/v1beta1/blocks/5200791`: the same 32 bytes, hex on
//   the one and base64 on the other, the same on two reads;
// - `comet_pruned.json`, `rest_pruned.json`: pruned nodes asked for 5200791, `https://cosmos-rpc.publicnode.com/block?height=5200791`
//   and `https://cosmos-rest.publicnode.com/cosmos/base/tendermint/v1beta1/blocks/5200791` (HTTP 500 both, CometBFT's JSON-RPC
//   error `-32603` with `data` "height 5200791 is not available, lowest height is <b>", REST `{code: 2, message}` the same text);
// - `comet_above_head.json`, `rest_above_head.json`: the archive node asked above its head (height 999999999): CometBFT HTTP 500
//   `-32603` "… must be less than or equal to the current blockchain height …", REST HTTP 400 `{code: 3, …}`.
// The height-0 rows below are the archive node's answers to height 0 on the same date (CometBFT HTTP 500 `-32603`, REST HTTP 500
// `code` 2).

/// The Hub's first block: its height and its hash.
const HUB_HEIGHT: u64 = 5200791;
const HUB_FIRST: &str = "1455A0C15AC49BB506992EC85A3CD4D32367E53A087689815E01A524231C3ADF";
/// A Hub node's head (above the first block).
const HUB_HEAD: u64 = 30000000;

fn hex32(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn recorded(name: &str) -> Value {
    serde_json::from_str(match name {
        "comet" => include_str!("fixtures/cosmos/comet_block_initial.json"),
        "rest" => include_str!("fixtures/cosmos/rest_block_initial.json"),
        "comet-pruned" => include_str!("fixtures/cosmos/comet_pruned.json"),
        "rest-pruned" => include_str!("fixtures/cosmos/rest_pruned.json"),
        "comet-above-head" => include_str!("fixtures/cosmos/comet_above_head.json"),
        "rest-above-head" => include_str!("fixtures/cosmos/rest_above_head.json"),
        _ => unreachable!(),
    })
    .unwrap()
}

/// What a Hub node answers at the initial height: the block with this hash (hex, any length: REST gets the same bytes in
/// base64), or an error answer on each list (CometBFT's status and body, REST's status and body).
#[derive(Clone)]
enum At {
    Block(&'static str),
    Error(u16, Value, u16, Value),
}

/// A pruned node's answers at the initial height (recorded).
fn pruned_at() -> At {
    At::Error(500, recorded("comet-pruned"), 500, recorded("rest-pruned"))
}

/// The error answer `text` on both lists, in the recorded shapes: CometBFT's JSON-RPC error at HTTP 500 (`-32603`, the text in
/// `data`), REST's `{code, message}` at HTTP 500 with `code`.
fn error_text(text: &str, code: u64) -> At {
    At::Error(
        500,
        json!({"jsonrpc": "2.0", "id": -1, "error": {"code": -32603, "message": "Internal error", "data": text}}),
        500,
        json!({"code": code, "message": text, "details": []}),
    )
}

/// A Hub node serving its first block with hash `first` (hex), the recorded answers' shape; `None`: a pruned node.
async fn hub(first: Option<&'static str>) -> String {
    hub_at(first.map_or_else(pruned_at, At::Block), HUB_HEAD).await
}

/// A Hub node (both lists in one) at head `head`, answering `at` at the initial height; every other height is the recorded
/// pruned answer (which names 5200791, so it states nothing about another height: no block 1).
async fn hub_at(at: At, head: u64) -> String {
    serve(axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let at = at.clone();
        async move {
            use base64::Engine as _;
            let (p, q) = (uri.path().to_string(), uri.query().unwrap_or_default().to_string());
            let code = |s: u16| axum::http::StatusCode::from_u16(s).unwrap();
            let ok = |v: Value| (axum::http::StatusCode::OK, serde_json::to_vec(&v).unwrap());
            let err = |s: u16, v: &Value| (code(s), serde_json::to_vec(v).unwrap());
            let first = format!("/cosmos/base/tendermint/v1beta1/blocks/{HUB_HEIGHT}");
            match (p.as_str(), &at) {
                ("/status", _) => ok(json!({"result": {"node_info": {"network": "cosmoshub-4"}, "sync_info": {"latest_block_height": head.to_string()}}})),
                ("/block", At::Block(h)) if q == format!("height={HUB_HEIGHT}") => {
                    let mut v = recorded("comet");
                    v["result"]["block_id"]["hash"] = (*h).into();
                    ok(v)
                }
                ("/block", At::Error(s, v, _, _)) if q == format!("height={HUB_HEIGHT}") => err(*s, v),
                ("/block", _) => err(500, &recorded("comet-pruned")),
                ("/cosmos/base/tendermint/v1beta1/node_info", _) => ok(json!({"default_node_info": {"network": "cosmoshub-4"}})),
                ("/cosmos/base/tendermint/v1beta1/blocks/latest", _) => ok(json!({"block": {"header": {"height": head.to_string()}}})),
                (x, At::Block(h)) if x == first => {
                    let mut v = recorded("rest");
                    v["block_id"]["hash"] = base64::engine::general_purpose::STANDARD.encode(unhex(h)).into();
                    ok(v)
                }
                (x, At::Error(_, _, s, v)) if x == first => err(*s, v),
                _ => err(500, &recorded("rest-pruned")),
            }
        }
    }))
    .await
}

/// Another first block under the same chain id (a chain restarted from an exported genesis keeps its id).
const OTHER_FIRST: &str = "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB";

fn hub_client(rpc: &[&str], rest: &[&str]) -> Cosmos {
    let l = |u: &[&str]| {
        Client::of_urls(&u.iter().map(|s| s.to_string()).collect::<Vec<_>>(), None).unwrap()
    };
    Cosmos::new(l(rpc), l(rest), "cosmoshub-4").with_genesis(HUB_HEIGHT, hex32(HUB_FIRST))
}

/// The endpoint that answers a failover over the CometBFT list, else `None`.
async fn comet_reads(n: &Cosmos) -> Option<usize> {
    n.rpc
        .failover(
            n,
            |i| async move { Ok::<usize, scaas_rpc::pool::ReadError>(i) },
        )
        .await
        .ok()
        .map(|a| a.endpoint)
}

/// The endpoint that answers a failover over the REST list, else `None`.
async fn rest_reads(n: &Cosmos) -> Option<usize> {
    n.rest
        .client
        .failover(&n.rest, |i| async move {
            Ok::<usize, scaas_rpc::pool::ReadError>(i)
        })
        .await
        .ok()
        .map(|a| a.endpoint)
}

/// The recorded answers: CometBFT's hex and REST's base64 are the same 32 bytes, the configured first block; the pruned answers
/// name the initial height and a lowest height above it.
#[test]
fn the_recorded_first_block_is_one_hash_on_both_lists() {
    use base64::Engine as _;
    let c = recorded("comet");
    let r = recorded("rest");
    assert_eq!(
        c["result"]["block"]["header"]["height"],
        HUB_HEIGHT.to_string()
    );
    assert_eq!(r["block"]["header"]["height"], HUB_HEIGHT.to_string());
    assert_eq!(c["result"]["block_id"]["hash"], HUB_FIRST);
    let b = base64::engine::general_purpose::STANDARD
        .decode(r["block_id"]["hash"].as_str().unwrap())
        .unwrap();
    assert_eq!(b, hex32(HUB_FIRST));
    for t in [
        recorded("comet-pruned")["error"]["data"].clone(),
        recorded("rest-pruned")["message"].clone(),
    ] {
        assert!(
            t.as_str()
                .unwrap()
                .starts_with("height 5200791 is not available, lowest height is "),
            "{t}"
        );
    }
}

/// A chain whose first block is at its `initial_height` (5 200 791 here; the node serves no block 1) is identified by that
/// block on both lists; a pruned node (its answer states the block is below its lowest height) is this chain by its chain id,
/// the chain profile constant (CLI-RPC-0003).
#[tokio::test]
async fn the_first_block_at_the_initial_height_identifies_both_lists() {
    let (good, pruned) = (hub(Some(HUB_FIRST)).await, hub(None).await);
    for u in [&good, &pruned] {
        let n = hub_client(&[u], &[u]);
        assert!(n.rpc_at(0, "status").await.is_ok(), "{u}");
        assert!(
            n.rest
                .get(0, "/cosmos/base/tendermint/v1beta1/node_info")
                .await
                .is_ok(),
            "{u}"
        );
        assert_eq!(n.rpc.pool().identity_of(0), Some(true), "{u}");
        assert_eq!(n.rest.client.pool().identity_of(0), Some(true), "{u}");
    }
}

/// The CometBFT list: an endpoint with the right chain id and another first block is dropped; the right one answers.
#[tokio::test]
async fn a_cometbft_endpoint_of_another_first_block_is_dropped() {
    let (other, good) = (hub(Some(OTHER_FIRST)).await, hub(Some(HUB_FIRST)).await);
    let n = hub_client(&[DOWN, &other, &good], &[&good]);
    assert_eq!(comet_reads(&n).await, Some(2));
    assert_eq!(n.rpc.pool().identity_of(1), Some(false));
    // endpoint 0 of another first block answers nothing
    assert!(hub_client(&[&other], &[&good])
        .rpc_at(0, "status")
        .await
        .is_err());
}

/// The REST list: a gateway with the right chain id and another first block is dropped; the right one answers.
#[tokio::test]
async fn a_rest_gateway_of_another_first_block_is_dropped() {
    let (other, good) = (hub(Some(OTHER_FIRST)).await, hub(Some(HUB_FIRST)).await);
    let n = hub_client(&[&good], &[DOWN, &other, &good]);
    assert_eq!(rest_reads(&n).await, Some(2));
    assert_eq!(n.rest.client.pool().identity_of(1), Some(false));
    assert!(hub_client(&[&good], &[&other])
        .rest
        .get(0, "/cosmos/base/tendermint/v1beta1/node_info")
        .await
        .is_err());
}

/// The predecessor under the same chain id (head `HUB_HEIGHT - 1`, the recorded above-head answers at the initial height).
async fn predecessor() -> String {
    hub_at(
        At::Error(
            500,
            recorded("comet-above-head"),
            400,
            recorded("rest-above-head"),
        ),
        HUB_HEIGHT - 1,
    )
    .await
}

/// The CometBFT list: an endpoint of the right chain id whose head (`status`) is below the initial height is not this chain:
/// dropped; the right one behind it answers.
#[tokio::test]
async fn a_cometbft_endpoint_whose_head_is_below_the_initial_height_is_dropped() {
    let (old, good) = (predecessor().await, hub(Some(HUB_FIRST)).await);
    let n = hub_client(&[DOWN, &old, &good], &[&good]);
    assert_eq!(comet_reads(&n).await, Some(2));
    assert_eq!(n.rpc.pool().identity_of(1), Some(false));
}

/// The REST list: a gateway of the right chain id answering `code` 3 with its head (`blocks/latest`) below the initial height is
/// not this chain: dropped; the right one behind it answers.
#[tokio::test]
async fn a_rest_gateway_whose_head_is_below_the_initial_height_is_dropped() {
    let (old, good) = (predecessor().await, hub(Some(HUB_FIRST)).await);
    let n = hub_client(&[&good], &[DOWN, &old, &good]);
    assert_eq!(rest_reads(&n).await, Some(2));
    assert_eq!(n.rest.client.pool().identity_of(1), Some(false));
}

/// Any other answer at the initial height leaves the identity unread on both lists (asked again; the read fails over to the right
/// endpoint behind it): a 503 `code` 14, the recorded height-0 text, a lowest height equal to the height asked, the pruned text
/// naming another height, a REST `code` 14 carrying the pruned text, an error body without `code`, an above-head answer from a
/// node whose head is above the initial height, a hash of 31 or 33 bytes.
#[tokio::test]
async fn an_unexplained_error_leaves_the_identity_unread() {
    let unavailable = json!({"code": 14, "message": "unavailable", "details": []});
    let pruned_text = "height 5200791 is not available, lowest height is 33618735";
    let rows = [
        (
            "503 code 14",
            At::Error(503, unavailable.clone(), 503, unavailable),
            HUB_HEAD,
        ),
        (
            "height 0",
            error_text("height must be greater than 0, but got 0", 2),
            HUB_HEAD,
        ),
        (
            "lowest height equals the height asked",
            error_text(
                "height 5200791 is not available, lowest height is 5200791",
                2,
            ),
            HUB_HEAD,
        ),
        (
            "the pruned text of another height",
            error_text(
                "height 5200790 is not available, lowest height is 5200791",
                2,
            ),
            HUB_HEAD,
        ),
        (
            "REST code 14 with the pruned text",
            At::Error(
                503,
                json!({"code": 14, "message": "unavailable"}),
                503,
                json!({"code": 14, "message": pruned_text, "details": []}),
            ),
            HUB_HEAD,
        ),
        (
            "an error body without code",
            At::Error(
                502,
                json!({"message": "bad gateway"}),
                502,
                json!({"message": "bad gateway"}),
            ),
            HUB_HEAD,
        ),
        (
            "above head, the head above the initial height",
            At::Error(
                500,
                recorded("comet-above-head"),
                400,
                recorded("rest-above-head"),
            ),
            HUB_HEAD,
        ),
        ("a 31-byte hash", At::Block(&HUB_FIRST[..62]), HUB_HEAD),
        (
            "a 33-byte hash",
            At::Block("1455A0C15AC49BB506992EC85A3CD4D32367E53A087689815E01A524231C3ADF00"),
            HUB_HEAD,
        ),
    ];
    let good = hub(Some(HUB_FIRST)).await;
    for (name, at, head) in rows {
        let u = hub_at(at, head).await;
        let n = hub_client(&[DOWN, &u, &good], &[DOWN, &u, &good]);
        assert_eq!(comet_reads(&n).await, Some(2), "CometBFT: {name}");
        assert_eq!(n.rpc.pool().identity_of(1), None, "CometBFT: {name}");
        assert_eq!(rest_reads(&n).await, Some(2), "REST: {name}");
        assert_eq!(n.rest.client.pool().identity_of(1), None, "REST: {name}");
    }
}
