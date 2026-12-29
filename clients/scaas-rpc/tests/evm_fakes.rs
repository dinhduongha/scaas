// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T4: `EvmPool` against fake endpoints. The bounds through the alloy providers (F5), the first-endpoint reads (F4), and the
//! node's `chain::tests` copied with their names (F17; the node keeps its own as wiring tests).
mod common;
use alloy::primitives::{Address, Bytes, B256, U256};
use common::*;
use scaas_rpc::evm::{classify, is_contract, EvmPool, Shared, SimError};
use scaas_rpc::{NodeList, Policy, Purpose};
use serde_json::{json, Value};
use std::sync::atomic::Ordering::SeqCst;

fn list(urls: &[&str], timeout_ms: u64, slow_ms: u64) -> NodeList {
    let e = urls
        .iter()
        .map(|u| scaas_rpc::Endpoint::named(u).unwrap())
        .collect();
    NodeList::new(e, Policy::Failover, timeout_ms, slow_ms, 60_000).unwrap()
}

/// The node's pool for chain 296 (shared head and failover total), pinned to [`genesis`].
fn node_pool(urls: &[&str]) -> EvmPool {
    node_pool_with(urls, Some(uid()), Shared::default(), 30_000, 120_000)
}

fn node_pool_with(
    urls: &[&str],
    pin: Option<B256>,
    shared: Shared,
    timeout_ms: u64,
    slow_ms: u64,
) -> EvmPool {
    EvmPool::connect(list(urls, timeout_ms, slow_ms), 296, pin)
        .unwrap()
        .with_shared(shared)
}

/// The SDK's pool: every endpoint identity-checked.
fn sdk_pool(urls: &[&str], timeout_ms: u64) -> EvmPool {
    EvmPool::connect(list(urls, timeout_ms, timeout_ms), 296, Some(uid())).unwrap()
}

fn five() -> Bytes {
    Bytes::from(U256::from(5).to_be_bytes::<32>().to_vec())
}

async fn call(c: &EvmPool) -> Result<Bytes, SimError> {
    c.call_tx(
        alloy::rpc::types::TransactionRequest::default()
            .to(Address::ZERO)
            .input(Bytes::new().into()),
        alloy::eips::BlockNumberOrTag::Latest,
    )
    .await
}

/// An endpoint whose `eth_getCode` answer is `body` (raw bytes, `chunked` or announced), chain id and block 0 as [`fake_rpc`].
async fn code_answer(body: fn(&Value) -> Vec<u8>, chunked: bool) -> String {
    let b0 = block(0, genesis());
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(r): axum::Json<Value>| {
            let b0 = b0.clone();
            async move {
                let small = |v: Value| {
                    axum::body::Body::from(
                        serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": r["id"], "result": v}))
                            .unwrap(),
                    )
                };
                let out = match r["method"].as_str() {
                    Some("eth_chainId") => small(json!("0x128")),
                    Some("eth_getBlockByNumber") => small(b0),
                    Some("eth_blockNumber") => small(json!("0x10")),
                    _ if chunked => {
                        let all = body(&r);
                        let parts: Vec<Result<Vec<u8>, std::io::Error>> =
                            all.chunks(1 << 16).map(|c| Ok(c.to_vec())).collect();
                        axum::body::Body::from_stream(futures::stream::iter(parts))
                    }
                    _ => axum::body::Body::from(body(&r)),
                };
                axum::response::Response::builder()
                    .header("content-type", "application/json")
                    .body(out)
                    .unwrap()
            }
        }),
    );
    serve(app).await
}

/// A JSON-RPC answer of exactly `len` bytes: `{"jsonrpc":"2.0","id":…,"result":"0x"}` padded with spaces.
fn answer_of_len(r: &Value, len: usize) -> Vec<u8> {
    let mut b =
        serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": r["id"], "result": "0x6001"})).unwrap();
    b.resize(len, b' ');
    b
}

const CAP: usize = 16 << 20;

#[tokio::test]
async fn an_evm_answer_above_the_cap_is_that_endpoints_failure() {
    let (good, _) = fake_rpc(|r| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x10"}),
        _ => json!({"result": "0x6002"}),
    })
    .await;
    for chunked in [false, true] {
        let big = code_answer(|r| answer_of_len(r, CAP + 1), chunked).await;
        assert_eq!(
            sdk_pool(&[&big, &good], 30_000)
                .code(Address::ZERO)
                .await
                .unwrap(),
            Bytes::from(vec![0x60, 0x02]),
            "fails over to endpoint 1 (chunked {chunked})"
        );
        let e = sdk_pool(&[&big], 30_000)
            .code(Address::ZERO)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, SimError::Transport(t) if t.contains("AnswerTooLarge") || t.contains("above")),
            "{e}"
        );
    }
}

#[tokio::test]
async fn an_evm_answer_of_depth_65_is_too_deep() {
    // the answer object is depth 1: a result nested 64 deep is depth 65
    let deep = code_answer(
        |r| {
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"result":{}{}}}"#,
                r["id"],
                "[".repeat(64),
                "]".repeat(64)
            )
            .into_bytes()
        },
        false,
    )
    .await;
    let e = sdk_pool(&[&deep], 30_000)
        .code(Address::ZERO)
        .await
        .unwrap_err();
    assert!(
        matches!(&e, SimError::Transport(t) if t.contains("AnswerTooDeep")),
        "{e}"
    );
    let ok = code_answer(
        |r| {
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"result":{}{}}}"#,
                r["id"],
                "[".repeat(63),
                "]".repeat(63)
            )
            .into_bytes()
        },
        false,
    )
    .await;
    let e = sdk_pool(&[&ok], 30_000)
        .code(Address::ZERO)
        .await
        .unwrap_err();
    assert!(
        !matches!(&e, SimError::Transport(t) if t.contains("AnswerTooDeep")),
        "control: depth 64 reaches the parser: {e}"
    );
}

#[tokio::test]
async fn an_evm_answer_at_the_cap_is_read() {
    let at = code_answer(|r| answer_of_len(r, CAP), true).await;
    assert_eq!(
        sdk_pool(&[&at], 30_000).code(Address::ZERO).await.unwrap(),
        Bytes::from(vec![0x60, 0x01])
    );
}

#[tokio::test]
async fn the_lane_nonce_fee_and_receipt_never_fail_over() {
    let stuck = hung().await;
    let (good, good_n) = fake_rpc(|r| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x10"}),
        Some("eth_getTransactionCount") => json!({"result": "0x7"}),
        Some("eth_getTransactionReceipt") => json!({"result": null}),
        Some("eth_getTransactionByHash") => json!({"result": null}),
        Some("eth_feeHistory") => json!({"result": {"oldestBlock": "0x1", "baseFeePerGas": ["0x7", "0x7"], "gasUsedRatio": [0.5],
            "reward": [["0x1"]]}}),
        Some("eth_maxPriorityFeePerGas") => json!({"result": "0x1"}),
        Some("eth_gasPrice") => json!({"result": "0x8"}),
        _ => json!({"result": "0x0"}),
    }).await;
    let p = sdk_pool(&[&stuck, &good], 300);
    let a = Address::repeat_byte(1);
    assert!(p.first_pending_nonce(a).await.is_err());
    assert!(p.first_nonce_at(a).await.is_err());
    assert!(p.first_fees().await.is_err());
    assert!(p.first_receipt(B256::ZERO).await.is_err());
    assert!(p.first_tx_fees(B256::ZERO).await.is_err());
    assert_eq!(p.first_finalized_number().await, None);
    assert_eq!(good_n.load(SeqCst), 0, "endpoint 1 is never asked");
    // control: the SDK's failover reads move to it
    assert_eq!(p.pending_nonce(a, Purpose::Plain).await.unwrap(), 7);
    assert!(p.fees(Purpose::Plain).await.unwrap().max_fee_per_gas >= 1);
    assert_eq!(p.receipt(B256::ZERO).await.unwrap(), None);
    assert!(good_n.load(SeqCst) > 0);
}

/// T13 S8: the same with endpoint 0 of this chain (its identity answered) failing each lane read: still never endpoint 1. Since
/// T13 S3 the hung endpoint 0 above fails at its identity, before the read, so it alone no longer shows where the read goes.
#[tokio::test]
async fn the_lane_reads_never_fail_over_from_an_endpoint_0_of_this_chain() {
    let (busy, _) =
        fake_rpc(|_| json!({"error": {"code": -32000, "message": "upstream unavailable"}})).await;
    let (good, good_n) = fake_rpc(|r| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x10"}),
        Some("eth_getTransactionCount") => json!({"result": "0x7"}),
        _ => json!({"result": null}),
    })
    .await;
    let p = sdk_pool(&[&busy, &good], 2_000);
    let a = Address::repeat_byte(1);
    assert!(p.first_pending_nonce(a).await.is_err());
    assert!(p.first_nonce_at(a).await.is_err());
    assert!(p.first_fees().await.is_err());
    assert!(p.first_receipt(B256::ZERO).await.is_err());
    assert!(p.first_tx_fees(B256::ZERO).await.is_err());
    assert_eq!(good_n.load(SeqCst), 0, "endpoint 1 is never asked");
    assert_eq!(
        p.pending_nonce(a, Purpose::Plain).await.unwrap(),
        7,
        "control: a failover read moves on"
    );
}

/// The node's `chain_reads_fail_over_on_transport_errors_never_on_a_revert`, on `EvmPool`.
#[tokio::test]
async fn chain_reads_fail_over_on_transport_errors_never_on_a_revert() {
    let (good, good_n) = fake_rpc(|r| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x64"}),
        Some("eth_getLogs") => json!({"result": []}),
        _ => json!({"result": format!("0x{:064x}", 5)}),
    })
    .await;
    let (busy, busy_n) =
        fake_rpc(|_| json!({"error": {"code": -32000, "message": "header not found"}})).await;
    let (rev, rev_n) = fake_rpc(
        |_| json!({"error": {"code": 3, "message": "execution reverted", "data": "0xdeadbeef"}}),
    )
    .await;
    assert_eq!(call(&node_pool(&[&good])).await.unwrap(), five(), "control");
    assert_eq!(
        call(&node_pool(&[DOWN, &good])).await.unwrap(),
        five(),
        "the first endpoint down"
    );
    assert_eq!(
        call(&node_pool(&[&busy, &good])).await.unwrap(),
        five(),
        "an error answer that is no revert"
    );
    assert_eq!(busy_n.load(SeqCst), 1);
    let before = good_n.load(SeqCst);
    assert!(
        matches!(
            call(&node_pool(&[&rev, &good])).await,
            Err(SimError::Revert(_))
        ),
        "a revert is final"
    );
    assert_eq!(
        (rev_n.load(SeqCst), good_n.load(SeqCst)),
        (1, before),
        "the next endpoint is never asked after a revert"
    );
    assert!(
        matches!(
            call(&node_pool(&[DOWN, &busy])).await,
            Err(SimError::Transport(_))
        ),
        "all down"
    );
    let (stale, stale_n) = fake_rpc(|r| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x10"}),
        _ => json!({"error": {"code": 3, "message": "execution reverted", "data": "0xdeadbeef"}}),
    })
    .await;
    let (level, _) = fake_rpc(|r| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x10"}),
        _ => json!({"result": format!("0x{:064x}", 5)}),
    })
    .await;
    let fresh = node_pool(&[DOWN, &stale]);
    assert_eq!(fresh.seen_head(), 0);
    assert!(
        matches!(call(&fresh).await, Err(SimError::Transport(e)) if e.contains("decides nothing")),
        "head 0: requeue"
    );
    let at_head = node_pool(&[DOWN, &stale]);
    at_head.saw_block(0x10);
    assert!(
        matches!(call(&at_head).await, Err(SimError::Transport(e)) if e.contains("decides nothing")),
        "at the head too"
    );
    assert!(
        matches!(call(&node_pool(&[&stale])).await, Err(SimError::Revert(_))),
        "control: the first endpoint's revert is final"
    );
    let shared = Shared::default();
    let lane = node_pool_with(
        &[DOWN, &level],
        Some(uid()),
        shared.clone(),
        30_000,
        120_000,
    );
    let venue = node_pool_with(
        &[DOWN, &level],
        Some(uid()),
        shared.clone(),
        30_000,
        120_000,
    );
    assert_eq!(
        call(&venue).await.unwrap(),
        five(),
        "control: at the head, its answer is used"
    );
    assert_eq!(
        (venue.failover_answers(), lane.failover_answers()),
        (1, 0),
        "a failover answer is counted, per pool"
    );
    assert_eq!(shared.failover.load(SeqCst), 1, "and per table, for health");
    let first = node_pool(&[&level]);
    call(&first).await.unwrap();
    assert_eq!(
        first.failover_answers(),
        0,
        "control: the first endpoint's answer is not"
    );
    assert_eq!(
        venue.seen_head(),
        0,
        "a failover endpoint's own head raises nothing"
    );
    lane.saw_block(0x11);
    let before = stale_n.load(SeqCst);
    assert!(matches!(call(&venue).await, Err(SimError::Transport(e)) if e.contains("behind 17")));
    let behind = node_pool(&[DOWN, &stale]);
    behind.saw_block(0x11);
    assert!(
        matches!(call(&behind).await, Err(SimError::Transport(e)) if e.contains("behind")),
        "stale: requeue, never final"
    );
    assert_eq!(stale_n.load(SeqCst) - before, 1, "only its head was read");
    let (headless, _) = fake_rpc(|r| match r["method"].as_str() {
        Some("eth_blockNumber") => {
            json!({"error": {"code": -32000, "message": "header not found"}})
        }
        _ => json!({"error": {"code": 3, "message": "execution reverted", "data": "0xdeadbeef"}}),
    })
    .await;
    assert!(
        matches!(
            call(&node_pool(&[DOWN, &headless])).await,
            Err(SimError::Transport(_))
        ),
        "a failover endpoint whose head is unread answers nothing"
    );
    let answer = |r: &Value| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x64"}),
        _ => json!({"result": format!("0x{:064x}", 5)}),
    };
    for (id, zero) in [(1, genesis()), (296, B256::repeat_byte(0x61))] {
        let (other, other_n) = fake_rpc_on(answer, id, zero).await;
        let c = node_pool(&[DOWN, &other]);
        for _ in 0..2 {
            assert!(
                matches!(call(&c).await, Err(SimError::Transport(e)) if e.contains("not chain 296"))
            );
        }
        assert_eq!(
            other_n.load(SeqCst),
            0,
            "nothing but its chain id and block 0 was asked"
        );
        assert_eq!(c.pool().identity_of(1), Some(false), "dropped, once");
    }
    let (same, _) = fake_rpc(answer).await;
    let c = node_pool_with(&[DOWN, &same], None, Shared::default(), 30_000, 120_000);
    assert!(matches!(call(&c).await, Err(SimError::Transport(e)) if e.contains("unreadable")));
    assert_eq!(c.pool().identity_of(1), None, "not kept");
    let (first, _) = fake_rpc(|_| json!({"error": {"code": -32000, "message": "busy"}})).await;
    let c = node_pool_with(&[&first, &same], None, Shared::default(), 30_000, 120_000);
    assert_eq!(
        call(&c).await.unwrap(),
        five(),
        "the first endpoint's block 0 matches"
    );
    let mute = serve(axum::Router::new().route("/", axum::routing::post(|axum::Json(r): axum::Json<Value>| async move {
        axum::Json(match r["method"].as_str() {
            Some("eth_chainId") => json!({"jsonrpc": "2.0", "id": r["id"], "error": {"code": -32000, "message": "busy"}}),
            Some("eth_blockNumber") => json!({"jsonrpc": "2.0", "id": r["id"], "result": "0x64"}),
            _ => json!({"jsonrpc": "2.0", "id": r["id"], "result": format!("0x{:064x}", 5)}),
        })
    }))).await;
    let c = node_pool(&[DOWN, &mute]);
    assert!(
        matches!(call(&c).await, Err(SimError::Transport(e)) if e.contains("chain id unreadable")),
        "unread chain id: not used"
    );
    assert_eq!(c.pool().identity_of(1), None, "not kept");
    let c = node_pool(&[&busy, &good]);
    let before = good_n.load(SeqCst);
    assert!(c
        .logs_since(Address::ZERO, B256::ZERO, 10)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        good_n.load(SeqCst) - before,
        3,
        "its head check, eth_blockNumber and eth_getLogs, all on the good endpoint"
    );
    assert_eq!(
        c.seen_head(),
        0,
        "a failover endpoint's head in a log read raises nothing"
    );
    let c = node_pool(&[&good]);
    c.logs_since(Address::ZERO, B256::ZERO, 10).await.unwrap();
    assert_eq!(
        c.seen_head(),
        0x64,
        "control: the first endpoint's head does"
    );
}

/// The node's `an_unspent_nonce_on_a_failover_answer_is_unread`, its pool part: a view answered by a failover endpoint moves the
/// failover counter (the node reads "not spent" as no verdict then); the first endpoint's answer does not.
#[tokio::test]
async fn an_unspent_nonce_on_a_failover_answer_is_unread() {
    let (unspent, _) = fake_rpc(|r| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x10"}),
        _ => json!({"result": format!("0x{:064x}", 3)}),
    })
    .await;
    let first = node_pool(&[&unspent]);
    let mark = first.failover_answers();
    call(&first).await.unwrap();
    assert_eq!(
        first.failover_answers(),
        mark,
        "control: the first endpoint's answer"
    );
    let over = node_pool(&[DOWN, &unspent]);
    let mark = over.failover_answers();
    call(&over).await.unwrap();
    assert_eq!(
        over.failover_answers(),
        mark + 1,
        "a failover endpoint answered"
    );
}

/// An RPC at head 12,288 whose `eth_getLogs` caps the range at `cap` blocks and answers one log per accepted request, its
/// `blockNumber` the request's `fromBlock` and its `logIndex` the span's length.
fn capped_logs(r: &Value, cap: u64) -> Value {
    let n =
        |v: &Value| u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x3000"}),
        Some("eth_getLogs") => {
            let (from, to) = (
                n(&r["params"][0]["fromBlock"]),
                n(&r["params"][0]["toBlock"]),
            );
            if to - from + 1 > cap {
                return json!({"error": {"code": -32005, "message": format!("query exceeds max block range {cap}")}});
            }
            // T26 B2-4 (fixture correction): the log the filter names (its topic 0), as a real node answers
            json!({"result": [{"address": format!("{:#x}", Address::ZERO), "topics": [format!("{:#x}", B256::ZERO)], "data": "0x",
                "blockNumber": format!("{from:#x}"), "blockHash": format!("{:#x}", B256::repeat_byte(9)),
                "transactionHash": format!("{:#x}", B256::repeat_byte(8)), "transactionIndex": "0x0",
                "logIndex": format!("{:#x}", to - from + 1), "removed": false}]})
        }
        _ => json!({"error": {"code": -32601, "message": "no such method"}}),
    }
}

#[tokio::test]
async fn each_log_span_has_its_own_timeout() {
    async fn slow(delay: u64) -> String {
        let b0 = block(0, genesis());
        serve(axum::Router::new().route(
            "/",
            axum::routing::post(move |axum::Json(r): axum::Json<Value>| {
                let b0 = b0.clone();
                async move {
                    let mut a = match r["method"].as_str() {
                        Some("eth_chainId") => json!({"result": "0x128"}),
                        Some("eth_getBlockByNumber") => json!({"result": b0}),
                        _ => {
                            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                            capped_logs(&r, 2_000)
                        }
                    };
                    a["jsonrpc"] = json!("2.0");
                    a["id"] = r["id"].clone();
                    axum::Json(a)
                }
            }),
        ))
        .await
    }
    let c = |url: &str| node_pool_with(&[url], Some(uid()), Shared::default(), 1_000, 120_000);
    let t = std::time::Instant::now();
    let logs = c(&slow(400).await)
        .logs_since(Address::ZERO, B256::ZERO, 10_000)
        .await
        .unwrap();
    assert!(
        logs.len() >= 3 && t.elapsed() > std::time::Duration::from_millis(1_200),
        "{} spans in {:?}",
        logs.len(),
        t.elapsed()
    );
    assert!(
        c(&slow(2_500).await)
            .logs_since(Address::ZERO, B256::ZERO, 10_000)
            .await
            .is_err(),
        "control: one slow request"
    );
}

#[tokio::test]
async fn a_log_window_is_chunked_for_an_rpc_that_caps_the_range() {
    let spans = |logs: Vec<alloy::rpc::types::Log>| {
        logs.iter()
            .map(|l| (l.block_number.unwrap(), l.log_index.unwrap()))
            .collect::<Vec<_>>()
    };
    let (open, _) = fake_rpc(|r| capped_logs(r, u64::MAX)).await;
    let (capped, _) = fake_rpc(|r| capped_logs(r, 1_000)).await;
    let (stingy, _) = fake_rpc(|r| capped_logs(r, 5)).await;
    let head = 0x3000u64;
    let read = |url: String| async move {
        node_pool(&[&url])
            .logs_since(Address::ZERO, B256::ZERO, 10_000)
            .await
    };
    assert_eq!(
        spans(read(open).await.unwrap()),
        vec![(head - 10_000, 10_001)],
        "control: one request"
    );
    let got = spans(read(capped).await.unwrap());
    let mut at = head - 10_000;
    for (from, len) in &got {
        assert_eq!(*from, at, "contiguous: {got:?}");
        assert!(*len <= 1_000, "within the cap: {got:?}");
        at += len;
    }
    assert_eq!(at, head + 1, "up to the head: {got:?}");
    assert!(got.len() <= 12, "the span grows back to the cap: {got:?}");
    let (wide, _) = fake_rpc(|r| capped_logs(r, 3_000)).await;
    let got = spans(read(wide).await.unwrap());
    assert_eq!(got.iter().map(|x| x.1).sum::<u64>(), 10_001, "{got:?}");
    assert!(
        got.len() <= 8 && got.iter().any(|x| x.1 > 1_000),
        "grows back: {got:?}"
    );
    assert!(
        read(stingy.clone()).await.is_err(),
        "a cap below LOG_SPAN_MIN gives the endpoint up"
    );
    assert!(
        node_pool(&[&stingy])
            .logs_since(Address::ZERO, B256::ZERO, 50)
            .await
            .is_err(),
        "a 51-block window: a tenth is 5, floored at LOG_SPAN_MIN, still refused"
    );
    let (capped2, _) = fake_rpc(|r| capped_logs(r, 1_000)).await;
    assert!(
        !node_pool(&[&stingy, &capped2])
            .logs_since(Address::ZERO, B256::ZERO, 10_000)
            .await
            .unwrap()
            .is_empty(),
        "and the read fails over to the next endpoint"
    );
    let (tight, tight_n) = fake_rpc(|r| capped_logs(r, 400)).await;
    assert!(read(tight).await.is_err());
    assert!(
        tight_n.load(SeqCst) <= 5,
        "head, 10,001, 1,000, 501: given up"
    );
    let n: std::sync::Arc<std::sync::atomic::AtomicUsize> = Default::default();
    let n2 = n.clone();
    let b0 = block(0, genesis());
    let down = serve(axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(r): axum::Json<Value>| {
            let (n2, b0) = (n2.clone(), b0.clone());
            async move {
                if r["method"] == "eth_getLogs" {
                    n2.fetch_add(1, SeqCst);
                    return (
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        axum::Json(json!({})),
                    );
                }
                let result = match r["method"].as_str() {
                    Some("eth_chainId") => json!("0x128"),
                    Some("eth_getBlockByNumber") => b0,
                    _ => json!("0x3000"),
                };
                (
                    axum::http::StatusCode::OK,
                    axum::Json(json!({"jsonrpc": "2.0", "id": r["id"], "result": result})),
                )
            }
        }),
    ))
    .await;
    let (capped3, _) = fake_rpc(|r| capped_logs(r, u64::MAX)).await;
    assert_eq!(
        node_pool(&[&down, &capped3])
            .logs_since(Address::ZERO, B256::ZERO, 10_000)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(n.load(SeqCst), 1, "one request, then the next endpoint");
}

#[tokio::test]
async fn a_hung_endpoint_and_the_block_gas_read_fail_over() {
    let stuck = hung().await;
    let (good, _) = fake_rpc(|r| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x64"}),
        Some("eth_getBlockByNumber") => json!({"result": {"gasLimit": "0x1c9c380"}}),
        _ => json!({"result": format!("0x{:064x}", 5)}),
    })
    .await;
    assert_eq!(
        node_pool(&[&good]).block_gas().await.unwrap().limit,
        30_000_000,
        "control"
    );
    let quick = |urls: &[&str], read: u64, simulate: u64| {
        node_pool_with(urls, Some(uid()), Shared::default(), read, simulate)
    };
    let two = quick(&[&stuck, &good], 500, 500);
    let got = tokio::time::timeout(std::time::Duration::from_secs(20), call(&two)).await;
    assert_eq!(
        got.expect("one timeout, then the next endpoint")
            .unwrap()
            .len(),
        32
    );
    let b0 = block(0, genesis());
    let slow = serve(axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(r): axum::Json<Value>| {
            let b0 = b0.clone();
            async move {
                let result = match r["method"].as_str() {
                    Some("eth_chainId") => json!("0x128"),
                    Some("eth_getBlockByNumber") => b0,
                    Some("eth_estimateGas") => {
                        tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
                        json!("0x5208")
                    }
                    _ => {
                        tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
                        json!("0x")
                    }
                };
                axum::Json(json!({"jsonrpc": "2.0", "id": r["id"], "result": result}))
            }
        }),
    ))
    .await;
    let c = quick(&[&slow], 300, 10_000);
    assert_eq!(
        c.simulate_from(Address::ZERO, Address::ZERO, Bytes::new())
            .await
            .unwrap(),
        21_000,
        "a simulation within its own limit"
    );
    let t = std::time::Instant::now();
    let got = call(&quick(&[&slow], 300, 10_000)).await;
    assert!(
        matches!(&got, Err(SimError::Transport(_)))
            && t.elapsed() < std::time::Duration::from_millis(1_400),
        "control: a read of the same speed times out: {got:?} after {:?}",
        t.elapsed()
    );
    let (busy, _) =
        fake_rpc(|_| json!({"error": {"code": -32000, "message": "header not found"}})).await;
    assert_eq!(
        node_pool(&[&busy, &good]).block_gas().await.unwrap().limit,
        30_000_000,
        "the gas cap's read fails over"
    );
}

#[tokio::test]
async fn an_aborted_execution_is_transport() {
    let (aborted, _) = fake_rpc(
        |_| json!({"error": {"code": -32000, "message": "execution aborted (timeout = 5s)"}}),
    )
    .await;
    let (exec, _) =
        fake_rpc(|_| json!({"error": {"code": -32000, "message": "VM execution error."}})).await;
    let (rev, _) =
        fake_rpc(|_| json!({"error": {"code": 3, "message": "execution reverted"}})).await;
    let (reason, _) = fake_rpc(
        |_| json!({"error": {"code": 3, "message": "execution reverted: timeout elapsed"}}),
    )
    .await;
    let (other, _) =
        fake_rpc(|_| json!({"error": {"code": -32000, "message": "execution timeout aborted"}}))
            .await;
    let (nethermind, _) = fake_rpc(|_| json!({"error": {"code": -32000, "message": "eth_call request was canceled due to enabled timeout."}})).await;
    let c = |u: &str| node_pool(&[u]);
    assert!(matches!(
        call(&c(&aborted)).await,
        Err(SimError::Transport(_))
    ));
    assert!(
        matches!(call(&c(&exec)).await, Err(SimError::Revert(_))),
        "control: an execution error"
    );
    assert!(
        matches!(call(&c(&rev)).await, Err(SimError::Revert(_))),
        "control: a revert"
    );
    assert!(
        matches!(call(&c(&reason)).await, Err(SimError::Revert(_))),
        "a revert whose reason names a timeout"
    );
    assert!(
        matches!(call(&c(&other)).await, Err(SimError::Revert(_))),
        "not the node's phrase: the EVM's"
    );
    assert!(
        matches!(call(&c(&nethermind)).await, Err(SimError::Transport(_))),
        "Nethermind's own timeout"
    );
    let (cancelled, _) = fake_rpc(|_| json!({"error": {"code": -32000, "message": "err: Cancellation Requested (supplied gas 100000000)"}})).await;
    assert!(
        matches!(call(&c(&cancelled)).await, Err(SimError::Transport(_))),
        "the estimate's cancellation"
    );
    assert!(
        matches!(
            c(&cancelled)
                .simulate_from(Address::ZERO, Address::ZERO, Bytes::new())
                .await,
            Err(SimError::Transport(_))
        ),
        "the same through classify_sim"
    );
}

/// NET-ALL-0022: the chain's `chain_uid` is the word derived from block 0's hash and the pool's chain id (296 here); no pin: that
/// word is the chain's; a pin that is another word, the raw block 0 among them, is refused (the raw pin named as such).
#[tokio::test]
async fn chain_uid_is_derived_from_block_zero_and_a_raw_pin_is_refused() {
    let g = B256::repeat_byte(0x42);
    let w = B256::from(scaas_ua::chain_uid(&g.0, 296));
    let b = block(0x2760215, g);
    let url = serve(axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(r): axum::Json<Value>| {
            // T13 point 6 (fixture correction): `eth_chainId` is chain 296's, every other request block 0
            let b = if r["method"] == "eth_chainId" {
                json!("0x128")
            } else {
                b.clone()
            };
            async move { axum::Json(json!({"jsonrpc": "2.0", "id": r["id"], "result": b})) }
        }),
    ))
    .await;
    let c = |u: &str, pin| node_pool_with(&[u], pin, Shared::default(), 30_000, 120_000);
    assert_eq!(
        c(&url, None).uid().await.unwrap(),
        w,
        "no pin: the derived word"
    );
    assert_eq!(c(&url, Some(w)).uid().await.unwrap(), w);
    let e = c(&url, Some(g)).uid().await.unwrap_err().to_string();
    assert!(
        e.contains(&format!(
            "endpoint 0 is not chain 296: the pin is the raw block 0 hash; chain_uid is the derived word {w:#x} (NET-ALL-22)"
        )),
        "{e}"
    );
    let e = c(&url, Some(B256::repeat_byte(1)))
        .uid()
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains(&format!("its block 0 {g:#x} derives {w:#x}, not chain_uid"))
            && !e.contains("raw block 0"),
        "{e}"
    );
    assert_ne!(
        B256::from(scaas_ua::chain_uid(&g.0, 1)),
        w,
        "the chain id is part of the word"
    );
    let pruned = serve(axum::Router::new().route(
        "/",
        axum::routing::post(|axum::Json(r): axum::Json<Value>| async move {
            // T13 point 6 (fixture correction): chain 296's `eth_chainId`, no block
            let result = if r["method"] == "eth_chainId" {
                json!("0x128")
            } else {
                Value::Null
            };
            axum::Json(json!({"jsonrpc": "2.0", "id": r["id"], "result": result}))
        }),
    ))
    .await;
    // T13 S16: a pruned endpoint is never trusted on the pin alone (it named no checkpoint)
    let e = c(&pruned, Some(B256::repeat_byte(1)))
        .uid()
        .await
        .unwrap_err();
    assert!(e.to_string().contains("ChainIdentityUnreadable"), "{e}");
    assert!(c(&pruned, None).uid().await.is_err());
    let d = c(DOWN, Some(w));
    assert!(
        d.uid().await.is_err() && d.uid().await.is_err(),
        "unreachable: not trusted, not kept"
    );
}

/// NET-ALL-0022, `same_chain` without a pin: a second endpoint that serves endpoint 0's block 0 is kept, before `uid` ran (its
/// block 0 against endpoint 0's, raw against raw) and after (the word `uid` kept, derived from it); one of another block 0 is
/// dropped. Endpoint 0 answers block 0 and fails every other read, so each call reaches endpoint 1.
#[tokio::test]
async fn an_unpinned_pool_keeps_an_endpoint_of_the_same_block_zero() {
    let (busy, _) =
        fake_rpc(|_| json!({"error": {"code": -32000, "message": "header not found"}})).await;
    let answer = |_: &Value| json!({"result": format!("0x{:064x}", 5)});
    let (same, _) = fake_rpc(answer).await;
    let (other, _) = fake_rpc_on(answer, 296, B256::repeat_byte(0x61)).await;
    let c = |u: &str| node_pool_with(&[&busy, u], None, Shared::default(), 30_000, 120_000);
    let before = c(&same);
    assert_eq!(
        call(&before).await.unwrap(),
        five(),
        "before uid: raw against raw"
    );
    let after = c(&same);
    assert_eq!(after.uid().await.unwrap(), uid());
    assert_eq!(
        call(&after).await.unwrap(),
        five(),
        "after uid: the kept word"
    );
    assert!(
        call(&c(&other)).await.is_err(),
        "another block 0, before uid"
    );
    let other_after = c(&other);
    other_after.uid().await.unwrap();
    assert!(
        call(&other_after).await.is_err(),
        "another block 0, after uid"
    );
}

/// `is_contract`: code that is not an EIP-7702 designator; `classify`: a revert's data, a "revert" or "execution" message (not a
/// node's own limit) is the EVM's answer, the rest the transport's.
#[test]
fn is_contract_and_classify_cases() {
    assert!(is_contract(&[0x60, 0x00]));
    assert!(!is_contract(&[]));
    let mut d = vec![0xef, 0x01, 0x00];
    d.extend([0u8; 20]);
    assert!(!is_contract(&d), "an EIP-7702 designator is an EOA");
    d.push(0);
    assert!(is_contract(&d), "control: 24 bytes are code");
    let resp = |code: i64, msg: &str, data: Option<&str>| {
        let raw = serde_json::value::to_raw_value(&data.map(|d| json!(d))).unwrap();
        alloy::transports::TransportError::ErrorResp(alloy::rpc::json_rpc::ErrorPayload {
            code,
            message: msg.to_string().into(),
            data: data.map(|_| raw),
        })
    };
    let err_string = "0x08c379a0".to_string()
        + &alloy::hex::encode(alloy::sol_types::SolValue::abi_encode(&"nope".to_string()));
    assert_eq!(
        classify(&resp(3, "execution reverted", Some(&err_string))),
        SimError::Revert("nope".into())
    );
    assert_eq!(
        classify(&resp(-32000, "execution aborted (timeout = 5s)", None)),
        SimError::Transport("execution aborted (timeout = 5s)".into())
    );
    assert_eq!(
        classify(&resp(-32000, "header not found", None)),
        SimError::Transport("header not found".into())
    );
}

// ---------------------------------------------------------------- plan T6: pinned reads, strict majority over fakes

/// A header of the fake chain: block `n`'s hash is `n` as a word (another fork adds `fork`).
fn header_of(n: u64, fork: u64) -> Value {
    block(n, B256::from(U256::from(n + fork)))
}

fn num(v: &Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn strict(urls: &[&str]) -> EvmPool {
    let e = urls
        .iter()
        .map(|u| scaas_rpc::Endpoint::named(u).unwrap())
        .collect();
    EvmPool::connect(
        NodeList::new(e, Policy::StrictMajority, 5_000, 5_000, 20_000).unwrap(),
        296,
        Some(uid()),
    )
    .unwrap()
}

/// A chain at head 0x20 whose storage word is 5, recording each `eth_getStorageAt`'s block parameter.
static PINNED: std::sync::Mutex<Vec<Value>> = std::sync::Mutex::new(Vec::new());
fn pinned_rpc(r: &Value) -> Value {
    match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x20"}),
        Some("eth_getBlockByNumber") => json!({"result": header_of(num(&r["params"][0]), 0)}),
        Some("eth_getStorageAt") => {
            PINNED.lock().unwrap().push(r["params"][2].clone());
            json!({"result": format!("0x{:064x}", 5)})
        }
        _ => json!({"error": {"code": -32601, "message": "no such method"}}),
    }
}

#[tokio::test]
async fn pinned_reads_name_the_block_by_hash() {
    let (a, _) = fake_rpc(pinned_rpc).await;
    let p = sdk_pool(&[&a], 5_000);
    let r = p
        .read_at_block(
            scaas_rpc::pool::BlockChoice::Depth(1),
            Purpose::Plain,
            |at| {
                let p = &p;
                async move { p.storage_at(&at, Address::ZERO, U256::ZERO).await }
            },
        )
        .await
        .unwrap();
    assert_eq!(
        (r.value, r.number, r.hash),
        (U256::from(5), 0x1f, B256::from(U256::from(0x1f)))
    );
    // other tests read this fake too: every storage read it saw named its block by hash
    let seen = PINNED.lock().unwrap().clone();
    let want = json!({"blockHash": format!("{:#x}", B256::from(U256::from(0x1f))), "requireCanonical": true});
    assert!(
        !seen.is_empty() && seen.iter().all(|b| *b == want),
        "EIP-1898: {seen:?}"
    );
}

/// A chain like [`pinned_rpc`]'s whose storage word is 7: an endpoint that lies about state.
fn lying_rpc(r: &Value) -> Value {
    match r["method"].as_str() {
        Some("eth_getStorageAt") => json!({"result": format!("0x{:064x}", 7)}),
        _ => pinned_rpc(r),
    }
}

/// CTR-CHAT-0023 option d (owner 2026-11-23): `read_at_block_agreed` is the agreed read on a failover list. Under failover the
/// first endpoint's lie is the answer (the control); asked agreed, the two honest endpoints outvote it; one endpoint is
/// `Argument`, as a strict-majority list of one.
#[tokio::test]
async fn an_agreed_read_on_a_failover_list_outvotes_one_liar() {
    let (liar, _) = fake_rpc(lying_rpc).await;
    let (a, _) = fake_rpc(pinned_rpc).await;
    let (b, _) = fake_rpc(pinned_rpc).await;
    let p = sdk_pool(&[&liar, &a, &b], 5_000);
    let c = scaas_rpc::pool::BlockChoice::Depth(1);
    let first = p
        .read_at_block(c, Purpose::FeedsDecryption, |at| {
            let p = &p;
            async move { p.storage_at(&at, Address::ZERO, U256::ZERO).await }
        })
        .await
        .unwrap();
    assert_eq!(
        first.value,
        U256::from(7),
        "failover: the first endpoint's answer"
    );
    let r = p
        .read_at_block_agreed(c, Purpose::FeedsDecryption, |at| {
            let p = &p;
            async move { p.storage_at(&at, Address::ZERO, U256::ZERO).await }
        })
        .await
        .unwrap();
    assert_eq!(
        (r.value, r.members.len()),
        (U256::from(5), 2),
        "agreed: the honest two"
    );
    let one = sdk_pool(&[&a], 5_000);
    let e = one
        .read_at_block_agreed(c, Purpose::FeedsDecryption, |at| {
            let p = &one;
            async move { p.storage_at(&at, Address::ZERO, U256::ZERO).await }
        })
        .await
        .unwrap_err();
    assert_eq!(e.code(), "Argument");
}

/// Under failover, endpoint 0's header at the read's block moves between the read and its re-check: its answer is not used
/// (`BlockChanged`); the read runs again, whole, on endpoint 1. Control: endpoint 1 alone answers.
static REORG: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
fn reorging(r: &Value) -> Value {
    match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x20"}),
        Some("eth_getBlockByNumber") => {
            let k = REORG.fetch_add(1, SeqCst);
            json!({"result": header_of(num(&r["params"][0]), if k == 0 { 0 } else { 7 })})
        }
        Some("eth_getStorageAt") => json!({"result": format!("0x{:064x}", 9)}),
        _ => json!({"error": {"code": -32601, "message": "no such method"}}),
    }
}

#[tokio::test]
async fn a_reorg_between_read_and_recheck_is_block_changed() {
    let (moving, _) = fake_rpc(reorging).await;
    let (steady, _) = fake_rpc(pinned_rpc).await;
    let p = sdk_pool(&[&moving, &steady], 5_000);
    let r = p
        .read_at_block(
            scaas_rpc::pool::BlockChoice::Depth(1),
            Purpose::Plain,
            |at| {
                let p = &p;
                async move { p.storage_at(&at, Address::ZERO, U256::ZERO).await }
            },
        )
        .await
        .unwrap();
    assert_eq!(
        (r.value, r.members),
        (U256::from(5), vec![1]),
        "endpoint 0's answer is not used"
    );
}

/// A header that answers another number than asked is that endpoint's failure.
fn wrong_number(r: &Value) -> Value {
    match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x20"}),
        Some("eth_getBlockByNumber") => json!({"result": header_of(num(&r["params"][0]) + 1, 0)}),
        _ => json!({"result": format!("0x{:064x}", 9)}),
    }
}

#[tokio::test]
async fn a_header_that_answers_another_number_is_that_endpoints_failure() {
    let (liar, _) = fake_rpc(wrong_number).await;
    let (steady, _) = fake_rpc(pinned_rpc).await;
    let p = sdk_pool(&[&liar, &steady], 5_000);
    let r = p
        .read_at_block(
            scaas_rpc::pool::BlockChoice::Depth(1),
            Purpose::Plain,
            |at| {
                let p = &p;
                async move { p.storage_at(&at, Address::ZERO, U256::ZERO).await }
            },
        )
        .await
        .unwrap();
    assert_eq!(r.members, vec![1]);
    let only = sdk_pool(&[&liar], 5_000);
    assert!(
        only.read_at_block(
            scaas_rpc::pool::BlockChoice::Depth(1),
            Purpose::Plain,
            |at| {
                let p = &only;
                async move { p.storage_at(&at, Address::ZERO, U256::ZERO).await }
            }
        )
        .await
        .is_err(),
        "alone: no read"
    );
}

/// F14: under strict majority the fee is the need-th highest of the endpoints' values: one endpoint answering a priority fee
/// 10^6 times the others' moves nothing. Control: failover takes the first endpoint's.
fn fee_rpc(prio: u64) -> Value {
    json!({"result": {"oldestBlock": "0x1", "baseFeePerGas": ["0x64", "0x64"], "gasUsedRatio": [0.5], "reward": [[format!("{prio:#x}")]]}})
}
fn fees_low(r: &Value) -> Value {
    if r["method"] == "eth_feeHistory" {
        fee_rpc(10)
    } else {
        json!({"result": "0x20"})
    }
}
fn fees_high(r: &Value) -> Value {
    if r["method"] == "eth_feeHistory" {
        fee_rpc(10_000_000)
    } else {
        json!({"result": "0x20"})
    }
}

#[tokio::test]
async fn fees_under_strict_majority_are_the_need_th_highest() {
    let (a, _) = fake_rpc(fees_low).await;
    let (b, _) = fake_rpc(fees_high).await;
    let (c, _) = fake_rpc(fees_low).await;
    let honest = sdk_pool(&[&a], 5_000).fees(Purpose::Plain).await.unwrap();
    let agreed = strict(&[&b, &a, &c]).fees(Purpose::Plain).await.unwrap();
    assert_eq!(agreed, honest, "the liar moves neither field");
    let first = sdk_pool(&[&b, &a, &c], 5_000)
        .fees(Purpose::Plain)
        .await
        .unwrap();
    assert!(
        first.max_priority_fee_per_gas > honest.max_priority_fee_per_gas,
        "control: failover takes endpoint 0's"
    );
}

#[tokio::test]
async fn logs_range_refuses_an_unbounded_or_too_wide_range() {
    let (a, n) = fake_rpc(pinned_rpc).await;
    let p = sdk_pool(&[&a], 5_000);
    let f = alloy::rpc::types::Filter::new();
    for (from, to) in [
        (10, 9),
        (0, scaas_rpc::evm::LOG_RANGE_MAX),
        (5, 5 + scaas_rpc::evm::LOG_RANGE_MAX),
    ] {
        assert_eq!(
            p.logs_range(from, to, f.clone(), Purpose::Plain)
                .await
                .unwrap_err()
                .code(),
            "Argument",
            "{from}..{to}"
        );
    }
    assert_eq!(n.load(SeqCst), 0, "before any request");
}

// ---------------------------------------------------------------- plan T7: broadcast and transaction state over fakes

use scaas_rpc::evm::{Basis, BroadcastOutcome, Fanout, OpQuery, OpState, SendOutcome, TxState};
use std::sync::Arc;

/// A chain at head `head` (block `n`'s hash `n + fork`) whose facts for one transaction are given.
#[derive(Clone)]
struct Facts {
    head: u64,
    fork: u64,
    nonce: u64,
    /// the receipt's block and the hash it names
    receipt: Option<(u64, B256)>,
    known: bool,
}

const ID: B256 = B256::repeat_byte(0xab);
const FROM: Address = Address::repeat_byte(0xcd);

fn receipt_json(number: u64, hash: B256) -> Value {
    json!({"transactionHash": format!("{ID:#x}"), "transactionIndex": "0x0", "blockHash": format!("{hash:#x}"),
        "blockNumber": format!("{number:#x}"), "from": format!("{FROM:#x}"), "to": format!("{:#x}", Address::ZERO),
        "cumulativeGasUsed": "0x5208", "gasUsed": "0x5208", "contractAddress": null, "logs": [],
        "logsBloom": format!("0x{}", "00".repeat(256)), "type": "0x2", "status": "0x1", "effectiveGasPrice": "0x1"})
}

fn tx_json() -> Value {
    json!({"type": "0x2", "chainId": "0x128", "nonce": "0x3", "gas": "0x5208", "maxFeePerGas": "0x2", "maxPriorityFeePerGas": "0x1",
        "to": format!("{:#x}", Address::ZERO), "value": "0x0", "accessList": [], "input": "0x", "r": "0x1", "s": "0x1",
        "yParity": "0x0", "v": "0x0", "hash": format!("{ID:#x}"), "from": format!("{FROM:#x}"), "blockHash": null,
        "blockNumber": null, "transactionIndex": null, "gasPrice": "0x2"})
}

async fn facts(f: Facts) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    fake_dyn(Arc::new(move |r: &Value| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": format!("{:#x}", f.head)}),
        Some("eth_getBlockByNumber") => json!({"result": block(num(&r["params"][0]), B256::from(U256::from(num(&r["params"][0]) + f.fork)))}),
        Some("eth_getTransactionCount") => json!({"result": format!("{:#x}", f.nonce)}),
        Some("eth_getTransactionReceipt") => json!({"result": f.receipt.map(|(n, h)| receipt_json(n, h))}),
        Some("eth_getTransactionByHash") => json!({"result": if f.known { tx_json() } else { Value::Null }}),
        Some("eth_sendRawTransaction") => json!({"result": format!("{:#x}", alloy::primitives::keccak256(
            alloy::hex::decode(r["params"][0].as_str().unwrap()).unwrap()))}),
        _ => json!({"error": {"code": -32601, "message": "no such method"}}),
    })).await
}

fn block_hash(n: u64) -> B256 {
    B256::from(U256::from(n))
}

fn landed(head: u64, at: u64) -> Facts {
    Facts {
        head,
        fork: 0,
        nonce: 4,
        receipt: Some((at, block_hash(at))),
        known: true,
    }
}
fn replaced(head: u64) -> Facts {
    Facts {
        head,
        fork: 0,
        nonce: 4,
        receipt: None,
        known: false,
    }
}

/// A sender fake answering every `eth_sendRawTransaction` with `answer`, counting.
async fn sender(answer: Value) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    fake_dyn(Arc::new(move |r: &Value| match r["method"].as_str() {
        Some("eth_sendRawTransaction") => answer.clone(),
        _ => json!({"result": "0x10"}),
    }))
    .await
}

const RAW: &[u8] = &[0x02, 0xc1, 0x80];

#[tokio::test]
async fn the_id_is_computed_before_any_request() {
    let p = sdk_pool(&[DOWN], 2_000);
    match p.broadcast(RAW, Fanout::All).await.unwrap() {
        BroadcastOutcome::Rejected { id, outcomes } => {
            assert_eq!(
                id,
                alloy::primitives::keccak256(RAW),
                "known with every endpoint down"
            );
            assert!(matches!(
                outcomes[..],
                [(0, SendOutcome::Unreachable { .. })]
            ));
        }
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn already_known_is_accepted() {
    for text in scaas_rpc::evm::ALREADY_KNOWN {
        let (u, _) = sender(json!({"error": {"code": -32000, "message": text}})).await;
        assert!(
            matches!(
                sdk_pool(&[&u], 2_000)
                    .broadcast(RAW, Fanout::First)
                    .await
                    .unwrap(),
                BroadcastOutcome::Sent { .. }
            ),
            "{text}"
        );
    }
    let (nethermind, _) =
        sender(json!({"error": {"code": -32010, "message": "already known"}})).await;
    assert!(
        matches!(
            sdk_pool(&[&nethermind], 2_000)
                .broadcast(RAW, Fanout::First)
                .await
                .unwrap(),
            BroadcastOutcome::Sent { .. }
        ),
        "Nethermind 2.2.0's text"
    );
    let (low, _) = sender(json!({"error": {"code": -32000, "message": "nonce too low"}})).await;
    assert!(
        matches!(
            sdk_pool(&[&low], 2_000)
                .broadcast(RAW, Fanout::First)
                .await
                .unwrap(),
            BroadcastOutcome::Rejected { .. }
        ),
        "control"
    );
}

#[tokio::test]
async fn another_id_is_refused() {
    let (u, _) = sender(json!({"result": format!("{:#x}", B256::repeat_byte(1))})).await;
    match sdk_pool(&[&u], 2_000)
        .broadcast(RAW, Fanout::First)
        .await
        .unwrap()
    {
        BroadcastOutcome::Rejected { outcomes, .. } => assert_eq!(
            outcomes[0].1,
            SendOutcome::Refused {
                reason: "another transaction id".into()
            }
        ),
        o => panic!("{o:?}"),
    }
    let (ok, _) =
        sender(json!({"result": format!("{:#x}", alloy::primitives::keccak256(RAW))})).await;
    assert!(
        matches!(
            sdk_pool(&[&ok], 2_000)
                .broadcast(RAW, Fanout::First)
                .await
                .unwrap(),
            BroadcastOutcome::Sent { .. }
        ),
        "control"
    );
}

#[tokio::test]
async fn a_blob_transaction_in_network_form_is_refused() {
    let (u, n) = sender(json!({"result": "0x0"})).await;
    let p = sdk_pool(&[&u], 2_000);
    // 0x03 ‖ rlp([rlp([chain id, …]), blobs, commitments, proofs]): its first item a list
    let network = [0x03, 0xc5, 0xc1, 0x01, 0xc0, 0xc0, 0xc0];
    assert_eq!(
        p.broadcast(&network, Fanout::All).await.unwrap_err().code(),
        "Argument"
    );
    assert_eq!(n.load(SeqCst), 0, "nothing sent");
    // its canonical form: 0x03 ‖ rlp([chain id, …])
    assert!(
        p.broadcast(&[0x03, 0xc2, 0x01, 0x80], Fanout::All)
            .await
            .is_ok(),
        "control: the canonical form is sent"
    );
}

#[tokio::test]
async fn all_refused_is_rejected_and_not_final() {
    let (a, _) = sender(json!({"error": {"code": -32000, "message": "nonce too low"}})).await;
    let (b, _) = sender(
        json!({"error": {"code": -32000, "message": "replacement transaction underpriced"}}),
    )
    .await;
    let p = sdk_pool(&[&a, &b], 2_000);
    let o = p.broadcast(RAW, Fanout::All).await.unwrap();
    assert_eq!(o.code(), Some("BroadcastRejected"));
    let (chain, _) = facts(Facts {
        head: 0x20,
        fork: 0,
        nonce: 3,
        receipt: None,
        known: false,
    })
    .await;
    let s = sdk_pool(&[&chain], 2_000)
        .tx_state(o.id(), FROM, 3, scaas_rpc::pool::BlockChoice::Depth(1))
        .await
        .unwrap();
    assert_eq!(
        s,
        TxState::Pending { endpoint: Some(0) },
        "a refusal is no verdict"
    );
    assert!(!s.is_terminal());
}

#[tokio::test]
async fn unreachable_is_kept_apart() {
    let (ok, _) =
        sender(json!({"result": format!("{:#x}", alloy::primitives::keccak256(RAW))})).await;
    let (no, _) = sender(json!({"error": {"code": -32000, "message": "insufficient funds"}})).await;
    match sdk_pool(&[DOWN, &ok, &no], 2_000)
        .broadcast(RAW, Fanout::All)
        .await
        .unwrap()
    {
        BroadcastOutcome::Sent {
            accepted, others, ..
        } => {
            assert_eq!(accepted, vec![1]);
            assert!(
                matches!(others[0], (0, SendOutcome::Unreachable { .. })),
                "{others:?}"
            );
            assert!(
                matches!(&others[1], (2, SendOutcome::Refused { reason }) if reason == "insufficient funds"),
                "{others:?}"
            );
        }
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn a_refusal_reason_is_capped() {
    let long = format!("bad https://rpc.example/v3/KEY {}", "x\n".repeat(400));
    let (u, _) = sender(json!({"error": {"code": -32000, "message": long}})).await;
    match sdk_pool(&[&u], 2_000)
        .broadcast(RAW, Fanout::First)
        .await
        .unwrap()
    {
        BroadcastOutcome::Rejected { outcomes, .. } => match &outcomes[0].1 {
            SendOutcome::Refused { reason } => {
                assert!(
                    reason.len() <= 256 && !reason.contains('\n') && !reason.contains("KEY"),
                    "{reason}"
                );
                assert!(reason.starts_with("bad <url>"), "{reason}");
            }
            o => panic!("{o:?}"),
        },
        o => panic!("{o:?}"),
    }
}

fn depth(d: u64) -> scaas_rpc::pool::BlockChoice {
    scaas_rpc::pool::BlockChoice::Depth(d)
}

#[tokio::test]
async fn replaced_from_a_later_endpoint_is_pending() {
    // endpoint 0 down; endpoint 1: nonce above, receipt and transaction unknown; endpoint 2 holds the receipt
    let (one, _) = facts(replaced(0x20)).await;
    let (two, _) = facts(landed(0x20, 0x10)).await;
    let s = sdk_pool(&[DOWN, &one, &two], 2_000)
        .tx_state(ID, FROM, 3, depth(1))
        .await
        .unwrap();
    assert_eq!(s, TxState::Pending { endpoint: Some(1) });
    let s = sdk_pool(&[&one, &two], 2_000)
        .tx_state(ID, FROM, 3, depth(1))
        .await
        .unwrap();
    assert_eq!(
        s,
        TxState::Replaced {
            by_nonce: 4,
            basis: Basis::OneEndpoint
        },
        "control: the same facts from endpoint 0"
    );
}

#[tokio::test]
async fn replaced_needs_the_transaction_unknown() {
    let (known, _) = facts(Facts {
        known: true,
        ..replaced(0x20)
    })
    .await;
    assert_eq!(
        sdk_pool(&[&known], 2_000)
            .tx_state(ID, FROM, 3, depth(1))
            .await
            .unwrap(),
        TxState::Pending { endpoint: Some(0) }
    );
    let (nonce_not_above, _) = facts(Facts {
        nonce: 3,
        ..replaced(0x20)
    })
    .await;
    assert_eq!(
        sdk_pool(&[&nonce_not_above], 2_000)
            .tx_state(ID, FROM, 3, depth(1))
            .await
            .unwrap(),
        TxState::Pending { endpoint: Some(0) }
    );
}

#[tokio::test]
async fn a_receipt_whose_block_hash_is_not_the_header_is_not_counted() {
    let (forged, _) = facts(Facts {
        receipt: Some((0x10, B256::repeat_byte(0x77))),
        ..landed(0x20, 0x10)
    })
    .await;
    let s = sdk_pool(&[&forged], 2_000)
        .tx_state(ID, FROM, 3, depth(1))
        .await
        .unwrap();
    assert_eq!(s, TxState::Pending { endpoint: Some(0) });
    let (good, _) = facts(landed(0x20, 0x10)).await;
    assert!(
        matches!(
            sdk_pool(&[&good], 2_000)
                .tx_state(ID, FROM, 3, depth(1))
                .await
                .unwrap(),
            TxState::Final { number: 0x10, .. }
        ),
        "control"
    );
}

#[tokio::test]
async fn final_from_a_discovered_first_endpoint_is_not_terminal() {
    let (good, _) = facts(landed(0x20, 0x10)).await;
    let e =
        vec![scaas_rpc::Endpoint::new(&good, scaas_rpc::Class::Discovered, None, None).unwrap()];
    let p = EvmPool::connect(
        NodeList::new(e, Policy::Failover, 2_000, 2_000, 5_000).unwrap(),
        296,
        Some(uid()),
    )
    .unwrap();
    let s = p.tx_state(ID, FROM, 3, depth(1)).await.unwrap();
    assert!(
        matches!(
            s,
            TxState::Included {
                number: 0x10,
                endpoint: 0,
                ..
            }
        ),
        "{s:?}"
    );
    let (late, _) = facts(landed(0x20, 0x20)).await;
    assert!(
        matches!(
            sdk_pool(&[&late], 2_000)
                .tx_state(ID, FROM, 3, depth(1))
                .await
                .unwrap(),
            TxState::Included { number: 0x20, .. }
        ),
        "above the final block: included"
    );
}

#[tokio::test]
async fn final_from_an_agreed_read_is_terminal() {
    let (a, _) = facts(landed(0x20, 0x10)).await;
    let (b, _) = facts(landed(0x20, 0x10)).await;
    let (c, _) = facts(replaced(0x20)).await;
    let s = strict(&[&c, &a, &b])
        .tx_state(ID, FROM, 3, depth(1))
        .await
        .unwrap();
    assert!(
        matches!(
            s,
            TxState::Final {
                number: 0x10,
                success: true,
                ..
            }
        ),
        "{s:?}"
    );
    assert!(s.is_terminal());
}

/// A relayed operation's facts at the final block 0x1f: the executed event, the nonce view's word, block 0x1f's timestamp
/// (0x6ac07487, [`block`]).
async fn op_chain(executed: bool, nonce_now: u64) -> String {
    fake_dyn(Arc::new(move |r: &Value| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x20"}),
        Some("eth_getBlockByNumber") => json!({"result": block(num(&r["params"][0]), block_hash(num(&r["params"][0])))}),
        Some("eth_getBlockByHash") => json!({"result": block(0x1f, block_hash(0x1f))}),
        Some("eth_getLogs") => json!({"result": if executed { json!([{"address": format!("{:#x}", Address::ZERO), "topics": [],
            "data": "0x", "blockNumber": "0x10", "blockHash": format!("{:#x}", block_hash(0x10)),
            "transactionHash": format!("{ID:#x}"), "transactionIndex": "0x0", "logIndex": "0x0", "removed": false}]) } else { json!([]) }}),
        Some("eth_call") => json!({"result": format!("0x{nonce_now:064x}")}),
        _ => json!({"error": {"code": -32601, "message": "no such method"}}),
    })).await.0
}

#[tokio::test]
async fn a_relayed_operation_ends_on_chain_facts() {
    let q = |valid_until: u64| OpQuery {
        contract: Address::ZERO,
        nonce_call: Bytes::new(),
        nonce: U256::from(3),
        executed: alloy::rpc::types::Filter::new(),
        from_block: 1,
        valid_until,
    };
    let ts = 0x6ac07487u64;
    let at = |u: String| sdk_pool(&[u.as_str()], 2_000);
    assert_eq!(
        at(op_chain(true, 4).await)
            .op_state(&q(ts + 100), depth(1))
            .await
            .unwrap(),
        OpState::Landed
    );
    assert_eq!(
        at(op_chain(false, 4).await)
            .op_state(&q(ts + 100), depth(1))
            .await
            .unwrap(),
        OpState::FailedForGood {
            basis: Basis::OneEndpoint
        },
        "the nonce spent without its event"
    );
    assert_eq!(
        at(op_chain(false, 3).await)
            .op_state(&q(ts - 1), depth(1))
            .await
            .unwrap(),
        OpState::FailedForGood {
            basis: Basis::OneEndpoint
        },
        "the deadline passed, the nonce unspent"
    );
    assert_eq!(
        at(op_chain(false, 3).await)
            .op_state(&q(ts + 100), depth(1))
            .await
            .unwrap(),
        OpState::Pending,
        "the deadline not yet passed"
    );
}

// ---------------------------------------------------------------- plan T13 S3: a dropped endpoint is never asked again

/// An endpoint of another chain (chain id 1), answering everything as a healthy node would.
fn healthy(r: &Value) -> Value {
    match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x20"}),
        Some("eth_getTransactionCount") => json!({"result": "0x7"}),
        Some("eth_getTransactionReceipt") | Some("eth_getTransactionByHash") => {
            json!({"result": null})
        }
        Some("eth_feeHistory") => fee_rpc(10_000_000),
        Some("eth_sendRawTransaction") => {
            json!({"result": format!("{:#x}", alloy::primitives::keccak256(
            alloy::hex::decode(r["params"][0].as_str().unwrap()).unwrap()))})
        }
        _ => json!({"result": "0x0"}),
    }
}

/// S3: identity applies outside the pool's reads too. Endpoint 0 of another chain: the first-endpoint reads refuse it and ask
/// it nothing but its identity, `broadcast` sends it nothing, and under strict majority its fee does not count. Controls: the
/// same reads on endpoint 0 of this chain answer.
#[tokio::test]
async fn a_dropped_endpoint_is_never_asked_again() {
    let (other, other_n) = fake_rpc_on(healthy, 1, genesis()).await;
    let (good, _) = fake_rpc(healthy).await;
    let p = sdk_pool(&[&other, &good], 2_000);
    let a = Address::repeat_byte(1);
    assert!(p.first_pending_nonce(a).await.is_err());
    assert!(p.first_nonce_at(a).await.is_err());
    assert!(p.first_fees().await.is_err());
    assert!(p.first_receipt(B256::ZERO).await.is_err());
    assert!(p.first_tx_fees(B256::ZERO).await.is_err());
    assert_eq!(p.first_finalized_number().await, None);
    match p.broadcast(RAW, Fanout::All).await.unwrap() {
        BroadcastOutcome::Sent {
            accepted, others, ..
        } => {
            assert_eq!(accepted, vec![1]);
            assert!(
                matches!(others[..], [(0, SendOutcome::Unreachable { .. })]),
                "{others:?}"
            );
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(
        other_n.load(SeqCst),
        0,
        "nothing but its chain id and block 0 was asked"
    );
    let ok = sdk_pool(&[&good], 2_000);
    assert_eq!(ok.first_pending_nonce(a).await.unwrap(), 7, "control");
    // strict majority: the other chain's high fee is not one of the values
    let (low1, _) = fake_rpc(fees_low).await;
    let (low2, _) = fake_rpc(fees_low).await;
    let (high_other, high_n) = fake_rpc_on(fees_high, 1, genesis()).await;
    let honest = sdk_pool(&[&low1], 2_000)
        .fees(Purpose::Plain)
        .await
        .unwrap();
    assert_eq!(
        strict(&[&high_other, &low1, &low2])
            .fees(Purpose::Plain)
            .await
            .unwrap(),
        honest
    );
    assert_eq!(high_n.load(SeqCst), 0, "its fee was never asked");
}

// ---------------------------------------------------------------- plan T13 S16: an endpoint without block 0

/// `fake_dyn` answers block 0 itself; this one does not: block 0 is `null`.
async fn no_block_0() -> String {
    serve(axum::Router::new().route(
        "/",
        axum::routing::post(|axum::Json(r): axum::Json<Value>| async move {
            let result = match r["method"].as_str() {
                Some("eth_chainId") => json!("0x128"),
                Some("eth_getBlockByNumber") if r["params"][0] == "0x0" => Value::Null,
                Some("eth_getBlockByNumber") => block(
                    num(&r["params"][0]),
                    B256::from(U256::from(num(&r["params"][0]))),
                ),
                Some("eth_blockNumber") => json!("0x20"),
                _ => json!(format!("0x{:064x}", 5)),
            };
            axum::Json(json!({"jsonrpc": "2.0", "id": r["id"], "result": result}))
        }),
    ))
    .await
}

/// S16 (coordinator's call): an endpoint that cannot serve block 0 is refused by name (`ChainIdentityUnreadable`), for good,
/// unless its entry names a checkpoint (number, hash) it then matches; never trusted on the pin alone. Control: the same
/// endpoint with a matching checkpoint answers; a wrong checkpoint is another chain.
#[tokio::test]
async fn an_endpoint_without_block_0_is_refused_unless_it_names_a_checkpoint() {
    let pruned = no_block_0().await;
    let (good, _) = fake_rpc(|r| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x20"}),
        _ => json!({"result": format!("0x{:064x}", 6)}),
    })
    .await;
    let p = sdk_pool(&[&pruned, &good], 2_000);
    let six = Bytes::from(U256::from(6).to_be_bytes::<32>().to_vec());
    assert_eq!(
        call(&p).await.unwrap(),
        six,
        "endpoint 0 refused, endpoint 1 answers"
    );
    assert_eq!(p.pool().identity_of(0), Some(false), "refused for good");
    let alone = sdk_pool(&[&pruned], 2_000);
    let e = call(&alone).await.unwrap_err();
    assert!(e.to_string().contains("ChainIdentityUnreadable"), "{e}");
    let at = |cp: Option<(u64, B256)>| {
        let mut e = scaas_rpc::Endpoint::named(&pruned).unwrap();
        if let Some((n, h)) = cp {
            e = e.with_checkpoint(n, h.0);
        }
        EvmPool::connect(
            NodeList::new(vec![e], Policy::Failover, 2_000, 2_000, 5_000).unwrap(),
            296,
            Some(uid()),
        )
        .unwrap()
    };
    let five = Bytes::from(U256::from(5).to_be_bytes::<32>().to_vec());
    assert_eq!(
        call(&at(Some((0x10, B256::from(U256::from(0x10))))))
            .await
            .unwrap(),
        five,
        "control: its checkpoint matches"
    );
    assert!(
        call(&at(Some((0x10, B256::repeat_byte(9))))).await.is_err(),
        "a checkpoint it does not match"
    );
}

/// T13 S4 (CLI-RPC-0011): a revert's text, the endpoint's message or a contract's decoded `Error(string)`, is cut to 256 bytes
/// with control characters removed, as every other text an endpoint sends. Control: a short reason is kept as sent.
#[tokio::test]
async fn a_revert_text_is_capped_and_cleaned() {
    let clean = |e: Result<Bytes, SimError>| match e {
        Err(SimError::Revert(s)) => {
            assert!(
                s.len() <= 256 && !s.chars().any(char::is_control),
                "{} bytes: {s:?}",
                s.len()
            );
            s
        }
        e => panic!("{e:?}"),
    };
    let (message, _) = fake_rpc(|_| {
        json!({"error": {"code": 3, "message": format!("execution reverted: \u{1b}[31m{}", "x".repeat(1 << 16))}})
    })
    .await;
    assert!(clean(call(&sdk_pool(&[&message], 30_000)).await)
        .starts_with("execution reverted: [31mxxx"));
    let (decoded, _) = fake_rpc(|_| {
        use alloy::sol_types::SolValue;
        let mut data = vec![0x08, 0xc3, 0x79, 0xa0];
        data.extend(format!("bad\n{}", "y".repeat(1 << 16)).abi_encode());
        json!({"error": {"code": 3, "message": "execution reverted", "data": alloy::hex::encode_prefixed(data)}})
    })
    .await;
    assert!(clean(call(&sdk_pool(&[&decoded], 30_000)).await).starts_with("badyyy"));
    let (short, _) =
        fake_rpc(|_| json!({"error": {"code": 3, "message": "execution reverted: low"}})).await;
    assert_eq!(
        clean(call(&sdk_pool(&[&short], 30_000)).await),
        "execution reverted: low",
        "control"
    );
}

// ---------------------------------------------------------------- plan T13 S7: terminal states under strict_majority

/// A chain at head 0x20, finalized 0x10 (block `n`'s hash is `n`), where the sender's nonce (and the operation's nonce view)
/// is 4 from block `raised_at` on, 3 before; no receipt, no transaction, no executed event.
async fn raised(raised_at: u64) -> String {
    fake_dyn(Arc::new(move |r: &Value| {
        let at = |v: &Value| {
            U256::from_str_radix(
                v["blockHash"].as_str().unwrap().trim_start_matches("0x"),
                16,
            )
            .unwrap()
            .to::<u64>()
        };
        let nonce = |n: u64| if n >= raised_at { 4u64 } else { 3 };
        match r["method"].as_str() {
            Some("eth_blockNumber") => json!({"result": "0x20"}),
            Some("eth_getBlockByNumber") => {
                let n = match r["params"][0].as_str() {
                    Some("finalized") => 0x10,
                    Some("latest") => 0x20,
                    _ => num(&r["params"][0]),
                };
                json!({"result": block(n, block_hash(n))})
            }
            Some("eth_getBlockByHash") => {
                let n = U256::from_str_radix(
                    r["params"][0].as_str().unwrap().trim_start_matches("0x"),
                    16,
                )
                .unwrap()
                .to::<u64>();
                json!({"result": block(n, block_hash(n))})
            }
            Some("eth_getTransactionCount") => {
                json!({"result": format!("{:#x}", nonce(at(&r["params"][1])))})
            }
            Some("eth_call") => json!({"result": format!("0x{:064x}", nonce(at(&r["params"][1])))}),
            Some("eth_getTransactionReceipt") | Some("eth_getTransactionByHash") => {
                json!({"result": null})
            }
            Some("eth_getLogs") => json!({"result": []}),
            _ => json!({"error": {"code": -32601, "message": "no such method"}}),
        }
    }))
    .await
    .0
}

/// T13 S7 (owner 2026-11-17): under strict_majority, `Replaced` needs the majority's agreed read at the finalized block: a nonce
/// raised after it (seen at depth 1) is `Pending`. Controls: raised at or below it, `Replaced` resting on the majority; under
/// failover, `Replaced` from endpoint 0 says it rests on one endpoint.
#[tokio::test]
async fn replaced_under_strict_majority_rests_on_the_finalized_block() {
    let (a, b, c) = (raised(0x18).await, raised(0x18).await, raised(0x18).await);
    let s = strict(&[&a, &b, &c])
        .tx_state(ID, FROM, 3, depth(1))
        .await
        .unwrap();
    assert!(matches!(s, TxState::Pending { .. }), "{s:?}");
    let (a, b, c) = (raised(0x08).await, raised(0x08).await, raised(0x08).await);
    for choice in [depth(1), scaas_rpc::pool::BlockChoice::Finalized] {
        let s = strict(&[&a, &b, &c])
            .tx_state(ID, FROM, 3, choice)
            .await
            .unwrap();
        assert_eq!(
            s,
            TxState::Replaced {
                by_nonce: 4,
                basis: Basis::Majority
            },
            "control: {choice:?}"
        );
        assert!(s.to_string().contains("agreed by a majority"), "{s}");
    }
    let s = sdk_pool(&[&raised(0x18).await], 2_000)
        .tx_state(ID, FROM, 3, depth(1))
        .await
        .unwrap();
    assert_eq!(
        s,
        TxState::Replaced {
            by_nonce: 4,
            basis: Basis::OneEndpoint
        }
    );
    assert!(s.to_string().contains("rests on one endpoint"), "{s}");
}

/// T13 S7 (owner 2026-11-17): the same for a relayed operation's `FailedForGood`.
#[tokio::test]
async fn failed_for_good_under_strict_majority_rests_on_the_finalized_block() {
    let q = OpQuery {
        contract: Address::ZERO,
        nonce_call: Bytes::new(),
        nonce: U256::from(3),
        executed: alloy::rpc::types::Filter::new(),
        from_block: 1,
        valid_until: 0x6ac07487 + 100,
    };
    let (a, b, c) = (raised(0x18).await, raised(0x18).await, raised(0x18).await);
    assert_eq!(
        strict(&[&a, &b, &c]).op_state(&q, depth(1)).await.unwrap(),
        OpState::Pending
    );
    let (a, b, c) = (raised(0x08).await, raised(0x08).await, raised(0x08).await);
    let s = strict(&[&a, &b, &c]).op_state(&q, depth(1)).await.unwrap();
    assert_eq!(
        s,
        OpState::FailedForGood {
            basis: Basis::Majority
        },
        "control"
    );
    let s = sdk_pool(&[&raised(0x18).await], 2_000)
        .op_state(&q, depth(1))
        .await
        .unwrap();
    assert_eq!(
        s,
        OpState::FailedForGood {
            basis: Basis::OneEndpoint
        }
    );
    assert!(s.to_string().contains("rests on one endpoint"), "{s}");
}

/// T13 S10: a nonce view that answers no 32-byte word (an address without code answers `0x`) is the endpoint's malformed answer,
/// never nonce 0 (with the deadline passed that read as FailedForGood). Control: `a_relayed_operation_ends_on_chain_facts`.
#[tokio::test]
async fn a_nonce_view_of_no_word_is_no_nonce() {
    let q = OpQuery {
        contract: Address::ZERO,
        nonce_call: Bytes::new(),
        nonce: U256::from(3),
        executed: alloy::rpc::types::Filter::new(),
        from_block: 1,
        valid_until: 1,
    };
    for word in [
        "0x",
        "0x05",
        "0x00000000000000000000000000000000000000000000000000000000000000050000",
    ] {
        let w = word.to_string();
        let (u, _) = fake_dyn(Arc::new(move |r: &Value| match r["method"].as_str() {
            Some("eth_blockNumber") => json!({"result": "0x20"}),
            Some("eth_getBlockByNumber") => {
                json!({"result": block(num(&r["params"][0]), block_hash(num(&r["params"][0])))})
            }
            Some("eth_getBlockByHash") => json!({"result": block(0x1f, block_hash(0x1f))}),
            Some("eth_getLogs") => json!({"result": []}),
            Some("eth_call") => json!({"result": w}),
            _ => json!({"error": {"code": -32601, "message": "no such method"}}),
        }))
        .await;
        let e = sdk_pool(&[&u], 2_000)
            .op_state(&q, depth(1))
            .await
            .unwrap_err();
        assert!(
            e.to_string().contains("a nonce view of no word"),
            "{word}: {e}"
        );
    }
}

/// T13 S15: a relayed operation's facts from a failover endpoint (endpoint 0 down) are no verdict: `Pending`, though the same
/// facts from endpoint 0 are `FailedForGood` (`a_relayed_operation_ends_on_chain_facts`, the control).
#[tokio::test]
async fn op_state_from_a_failover_endpoint_is_pending() {
    let q = OpQuery {
        contract: Address::ZERO,
        nonce_call: Bytes::new(),
        nonce: U256::from(3),
        executed: alloy::rpc::types::Filter::new(),
        from_block: 1,
        valid_until: 0x6ac07487 + 100,
    };
    let spent = op_chain(false, 4).await;
    assert_eq!(
        sdk_pool(&[DOWN, &spent], 2_000)
            .op_state(&q, depth(1))
            .await
            .unwrap(),
        OpState::Pending
    );
    assert_eq!(
        sdk_pool(&[&spent], 2_000)
            .op_state(&q, depth(1))
            .await
            .unwrap(),
        OpState::FailedForGood {
            basis: Basis::OneEndpoint
        },
        "control"
    );
}

/// T13 S16 / S8: an endpoint whose block 0 is gone after its identity passed (a load-balanced URL, a second backend pruned) is
/// still never trusted on the pin: `uid()` refuses it by name. Control: the same endpoint keeping block 0 answers the pin.
#[tokio::test]
async fn a_block_0_gone_after_the_identity_is_never_trusted_on_the_pin() {
    async fn flaky(keep: bool) -> String {
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        serve(axum::Router::new().route(
            "/",
            axum::routing::post(move |axum::Json(r): axum::Json<Value>| {
                let reads = reads.clone();
                async move {
                    let result = match r["method"].as_str() {
                        Some("eth_chainId") => json!("0x128"),
                        Some("eth_getBlockByNumber") if r["params"][0] == "0x0" => {
                            // the identity's read sees block 0; later ones do not, unless `keep`
                            if keep || reads.fetch_add(1, SeqCst) == 0 {
                                block(0, genesis())
                            } else {
                                Value::Null
                            }
                        }
                        _ => Value::Null,
                    };
                    axum::Json(json!({"jsonrpc": "2.0", "id": r["id"], "result": result}))
                }
            }),
        ))
        .await
    }
    let c = |u: &str| sdk_pool(&[u], 2_000);
    let e = c(&flaky(false).await).uid().await.unwrap_err();
    assert!(e.to_string().contains("ChainIdentityUnreadable"), "{e}");
    assert_eq!(c(&flaky(true).await).uid().await.unwrap(), uid(), "control");
}

/// scaas-sdk T13b ruling 5: `simulate_value` sends the value with the call and the estimate (a payable path costs what it costs;
/// a value to a non-payable target reverts), `simulate_from` none (the control).
#[tokio::test]
async fn simulate_value_carries_the_value() {
    let (url, _) = fake_rpc(|r| {
        let v = r["params"][0]["value"].as_str().unwrap_or("0x0");
        match r["method"].as_str() {
            Some("eth_call") if v == "0x0" => json!({"result": "0x"}),
            Some("eth_call") => {
                json!({"error": {"code": 3, "message": "execution reverted", "data": "0x"}})
            }
            Some("eth_estimateGas") => json!({"result": "0x5208"}),
            _ => json!({"result": null}),
        }
    })
    .await;
    let c = sdk_pool(&[&url], 10_000);
    assert_eq!(
        c.simulate_from(Address::ZERO, Address::ZERO, Bytes::new())
            .await
            .unwrap(),
        21_000,
        "control: no value"
    );
    assert!(
        matches!(
            c.simulate_value(Address::ZERO, Address::ZERO, U256::from(5), Bytes::new())
                .await,
            Err(SimError::Revert(_))
        ),
        "the value reached the call"
    );
    assert_eq!(
        c.simulate_value(Address::ZERO, Address::ZERO, U256::ZERO, Bytes::new())
            .await
            .unwrap(),
        21_000
    );
}

// ---------------------------------------------------------------- PQZ pool L4 Task 7, key-refresh Task 3: the batch call

/// The word of key `k` on the fakes' chain: 128 B of its low byte.
fn word_of(k: &[u8]) -> Vec<u8> {
    vec![k[31]; 128]
}

/// An endpoint that answers a test batch (`0xba`, the form, the keys) of at most `hashes` and `words` keys, else its error
/// of the call or (`short`) an answer one byte short; each call recorded as (form, keys) with `None` for a plain one.
type Calls = std::sync::Arc<std::sync::Mutex<Vec<(Option<bool>, usize)>>>;
async fn batch_rpc(hashes: usize, words: usize, short: bool) -> (String, Calls) {
    let calls = Calls::default();
    let c = calls.clone();
    let f = move |r: &Value| match r["method"].as_str() {
        Some("eth_blockNumber") => json!({"result": "0x20"}),
        Some("eth_getBlockByNumber") => json!({"result": header_of(num(&r["params"][0]), 0)}),
        Some("eth_call") => {
            let tx = &r["params"][0];
            let hex = tx["input"].as_str().or(tx["data"].as_str()).unwrap();
            let d = alloy::hex::decode(hex).unwrap();
            if let Some(to) = tx.get("to").filter(|t| !t.is_null()) {
                assert_eq!(
                    to.as_str().unwrap(),
                    format!("{:#x}", Address::repeat_byte(7))
                );
                c.lock().unwrap().push((None, 1));
                return json!({"result": alloy::hex::encode_prefixed(word_of(&d))});
            }
            let (form, keys) = (d[1] == 1, d[2..].chunks(32));
            let n = keys.len();
            c.lock().unwrap().push((Some(form), n));
            if n > if form { words } else { hashes } {
                if short {
                    return json!({"result": "0x00"});
                }
                return json!({"error": {"code": -32000, "message": "execution reverted: too large"}});
            }
            let all: Vec<u8> = keys.flat_map(word_of).collect();
            let body = if form {
                all
            } else {
                alloy::primitives::keccak256(&all).to_vec()
            };
            json!({"result": alloy::hex::encode_prefixed([&[0][..], &body].concat())})
        }
        _ => json!({"error": {"code": -32601, "message": "no such method"}}),
    };
    let (url, _) = fake_dyn(std::sync::Arc::new(f)).await;
    (url, calls)
}

fn test_code(keys: &[B256], words: bool) -> Bytes {
    let k: Vec<u8> = keys.iter().flat_map(|k| k.0).collect();
    [&[0xba, u8::from(words)][..], &k].concat().into()
}
fn test_plain(k: &B256) -> (Address, Bytes) {
    (Address::repeat_byte(7), k.0.to_vec().into())
}
fn keys(n: usize) -> Vec<B256> {
    (0..n).map(|i| B256::from(U256::from(i))).collect()
}

async fn batch(
    p: &EvmPool,
    n: usize,
    held: Option<Vec<Option<Vec<u8>>>>,
) -> Result<scaas_rpc::pool::Agreed<Vec<Vec<u8>>, B256>, scaas_rpc::RpcError> {
    let b = scaas_rpc::evm::BatchCall::new(&test_code, &test_plain, 128);
    let (b, k, held) = (&b, &keys(n), &held);
    p.read_at_block(
        scaas_rpc::pool::BlockChoice::Depth(1),
        Purpose::FeedsDecryption,
        |at| async move { p.batch_at(&at, b, k, held.as_deref()).await },
    )
    .await
}

fn all_words(n: usize) -> Vec<Vec<u8>> {
    keys(n).iter().map(|k| word_of(&k.0)).collect()
}

/// PKR-0002: a batch the node refuses is halved and asked of it again, each form apart, and the size it took holds; one that
/// takes no batch is asked the plain view; the answer is every key's word in order.
#[tokio::test]
async fn a_refused_batch_is_halved_and_asked_of_the_same_node() {
    for short in [false, true] {
        let (a, calls) = batch_rpc(256, 100, short).await;
        let r = batch(&sdk_pool(&[&a], 5_000), 300, None).await.unwrap();
        assert!(r.value == all_words(300));
        let w = |n| (Some(true), n);
        assert_eq!(
            *calls.lock().unwrap(),
            [w(128), w(64), w(64), w(64), w(64), w(44)]
        );
    }
    let (a, calls) = batch_rpc(0, 0, false).await;
    let (spare, other) = batch_rpc(1_024, 128, false).await;
    let r = batch(&sdk_pool(&[&a, &spare], 5_000), 3, None)
        .await
        .unwrap();
    assert!(r.value == all_words(3) && r.members == [0]);
    let w = |n| (Some(true), n);
    assert_eq!(
        *calls.lock().unwrap(),
        [w(3), w(1), (None, 1), (None, 1), (None, 1)]
    );
    assert!(
        other.lock().unwrap().is_empty(),
        "no half goes to another node"
    );
}

/// The words of all: a batch's hash that equals the held words answers for them, else its words are read.
#[tokio::test]
async fn an_equal_hash_answers_the_held_words() {
    let (a, calls) = batch_rpc(512, 128, false).await;
    let p = sdk_pool(&[&a], 5_000);
    let held: Vec<Option<Vec<u8>>> = all_words(1_024).into_iter().map(Some).collect();
    let r = batch(&p, 1_024, Some(held.clone())).await.unwrap();
    assert!(r.value == all_words(1_024));
    let h = |n| (Some(false), n);
    let w = |n| (Some(true), n);
    assert_eq!(*calls.lock().unwrap(), [h(1_024), h(512), h(512)]);
    // one word moved in the second half: that half's words are read, and only they
    calls.lock().unwrap().clear();
    let mut moved = held;
    moved[600] = Some(vec![9; 128]);
    let r = batch(&p, 1_024, Some(moved)).await.unwrap();
    assert!(
        r.value == all_words(1_024),
        "the node's word, not the held one"
    );
    let want = [h(1_024), h(512), h(512), w(128), w(128), w(128), w(128)];
    assert_eq!(*calls.lock().unwrap(), want);
}

/// PKR-0003: one node of three refuses 1,024 keys and answers two batches of 512: the words agree, the read stands.
#[tokio::test]
async fn nodes_of_other_batch_sizes_agree_on_the_words() {
    let (a, _) = batch_rpc(1_024, 128, false).await;
    let (b, _) = batch_rpc(512, 64, false).await;
    let held: Vec<Option<Vec<u8>>> = all_words(1_024).into_iter().map(Some).collect();
    let r = batch(&strict(&[&a, &b, DOWN]), 1_024, Some(held))
        .await
        .unwrap();
    assert!(r.value == all_words(1_024) && r.members == [0, 1]);
}

/// A timeout halves nothing: that endpoint's read failed. A refused plain call is a failed call, never the contract's answer.
#[tokio::test]
async fn a_failed_call_is_not_halved_and_a_refused_plain_call_is_one() {
    let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = n.clone();
    let (refuses, _) = fake_dyn(std::sync::Arc::new(move |r: &Value| {
        match r["method"].as_str() {
            Some("eth_call") => {
                c.fetch_add(1, SeqCst);
                json!({"error": {"code": 3, "message": "execution reverted", "data": "0x01020304"}})
            }
            _ => pinned_rpc(r),
        }
    }))
    .await;
    let (good, _) = batch_rpc(1_024, 128, false).await;
    let r = batch(&sdk_pool(&[&refuses, &good], 5_000), 2, None)
        .await
        .unwrap();
    assert_eq!(
        (r.members, n.load(SeqCst)),
        (vec![1], 3),
        "2, 1, plain, then the next node"
    );

    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = asked.clone();
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(r): axum::Json<Value>| {
            let c = c.clone();
            async move {
                let mut a = match r["method"].as_str() {
                    Some("eth_chainId") => json!({"result": "0x128"}),
                    Some("eth_getBlockByNumber") if r["params"][0] == "0x0" => {
                        json!({"result": block(0, genesis())})
                    }
                    Some("eth_call") => {
                        c.fetch_add(1, SeqCst);
                        futures::future::pending::<()>().await;
                        Value::Null
                    }
                    _ => pinned_rpc(&r),
                };
                a["jsonrpc"] = json!("2.0");
                a["id"] = r["id"].clone();
                axum::Json(a)
            }
        }),
    );
    let silent = serve(app).await;
    let r = batch(&sdk_pool(&[&silent, &good], 500), 2, None)
        .await
        .unwrap();
    assert_eq!((r.members, asked.load(SeqCst)), (vec![1], 1));
}
