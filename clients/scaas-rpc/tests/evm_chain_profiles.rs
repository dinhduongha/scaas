// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! SDK plan T40: the EVM chain profiles of `smartcontracts/evm/chain-uids.json` (Ethereum, OP Mainnet, Arbitrum One, Linea; mainnet
//! and testnet each; Hoodi, Ethereum's second testnet, owner 2026-12-16, NET-EVM-0020; Ethereum Classic dropped by the owner 2026-11-22, decisions CLI-SDK-0032, its chain id 61 kept here as the
//! other chain of Ethereum's block 0), and the chains-arweave plan's T2 and T11 (Avalanche C-Chain and Fuji, which share block
//! 0; the two Polkadot Hub chain profiles (Westend dropped by the owner 2026-11-22); Moonbeam and Moonbase Alpha), each with the values its row and its `src/chains/<key>/chain-profile.json` pin, against
//! in-process fake nodes: the chain pair check drops an endpoint of the other chain (NET-ALL-0025: Ethereum and ETC share block 0,
//! the chain id separates them; an endpoint naming the chain id over another block 0 is dropped too), and a `finalized` read is
//! pinned by the hash of the finalized block (EIP-1898, `requireCanonical`) where the chain profile's finality is the tag.
use alloy::primitives::{Address, B256, U256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::BlockChoice;
use scaas_rpc::{Endpoint, NodeList, Policy, Purpose, RpcError};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const KEYS: [&str; 15] = [
    "ethereum-mainnet",
    "ethereum-testnet",
    "ethereum-hoodi",
    "op-mainnet",
    "op-testnet",
    "arbitrum-mainnet",
    "arbitrum-testnet",
    "linea-mainnet",
    "linea-testnet",
    "avalanche-mainnet",
    "avalanche-testnet",
    "polkadot-hub-mainnet",
    "polkadot-hub-testnet",
    "moonbeam-mainnet",
    "moonbeam-testnet",
];
const EVM: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../smartcontracts/evm");
const WHO: Address = Address::repeat_byte(0x42);

/// A chain profile: the chain id, `genesisHash` (block 0) and `chainUid` (the derived word, NET-ALL-0022) of its chain-uids.json row, the finality of its chain-profile.json (`"tag"` or
/// `{"depth": n}`; none is no chain profile).
struct ChainProfile {
    key: &'static str,
    id: u64,
    genesis: B256,
    uid: B256,
    finality: Option<BlockChoice>,
    /// `chain-profile.json` `pinnedReads` (absent: true)
    pinned_reads: bool,
}

fn chain_profiles() -> Vec<ChainProfile> {
    chain_profiles_of(&std::fs::read_to_string(format!("{EVM}/chain-uids.json")).unwrap())
}

/// As [`chain_profiles`], from the text of a table (a fixture's).
fn chain_profiles_of(table: &str) -> Vec<ChainProfile> {
    let rows: Value = serde_json::from_str(table).unwrap();
    KEYS.iter()
        .map(|&key| {
            let row = rows["chains"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["key"] == key)
                .unwrap_or_else(|| panic!("{key}: no chain-uids.json row"));
            let p: Value = serde_json::from_str(
                &std::fs::read_to_string(format!("{EVM}/src/chains/{key}/chain-profile.json"))
                    .unwrap_or_else(|_| panic!("{key}: no chain-profile.json")),
            )
            .unwrap();
            let finality = match &p["finality"] {
                Value::String(s) if s == "tag" => Some(BlockChoice::Finalized),
                Value::Object(o) => Some(BlockChoice::Depth(o["depth"].as_u64().unwrap())),
                f => panic!("{key}: finality {f}"),
            };
            ChainProfile {
                key,
                id: row["chainId"].as_u64().unwrap(),
                genesis: row["genesisHash"].as_str().unwrap().parse().unwrap(),
                uid: row["chainUid"].as_str().unwrap().parse().unwrap(),
                finality,
                pinned_reads: p["pinnedReads"].as_bool().unwrap_or(true),
            }
        })
        .collect()
}

/// The canonical hash of block `n` on chain `id`.
fn hash(id: u64, n: u64) -> B256 {
    B256::from(U256::from(id) << 128 | U256::from(n))
}

fn block(id: u64, n: u64, h: B256) -> Value {
    json!({"timestamp": "0x6ac07487", "difficulty": "0x0", "extraData": "0x", "gasLimit": "0x1c9c380", "baseFeePerGas": "0x7",
        "gasUsed": "0x1c9c380", "logsBloom": format!("0x{}", "00".repeat(256)), "miner": format!("{:#x}", Address::ZERO),
        "mixHash": format!("{:#x}", B256::ZERO), "nonce": "0x0000000000000000", "receiptsRoot": format!("{:#x}", B256::ZERO),
        "sha3Uncles": format!("{:#x}", B256::ZERO), "size": "0x200", "stateRoot": format!("{:#x}", B256::ZERO),
        "totalDifficulty": "0x0", "transactions": [], "transactionsRoot": format!("{:#x}", B256::ZERO), "uncles": [],
        "number": format!("{n:#x}"), "hash": format!("{h:#x}"), "parentHash": format!("{:#x}", hash(id, n.saturating_sub(1)))})
}

const TX: B256 = B256::repeat_byte(0xab);

fn receipt(id: u64, n: u64) -> Value {
    json!({"transactionHash": format!("{TX:#x}"), "transactionIndex": "0x0", "blockHash": format!("{:#x}", hash(id, n)),
        "blockNumber": format!("{n:#x}"), "from": format!("{WHO:#x}"), "to": format!("{:#x}", Address::ZERO),
        "cumulativeGasUsed": "0x5208", "gasUsed": "0x5208", "contractAddress": null, "logs": [],
        "logsBloom": format!("0x{}", "00".repeat(256)), "type": "0x2", "status": "0x1", "effectiveGasPrice": "0x1"})
}

const HEAD: u64 = 1_000;
/// The block parameters a fake node's `eth_getBalance` saw.
type Seen = Arc<Mutex<Vec<Value>>>;
const FINAL: u64 = 900;

/// A node of chain `id` whose block 0 hash is `genesis`: head 1,000, `finalized` 900; every `eth_getBalance` block parameter is kept
/// in `seen` and answered 42 (the endpoint's own number when `own` is set, to tell which endpoint answered).
async fn node(id: u64, genesis: B256, own: u64, seen: Arc<Mutex<Vec<Value>>>) -> String {
    moving_node(id, genesis, own, 0, seen).await
}

/// [`node`] whose head moves: the `k`-th `eth_blockNumber` (from 0) answers `HEAD + min(k, moves)`.
async fn moving_node(
    id: u64,
    genesis: B256,
    own: u64,
    moves: u64,
    seen: Arc<Mutex<Vec<Value>>>,
) -> String {
    let asked = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(r): axum::Json<Value>| {
            let p = &r["params"];
            let n = |t: &Value| match t.as_str() {
                Some("latest") => HEAD,
                Some("finalized") | Some("safe") => FINAL,
                Some(x) => u64::from_str_radix(x.trim_start_matches("0x"), 16).unwrap(),
                None => HEAD,
            };
            let mut a = match r["method"].as_str() {
                Some("eth_chainId") => json!({"result": format!("{id:#x}")}),
                Some("eth_blockNumber") => {
                    let k = asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    json!({"result": format!("{:#x}", HEAD + k.min(moves))})
                }
                Some("eth_getBlockByNumber") => {
                    let k = n(&p[0]);
                    json!({"result": block(id, k, if k == 0 { genesis } else { hash(id, k) })})
                }
                Some("eth_getLogs") => json!({"result": []}),
                // Avalanche's receipt: its own gas, while the header's `gasUsed` sums the gas limits (ACP-194)
                Some("eth_getTransactionReceipt") => json!({"result": receipt(id, FINAL)}),
                Some("eth_getBalance") => {
                    seen.lock().unwrap().push(p[1].clone());
                    json!({"result": format!("{own:#x}")})
                }
                _ => json!({"error": {"code": -32601, "message": "no such method"}}),
            };
            async move {
                a["jsonrpc"] = json!("2.0");
                a["id"] = r["id"].clone();
                axum::Json(a)
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

fn pool(urls: &[&str], p: &ChainProfile) -> EvmPool {
    let e = urls.iter().map(|u| Endpoint::named(u).unwrap()).collect();
    EvmPool::connect(
        NodeList::new(e, Policy::Failover, 2_000, 2_000, 60_000).unwrap(),
        p.id,
        Some(p.uid),
    )
    .unwrap()
}

async fn balance(
    pool: &EvmPool,
    choice: BlockChoice,
) -> Result<(U256, usize, B256, u64), RpcError> {
    pool.read_at_block(choice, Purpose::Plain, |at| async move {
        pool.balance_at(&at, WHO).await
    })
    .await
    .map(|a| (a.value, a.members[0], a.hash, a.number))
}

/// The other chain of a pair: the same block 0 under another chain id (Ethereum's for ETC and back, Fuji's for C-Chain and
/// back, else the chain id + 1), and the chain id over another block 0. Both are dropped; the chain profile's own endpoint answers.
#[tokio::test]
async fn each_profile_drops_an_endpoint_of_the_other_chain() {
    let ps = chain_profiles();
    for p in &ps {
        // the real pairs of one block 0: Ethereum and ETC, C-Chain and Fuji (NET-ALL-0025)
        let other_id = match p.id {
            1 => 61,
            61 => 1,
            43114 => 43113,
            43113 => 43114,
            id => id + 1,
        };
        let seen: Arc<Mutex<Vec<Value>>> = Default::default();
        let same_uid = node(other_id, p.genesis, 1, seen.clone()).await;
        let same_id = node(p.id, B256::repeat_byte(0x5a), 2, seen.clone()).await;
        let own = node(p.id, p.genesis, 3, seen.clone()).await;
        let choice = BlockChoice::Latest;
        let (v, member, _, _) = balance(&pool(&[&same_uid, &same_id, &own], p), choice)
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", p.key));
        assert_eq!(
            (v, member),
            (U256::from(3), 2),
            "{}: the chain profile's own endpoint answers",
            p.key
        );
        // the other chain alone: no answer at all
        assert!(
            balance(&pool(&[&same_uid], p), choice).await.is_err(),
            "{}: an endpoint of chain {other_id} with the same block 0 is dropped",
            p.key
        );
        assert!(
            balance(&pool(&[&same_id], p), choice).await.is_err(),
            "{}: an endpoint of chain {} over another block 0 is dropped",
            p.key,
            p.id
        );
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "{}: a dropped endpoint is never asked the read",
            p.key
        );
    }
    // Ethereum and ETC (61), Avalanche and Fuji: one block 0 each (NET-ALL-0025, chain-uids.json), two chain_uid words
    // (NET-ALL-0022: the word binds the chain id)
    let rows = std::fs::read_to_string(format!("{EVM}/chain-uids.json")).unwrap();
    let field = |id: u64, f: &str| {
        let v: Value = serde_json::from_str(&rows).unwrap();
        v["chains"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["chainId"] == id)
            .unwrap()[f]
            .clone()
    };
    for (a, b) in [(1, 61), (43114, 43113)] {
        assert_eq!(field(a, "genesisHash"), field(b, "genesisHash"));
        assert_ne!(field(a, "chainUid"), field(b, "chainUid"));
    }
}

/// A chain profile whose finality is the tag (every chain profile here) reads at the `finalized` block, every request naming it by hash
/// with `requireCanonical`; the agreed read carries that block's number and hash.
#[tokio::test]
async fn a_finalized_read_is_pinned_by_hash() {
    for p in chain_profiles() {
        let choice = p.finality.unwrap();
        assert_eq!(choice, BlockChoice::Finalized, "{}: the tag", p.key);
        let seen: Arc<Mutex<Vec<Value>>> = Default::default();
        let own = node(p.id, p.genesis, 7, seen.clone()).await;
        let (v, _, h, n) = balance(&pool(&[&own], &p), choice).await.unwrap();
        assert_eq!(
            (v, n, h),
            (U256::from(7), FINAL, hash(p.id, FINAL)),
            "{}",
            p.key
        );
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                json!({"blockHash": format!("{:#x}", hash(p.id, FINAL)), "requireCanonical": true})
            ],
            "{}: pinned by the finalized block's hash",
            p.key
        );
    }
}

/// Spec §4.3 (3) on every chain profile: a log read whose range ends above the answering endpoint's `finalized` block is labelled
/// not final (on Avalanche `eth_getLogs` returns nothing for a block not yet executed: no evidence of absence); at or below
/// it, final. And a transaction's gas is its receipt's, never the header's `gasUsed` (Avalanche sums the gas limits there).
#[tokio::test]
async fn a_log_read_above_finalized_is_not_final_and_gas_is_the_receipts() {
    for p in chain_profiles() {
        let own = node(p.id, p.genesis, 7, Default::default()).await;
        let pool = pool(&[&own], &p);
        let f = alloy::rpc::types::Filter::new();
        for (from, to, want) in [
            (800, FINAL, true),
            (FINAL, FINAL + 1, false),
            (950, HEAD, false),
        ] {
            let l = pool
                .logs_range_labelled(from, to, f.clone(), Purpose::Plain)
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", p.key));
            assert_eq!(l.is_final, want, "{}: logs {from}..{to}", p.key);
        }
        let r = pool
            .read_at_block(p.finality.unwrap(), Purpose::Plain, |at| {
                let pool = &pool;
                async move { pool.receipt_at(&at, TX).await }
            })
            .await
            .unwrap()
            .value
            .unwrap_or_else(|| panic!("{}: the receipt", p.key));
        assert_eq!(r.gas_used, 21_000, "{}: the receipt's gas", p.key);
    }
}

/// Owner 2026-11-22 (decisions ARCH-POS-0020 (2)): on a chain profile whose `pinnedReads` is false (Moonbeam, Moonbase: a read pinned
/// by a made-up block hash is answered), every pinned read is refused by name before any request, a read feeding a
/// decryption included; a plain read still works. Twin: the same pool on a chain profile with pinned reads answers.
#[tokio::test]
async fn a_pinned_read_is_refused_where_pinned_reads_are_not_trusted() {
    let ps = chain_profiles();
    assert_eq!(
        ps.iter()
            .filter(|p| !p.pinned_reads)
            .map(|p| p.key)
            .collect::<Vec<_>>(),
        ["moonbeam-mainnet", "moonbeam-testnet"]
    );
    for p in &ps {
        let seen: Arc<Mutex<Vec<Value>>> = Default::default();
        let own = node(p.id, p.genesis, 7, seen.clone()).await;
        let pool = pool(&[&own], p).with_pinned_reads(p.pinned_reads);
        for purpose in [Purpose::Plain, Purpose::FeedsDecryption] {
            let r = pool
                .read_at_block(BlockChoice::Finalized, purpose, |at| {
                    let pool = &pool;
                    async move { pool.balance_at(&at, WHO).await }
                })
                .await;
            if p.pinned_reads {
                assert_eq!(r.unwrap().value, U256::from(7), "{}: twin", p.key);
            } else {
                assert_eq!(r.unwrap_err().code(), "PinnedReadsUntrusted", "{}", p.key);
            }
        }
        if !p.pinned_reads {
            assert!(
                seen.lock().unwrap().is_empty(),
                "{}: refused before any request",
                p.key
            );
        }
        assert_eq!(pool.head().await.unwrap(), HEAD, "{}: a plain read", p.key);
    }
}

/// Owner 2026-11-23 (sticky endpoint): on a chain profile without pinned reads, a read of several calls goes to one endpoint at
/// its latest block (each call names `latest`, never a hash), the head read before and after; a moved head retries the whole
/// read, at most `STICKY_TRIES` times, then `HeadMoving`. A read feeding a decryption stays refused. Twins: a steady head
/// answers at once; a head that moves once answers on the retry.
#[tokio::test]
async fn a_sticky_read_stays_on_one_endpoint_and_retries_a_moved_head() {
    use scaas_rpc::evm::STICKY_TRIES;
    let p = chain_profiles()
        .into_iter()
        .find(|p| p.key == "moonbeam-mainnet")
        .unwrap();
    for (moves, want) in [
        (0u64, Ok(1usize)),
        (2, Ok(2)),
        (u64::MAX, Err("HeadMoving")),
    ] {
        let (s0, s1) = (Seen::default(), Seen::default());
        let e0 = moving_node(p.id, p.genesis, 1, moves, s0.clone()).await;
        let e1 = moving_node(p.id, p.genesis, 2, moves, s1.clone()).await;
        let pool = pool(&[&e0, &e1], &p).with_pinned_reads(false);
        let r = pool
            .read_sticky(Purpose::Plain, |at| {
                let pool = &pool;
                async move {
                    let a = pool.balance_at(&at, WHO).await?;
                    let b = pool.balance_at(&at, WHO).await?;
                    Ok((a, b, at.endpoint))
                }
            })
            .await;
        let (n0, n1) = (s0.lock().unwrap().clone(), s1.lock().unwrap().clone());
        match want {
            Ok(passes) => {
                let v = r.unwrap_or_else(|e| panic!("moves {moves}: {e}")).value;
                assert_eq!(
                    v,
                    (U256::from(1), U256::from(1), 0),
                    "moves {moves}: one endpoint"
                );
                assert_eq!(n0.len(), 2 * passes, "moves {moves}: the passes");
            }
            Err(code) => {
                assert_eq!(r.unwrap_err().code(), code);
                assert_eq!(
                    n0.len() + n1.len(),
                    2 * STICKY_TRIES,
                    "every try, then the refusal"
                );
            }
        }
        assert!(
            n0.iter().chain(&n1).all(|b| b == "latest"),
            "moves {moves}: at latest, never a hash: {n0:?}"
        );
        let asked = n0.len() + n1.len();
        let r = pool.read_sticky(Purpose::FeedsDecryption, |at| {
            let pool = &pool;
            async move { pool.balance_at(&at, WHO).await }
        });
        assert_eq!(r.await.unwrap_err().code(), "PinnedReadsUntrusted");
        assert_eq!(
            s0.lock().unwrap().len() + s1.lock().unwrap().len(),
            asked,
            "refused before any request"
        );
    }
    // strict majority: no agreement without a pin
    let seen: Arc<Mutex<Vec<Value>>> = Default::default();
    let urls = [
        node(p.id, p.genesis, 1, seen.clone()).await,
        node(p.id, p.genesis, 1, seen.clone()).await,
        node(p.id, p.genesis, 1, seen.clone()).await,
    ];
    let e = urls.iter().map(|u| Endpoint::named(u).unwrap()).collect();
    let pool = EvmPool::connect(
        NodeList::new(e, Policy::StrictMajority, 2_000, 2_000, 60_000).unwrap(),
        p.id,
        Some(p.uid),
    )
    .unwrap()
    .with_pinned_reads(false);
    let r = pool.read_sticky(Purpose::Plain, |at| {
        let pool = &pool;
        async move { pool.balance_at(&at, WHO).await }
    });
    assert_eq!(
        r.await.unwrap_err().code(),
        "PinnedReadsUntrusted",
        "strict majority"
    );
    assert!(seen.lock().unwrap().is_empty());
}

/// Spec 2026-12-21-pq-kind-path KP-2's reader test (plan Task 9): over a fixture table (never the committed one) whose
/// `ethereum-hoodi` row declares `pqPaths`, every chain profile reads as over the committed table.
#[test]
fn a_declaring_row_reads_as_committed() {
    let have = std::fs::read_to_string(format!("{EVM}/chain-uids.json")).unwrap();
    let at = "\"key\": \"ethereum-hoodi\",";
    assert_eq!(have.matches(at).count(), 1);
    let pq = r#""pqPaths": {"mldsa44": {"path": "cache"}, "mldsa65": {"path": "precompile", "address": "0x0000000000000000000000000000000000000b0b", "source": "the chain's precompile spec"}, "mldsa87": {"path": "cache"}, "fndsa512": {"path": "solidity"}, "fndsa1024": {"path": "solidity"}},"#;
    let fixture = have.replacen(at, &format!("{at} {pq}"), 1);
    let key = |p: &ChainProfile| {
        (
            p.key,
            p.id,
            p.genesis,
            p.uid,
            format!("{:?}", p.finality),
            p.pinned_reads,
        )
    };
    let (a, b) = (chain_profiles(), chain_profiles_of(&fixture));
    assert_eq!(
        a.iter().map(key).collect::<Vec<_>>(),
        b.iter().map(key).collect::<Vec<_>>()
    );
}
