// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A `scaas-node` beside the world's chain (scaas-tui plan S9, `b3_relay`): the real binary named by [`BIN`], its store, log and
//! configuration in a directory of its own, its gateway on a loopback port, its one lane a fresh key this fixture funds. The
//! pull endpoint a submitting node still asks for (R104) is answered here: the tokens given, no job; of a venue (`b3_dex`) its one
//! market too, and the orders it stores. Killed on drop.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::chain::{self, Local};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The environment variable with the binary's path (the gate's step builds it before the test).
pub const BIN: &str = "SCAAS_NODE_BIN";

pub struct Node {
    child: Option<Child>,
    dir: tempfile::TempDir,
    /// the gateway's URL
    pub url: String,
    /// the lane's address: the sender of every transaction the node relays
    pub lane: String,
}

/// What the pull source keeps for the node, as its e2e tests' own stand-in does (`scaas-node/tests/e2e.rs`).
#[derive(Default)]
struct Source {
    tokens: Vec<String>,
    /// the `dex_markets` answer
    venue: Value,
    /// the venue's stored orders, by hash
    orders: BTreeMap<String, Value>,
    /// the blocks the indexer and the venue's watcher have read
    indexed: u64,
    watched: u64,
}

impl Source {
    fn answer(&mut self, method: &str, body: &Value) -> Value {
        match method {
            "node_config" => {
                json!({"finality_mode": "depth", "finality_depth": 0, "finality_quorum": 1,
                "indexed_block": self.indexed,
                "tokens": self.tokens.iter().map(|t| json!({"address": t, "decimals": 6})).collect::<Vec<Value>>(),
                "journal_max_nonce": null, "relay_poll_sent": true})
            }
            "relay_poll" | "relay_claim" => json!([]),
            "chain_event_ingest" => {
                self.indexed = body["to_block"].as_u64().unwrap();
                json!({"indexed_block": self.indexed, "created": 0})
            }
            "dex_markets" => self.venue.clone(),
            "dex_book_load" => {
                let open = |r: &&Value| matches!(r["state"].as_str(), Some("open" | "partial"));
                let row = |r: &Value| {
                    let of = [
                        "order_hash",
                        "sell_token",
                        "order",
                        "signature",
                        "auth",
                        "remaining",
                        "seq",
                    ];
                    let of = of.into_iter().filter(|k| !r[*k].is_null());
                    of.map(|k| (k.to_string(), r[k].clone()))
                        .collect::<serde_json::Map<_, _>>()
                };
                json!({"rows": self.orders.values().filter(open).map(row).collect::<Vec<_>>()})
            }
            "dex_book_commit" => {
                for o in body["orders"].as_array().unwrap() {
                    let hash = o["order_hash"].as_str().unwrap().to_string();
                    self.orders.insert(hash, o.clone());
                }
                json!({"ok": true})
            }
            "dex_sync" => json!({"failed": []}),
            "dex_cursor" => json!({"indexed_block": self.watched}),
            "dex_fill_ingest" => {
                self.watched = body["to_block"].as_u64().unwrap();
                json!({"indexed_block": self.watched})
            }
            _ => json!({"ok": true}),
        }
    }
}

/// One request of the node to its pull source, answered and closed.
async fn pull(mut s: TcpStream, source: Arc<Mutex<Source>>) -> std::io::Result<()> {
    let mut b = vec![];
    let (head, len) = loop {
        if s.read_buf(&mut b).await? == 0 {
            return Ok(());
        }
        if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = String::from_utf8_lossy(&b[..i]).to_ascii_lowercase();
            let len = h.lines().find_map(|l| l.strip_prefix("content-length:"));
            break (i + 4, len.map_or(0, |v| v.trim().parse().unwrap()));
        }
    };
    while b.len() < head + len {
        if s.read_buf(&mut b).await? == 0 {
            return Ok(());
        }
    }
    let path = String::from_utf8_lossy(&b[..head])
        .split(' ')
        .nth(1)
        .unwrap_or("")
        .to_string();
    let body = serde_json::from_slice(&b[head..head + len]).unwrap_or(Value::Null);
    let method = path.rsplit('/').next().unwrap_or("");
    let out = source.lock().unwrap().answer(method, &body).to_string();
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        out.len()
    );
    s.write_all(head.as_bytes()).await?;
    s.write_all(out.as_bytes()).await?;
    s.shutdown().await
}

impl Node {
    /// The node of `c`'s chain relaying for `tokens`, its gateway answering.
    pub async fn start(c: &Local, tokens: &[&str]) -> Node {
        Node::with(c, tokens, None).await
    }

    /// [`Node::start`] with a venue on `dex` of one market, its base and quote the two `tokens`; the indexer runs too, for the venue
    /// learns of a cancel from the chain.
    pub async fn venue(c: &Local, tokens: [&str; 2], dex: &str) -> Node {
        Node::with(c, &tokens, Some(dex)).await
    }

    async fn with(c: &Local, tokens: &[&str], dex: Option<&str>) -> Node {
        let bin = std::env::var(BIN)
            .unwrap_or_else(|_| panic!("{BIN}: the scaas-node binary (the gate builds it)"));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = l.local_addr().unwrap();
        let kept = Arc::new(Mutex::new(Source {
            tokens: tokens.iter().map(|t| t.to_string()).collect(),
            venue: dex.map_or(Value::Null, |d| {
                json!({"dex": d, "markets": [{"id": 1, "base": tokens[0], "quote": tokens[1], "base_decimals": 6,
                    "quote_decimals": 6, "maker_fee_ppm": 1000, "taker_fee_ppm": 2000, "min_base_amount": "10"}]})
            }),
            ..Source::default()
        }));
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(pull(s, kept.clone()));
            }
        });
        // the node binds the port itself: a free one, given back just before
        let bind = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        // a fresh lane key, in the node's environment only
        let word = || {
            use std::hash::BuildHasher;
            std::hash::RandomState::new().hash_one(0u8)
        };
        let key = format!(
            "0x{:016x}{:016x}{:016x}{:016x}",
            word() >> 1,
            word(),
            word(),
            word()
        );
        let lane = chain::cast(&["wallet", "address", "--private-key", &key]);
        chain::cast(&[
            "rpc",
            "--rpc-url",
            &c.rpc,
            "anvil_setBalance",
            &lane,
            "0x8ac7230489e80000",
        ]);
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("node.toml");
        let store = dir.path().join("node.db");
        let text = format!(
            r#"[external_pull]
url = "http://{source}"
database = "b3"
relay_api_key_env = "B3_PULL_KEY"
indexer_api_key_env = "B3_PULL_KEY"
[store]
url = "sqlite://{store}"
[modules]
submit = true
indexer = {indexer}
gateway = true
gateway_bind = "{bind}"
admin_bind = ""
[[chains]]
family = "evm"
evm_chain_number = 31337
chain_uid = "{uid}"
rpc_urls = ["{rpc}"]
private_key = {{ env = "B3_LANE_KEY" }}
finality = {{ mode = "depth", depth = 0, quorum = 1 }}
poll_ms = 200
max_gas_per_tx = {cap}
max_fee_cap_gwei = 500
token_factory = "{factory}"
ua_registries = ["{registry}"]
{dex}params = {{ relay_unsigned_pqchat = true }}
"#,
            indexer = dex.is_some(),
            dex = dex.map_or(String::new(), |d| format!("dex = \"{d}\"\n")),
            store = store.display(),
            uid = c.uid,
            rpc = c.rpc,
            cap = chain::TX_CAP,
            factory = c.factory,
            registry = c.registry,
        );
        std::fs::write(&conf, text).unwrap();
        let log = std::fs::File::create(dir.path().join("node.log")).unwrap();
        let run = |args: &[&str]| {
            let mut r = Command::new(&bin);
            r.args(args)
                .arg("--config")
                .arg(&conf)
                .env("B3_PULL_KEY", "b3")
                .env("B3_LANE_KEY", &key);
            r.stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log.try_clone().unwrap());
            r
        };
        let mut n = Node {
            child: None,
            dir,
            url: format!("http://{bind}"),
            lane,
        };
        assert!(
            run(&["store", "init"]).status().unwrap().success(),
            "store init\n{}",
            n.log()
        );
        n.child = Some(run(&[]).spawn().unwrap());
        let end = Instant::now() + Duration::from_secs(60);
        while TcpStream::connect(bind).await.is_err() {
            let over = n.child.as_mut().unwrap().try_wait().unwrap();
            assert!(
                over.is_none() && Instant::now() < end,
                "no gateway ({over:?})\n{}",
                n.log()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        println!("[node] gateway {} up, lane {}", n.url, n.lane);
        n
    }

    /// The gateway's answer to a `GET` of `path`, a 200's.
    pub async fn get(&self, path: &str) -> Value {
        let at = self.url.trim_start_matches("http://");
        let mut s = TcpStream::connect(at).await.unwrap();
        let ask = format!("GET {path} HTTP/1.1\r\nhost: {at}\r\nconnection: close\r\n\r\n");
        s.write_all(ask.as_bytes()).await.unwrap();
        let mut b = vec![];
        s.read_to_end(&mut b).await.unwrap();
        let b = String::from_utf8_lossy(&b);
        assert_eq!(b.split(' ').nth(1), Some("200"), "{path}: {b}");
        serde_json::from_str(b.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    }

    /// What the node wrote (no key is in it).
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("node.log")).unwrap_or_default()
    }

    pub fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}
