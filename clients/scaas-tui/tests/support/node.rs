// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A `scaas-node` beside the world's chain (scaas-tui plan S9, `b3_relay`): the real binary named by [`BIN`], its store, log and
//! configuration in a directory of its own, its gateway on a loopback port, its one lane a fresh key this fixture funds. The
//! pull endpoint a submitting node still asks for (R104) is answered here: the tokens given, no job. Killed on drop.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::chain::{self, Local};
use serde_json::{json, Value};
use std::process::{Child, Command, Stdio};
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

/// One request of the node to its pull source, answered and closed.
async fn pull(mut s: TcpStream, tokens: Vec<String>) -> std::io::Result<()> {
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
    let out = match path.rsplit('/').next() {
        Some("node_config") => json!({"finality_mode": "depth", "finality_depth": 0, "finality_quorum": 1, "indexed_block": 0,
            "tokens": tokens.iter().map(|t| json!({"address": t, "decimals": 6})).collect::<Vec<Value>>(),
            "journal_max_nonce": null, "relay_poll_sent": true}),
        Some("relay_poll" | "relay_claim") => json!([]),
        _ => json!({"ok": true}),
    }
    .to_string();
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
        let bin = std::env::var(BIN)
            .unwrap_or_else(|_| panic!("{BIN}: the scaas-node binary (the gate builds it)"));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = l.local_addr().unwrap();
        let tokens: Vec<String> = tokens.iter().map(|t| t.to_string()).collect();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(pull(s, tokens.clone()));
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
indexer = false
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
params = {{ relay_unsigned_pqchat = true }}
"#,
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

    /// What the node wrote (no key is in it).
    /// The status the gateway answers to a `GET` of `path`.
    pub async fn get(&self, path: &str) -> u16 {
        let at = self.url.trim_start_matches("http://");
        let mut s = TcpStream::connect(at).await.unwrap();
        let ask = format!("GET {path} HTTP/1.1\r\nhost: {at}\r\nconnection: close\r\n\r\n");
        s.write_all(ask.as_bytes()).await.unwrap();
        let mut b = vec![];
        s.read_to_end(&mut b).await.unwrap();
        let b = String::from_utf8_lossy(&b);
        b.split(' ').nth(1).unwrap().parse().unwrap()
    }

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
