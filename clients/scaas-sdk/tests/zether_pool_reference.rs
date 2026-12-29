// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 19 (ZAP-0078 "The reference string"): the release's transcript fetched from the sources the chain
//! profile names, held to its row, handed over once. One test: the loaded string is the process's. UNAUDITED.
#![cfg(feature = "zether-anon")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[path = "common/fake_chain.rs"]
mod fake_chain;

use fake_chain::{fake, serve, uid, CHAIN_ID};
use scaas_sdk::config::ZetherPoolRelease;
use scaas_sdk::vault::MemoryStore;
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, Sdk, SdkConfig, SdkError,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// A source: its URL, the requests it got, the bytes it could write.
#[derive(Clone)]
struct Source {
    url: String,
    gets: Arc<AtomicUsize>,
    wrote: Arc<AtomicUsize>,
}

/// A source answering `body`, its length announced or not.
async fn source(body: Vec<u8>, announced: bool) -> Source {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s = Source {
        url: format!("http://{}/release/transcript.json", l.local_addr().unwrap()),
        gets: Arc::default(),
        wrote: Arc::default(),
    };
    let (gets, wrote, body) = (s.gets.clone(), s.wrote.clone(), Arc::new(body));
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let (gets, wrote, body) = (gets.clone(), wrote.clone(), body.clone());
            tokio::spawn(async move {
                let mut b = vec![0u8; 8192];
                let n = c.read(&mut b).await.unwrap_or(0);
                assert!(b[..n].starts_with(b"GET /release/transcript.json "));
                gets.fetch_add(1, Ordering::SeqCst);
                let len = match announced {
                    true => format!("content-length: {}\r\n", body.len()),
                    false => String::new(),
                };
                let head = format!("HTTP/1.1 200 OK\r\n{len}connection: close\r\n\r\n");
                let _ = c.write_all(head.as_bytes()).await;
                for part in body.chunks(1 << 16) {
                    if c.write_all(part).await.is_err() {
                        break;
                    }
                    wrote.fetch_add(part.len(), Ordering::SeqCst);
                }
            });
        }
    });
    s
}

fn endpoint(url: &str) -> EndpointConfig {
    EndpointConfig {
        url: url.into(),
        class: scaas_rpc::Class::Named,
        label: None,
        auth: None,
    }
}

async fn open(rpc: &str, row: Option<(&[&Source], String)>) -> Arc<Sdk> {
    let chain_profile = ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: uid(),
        rpc: vec![endpoint(rpc)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: None,
        factory: None,
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: None,
        gas: Default::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        tokens: vec![],
        l1_fee: None,
        pinned_reads: true,
        zether_pool: row.map(|(s, transcript_sha256)| ZetherPoolRelease {
            valid_blocks: None,
            transcript: s.iter().map(|s| endpoint(&s.url)).collect(),
            transcript_sha256,
        }),
        disabled_kinds: vec![],
        family_params: None,
    };
    Sdk::open(SdkConfig {
        chain_profiles: vec![chain_profile],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap()
}

/// The code of one load, and whether the string is loaded after it.
async fn load(sdk: &Arc<Sdk>) -> (&'static str, bool) {
    let c = sdk.confidential();
    let r: Result<(), SdkError> = c.zether_anon_load_reference("local".into()).await;
    (r.map_or_else(|e| e.code(), |_| "Ok"), c.zether_anon_ready())
}

#[tokio::test(flavor = "multi_thread")]
async fn reference_string_fetched_checked_and_kept() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json"
    );
    let right = std::fs::read(path).unwrap();
    let hex = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
    let row = format!("0x{}", hex(&scaas_ua::sha256(&right)));
    let mut wrong = right.clone();
    *wrong.last_mut().unwrap() ^= 1;
    let c = fake();
    let rpc = serve(c.clone()).await;
    let gets = |s: &Source| s.gets.load(Ordering::SeqCst);

    // no row, and a row that names no source: refused by name, no request
    let sdk = open(&rpc, None).await;
    assert_eq!(load(&sdk).await, ("PoolTranscript", false));
    let sdk = open(&rpc, Some((&[], row.clone()))).await;
    assert_eq!(load(&sdk).await, ("PoolTranscript", false));

    // one byte off, a byte short, too long without an announced length: none kept
    let off = source(wrong.clone(), true).await;
    let short = source(right[..right.len() - 1].to_vec(), true).await;
    let long = source([right.clone(), vec![0; 64 << 20]].concat(), false).await;
    for s in [&off, &short, &long] {
        let sdk = open(&rpc, Some((&[s], row.clone()))).await;
        assert_eq!(load(&sdk).await, ("EndpointAllFailed", false));
        assert_eq!(gets(s), 1);
        assert_eq!(load(&sdk).await.0, "EndpointAllFailed", "nothing cached");
        assert_eq!(gets(s), 2);
    }
    let cut = long.wrote.load(Ordering::SeqCst) / 2;
    assert!(
        cut < right.len() + (32 << 20),
        "cut off at the bound: {cut}"
    );

    // the genuine file under a row one byte off: the row decides
    let good = source(right.clone(), true).await;
    let mut other = row.clone().into_bytes();
    let last = other.last_mut().unwrap();
    *last = if *last == b'0' { b'1' } else { b'0' };
    let sdk = open(&rpc, Some((&[&good], String::from_utf8(other).unwrap()))).await;
    assert_eq!(load(&sdk).await, ("EndpointAllFailed", false));
    // a row naming the wrong file's own hash: the facade's check refuses what the row let pass
    let bad = format!("0x{}", hex(&scaas_ua::sha256(&wrong)));
    let sdk = open(&rpc, Some((&[&off], bad))).await;
    assert_eq!(load(&sdk).await, ("PoolTranscript", false));

    // the first source wrong, the second right: one request each, then none
    let (a, b) = (gets(&off), gets(&good));
    let sdk = open(&rpc, Some((&[&off, &good], row))).await;
    assert_eq!(load(&sdk).await, ("Ok", true));
    assert_eq!((gets(&off), gets(&good)), (a + 1, b + 1));
    assert_eq!(load(&sdk).await, ("Ok", true), "loaded once");
    assert_eq!((gets(&off), gets(&good)), (a + 1, b + 1));
    assert!(c.lock().unwrap().requests.is_empty(), "no chain read");
}
