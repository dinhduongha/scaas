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
use scaas_sdk::confidential::pool_srs::ZetherAnonReference;
use scaas_sdk::config::ZetherPoolRelease;
use scaas_sdk::vault::MemoryStore;
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, Sdk, SdkConfig, SdkError,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::Semaphore;

/// A source: its URL, the requests it got, the bytes it could write.
#[derive(Clone)]
struct Source {
    url: String,
    gets: Arc<AtomicUsize>,
    asked: Arc<Mutex<Vec<String>>>,
    wrote: Arc<AtomicUsize>,
}

/// A source answering `body`, its length announced or not.
async fn source(body: Vec<u8>, announced: bool) -> Source {
    let len = body.len();
    stepped(body, announced, len, None).await
}

/// The same that stops after `sent` bytes, each part of them waiting for a permit of `gate`.
async fn stepped(
    body: Vec<u8>,
    announced: bool,
    sent: usize,
    gate: Option<Arc<Semaphore>>,
) -> Source {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s = Source {
        url: format!("http://{}/release/transcript.json", l.local_addr().unwrap()),
        gets: Arc::default(),
        asked: Arc::default(),
        wrote: Arc::default(),
    };
    let (gets, wrote, body) = (s.gets.clone(), s.wrote.clone(), Arc::new(body));
    let asked = s.asked.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let (gets, wrote, body) = (gets.clone(), wrote.clone(), body.clone());
            let (asked, gate) = (asked.clone(), gate.clone());
            tokio::spawn(async move {
                let mut b = vec![0u8; 8192];
                let n = c.read(&mut b).await.unwrap_or(0);
                assert!(b[..n].starts_with(b"GET /release/transcript.json "));
                let head = String::from_utf8_lossy(&b[..n]).into_owned();
                asked.lock().unwrap().push(head);
                gets.fetch_add(1, Ordering::SeqCst);
                let len = match announced {
                    true => format!("content-length: {}\r\n", body.len()),
                    false => String::new(),
                };
                let head = format!("HTTP/1.1 200 OK\r\n{len}connection: close\r\n\r\n");
                let _ = c.write_all(head.as_bytes()).await;
                for part in body[..sent].chunks(1 << 16) {
                    if let Some(g) = &gate {
                        g.acquire().await.unwrap().forget();
                    }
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

/// A load whose progress is read after each permit given to its sources: what it answered, and every state seen.
async fn watched(sdk: &Arc<Sdk>, gate: &Semaphore) -> (&'static str, Vec<ZetherAnonReference>) {
    let c = sdk.confidential();
    let read = || c.zether_anon_reference("local".into()).unwrap();
    let of = sdk.clone();
    let task = tokio::spawn(async move { load(&of).await.0 });
    let mut seen = vec![read()];
    while !task.is_finished() {
        gate.add_permits(1);
        tokio::time::sleep(Duration::from_millis(2)).await;
        let now = read();
        if seen.last() != Some(&now) {
            seen.push(now);
        }
    }
    seen.push(read());
    (task.await.unwrap(), seen)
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

    // the size without a request, and by the chain profile's row alone
    let size = right.len() as u64;
    let gate = Arc::new(Semaphore::new(0));
    let half = stepped(right.clone(), true, right.len() / 2, Some(gate.clone())).await;
    let whole = stepped(right.clone(), true, right.len(), Some(gate.clone())).await;
    let none = open(&rpc, None).await.confidential();
    let none = none.zether_anon_reference("local".into());
    assert_eq!(none.unwrap_err().code(), "PoolTranscript");
    let sdk = open(&rpc, Some((&[&half], row.clone()))).await;
    let before = sdk.confidential().zether_anon_reference("local".into());
    let before = before.unwrap();
    assert_eq!((before.size, before.loaded), (size, false));
    assert_eq!(gets(&half), 0, "the size asks nothing");

    // the same request whether or not anyone reads the progress
    gate.add_permits(1 << 10);
    assert_eq!(load(&sdk).await, ("EndpointAllFailed", false));
    gate.forget_permits(1 << 10);
    assert_eq!(watched(&sdk, &gate).await.0, "EndpointAllFailed");
    {
        let asked = half.asked.lock().unwrap();
        assert_eq!((asked.len(), &asked[0]), (2, &asked[1]));
    }

    // the first source wrong, the second breaks off, the third right: one request each, then none. The count begins again at
    // each and says so, never goes back under one start, never passes the size.
    gate.forget_permits(1 << 10);
    let a = gets(&off);
    let sdk = open(&rpc, Some((&[&off, &half, &whole], row))).await;
    let (said, seen) = watched(&sdk, &gate).await;
    assert_eq!(said, "Ok");
    let first = seen[0].start;
    for w in seen.windows(2) {
        assert!(w[1].start > w[0].start || w[1].received >= w[0].received);
    }
    assert!(seen.iter().all(|r| r.size == size && r.received <= size));
    let of = |start| seen.iter().filter(move |r| r.start == start && !r.loaded);
    let most = of(first + 2).map(|r| r.received).max().unwrap();
    assert!(most > 0 && most <= size / 2, "{most}");
    let parts = of(first + 3).count();
    assert!(parts > 4, "read as it advances: {parts}");
    let end = *seen.last().unwrap();
    let whole_at = (end.start, end.received, end.loaded);
    assert_eq!(whole_at, (first + 3, size, true));
    assert_eq!((gets(&off), gets(&half), gets(&whole)), (a + 1, 3, 1));
    assert_eq!(load(&sdk).await, ("Ok", true), "loaded once");
    assert_eq!((gets(&off), gets(&half), gets(&whole)), (a + 1, 3, 1));
    let again = sdk.confidential().zether_anon_reference("local".into());
    assert_eq!(again.unwrap(), end);
    assert!(c.lock().unwrap().requests.is_empty(), "no chain read");
}
