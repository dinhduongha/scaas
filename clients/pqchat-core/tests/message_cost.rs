// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a message costs before there is a session (docs/clients/pqchat-core.md, message-cost): the crate's call over the SDK's
//! port on its fake chain, with gas rows the test owns. Both sizes named, with the rows' figures for the signer's kind; no
//! request that names the store's contract, no signature; none, by its code, without a row or above its measured range; and the
//! sizes held to envelopes the crate seals. The consent that records whether a figure was shown is in `tests/recovery.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod common;

use common::net::Counting;
use common::sdk::fake_chain::{fake, serve, Fake};
use common::sdk::*;
use pqchat_core::content::{Content, BODY_MAX};
use pqchat_core::cost::{MessageCost, MessageSize};
use pqchat_core::model::hex;
use pqchat_core::net::SdkNet;
use pqchat_core::{MemoryStore, PqChat, PqChatError};
use scaas_sdk::op::KeyRef;
use scaas_sdk::pqchat_keys::PqMessageHeader;
use scaas_sdk::{GasBase, GasPerByte, GasRows, GasVerify};
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// A secp256k1 key with Ethereum's signature form, and the tests' members' ML-DSA-65.
const EOA: u16 = 0x0108;

/// `storeMessage`'s row, measured up to `max` bytes, beside the transaction's and the payer's own.
fn rows(max: u64) -> GasRows {
    let base =
        |entry: &str, kind: &str, gas: u64, input: &str, byte: u64, split: Option<u64>| GasBase {
            entry: entry.into(),
            kind: kind.into(),
            variant: None,
            fresh: false,
            gas,
            per_byte: Some(GasPerByte {
                input: input.into(),
                gas: byte,
                regular: split,
                measured_max: split.map(|_| max),
            }),
            save: None,
            fee_extra: None,
            ua_extra: None,
            per_item: None,
            per_item_also: None,
            regular: split.map(|_| 47_000),
        };
    GasRows {
        base: vec![
            base("storeMessage", "app_3", 624_000, "args.env", 1_538, Some(2)),
            base("transaction", "evm", 21_000, "calldata", 64, None),
        ],
        verify: vec![GasVerify {
            signer: 0,
            gas: 0,
            sig_bytes: 65,
            margin: 0,
            per_item: None,
            line: Default::default(),
        }],
    }
}

/// `(regular, whole)` of one `storeMessage` of an `n`-byte envelope by [`rows`]: the call's selector, four words and the
/// envelope padded to a word, at 64 gas a byte.
fn figure(n: usize) -> (u64, u64) {
    let n = n as u64;
    let regular = 21_000 + 64 * (4 + 128 + n.div_ceil(32) * 32) + 47_000 + 2 * n;
    (regular, regular + 577_000 + 1_536 * n)
}

struct Cost {
    chain: Fake,
    net: Arc<Counting>,
    pq: Arc<PqChat>,
    payer: KeyRef,
}

impl Cost {
    async fn new(gas: GasRows) -> Self {
        let chain = fake();
        {
            let mut c = chain.lock().unwrap();
            c.genesis = hex(&[7; 32]);
            c.block_gas_limit = 1 << 27;
        }
        let url = serve(chain.clone()).await;
        let mut p = chain_profile(vec![named(url)], hex(&[7; 32]));
        p.gas = gas;
        p.tx_gas_cap = Some(1 << 24);
        let (sdk, seed) = sdk_of(vec![p]).await;
        let app = pqchat_core::scope(&sdk).unwrap();
        let net = Arc::new(Counting {
            inner: Arc::new(SdkNet {
                sdk,
                app: app.clone(),
            }),
            signs: Default::default(),
            quotes_refused: Default::default(),
        });
        let store = Arc::new(MemoryStore::new());
        Cost {
            chain,
            pq: PqChat::with_net(app, net.clone(), store, conf()),
            net,
            payer: KeyRef::Native {
                seed,
                network: "evm".into(),
                index: 0,
            },
        }
    }
    async fn ask(&self, contract: &str, kind: u16) -> Result<MessageCost, PqChatError> {
        self.pq
            .message_cost(CHAIN, contract, &self.payer, kind)
            .await
    }
    fn requests(&self) -> Vec<String> {
        self.chain.lock().unwrap().requests.clone()
    }
}

/// Points 1 to 3: with no session in the store the call answers both sizes, each named with its bytes and the rows' figure,
/// for the kind of the sender's key (an EOA key and an ML-DSA-65 key, each the other's control); two stores, two answers. No
/// request names the store's contract or calls one, and nothing is signed.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_is_priced_without_a_session() {
    let _one = ONE.lock().await;
    let c = Cost::new(rows(24_416)).await;
    let mut bytes = vec![];
    for kind in [EOA, KIND] {
        let got = c.ask(HOME, kind).await.unwrap();
        assert_eq!((got.chain.as_str(), got.contract.as_str()), (CHAIN, HOME));
        let sizes: Vec<_> = got.sizes.iter().map(|s| s.size).collect();
        assert_eq!(sizes, [MessageSize::ShortText, MessageSize::Largest]);
        for s in &got.sizes {
            assert_eq!(s.code, None, "{s:?}");
            let q = s.quote.as_ref().expect("a figure");
            let (regular, whole) = figure(s.bytes);
            assert_eq!(q.regular_gas, regular, "{kind:#x} {:?}", s.size);
            assert_eq!(q.gas, Some(whole + whole / 2), "{kind:#x} {:?}", s.size);
            assert_ne!(q.max_cost, "0");
            bytes.push(s.bytes);
        }
    }
    assert!(bytes[0] < bytes[1] && bytes[2] < bytes[3], "{bytes:?}");
    assert!(bytes[0] < bytes[2] && bytes[1] < bytes[3], "{bytes:?}");
    let other = c.ask(REPLICA, KIND).await.unwrap();
    assert_eq!((other.contract.as_str(), other.sizes.len()), (REPLICA, 2));
    assert!(c.pq.known().await.unwrap().is_empty(), "no session known");
    assert_eq!(c.net.signs.load(Ordering::SeqCst), 0, "no signing call");
    let asked = c.requests();
    assert!(asked.iter().any(|r| r.contains("eth_feeHistory")));
    for r in &asked {
        let r = r.to_ascii_lowercase();
        for named in [HOME, REPLICA] {
            assert!(!r.contains(&named[2..]), "names the store: {r}");
        }
        for m in [
            "eth_call",
            "eth_estimategas",
            "eth_getcode",
            "eth_getstorageat",
        ] {
            assert!(!r.contains(&format!("\"{m}\"")), "{r}");
        }
    }
}

/// Point 4, first half: a chain without the row answers none by its code, never 0 and never an estimate, and asks its nodes
/// nothing; above the lengths the row was measured at the largest message has none while the short text keeps its figure
/// (the control). A question about no contract, no served chain or a kind that signs no message is refused.
#[tokio::test(flavor = "multi_thread")]
async fn no_figure_is_none_with_its_code() {
    let _one = ONE.lock().await;
    let mut none = rows(24_416);
    none.base.remove(0);
    let c = Cost::new(none).await;
    let before = c.requests().len();
    for s in c.ask(HOME, KIND).await.unwrap().sizes {
        assert_eq!((s.quote, s.code), (None, Some("GasUnquoted")));
        assert!(s.bytes > 0);
    }
    assert_eq!(c.requests().len(), before, "nothing asked");
    drop(c);

    let c = Cost::new(rows(5_100)).await;
    let [short, largest] = <[_; 2]>::try_from(c.ask(HOME, KIND).await.unwrap().sizes).unwrap();
    let q = short.quote.expect("the control: a figure");
    assert_eq!(q.regular_gas, figure(short.bytes).0);
    assert_eq!(
        (largest.quote, largest.code),
        (None, Some("GasCountUnknown"))
    );

    for (contract, kind, want) in [
        ("0x5c", KIND, "InstanceUnlisted"),
        (HOME, 0x0121, "NotMember"),
    ] {
        assert_eq!(c.ask(contract, kind).await.unwrap_err().code(), want);
    }
    let e = c.pq.message_cost("elsewhere", HOME, &c.payer, KIND).await;
    assert_eq!(e.unwrap_err().code(), "InstanceUnlisted");
}

/// Point 2: the two sizes are the envelopes the crate seals: a first short text's and the longest text's with eight parents,
/// both by an ML-DSA-65 key.
#[tokio::test(flavor = "multi_thread")]
async fn the_sizes_are_sealed_envelopes() {
    let _one = ONE.lock().await;
    let w = world().await;
    let k = w.app.pqchat_epoch_key(&w.seed).unwrap();
    let sealed = |body: String, parents: u8| {
        let (w, k) = (&w, k.clone());
        async move {
            let (sid, eid) = (hex(&[1; 32]), hex(&[2; 32]));
            let ua = w.alice.ua.clone();
            let pos = w
                .app
                .pqchat_chain(k.clone(), sid.clone(), eid.clone(), ua, DEVICE.into())
                .unwrap();
            let v = Content::Text {
                media_type: None,
                body,
            }
            .value(Some(1_800_000_000_000))
            .unwrap();
            let h = PqMessageHeader {
                session_id: sid,
                epoch_id: eid,
                device: DEVICE.into(),
                counter: 0,
                parents: (1..=parents).map(|p| hex(&[p; 32])).collect(),
            };
            w.app
                .pqchat_seal_message(w.alice.key.clone(), k, pos, h, v.to_string())
                .await
                .unwrap()
                .env
                .len()
        }
    };
    assert_eq!(
        Some(sealed("hi".into(), 0).await),
        MessageSize::ShortText.bytes(KIND)
    );
    assert_eq!(
        Some(sealed("a".repeat(BODY_MAX), 8).await),
        MessageSize::Largest.bytes(KIND)
    );
}
