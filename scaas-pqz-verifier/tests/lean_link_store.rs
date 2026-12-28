// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 21: the link proof store (VS-0027), an option of a signer: what it keeps, by which key it is served, its bounds, and that
//! nothing else of the service depends on it.
#![cfg(not(feature = "set-n2816-kmax65536"))] // no pool at this set
#![recursion_limit = "256"]

mod common;
#[path = "common/lean.rs"]
mod lean;
#[path = "common/pool.rs"]
mod pool;
#[path = "common/world.rs"]
mod world;

use lean::*;
use pool::*;
use pqz_ffi::{stmt, INVALID};
use serde_json::{json, Value};
use world::*;

/// The item, written here from VS-0027's words and the contract's structs.
mod own {
    alloy::sol! {
        struct Digest { uint256 w0; uint256 w1; }
        struct Open { bytes32 chainUid; address token; Digest nullifier; bytes32 linkHash; address relayer; bytes32 feeRecipient;
            uint64 validUntilBlock; }
        struct Link { bytes u; bytes v; }
        struct Item { uint256 chainId; address token; Open l; Link link; bytes proof; }
    }
}

const BIG: &str = "link_keep_bytes = 100000000";
const ABI: &str = "application/x-scaas-pqzv-abi";

struct Door {
    l: Lean,
    app: axum::Router,
    signed: Arc<AtomicUsize>,
}

impl Door {
    /// A signer that serves the pool, with the settings `keep`, over the chain `w`.
    fn new(w: World, pqz: Pqz, keep: &str) -> Self {
        let dir = Arc::new(Dir::new());
        let file = dir.0.join("records.sqlite");
        let config = POOL
            .replace("unused-in-tests.sqlite", file.to_str().unwrap())
            .replace("[releases]", &format!("{keep}\n[releases]"));
        let signed = Arc::new(AtomicUsize::new(0));
        let key = Signing {
            count: signed.clone(),
            len: 65,
        };
        let l = Lean::at(&dir, w, pqz, &config, key, |s| s);
        let app = http::router(l.svc.clone(), &Config::parse(&config).unwrap());
        Self { l, app, signed }
    }
    fn on(w: World, more: &str) -> Self {
        Self::new(w, all_valid(), &format!("link_keep = true\n{BIG}\n{more}"))
    }
    async fn get(&self, path: &str) -> (u16, String, Vec<u8>) {
        let q = Request::builder().uri(format!("/v1/pqz-link-proof/{path}"));
        let q = q.extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 9))));
        let r = self.app.clone().oneshot(q.body(Body::empty()).unwrap());
        let r = r.await.unwrap();
        let ctype = r.headers()["content-type"].to_str().unwrap().to_string();
        let status = r.status().as_u16();
        let b = axum::body::to_bytes(r.into_body(), usize::MAX).await;
        (status, ctype, b.unwrap().to_vec())
    }
    /// The item of `q`, a link; `None` for the normal answer of none.
    async fn item(&self, q: &Value) -> Option<Vec<u8>> {
        let (status, ctype, body) = self.get(&path(q)).await;
        if status == 200 {
            assert_eq!(ctype, ABI);
            return Some(body);
        }
        assert_eq!((status, code(&body).as_str()), (404, "UNKNOWN_LINK_PROOF"));
        None
    }
    fn worked(&self) -> (usize, usize) {
        (self.l.asked(), self.signed.load(SeqCst))
    }
}

fn code(body: &[u8]) -> String {
    let v: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(v["error"], v["code"]);
    v["code"].as_str().unwrap().into()
}

fn path(q: &Value) -> String {
    format!("{TOKEN}/{}/{}", nf(q), keccak256(bytes(&q["proof"])))
}

/// `q` with the proof `p`, signed again.
fn proven(q: &Value, p: &[u8]) -> Value {
    let mut q = q.clone();
    q["proof"] = json!(hx(p));
    sign(&mut q);
    q
}

/// Every proof invalid, every key's registration valid.
fn invalid() -> Pqz {
    Arc::new(|i: &[u8]| {
        let key = i[0] == stmt::OP_REGISTER;
        Ok(if key { VALID } else { INVALID })
    })
}

#[tokio::test]
async fn ok_link_leaves_one_item_with_its_arguments_and_proof() {
    let (q, w) = case(LINK);
    let d = Door::on(w, "");
    assert_eq!(d.item(&q).await, None);
    d.l.answer(&q).await.unwrap();
    let got = d.item(&q).await.expect("the item");
    let (l, c) = (&q["op"]["args"]["l"], &q["op"]["args"]["link"]);
    let n = |v: &Value| v.as_str().unwrap().parse::<U256>().unwrap();
    let want = own::Item {
        chainId: U256::from(CHAIN_ID),
        token: TOKEN,
        l: own::Open {
            chainUid: word(&l["chainUid"]),
            token: l["token"].as_str().unwrap().parse().unwrap(),
            nullifier: own::Digest {
                w0: n(&l["nullifier"]["w0"]),
                w1: n(&l["nullifier"]["w1"]),
            },
            linkHash: word(&l["linkHash"]),
            relayer: RELAYER,
            feeRecipient: word(&l["feeRecipient"]),
            validUntilBlock: uint(&l["validUntilBlock"]),
        },
        link: own::Link {
            u: bytes(&c["u"]).into(),
            v: bytes(&c["v"]).into(),
        },
        proof: bytes(&q["proof"]).into(),
    };
    assert!(!want.link.u.is_empty() && !want.link.v.is_empty());
    assert_eq!(got, want.abi_encode(), "and nothing beside them");
    // by its whole key alone
    let (nf, hash) = (nf(&q), keccak256(bytes(&q["proof"])));
    for other in [
        format!("{ROGUE}/{nf}/{hash}"),
        format!("{TOKEN}/{hash}/{hash}"),
        format!("{TOKEN}/{nf}/{nf}"),
    ] {
        let (status, _, body) = d.get(&other).await;
        assert_eq!((status, code(&body).as_str()), (404, "UNKNOWN_LINK_PROOF"));
    }
    for bad in [
        format!("0x01/{nf}/{hash}"),
        format!("{TOKEN}/{nf}/0x01"),
        format!("{TOKEN}/x/{hash}"),
    ] {
        let (status, _, body) = d.get(&bad).await;
        assert_eq!((status, code(&body).as_str()), (400, "BAD_REQUEST"));
    }
}

/// VS-0050: a member's part is an answer valid as a verdict is.
#[tokio::test]
async fn a_members_part_leaves_its_item() {
    let msig = B256::repeat_byte(0x5e);
    let (mut q, mut w) = case(LINK);
    w.verifier = msig;
    q["verifier"] = json!(msig);
    sign(&mut q);
    // a table of its own, after the settings
    let dir = Arc::new(Dir::new());
    let file = dir.0.join("records.sqlite");
    let config = POOL
        .replace("unused-in-tests.sqlite", file.to_str().unwrap())
        .replace(
            "[releases]",
            &format!("link_keep = true\n{BIG}\n[releases]"),
        );
    let config = format!("{config}\n[msig]\nua = \"{msig}\"\nindex = 3\n");
    let l = Lean::at(&dir, w, all_valid(), &config, signer(), |s| s);
    let v = result(&l.run(&q).await.unwrap()).unwrap();
    assert_eq!(v["outcome"], "part");
    let hash = keccak256(bytes(&q["proof"]));
    let item = l.svc.link_proof(&TOKEN, &nf(&q), &hash).await.unwrap();
    assert!(item.is_some());
}

#[tokio::test]
async fn refused_link_another_entry_and_the_option_off_leave_none() {
    let (q, w) = case(LINK);
    let d = Door::new(w, invalid(), &format!("link_keep = true\n{BIG}"));
    assert_eq!(d.l.answer(&q).await, Err("VERDICT_ZERO".into()));
    assert_eq!(d.item(&q).await, None);

    let (withdraw, w) = case(WITHDRAW);
    let d = Door::on(w, "");
    d.l.answer(&withdraw).await.unwrap();
    assert_eq!(d.item(&withdraw).await, None);

    // off by default, and off with its bound set: the same answer to the request, no item
    for keep in ["", BIG, "link_keep = false\nlink_keep_bytes = 100000000"] {
        let (q, w) = case(LINK);
        let d = Door::new(w, all_valid(), keep);
        d.l.answer(&q).await.unwrap();
        assert_eq!(d.item(&q).await, None, "{keep}");
    }
}

#[tokio::test]
async fn two_proofs_of_one_link_are_both_kept() {
    let (q, w) = case(LINK);
    let d = Door::on(w, "");
    let other = proven(&q, b"another proof");
    for q in [&q, &other] {
        d.l.answer(q).await.unwrap();
    }
    let items = [d.item(&q).await.unwrap(), d.item(&other).await.unwrap()];
    assert_ne!(items[0], items[1]);
    for (item, q) in items.iter().zip([&q, &other]) {
        let item = own::Item::abi_decode(item).unwrap();
        assert_eq!(item.proof.to_vec(), bytes(&q["proof"]));
    }
}

/// The bound is on all items together, to the byte; what is in the store stays, and each request has its verdict.
#[tokio::test]
async fn full_store_keeps_no_new_item_and_changes_no_verdict() {
    let (q, w) = case(LINK);
    let d = Door::on(w, "");
    d.l.answer(&q).await.unwrap();
    let kept = d.item(&q).await.unwrap();
    let next = proven(&q, b"nexts");
    for (bytes, fits) in [(2 * kept.len(), true), (2 * kept.len() - 1, false)] {
        let (_, w) = case(LINK);
        let keep = format!("link_keep = true\nlink_keep_bytes = {bytes}");
        let d = Door::new(w, all_valid(), &keep);
        d.l.answer(&q).await.unwrap();
        d.l.answer(&next).await.unwrap();
        assert_eq!(d.item(&q).await.as_ref(), Some(&kept));
        assert_eq!(d.item(&next).await.is_some(), fits, "{bytes} B");
    }
}

/// An item is served to its age and no further, whether or not its row is deleted yet; its room is free again from there.
#[tokio::test]
async fn item_past_its_age_is_gone() {
    let (q, w) = case(LINK);
    let size = {
        let d = Door::on(w, "");
        d.l.answer(&q).await.unwrap();
        // no age set: no end
        d.l.now.store(NOW + 1_000_000_000, SeqCst);
        d.l.svc.upkeep().await.unwrap();
        d.item(&q).await.unwrap().len()
    };
    let (_, w) = case(LINK);
    let keep = format!("link_keep = true\nlink_keep_bytes = {size}\nlink_keep_secs = 100");
    let d = Door::new(w, all_valid(), &keep);
    d.l.answer(&q).await.unwrap();
    d.l.now.store(NOW + 99, SeqCst);
    d.l.svc.upkeep().await.unwrap();
    assert!(d.item(&q).await.is_some());
    d.l.now.store(NOW + 100, SeqCst);
    assert_eq!(d.item(&q).await, None);
    // the record of the request is as it was
    assert!(d.l.left(&q).await.unwrap().result.is_some());
    let next = proven(&q, b"nexts");
    d.l.answer(&next).await.unwrap();
    assert!(d.item(&next).await.is_some());
}

#[tokio::test]
async fn fetch_reads_no_chain_checks_no_proof_signs_nothing_and_is_rate_limited() {
    let (q, w) = case(LINK);
    let proofs = Arc::new(AtomicUsize::new(0));
    let count = proofs.clone();
    let pqz: Pqz = Arc::new(move |_: &[u8]| {
        count.fetch_add(1, SeqCst);
        Ok(VALID)
    });
    let d = Door::new(w, pqz, &format!("link_keep = true\n{BIG}"));
    d.l.answer(&q).await.unwrap();
    let before = (d.worked(), proofs.load(SeqCst));
    assert!(before.0 .0 > 0 && before.0 .1 > 0 && before.1 > 0);
    assert!(d.item(&q).await.is_some());
    assert_eq!(d.item(&proven(&q, b"no such")).await, None);
    assert_eq!((d.worked(), proofs.load(SeqCst)), before);
    // the rate of `CONFIG`, two of it used
    for _ in 2..1_000 {
        assert_eq!(d.get("x/x/x").await.0, 400);
    }
    let (status, _, body) = d.get(&path(&q)).await;
    assert_eq!((status, code(&body).as_str()), (429, "RATE_LIMITED"));
}

#[test]
fn option_does_not_start_without_its_bound() {
    let with = |keep: &str| {
        let text = POOL.replace("[releases]", &format!("{keep}\n[releases]"));
        Config::parse(&text).map_err(|e| e.to_string())
    };
    assert!(!with("").unwrap().link_keep);
    let c = with("link_keep = true\nlink_keep_bytes = 1").unwrap();
    assert_eq!((c.link_keep, c.link_keep_secs), (true, 0));
    for bad in ["link_keep = true", "link_keep = true\nlink_keep_bytes = 0"] {
        assert!(with(bad).unwrap_err().contains("link_keep_bytes"), "{bad}");
    }
}
