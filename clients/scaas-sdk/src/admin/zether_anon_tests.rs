// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 26: the exclusion by the router and by a native holder, its path gone stale, the ASP's root over
//! two tokens of one ASP; on the fake chain with `state.json`'s histories. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::confidential::pool_deposit::tests::{counted, D};
use crate::confidential::pool_read::tests::{
    chain_derived, fake_chain, get, log, pin_row, pin_slot, positions, put, serve, FACTORY,
};
use crate::confidential::pool_receive::tests::{code, R};
use crate::confidential::words::{add, be, W};
use crate::confidential::ZETHER_KIND;
use crate::op::{MsigSlot, OpState, SubmitPath};
use std::sync::atomic::Ordering::SeqCst;

const ROUTER: &str = "0x5ca00000000000000000000000000000000000a7";
const FAR: u64 = 1 << 40;

fn key(seed: &str) -> KeyRef {
    KeyRef::Ua {
        seed: seed.into(),
        kind: 0x0101,
        account: 0,
        index: 0,
    }
}

fn native(seed: &str) -> KeyRef {
    KeyRef::Native {
        seed: seed.into(),
        network: "evm".into(),
        index: 0,
    }
}

/// `d`'s pool under `CHAIN_DERIVED`, and an SDK whose chain profile names a router.
async fn issuer(d: &D) -> (Arc<Sdk>, String) {
    chain_derived(&d.r.c, &d.r.token, 0);
    let domain = ("SCaaS GovernanceRouter".into(), d.r.uid.clone());
    {
        let mut c = d.r.c.lock().unwrap();
        c.domains.insert(ROUTER.into(), domain);
        c.timestamp = d.r.s.now();
    }
    d.r.peer(|p| p.router = Some(ROUTER.into())).await
}

fn request(d: &D, key: KeyRef, label: &W) -> ZetherAnonExclude {
    ZetherAnonExclude {
        key,
        chain: "local".into(),
        token: d.r.token.clone(),
        label: hex(label),
        reference: format!("0x{}", "c5".repeat(32)),
        batch: "7".into(),
        envelope: Envelope {
            valid_until: d.r.c.lock().unwrap().timestamp + 600,
            mode: 0,
            relayer: None,
            fee: "0".into(),
            fee_recipient: None,
        },
    }
}

async fn routed(s: &Arc<Sdk>, q: ZetherAnonExclude) -> Result<Arc<Prepared>, SdkError> {
    match s.admin().zether_anon_exclude(q).await? {
        AnonExclusion::Router(p) => Ok(p),
        AnonExclusion::Direct { .. } => panic!("a UA has no transaction"),
    }
}

/// Another deposit, and the association window over it.
async fn deposit(d: &D, v: u64) {
    let p = d.r.api().zether_anon_deposit_public(d.public(v)).await;
    d.land(&p.unwrap(), None);
    chain_derived(&d.r.c, &d.r.token, 0);
}

fn siblings_hold(d: &D, i: u32, siblings: &Value) {
    use scaas_ua::facade::zether_pool::tree::{association_leaf, path_root};
    let label = positions(&d.r.c, &d.r.token)[i as usize].label;
    let path: Vec<W> = siblings
        .as_array()
        .unwrap()
        .iter()
        .map(|s| id32(s.as_str().unwrap()).unwrap())
        .collect();
    let got = path_root(
        &association_leaf(&label).unwrap(),
        i,
        &path.try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(got, get(&d.r.c, &d.r.token, &pin_slot("assocRoots[0]")));
}

/// ZAP-0077, ZAP-0075, CTR-GOV-0034: the router's entry names the caller's `ref` and the label's own path, no request the label;
/// a deposit since makes it stale at the quote and at `submit` with nothing signed; the same call again keeps `ref`, has the
/// new path and lands by the router's event.
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_by_the_router_and_its_stale_path() {
    let d = D::new("lineage_bundle", "final").await;
    let (s, seed) = issuer(&d).await;
    let label = positions(&d.r.c, &d.r.token)[1].label;
    let q = request(&d, key(&seed), &label);
    d.r.c.lock().unwrap().requests.clear();
    let first = routed(&s, q.clone()).await.unwrap();
    let asked = serde_json::to_string(&log(&d.r.c)).unwrap();
    assert!(!asked.contains(&hex(&label)[2..]), "the label is asked for");
    siblings_hold(&d, 1, &first.t.message["siblings"]);
    let shown = |p: &Arc<Prepared>, n: &str| {
        let f = p.review().into_iter().find(|f| f.name == n);
        f.unwrap().value
    };
    assert_eq!(shown(&first, "label"), hex(&label));
    assert_eq!(shown(&first, "ref"), q.reference);
    assert!(shown(&first, "effect").contains("permanent"));
    let payer = SubmitPath::SelfRelay {
        payer: native(&seed),
    };
    let quote = s.op().quote(first.clone(), payer.clone()).await.unwrap();

    deposit(&d, 1000).await;
    let late = s.op().quote(first.clone(), payer.clone()).await;
    assert_eq!(code(late), "PreparedStale");
    let late = s.op().submit(first.clone(), quote).await;
    assert_eq!(code(late), "PreparedStale");
    assert_eq!(s.signs.load(SeqCst), 0, "nothing is signed unseen");

    let again = routed(&s, q.clone()).await.unwrap();
    assert_eq!(again.t.message["ref"], first.t.message["ref"]);
    assert_ne!(again.t.message["siblings"], first.t.message["siblings"]);
    siblings_hold(&d, 1, &again.t.message["siblings"]);
    let quote = s.op().quote(again.clone(), payer).await.unwrap();
    let op = s.op().submit(again.clone(), quote).await.unwrap();
    assert_eq!(s.signs.load(SeqCst), 1);
    {
        let mut c = d.r.c.lock().unwrap();
        let n = c.finalized;
        c.logs
            .push(fake_chain::executed_log(ROUTER, &again.id(), n, false));
    }
    let state = s.op().state(op).await.unwrap();
    assert!(matches!(state, OpState::Landed { .. }), "{state:?}");
    let bare = d.r.s.admin();
    let got = bare.zether_anon_exclude(request(&d, key(&d.r.seed), &label));
    assert_eq!(code(got.await), "SubmitPathNone", "no router");
}

/// What is unbound is 0 in the digest, `ref` is in it; what the entry cannot be is refused before a read.
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_digest_and_refusals() {
    let d = D::new("lineage_bundle", "final").await;
    let (s, seed) = issuer(&d).await;
    let label = positions(&d.r.c, &d.r.token)[0].label;
    let q = request(&d, key(&seed), &label);
    let id = routed(&s, q.clone()).await.unwrap().id();
    let some = || Some(format!("0x{}", "ab".repeat(20)));
    for (relayer, fee_recipient) in [(some(), None), (None, some()), (some(), some())] {
        let mut q = q.clone();
        (q.envelope.relayer, q.envelope.fee_recipient) = (relayer, fee_recipient);
        assert_eq!(routed(&s, q).await.unwrap().id(), id);
    }
    let edit = |f: &dyn Fn(&mut ZetherAnonExclude)| {
        let mut q = q.clone();
        f(&mut q);
        q
    };
    let other = edit(&|q| q.reference = format!("0x{}", "c6".repeat(32)));
    assert_ne!(routed(&s, other).await.unwrap().id(), id);
    let bad: [&dyn Fn(&mut ZetherAnonExclude); 4] = [
        &|q| q.reference = hex(&[0; 32]),
        &|q| q.envelope.fee = "1".into(),
        &|q| q.label = hex(&[9; 32]),
        &|q| {
            q.key = KeyRef::Ua {
                seed: seed.clone(),
                kind: ZETHER_KIND,
                account: 0,
                index: 0,
            }
        },
    ];
    for f in bad {
        assert_eq!(code(routed(&s, edit(f)).await), "Argument");
    }
}

/// The contract gives `FREEZE` to a contract or an `msig` UA alone: the `msig`'s exclusion is prepared for the router, `from`
/// its UA.
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_by_an_msig_holder() {
    let d = D::new("lineage_bundle", "final").await;
    let (s, seed) = issuer(&d).await;
    let label = positions(&d.r.c, &d.r.token)[0].label;
    let ua = hex(&[0x5a; 32]);
    let slot = MsigSlot::Member {
        index: 0,
        key: key(&seed),
    };
    let msig = KeyRef::Msig {
        ua: ua.clone(),
        slots: vec![slot],
    };
    let p = routed(&s, request(&d, msig, &label)).await.unwrap();
    assert_eq!(p.t.message["from"], json!(ua));
}

/// A native holder's own call: `poolExclude` with the label, the reference, the path and the chain word, to the token; a call
/// the chain refuses gives no quote.
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_by_a_native_holder() {
    let d = D::new("lineage_bundle", "final").await;
    chain_derived(&d.r.c, &d.r.token, 0);
    let label = positions(&d.r.c, &d.r.token)[2].label;
    let s = &d.r.s;
    let q = request(&d, native(&d.r.seed), &label);
    let got = s.admin().zether_anon_exclude(q.clone()).await.unwrap();
    let AnonExclusion::Direct { review, quote } = got else {
        panic!("a native holder's is its own")
    };
    assert!(review
        .iter()
        .any(|f| f.name == "ref" && f.value == q.reference));
    assert_eq!(quote.to, d.r.token.to_ascii_lowercase());
    let data = crate::op::unhex(&quote.data).unwrap();
    assert_eq!(data.len(), 4 + 35 * 32);
    assert_eq!(data[4..36], label);
    assert_eq!(data[36..68], [0xc5; 32]);
    let path: Vec<String> = data[68..68 + 1024].chunks(32).map(hex).collect();
    siblings_hold(&d, 2, &json!(path));
    assert_eq!(hex(&data[1092..]), d.r.uid);
    let id = s.wallet().submit_native_send(*quote).await.unwrap();
    assert!(!id.is_empty());
    d.r.c.lock().unwrap().call_revert = true;
    let refused = s.admin().zether_anon_exclude(q).await;
    assert_eq!(code(refused), "Revert");
}

/// The mode of `token` is `NAMED_ASP`.
fn named_asp(r: &R, token: &str) {
    let m = pin_slot("associationMode");
    let mut w = get(&r.c, token, &m);
    w[31 - pin_row("associationMode").2 as usize] = 2;
    put(&r.c, token, &m, &w);
}

/// `root` in `token`'s ring as its first, as the contract writes it.
fn post(r: &R, token: &str, root: &W) {
    let (at, seq) = counted(get(&r.c, token, &pin_slot("aspSeq")), "aspSeq");
    put(&r.c, token, &add(&pin_slot("aspRoots[0]"), at % 30), root);
    put(&r.c, token, &pin_slot("aspSeq"), &seq);
}

/// ZAP-0075, ZAP-0077: one ASP, one root, one `seq`, two tokens each listed by its own gateway: the token named is the one
/// shown, signed over, posted to and landed on, and no other.
#[tokio::test(flavor = "multi_thread")]
async fn asp_root_is_the_named_tokens() {
    let d = D::new("lineage_bundle", "final").await;
    let (r, t1) = (&d.r, d.r.token.to_ascii_lowercase());
    let t2 = format!("0x{}", "7e".repeat(20));
    let refused = |t: &str| ZetherAnonSetAspRoot {
        key: key(&r.seed),
        chain: "local".into(),
        token: t.into(),
        root: hex(&be(77)),
        seq: 1,
        valid_until_block: FAR,
    };
    {
        let mut c = r.c.lock().unwrap();
        let held: Vec<_> = c
            .storage
            .iter()
            .filter(|((a, _), _)| *a == t1)
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect();
        for (k, v) in held {
            c.storage.insert((t2.clone(), k), v);
        }
        let clone = c.code[&t1].clone();
        c.code.insert(t2.clone(), clone);
    }
    let slot = |t: &str| crate::confidential::words::rec_slot(&addr20(t).unwrap());
    put(&r.c, FACTORY, &slot(&t2), &get(&r.c, FACTORY, &slot(&t1)));
    let g2 = fake_chain::fake();
    let url = serve(g2.clone()).await;
    let (s, seed) = r
        .peer(|p| {
            let more = crate::EndpointConfig {
                url,
                ..p.gateways[0].clone()
            };
            p.gateways.push(more);
        })
        .await;
    let ask = |t: &str| ZetherAnonSetAspRoot {
        key: key(&seed),
        ..refused(t)
    };
    for (g, t) in [(&d.g, &t1), (&g2, &t2)] {
        let pool = json!({"token": t, "design": "zether", "relayer": hex(&[0; 32]), "fee_min": {},
            "fee0_entries": ["mtxPoolSetAspRoot"]});
        g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": fake_chain::CHAIN_ID,
            "chain_key": "evm:31337", "chain_uid": r.uid, "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
    }
    let api = s.admin();
    let got = api.zether_anon_set_asp_root(ask(&t1)).await;
    assert_eq!(code(got), "Argument", "a pool under another mode");
    named_asp(r, &t1);
    named_asp(r, &t2);
    let as_native = ZetherAnonSetAspRoot {
        key: native(&seed),
        ..ask(&t1)
    };
    let got = api.zether_anon_set_asp_root(as_native).await;
    assert_eq!(code(got), "Argument", "the ASP is a registered UA");
    // the first post is 1: the ring has no slot for a post 0
    r.c.lock().unwrap().requests.clear();
    let zero = ZetherAnonSetAspRoot { seq: 0, ..ask(&t1) };
    let got = api.zether_anon_set_asp_root(zero).await;
    assert_eq!(code(got), "Argument", "seq 0");
    assert!(log(&r.c).is_empty(), "refused before a read");
    let mut ids = vec![];
    for (i, t) in [&t1, &t2].into_iter().enumerate() {
        let p = api.zether_anon_set_asp_root(ask(t)).await.unwrap();
        let shown = |n: &str| {
            let f = p.review().into_iter().find(|f| f.name == n);
            f.unwrap_or_else(|| panic!("{n}")).value
        };
        assert_eq!((shown("root"), shown("seq")), (hex(&be(77)), "1".into()));
        assert_eq!(hex(&p.t.contract), *t);
        assert_eq!(shown("contract"), *t);
        assert_eq!(s.signs.load(SeqCst), i as u32, "signed at the submit");
        let q = s.op().quote(p.clone(), SubmitPath::Gateway).await.unwrap();
        assert_eq!(q.gateways, [i as u32]);
        let op = s.op().submit(p.clone(), q).await.unwrap();
        for _ in 0..100 {
            if crate::op::state::row(&s, &op).await.unwrap().state == "sent" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let posts = |g: &fake_chain::Fake| g.lock().unwrap().bodies.len();
        assert_eq!((posts(&d.g), posts(&g2)), (1, i), "its own gateway alone");
        ids.push((p.id(), op));
    }
    assert_ne!(ids[0].0, ids[1].0);
    post(r, &t2, &be(77));
    d.later();
    let state = s.op().state(ids[0].1.clone()).await.unwrap();
    assert!(matches!(state, OpState::InFlight { .. }), "{state:?}");
    let state = s.op().state(ids[1].1.clone()).await.unwrap();
    assert!(matches!(state, OpState::Landed { .. }), "{state:?}");
}

/// ZAP-0077 "Its stored value": a post whose slot left the ring is `landed` only where a final read holds the event of its own
/// root, else `consumed` with "sequence passed".
#[tokio::test(flavor = "multi_thread")]
async fn asp_post_rotated_out() {
    let d = D::new("lineage_bundle", "final").await;
    let (r, t) = (&d.r, d.r.token.to_ascii_lowercase());
    named_asp(r, &t);
    let pool = json!({"token": t, "design": "zether", "relayer": hex(&[0; 32]), "fee_min": {},
        "fee0_entries": ["mtxPoolSetAspRoot"]});
    d.g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": fake_chain::CHAIN_ID,
        "chain_key": "evm:31337", "chain_uid": r.uid, "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
    let sent = |root: u64| {
        let q = ZetherAnonSetAspRoot {
            key: key(&r.seed),
            chain: "local".into(),
            token: t.clone(),
            root: hex(&be(root)),
            seq: 1,
            valid_until_block: FAR,
        };
        let d = &d;
        async move {
            let p = d.r.s.admin().zether_anon_set_asp_root(q).await.unwrap();
            d.send(&p).await
        }
    };
    // three posts of one `seq`: no event, another root's event, the own root's
    let ops = [sent(5).await, sent(6).await, sent(7).await];
    for i in 0..31 {
        post(r, &t, &be(100 + i));
    }
    d.later();
    let landed = |op: &OpState| matches!(op, OpState::Landed { .. });
    let end = |op: String| {
        let s = r.s.clone();
        async move {
            let state = s.op().state(op.clone()).await.unwrap();
            let row = crate::op::state::row(&s, &op).await.unwrap();
            (state, row.state, row.refusal)
        }
    };
    let passed = Some("sequence passed".to_owned());
    let (state, stored, why) = end(ops[0].clone()).await;
    assert!(
        matches!(state, OpState::Consumed { .. }),
        "no event: {state:?}"
    );
    assert_eq!((stored.as_str(), why), ("consumed", passed.clone()));
    {
        let mut c = r.c.lock().unwrap();
        let n = c.finalized;
        let mut log = fake_chain::executed_log(&t, &hex(&[0; 32]), n, false);
        log["topics"] = json!([hex(&scaas_ua::keccak256(b"PoolAspRoot(bytes32,uint64)"))]);
        log["data"] = json!(hex(&[be(7), be(1)].concat()));
        c.logs.push(log);
    }
    let (state, stored, why) = end(ops[1].clone()).await;
    assert!(!landed(&state), "another root's event: {state:?}");
    assert_eq!((stored.as_str(), why), ("consumed", passed));
    let (state, stored, _) = end(ops[2].clone()).await;
    assert!(landed(&state), "its own root's event: {state:?}");
    assert_eq!(stored, "landed");
}
