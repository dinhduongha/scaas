// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 28 over the real hidden self-deposit of the handoff's tests, its step 1 alone on the fake chain. Every refusal
//! beside its control. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::handoff::tests::{real, world, UNTIL};
use super::super::ops::PoolRow;
use super::super::world::*;
use super::*;
use crate::op::state;
use alloy::primitives::U256;

type W = [u8; 32];

impl World {
    async fn step_two(&self, until: u64) -> Result<PqzAnonStepTwo, SdkError> {
        let api = self.sdk.confidential();
        api.pqz_anon_deposit_complete(self.r.clone(), 0, until)
            .await
    }
    async fn ready(&self, until: u64) -> Arc<Prepared> {
        match self.step_two(until).await.unwrap() {
            PqzAnonStepTwo::Ready { prepared } => prepared,
            x => panic!("{x:?}"),
        }
    }
}

/// The struct as named strings, whatever a number's form.
fn note(v: &Value) -> Vec<String> {
    let of = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    ["depositNo", "validUntilBlock"]
        .iter()
        .map(|k| of(&v[k]))
        .chain(["w0", "w1"].iter().map(|k| {
            let w: alloy::primitives::U256 = of(&v["leaf"][k]).parse().unwrap();
            w.to_string()
        }))
        .collect()
}

fn kept(p: &Prepared) -> PoolRow {
    p.t.pqz_pool.get().unwrap().clone()
}

/// PQP-0091: the step 2 of an own step 1 found on the chain, with nothing kept by the wallet that made it; its job's id is of its call
/// (PQP-0129).
#[tokio::test(flavor = "multi_thread")]
async fn a_new_install_completes_an_own_step_one() {
    let mut w = world().await;
    // nothing to name before a scan
    assert_eq!(w.step_two(UNTIL).await.unwrap_err().code(), "Argument");
    w.scan().await;
    let p = w.ready(UNTIL).await;
    let done = &real().done;
    assert_eq!(p.entry(), "mtxPoolDepositComplete");
    assert_eq!(note(&p.t.message), note(&done.note_in));
    let leaf: Vec<u8> = done.leaf.iter().flat_map(|w| w.to_be_bytes()).collect();
    let row = kept(&p);
    assert_eq!(
        row.ends,
        Ends::StepTwo {
            deposit_no: 0,
            leaf
        }
    );
    assert_eq!((row.class, row.until), (Class::StepTwo, Some(UNTIL)));
    // the call is whole: the proof is there and its id is not the struct's
    let call = crate::op::submit::unsigned(&p).unwrap().calldata;
    assert!(call.len() > 100_000, "{}", call.len());
    let uid: W = token().chain_uid;
    let id = scaas_ua::wallet::entries::unsigned_id(
        "PqzPoolNoteIn",
        &TOKEN.into_array(),
        &uid,
        &p.t.extra,
    );
    assert_eq!(p.id(), hex(&id.unwrap()));

    // without the depositor's key nothing is opened
    let r = w.r.signer.take();
    assert_eq!(w.step_two(UNTIL).await.unwrap_err().code(), "Argument");
    w.r.signer = r;
    // another deposit
    let api = w.sdk.confidential();
    let e = api.pqz_anon_deposit_complete(w.r.clone(), 1, UNTIL).await;
    assert_eq!(e.unwrap_err().code(), "Argument");
}

/// PQP-0091: a credit the seed does not give again makes no step 2.
#[tokio::test(flavor = "multi_thread")]
async fn lying_node_cannot_feed_another_credit() {
    let w = world().await;
    let blob = low(blob_ptr(0));
    {
        let mut c = w.node.c.lock().unwrap();
        let code = c.code[&blob].clone();
        let mut b = unhex(&code).unwrap();
        // inside `u`, behind the leading zero byte and the salt
        b[40] ^= 1;
        c.code.insert(blob, hex(&b));
    }
    w.scan().await;
    let e = w.step_two(UNTIL).await.unwrap_err();
    assert_eq!(e.code(), "Argument");
    // the control is the first test: the same wallet over the same chain with the genuine credit
}

/// One that is out waits, one whose last block passed is built again, one that landed owes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_two_waits_or_is_built_again_until_it_landed() {
    let w = world().await;
    w.scan().await;
    let p = w.ready(UNTIL).await;
    let out = |pool: &PoolRow, op: &str| -> state::Row {
        serde_json::from_value(json!({"op": op, "chain": "local", "entry": p.entry(), "struct": "PqzPoolNoteIn",
            "kind": "pqz", "contract": low(TOKEN), "from": w.r.ua, "batch": "0", "nonce": "0", "valid_until": u64::MAX,
            "digest": p.id(), "op_json": null, "calldata": "0x", "raw": null, "tx_id": null, "tx_nonce": null,
            "path": "gateway", "payer": null, "from_block": 0, "state": "sent", "detail": "", "landed": null,
            "relayer_bound": false, "pqz_pool": pool}))
        .unwrap()
    };
    // another deposit's row, then one whose last block is behind the final one
    let mut pool = kept(&p);
    pool.ends = Ends::StepTwo {
        deposit_no: 9,
        leaf: vec![0; 64],
    };
    state::force(&w.sdk, &out(&pool, "other")).await.unwrap();
    let mut pool = kept(&p);
    pool.until = Some(1);
    state::force(&w.sdk, &out(&pool, "late")).await.unwrap();
    w.ready(UNTIL + 1).await;
    state::force(&w.sdk, &out(&kept(&p), "live")).await.unwrap();
    match w.step_two(UNTIL + 1).await.unwrap() {
        PqzAnonStepTwo::Waits { op } => assert_eq!(op, "live"),
        x => panic!("{x:?}"),
    }

    // the head has it, the last scan does not
    {
        let mut s = w.node.s.lock().unwrap();
        super::super::written::complete(&mut s.deposits[0], 0);
        s.completions = vec![0];
        let whole: Vec<u8> = real()
            .done
            .leaf
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect();
        s.leaves = vec![super::super::pages::abi::PqzPoolDigest {
            w0: U256::from_be_slice(&whole[..32]),
            w1: U256::from_be_slice(&whole[32..]),
        }];
    }
    let now = w.step_two(UNTIL).await.unwrap();
    assert!(matches!(now, PqzAnonStepTwo::Landed), "{now:?}");
}

/// PQP-0091, PQP-0116: a step 2 goes to the gateways that list it, else by the payer named; with neither it has no path.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_two_goes_where_it_is_listed() {
    use super::super::world::fake_chain::{fake, serve, CHAIN_ID};
    use crate::op::SubmitPath;
    let mut w = world().await;
    let g = fake();
    let url = serve(g.clone()).await;
    w.over(&[url]).await;
    w.scan().await;
    let p = w.ready(UNTIL).await;
    let lists = |e: &str| {
        let pool = json!({"token": low(TOKEN), "design": "pqz", "relayers": [], "fee_min": {}, "release_margin_blocks": 8,
            "fee0_entries": [e]});
        g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": "evm:31337",
            "chain_uid": hex(&token().chain_uid), "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
    };
    let payer = Some(KeyRef::Native {
        seed: w.r.seed.clone(),
        network: "evm".into(),
        index: 0,
    });
    let op = w.sdk.op();
    let quote = async |path| match op.quote(p.clone(), path).await {
        Ok(q) => (format!("{:?}", q.path), q.gateways),
        Err(e) => (e.code().to_owned(), vec![]),
    };
    let none = ("SubmitPathNone".to_owned(), vec![]);
    lists("mtxPoolRagequit");
    assert_eq!(quote(SubmitPath::Gateway).await, none);
    assert_eq!(quote(SubmitPath::Auto { payer: None }).await, none);
    // by the payer, whose own gas this chain names no figure for
    let own = SubmitPath::Auto {
        payer: payer.clone(),
    };
    assert_eq!(quote(own).await, ("GasUnquoted".to_owned(), vec![]));
    lists("mtxPoolDepositComplete");
    let gateway = ("Gateway".to_owned(), vec![0]);
    assert_eq!(quote(SubmitPath::Auto { payer }).await, gateway);
    let q = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
    lists("mtxPoolRagequit");
    let late = op.submit(p.clone(), q).await;
    assert_eq!(late.map_err(|e| e.code()), Err("SubmitPathNone"));
    assert_eq!(g.lock().unwrap().bodies.len(), 0);
}

/// An own step 1 that does not read, by its words or by the key's, is one node's answer: the next scan on the same store asks the other
/// for it and shows the amount. What two nodes gave alike is the chain's and not asked for again; one node alone is asked once more.
#[tokio::test(flavor = "multi_thread")]
async fn an_own_step_one_one_node_said_is_asked_of_the_next() {
    use super::super::scan::{PqzAnonAmount, PqzAnonNoteState as S};
    let w = world().await;
    let want = w.scan().await.notes;
    assert!(matches!(want[0].value, PqzAnonAmount::Value { .. }));
    let ptr = blob_ptr(0);
    let code = |at: Address| unhex(&w.node.c.lock().unwrap().code[&low(at)]).unwrap();
    // words of no op, another credit, another key
    let (mut none, mut other, mut key) = (code(ptr), code(ptr), code(KEY_PTR));
    none.pop();
    other[40] ^= 1;
    key[40] ^= 1;
    for (what, at, bad) in [
        ("no op", ptr, none),
        ("another credit", ptr, other),
        ("another key", KEY_PTR, key),
    ] {
        let (a, b) = (w.second().await, w.second().await);
        let set = |n: &Node| n.c.lock().unwrap().code.insert(low(at), hex(&bad));
        set(&a);
        let of = async |urls: &[&str]| {
            let sdk = sdk_on(crate::vault::MemoryStore::new(), urls).await;
            let seed = words_in(&sdk, OWNER).await;
            let mut r = w.r.clone();
            let Some(KeyRef::Ua { kind, .. }) = r.signer else {
                panic!("a UA's key")
            };
            r.seed.clone_from(&seed);
            r.signer = Some(KeyRef::Ua {
                seed,
                kind,
                account: 0,
                index: 0,
            });
            (sdk, r)
        };
        let (sdk, r) = of(&[&a.url, &b.url]).await;
        let c = sdk.confidential();
        let shown = c.pqz_anon_scan(r.clone()).await.unwrap().notes;
        assert_ne!(shown, want, "{what}: the first node's");
        assert_eq!(World::asks(&[&a, &b], ptr), [(1, 0), (0, 0)], "{what}");
        for (i, asks) in [[(0, 0), (1, 0)], [(0, 0), (0, 0)]].into_iter().enumerate() {
            let got = c.pqz_anon_scan(r.clone()).await.unwrap().notes;
            assert_eq!(got, want, "{what}, scan {i} after it");
            assert_eq!(World::asks(&[&a, &b], ptr), asks, "{what}, scan {i}");
        }
        set(&b);
        for (urls, asks) in [
            (vec![&a.url[..], &b.url], [(1, 0), (0, 1), (1, 0), (0, 0)]),
            (vec![&a.url[..]], [(1, 0), (1, 0), (0, 0), (0, 0)]),
        ] {
            let (sdk, r) = of(&urls).await;
            for (i, (x, y)) in asks.into_iter().enumerate() {
                let got = sdk.confidential().pqz_anon_scan(r.clone()).await.unwrap();
                assert_eq!(got.notes, shown, "{what}, scan {i}");
                let got = World::asks(&[&a, &b], ptr);
                assert_eq!(got, [(x, 0), (y, 0)], "{what}, scan {i}");
            }
        }
    }
    assert_eq!(want[0].state, S::Pending);
}
