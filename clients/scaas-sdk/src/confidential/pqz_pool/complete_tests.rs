// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 28 over the real hidden self-deposit of the handoff's tests, its step 1 alone on the fake chain. Every refusal
//! beside its control. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::handoff::tests::{
    real, real_of, signed_by_depositor, world, world_of, UNTIL, VERIFIER,
};
use super::super::ops::PoolRow;
use super::super::verifier::tests::Board;
use super::super::world::*;
use super::*;
use crate::op::state;
use crate::op::tests::committed::{configure, Shelf};
use alloy::primitives::U256;
use serde_json::Value;
use std::sync::atomic::Ordering::SeqCst;

type W = [u8; 32];

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "Ok")
}

impl World {
    /// By a gateway where the chain profile has one, else by the user's own account, chosen and confirmed.
    async fn step_two(&self, until: u64) -> Result<PqzAnonStepTwo, SdkError> {
        self.step_two_of(0, until).await
    }
    async fn step_two_of(&self, no: u64, until: u64) -> Result<PqzAnonStepTwo, SdkError> {
        let own = match self.sdk.chain("local").unwrap().gateways {
            Some(_) => (None, None),
            None => own_account(&self.sdk, &self.r.seed),
        };
        let api = self.sdk.confidential();
        api.pqz_anon_deposit_complete(self.r.clone(), no, until, own.0, own.1)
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
    let e = w.step_two_of(1, UNTIL).await;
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

/// PQP-0116: an operation ends by a fact at a final block: a step 2 that the head alone has is not told as landed, and no other one is
/// built meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_two_at_the_head_alone_waits() {
    let w = world().await;
    w.scan().await;
    let done = {
        let mut s = w.node.s.lock().unwrap();
        let mut d = s.deposits[0].clone();
        super::super::written::complete(&mut d, 0);
        s.deposit_head = Some(d.clone());
        d
    };
    let now = w.step_two(UNTIL).await.unwrap();
    assert!(matches!(now, PqzAnonStepTwo::Waits { op: None }), "{now:?}");
    w.node.s.lock().unwrap().deposits[0] = done;
    let now = w.step_two(UNTIL).await.unwrap();
    assert!(matches!(now, PqzAnonStepTwo::Landed), "{now:?}");
}

/// OPL-0001: the step 1 of this install and every step 2 of its deposit are one operation; another deposit's row lends no group.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_two_joins_its_step_ones_operation() {
    let w = world().await;
    w.scan().await;
    let p = w.ready(UNTIL).await;
    let alone = kept(&p).group;
    let c = w.node.s.lock().unwrap().deposits[0].commitment.clone();
    let c = [c.w0, c.w1].map(|w| w.to_be_bytes::<32>()).concat();
    let row = |op: &str, pool: &PoolRow, commitment: &[u8]| -> state::Row {
        // a message is canonical: its words are decimal
        let word = |at: usize| U256::from_be_slice(&commitment[at..at + 32]).to_string();
        let (w0, w1) = (word(0), word(32));
        serde_json::from_value(json!({"op": op, "chain": "local", "entry": p.entry(), "struct": "PqzAuth",
            "kind": "pqz", "contract": low(TOKEN), "from": w.r.ua, "batch": "0", "nonce": "0", "valid_until": u64::MAX,
            "digest": op, "op_json": null, "calldata": "0x", "raw": null, "tx_id": null, "tx_nonce": null,
            "path": "gateway", "payer": null, "from_block": 0, "state": "sent", "detail": "", "landed": null,
            "message": {"commitment": {"w0": w0, "w1": w1}}, "relayer_bound": false, "pqz_pool": pool}))
        .unwrap()
    };
    let first = |group: &str| PoolRow {
        class: Class::StepOne,
        ends: Ends::Shared,
        group: group.into(),
        ..kept(&p)
    };
    let put = async |r: state::Row| state::force(&w.sdk, &r).await.unwrap();
    put(row("a", &first("theirs"), &[1; 64])).await;
    let apart = kept(w.ready(UNTIL).await.as_ref());
    assert!(!["theirs", &alone].contains(&&apart.group[..]));
    put(row("b", &first("ours"), &c)).await;
    for n in 0..2 {
        let mut next = kept(w.ready(UNTIL).await.as_ref());
        assert_eq!((&next.group[..], next.n), ("ours", n));
        // its last block passed: another one is made
        next.until = Some(1);
        put(row(&format!("two{n}"), &next, &[2; 64])).await;
    }
    let all = super::super::tries::rows_of(&w.sdk, "ours").await.unwrap();
    assert_eq!(all.len(), 3);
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
        PqzAnonStepTwo::Waits { op } => assert_eq!(op.as_deref(), Some("live")),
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
    let lists = |e: &str| {
        let pool = json!({"token": low(TOKEN), "design": "pqz", "relayers": [], "fee_min": {}, "release_margin_blocks": 8,
            "fee0_entries": [e]});
        g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": "evm:31337",
            "chain_uid": hex(&token().chain_uid), "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
    };
    let payer = Some(native(&w.r.seed, 0));
    let op = w.sdk.op();
    // which gateways list it is read by the prepare, before the credit is opened
    let quote = async |path| match op.quote(w.ready(UNTIL).await, path).await {
        Ok(q) => (format!("{:?}", q.path), q.gateways),
        Err(e) => (e.code().to_owned(), vec![]),
    };
    // no gateway lists it and no own account is chosen: told at the prepare, before a credit is opened or anything is proved
    lists("mtxPoolRagequit");
    let before = w.sdk.proofs.load(SeqCst);
    assert_eq!(code(w.step_two(UNTIL).await), "SubmitPathNone");
    // the choice without its confirmation, or on one that names another account
    let (account, link) = own_account(&w.sdk, &w.r.seed);
    let other = crate::op::ConfirmPayerLink {
        payer: hex(&[0xab; 20]),
    };
    let api = w.sdk.confidential();
    for link in [None, Some(other)] {
        traced(&w.node);
        let r = api.pqz_anon_deposit_complete(w.r.clone(), 0, UNTIL, account.clone(), link);
        assert_eq!(code(r.await), "ConfirmationMissing");
        assert!(traced(&w.node).is_empty(), "asked before any read");
    }
    assert_eq!(w.sdk.proofs.load(SeqCst), before);
    // chosen and confirmed: that account's path alone, and no gateway is asked
    let asked = g.lock().unwrap().gateway_gets;
    let r = api.pqz_anon_deposit_complete(w.r.clone(), 0, UNTIL, account, link);
    let PqzAnonStepTwo::Ready { prepared: own } = r.await.unwrap() else {
        panic!("ready")
    };
    assert_eq!(g.lock().unwrap().gateway_gets, asked, "no announce read");
    let names: Vec<_> = own.review().into_iter().map(|f| f.name).collect();
    for n in ["own-account", "own-account.link", "own-account.stands"] {
        assert!(names.iter().any(|x| x == n), "{n} in {names:?}");
    }
    let auto = SubmitPath::Auto {
        payer: payer.clone(),
    };
    for path in [SubmitPath::Gateway, auto] {
        assert_eq!(code(op.quote(own.clone(), path).await), "Argument");
    }
    // by the payer, whose own gas this chain names no figure for
    let path = SubmitPath::SelfRelay {
        payer: payer.clone().unwrap(),
    };
    assert_eq!(code(op.quote(own, path).await), "GasUnquoted");
    lists("mtxPoolDepositComplete");
    let gateway = ("Gateway".to_owned(), vec![0]);
    assert_eq!(quote(SubmitPath::Auto { payer }).await, gateway);
    let p = w.ready(UNTIL).await;
    let q = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
    lists("mtxPoolRagequit");
    let late = op.submit(p.clone(), q).await;
    assert_eq!(late.map_err(|e| e.code()), Err("SubmitPathNone"));
    assert_eq!(g.lock().unwrap().bodies.len(), 0);
}

/// ARCH-POS-0013, CLI-UAL-0037: whether an own step 1 is the credit the depositor's key makes again is told by no request, in the same
/// scan or a later one.
#[tokio::test(flavor = "multi_thread")]
async fn whether_an_own_step_one_reads_shows_in_no_request() {
    use super::super::scan::{PqzAnonAmount, PqzAnonNote, PqzAnonNoteState};
    let w = world().await;
    let me = (OWNER, Tier::Spend);
    let good = runs(&w, me, &|_| (), None).await;
    let other = |n: &Node| {
        let mut c = n.c.lock().unwrap();
        let code = c.code.get_mut(&low(blob_ptr(0))).unwrap();
        let mut b = unhex(code).unwrap();
        b[40] ^= 1;
        *code = hex(&b);
    };
    let other = runs(&w, me, &other, None).await;
    let read = |n: &PqzAnonNote| matches!(n.value, PqzAnonAmount::Value { .. });
    let waits = |n: &PqzAnonNote| {
        let amounts = (&n.value, &n.live_value);
        n.state == PqzAnonNoteState::Waiting
            && amounts == (&PqzAnonAmount::Unknown, &PqzAnonAmount::Unknown)
    };
    let (own, not) = (good.0.unwrap(), other.0.unwrap());
    assert!(!own.is_empty() && own.iter().all(read));
    // the credit that is not its own is its line's state: the same lines, no amount
    let ids = |l: &[PqzAnonNote]| l.iter().map(|n| n.id).collect::<Vec<_>>();
    assert_eq!(ids(&own), ids(&not));
    assert!(not.iter().all(waits));
    assert_eq!(good.1, other.1);
}

/// CLI-SDK-0042, PQP-0091: a step 2 above the cap is refused before the credit is opened, by the figure step 1's look ahead priced, and
/// stays owed; one that landed says so, whatever its row.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_two_above_the_cap_is_refused_and_stays_owed() {
    let mut w = world().await;
    w.scan().await;
    // a credit that does not open, as `lying_node_cannot_feed_another_credit` has it
    let mut lies = world().await;
    {
        let mut c = lies.node.c.lock().unwrap();
        let code = c.code.get_mut(&low(blob_ptr(0))).unwrap();
        let mut b = unhex(code).unwrap();
        b[40] ^= 1;
        *code = hex(&b);
    }
    lies.scan().await;
    for (cap, opens, wants) in [
        (LOW, false, ["GasAboveTxCap"; 2]),
        (1 << 24, true, ["Ok", "Argument"]),
    ] {
        for (w, want) in [&mut w, &mut lies].into_iter().zip(wants) {
            w.capped(&[], cap, &[]).await;
            assert_eq!(code(w.step_two(UNTIL).await), want, "{cap}");
            let c = w.sdk.confidential();
            let ahead = c.pqz_anon_availability("local".into(), low(TOKEN)).await;
            assert_eq!(ahead.unwrap().available, opens, "step 1's look ahead");
        }
    }
    {
        let mut s = w.node.s.lock().unwrap();
        super::super::written::complete(&mut s.deposits[0], 0);
    }
    w.capped(&[], LOW, &[]).await;
    let now = w.step_two(UNTIL).await.unwrap();
    assert!(matches!(now, PqzAnonStepTwo::Landed), "{now:?}");
}

/// A step 1 under the depositor's own key of an `OFFCHAIN` token, a gateway that takes step 2.
struct Offchain {
    w: World,
    url: String,
    g: super::super::world::fake_chain::Fake,
}

/// The token of [`Offchain`], its verifier `by`, whose records the registry answers `of`.
async fn offchain_by(by: W, of: Vec<(String, String, String)>) -> Offchain {
    use super::super::world::fake_chain::{fake, serve, CHAIN_ID};
    let mut w = world_of(true).await;
    w.verified(Some(by));
    w.hash_carry(true);
    let g = fake();
    let url = serve(g.clone()).await;
    w.over(std::slice::from_ref(&url)).await;
    let pool = json!({"token": low(TOKEN), "design": "pqz", "relayers": [], "fee_min": {}, "release_margin_blocks": 8,
        "fee0_entries": [STEP_TWO]});
    g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": "evm:31337",
        "chain_uid": hex(&token().chain_uid), "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
    w.node.c.lock().unwrap().answers.extend(of);
    w.scan().await;
    Offchain { w, url, g }
}

/// [`offchain_by`] one key, reached by a store alone.
async fn offchain() -> (Offchain, Arc<Shelf>) {
    let t = offchain_by(VERIFIER, vec![]).await;
    let shelf = Shelf::over(t.w.store.clone(), Some(token().pool_psid));
    configure(&t.w.sdk, &shelf);
    (t, shelf)
}

impl Offchain {
    fn sent(&self) -> Vec<Value> {
        let g = self.g.lock().unwrap();
        g.bodies
            .iter()
            .map(|b| serde_json::from_str(b).unwrap())
            .collect()
    }
    /// The step 2 submitted, and its operation.
    async fn submitted(&self) -> (Arc<Prepared>, String) {
        let p = self.w.ready(UNTIL).await;
        let op = self.w.sdk.op();
        let q = op.quote(p.clone(), crate::op::SubmitPath::Gateway).await;
        let op = op.submit(p.clone(), q.unwrap()).await.unwrap();
        (p, op)
    }
    /// What waits for a detached send.
    async fn posts(&self, n: usize) -> Vec<Value> {
        for _ in 0..400 {
            if self.sent().len() >= n {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let all = self.sent();
        assert_eq!(all.len(), n);
        all
    }
}

/// PQP-0143 point 1, VS-0003: the step 2 of an `OFFCHAIN` token, made from the seed under the depositor's key of that token, asks its verdict
/// once it is submitted, by a request the depositor signs; without a verdict nothing is sent, and with one the same proof lands.
#[tokio::test(flavor = "multi_thread")]
async fn an_offchain_step_two_is_asked_by_its_depositor() {
    let (mut t, shelf) = offchain().await;
    let ua = t.w.r.ua.clone();
    let (p, op) = t.submitted().await;
    let said = p.review().into_iter().find(|f| f.name == "commitment");
    assert_eq!(said.unwrap().value, "at-request");
    super::super::learns::said(&p, "depositor", "args.n.leaf", "note");
    let put = shelf.put.lock().unwrap().clone();
    assert_eq!(put.len(), 1, "asked at the submit");
    let request = &put[0].0["request"];
    assert_eq!(request["subject"], json!(ua));
    assert_eq!(request["statement"], json!(hex(&real_of(true).done.stmt)));
    super::super::world::pqz_made::made("lean", request);
    let bare = |r: &Value| {
        let mut r = r.clone();
        r.as_object_mut().unwrap().remove("requestSig");
        r
    };
    assert!(signed_by_depositor(&bare(request), &request["requestSig"]));
    assert!(t.sent().is_empty(), "nothing without a verdict");
    // it is out, and stays the one
    match t.w.step_two(UNTIL).await.unwrap() {
        PqzAnonStepTwo::Waits { op: Some(o) } => assert_eq!(o, op),
        x => panic!("{x:?}"),
    }
    // a restart: another process over the same store and words goes on with what was asked, and proves nothing
    let url = t.url.clone();
    t.w.over(&[url]).await;
    configure(&t.w.sdk, &shelf);
    shelf.answers.store(true, SeqCst);
    assert_eq!(t.w.sdk.op().resume().await.unwrap(), 1);
    assert_eq!(t.w.sdk.proofs.load(SeqCst), 0);
    assert_eq!(shelf.put.lock().unwrap().len(), 1, "not asked again");
    let body = t.posts(1).await.remove(0);
    let row = crate::op::state::row(&t.w.sdk, &op).await.unwrap();
    super::super::world::pqz_made::posted(&body["op"], Some(&row.calldata));
    super::super::world::pqz_made::carried(&body["op"], true);
    let args = &body["op"]["args"];
    assert_eq!(args["proof"], request["proof"]);
    let until = &args["pqzVerdict"]["pqzVerdict"]["validUntil"];
    assert_eq!(until, &request["verdictValidUntil"]);
}

/// PQP-0091, PQP-0130: a step 2 whose verdict expired in its gateway's queue is posted there again over the same proof with another verdict, at
/// the app's call and only where the job says so.
#[tokio::test(flavor = "multi_thread")]
async fn an_expired_verdict_is_renewed_at_the_door() {
    let (t, shelf) = offchain().await;
    shelf.answers.store(true, SeqCst);
    let (_, op) = t.submitted().await;
    let first = t.posts(1).await.remove(0);
    // the gateway has the body before the row says so
    crate::op::state::when(&t.w.sdk, &op, |r| r.state == "sent").await;
    let job = |state: Value| t.g.lock().unwrap().intent = Some((200, state));
    let again = async || match t.w.step_two(UNTIL).await.unwrap() {
        PqzAnonStepTwo::Waits { op: Some(o) } => assert_eq!(o, op),
        x => panic!("{x:?}"),
    };
    // a gateway that lost the job gets the same bytes: the verdict still holds, so its verifier, silent now, is asked nothing
    let asked = shelf.put.lock().unwrap().len();
    shelf.answers.store(false, SeqCst);
    again().await;
    let now = shelf.put.lock().unwrap().len();
    assert_eq!((asked, now), (1, 1), "asked again over a verdict in force");
    assert_eq!(t.posts(2).await[1], first, "the stored verdict");
    let now = shelf.put.lock().unwrap().len();
    assert_eq!(now, 1, "asked once the door had it");
    shelf.answers.store(true, SeqCst);
    let id = first["intent_id"].clone();
    job(json!({"intent_id": id, "state": "queued"}));
    again().await;
    t.posts(2).await;
    t.w.node.c.lock().unwrap().timestamp += 1_200;
    again().await;
    t.posts(2).await;
    let made = t.w.sdk.proofs.load(SeqCst);
    job(json!({"intent_id": id, "state": "queued", "reason": "POOL_REQUEST_AUTH"}));
    again().await;
    let mut second = t.posts(3).await.remove(2);
    let until = |b: &Value| {
        let v = &b["op"]["args"]["pqzVerdict"]["pqzVerdict"]["validUntil"];
        v.as_str().unwrap().parse::<u64>().unwrap()
    };
    assert!(until(&second) > until(&first));
    second["op"]["args"]["pqzVerdict"] = first["op"]["args"]["pqzVerdict"].clone();
    assert_eq!(second, first, "its verdict alone changed");
    assert_eq!(t.w.sdk.proofs.load(SeqCst), made);
    // nobody answers: the job keeps waiting, nothing is posted, and the reason is kept
    shelf.answers.store(false, SeqCst);
    t.w.node.c.lock().unwrap().timestamp += 1_200;
    again().await;
    t.posts(3).await;
    let why = t.w.sdk.op().refusal(op.clone()).await.unwrap();
    assert_eq!(why.as_deref(), Some("VerdictRefused"));
    // what was asked is on the row: the next call asks no other request, and lands by the one that is out
    let asked = shelf.put.lock().unwrap().len();
    shelf.answers.store(true, SeqCst);
    again().await;
    let third = t.posts(4).await.remove(3);
    let put = shelf.put.lock().unwrap().clone();
    assert_eq!(put.len(), asked, "asked once");
    let last = &put[asked - 1].0["request"]["verdictValidUntil"];
    assert_eq!(&json!(until(&third).to_string()), last);
}

/// PQP-0097, PQP-0099: the same under an `msig` verifier: one member's part sends nothing, the threshold's does.
#[tokio::test(flavor = "multi_thread")]
async fn an_offchain_step_two_lands_by_a_quorum() {
    let on = scaas_ua::Domain {
        generation: 1,
        chain_id: super::super::world::fake_chain::CHAIN_ID,
        registry: REG.into_array(),
        chain_uid: token().chain_uid,
    };
    let b = Board::new(on, token().pool_psid);
    let t = offchain_by(b.ua(), b.records()).await;
    b.configure(&t.w.sdk);
    b.answer.store(1, SeqCst);
    let (_, op) = t.submitted().await;
    assert!(b.asked.lock().unwrap().len() >= 2, "each member is asked");
    let _ = t.w.sdk.op().resume().await;
    assert!(t.sent().is_empty(), "one of two");
    b.answer.store(2, SeqCst);
    assert_eq!(t.w.sdk.op().resume().await.unwrap(), 1);
    let body = t.posts(1).await.remove(0);
    let sig = &body["op"]["args"]["pqzVerdict"]["sig"];
    assert_eq!(sig["members"].as_array().unwrap().len(), 2, "{op}: {sig}");
}

/// PQP-0097: without a path to its verifier an own-key token's step 2 is named before the credit is opened.
#[tokio::test(flavor = "multi_thread")]
async fn an_offchain_step_two_needs_a_path_first() {
    let (t, _) = offchain().await;
    let w = &t.w;
    let both = ("SignerPathUnconfigured", "NoFittingPath");
    super::super::ask::tests::told((w, &w.sdk), "step 2", both, async || {
        w.step_two(UNTIL).await
    })
    .await;
}
