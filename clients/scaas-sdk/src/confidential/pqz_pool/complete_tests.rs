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
