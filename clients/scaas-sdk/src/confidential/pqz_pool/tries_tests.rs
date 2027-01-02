// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 31 over the scripted pool and fake gateways: an operation over its attempts, each proved for one relayer
//! and posted to its gateway alone, and told by the pool's records. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::handoff::tests::VERIFIER;
use super::super::ops::{Class, Ends};
use super::super::owed::{PqzAnonOwed, PqzAnonOwedBy};
use super::super::scan::PqzAnonNoteId;
use super::super::spend::{
    PqzAnonAttempt, PqzAnonCarrier, PqzAnonPayout, PqzAnonRelayer, PqzAnonWithdrawState,
};
use super::super::world::fake_chain::{fake, serve, Fake, Gw, CHAIN_ID};
use super::super::world::pqz_made::made;
use super::super::world::*;
use super::*;
use crate::confidential::receive::AnonPayee;
use crate::events::InFlight;
use crate::op::tests::committed::{configure, Shelf};
use crate::op::{KeyRef, SubmitPath};
use scaas_rpc::Policy;
use scaas_ua::facade::pqz_pool::PqzPoolSpendWords;
use serde_json::{json, Value};
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

const KIND: u16 = 0x0131;
const LANE: [u8; 20] = [0xaa; 20];
const TREASURY: [u8; 20] = [0xfe; 20];
/// The note, the payout.
const V: u64 = 400;
const PAID: u64 = 300;

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}
fn hex(b: &[u8]) -> String {
    crate::text::hex(b)
}
fn lane(i: usize) -> [u8; 20] {
    [0x11 * (i as u8 + 1); 20]
}
fn text(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), str::to_owned)
}
fn shown(p: &Prepared, n: &str) -> Option<String> {
    let f = p.review().into_iter().find(|f| f.name == n)?;
    Some(f.value)
}

/// A wallet with one note over gateways, one lane each.
struct Ops {
    w: World,
    at: Vec<Fake>,
    urls: Vec<String>,
    note: (PqzAnonNoteId, u32),
}

/// What an attempt may cost or leave behind: proofs, posts, rows.
type Before = (u32, Vec<usize>, usize);

impl Ops {
    async fn new(creator: bool, fees: &[u64]) -> Ops {
        let mut w = World::owner(creator).await;
        w.sim.public(V);
        w.land();
        let (mut at, mut urls) = (vec![], vec![]);
        for _ in fees {
            let g = fake();
            urls.push(serve(g.clone()).await);
            at.push(g);
        }
        w.over(&urls).await;
        let note = named(one(&w.scan().await));
        let o = Ops { w, at, urls, note };
        for (i, f) in fees.iter().enumerate() {
            o.takes(i, *f);
        }
        o
    }
    /// The gateway `i` takes a public withdraw at `fee`.
    fn takes(&self, i: usize, fee: u64) {
        let pool = json!({"token": low(TOKEN), "design": "pqz", "relayers": [hex(&lane(i))], "fee_min": {"fee": fee.to_string()},
            "release_margin_blocks": 8, "fee0_entries": []});
        self.at[i].lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": "evm:31337",
            "chain_uid": hex(&token().chain_uid), "family": "evm", "routes": ["ops"], "fee_recipient": hex(&TREASURY),
            "pool_tokens": [pool]}]});
    }
    /// The same of a hidden withdraw in two transactions, `fee_b` for its step B.
    fn takes_two(&self, i: usize, fee: u64, fee_b: u64) {
        self.takes(i, fee);
        let mut g = self.at[i].lock().unwrap();
        g.gw_info["chains"][0]["pool_tokens"][0]["fee_min"] =
            json!({"feeA": fee.to_string(), "feeB": fee_b.to_string()});
    }
    /// `row` as another operation, in `state`, edited.
    async fn forced(&self, row: &state::Row, edit: impl FnOnce(&mut state::Row)) {
        let mut r = row.clone();
        edit(&mut r);
        state::force(&self.w.sdk, &r).await.unwrap();
    }
    async fn owed(&self, p: &Prepared) -> Result<PqzAnonOwed, SdkError> {
        let nf = super::super::withdraw::field(&p.t.message, "nullifier").unwrap();
        let by = PqzAnonOwedBy::Own {
            account: hex(&LANE),
            linked: true,
            fee_recipient: None,
        };
        let c = self.w.sdk.confidential();
        c.pqz_anon_withdraw_owed(self.w.r.clone(), hex(&nf), by, 100)
            .await
    }
    fn answers(&self, i: usize, g: Gw) {
        self.at[i].lock().unwrap().gw = g;
    }
    /// What the gateway `i` reports of `p`'s job.
    fn job(&self, i: usize, p: &Prepared, state: &str, reason: Option<&str>) {
        let mut a = json!({"intent_id": p.id(), "state": state});
        if let Some(r) = reason {
            a["reason"] = json!(r);
        }
        self.at[i].lock().unwrap().intent = Some((200, a));
    }
    fn by(&self, i: usize, fee: u64) -> PqzAnonCarrier {
        let mut to = [0; 32];
        to[12..].copy_from_slice(&TREASURY);
        PqzAnonCarrier::Relayer {
            relayer: PqzAnonRelayer {
                relayer: hex(&lane(i)),
                fee_recipient: hex(&to),
                fee: fee.to_string(),
                fee_b: None,
                fee_l: None,
            },
        }
    }
    fn ask(&self, by: PqzAnonCarrier) -> PqzAnonWithdraw {
        PqzAnonWithdraw {
            scan: self.w.r.clone(),
            note: self.note.0,
            position: self.note.1,
            payout: PqzAnonPayout::Public {
                recipient: hex(&OTHER),
            },
            amount: PAID.to_string(),
            by,
            payee: None,
            confirmed: None,
            change: None,
            valid_blocks: 100,
            second_auditor: None,
        }
    }
    /// The payee of the scripted lines takes the change, `q` of it.
    async fn passing(&self, by: PqzAnonCarrier, q: u64) -> PqzAnonWithdraw {
        let pay = AnonPayee::Request {
            request: self.w.request_of_the_payee(),
        };
        let c = self.w.sdk.confidential();
        let (chain, t) = ("local".to_owned(), low(TOKEN));
        let terms = c.pqz_anon_payee_terms(chain, t, pay.clone()).await.unwrap();
        PqzAnonWithdraw {
            payee: Some(pay),
            confirmed: Some(terms),
            change: Some(q.to_string()),
            ..self.ask(by)
        }
    }
    async fn prepare(&self, r: PqzAnonWithdraw) -> Result<Arc<Prepared>, SdkError> {
        self.w.sdk.confidential().pqz_anon_withdraw(r).await
    }
    async fn next(&self, op: &str, by: Option<PqzAnonCarrier>) -> Result<Arc<Prepared>, SdkError> {
        let c = self.w.sdk.confidential();
        c.pqz_anon_withdraw_next(op.to_owned(), by).await
    }
    async fn revise(
        &self,
        op: &str,
        q: Option<u64>,
        w: Option<u64>,
    ) -> Result<Arc<Prepared>, SdkError> {
        let text = |x: Option<u64>| x.map(|x| x.to_string());
        let o = self.w.sdk.op();
        o.revise(op.to_owned(), text(q), text(w), None, None).await
    }
    /// `p` sent through its gateway: its operation id once the gateway answered.
    async fn send(&self, p: &Arc<Prepared>) -> String {
        let op = self.w.sdk.op();
        let q = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
        let id = op.submit(p.clone(), q).await.unwrap();
        for _ in 0..200 {
            if state::row(&self.w.sdk, &id).await.unwrap().state == "sent" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        id
    }
    async fn state(&self, op: &str) -> PqzAnonWithdrawState {
        let c = self.w.sdk.confidential();
        c.pqz_anon_withdraw_state(op.to_owned()).await.unwrap()
    }
    fn posts(&self) -> Vec<usize> {
        let n = |g: &Fake| g.lock().unwrap().bodies.len();
        self.at.iter().map(n).collect()
    }
    async fn now(&self) -> Before {
        let rows = state::rows(&self.w.sdk).await.unwrap().len();
        (self.w.sdk.proofs.load(SeqCst), self.posts(), rows)
    }
    /// `r` refused with `want`: no proof, no post, no row since `before`.
    async fn nothing<T>(&self, r: Result<T, SdkError>, want: &str, before: &Before, what: &str) {
        assert_eq!(code(r), want, "{what}");
        assert_eq!(self.now().await, *before, "{what}: nothing proved or sent");
    }
    /// `p`'s withdraw written as the contract writes it.
    fn land(&mut self, p: &Prepared) {
        let Ends::FirstSpend {
            key,
            salt,
            w,
            fee,
            change,
            ..
        } = p.t.pqz_pool.get().unwrap().ends.clone()
        else {
            panic!("a first spend")
        };
        let leaf = std::array::from_fn(|i| {
            u64::from_be_bytes(change[8 * i..8 * i + 8].try_into().unwrap())
        });
        let change_index = self.w.sim.hist.push_leaf(leaf);
        self.w.sim.spends.push(PqzPoolSpendWords {
            key,
            kind: 1,
            change_index,
            w,
            fee,
            fee_b: 0,
            fee_l: 0,
            salt,
            v_memo: [0; 2],
            cw: [0; 8],
            w_memo: [0; 8],
            hidden: false,
            paid: None,
        });
        self.w.land();
    }
}

fn flying(a: &PqzAnonAttempt) -> bool {
    matches!(a.state, OpState::InFlight { .. })
}

/// PQP-0093, PQP-0128: a withdraw goes to the gateway whose lane it names, at the fee announced and shown; refused there, its next
/// attempt is the second relayer's own proof at its own fee, shown beside the first, which may still land. The one that lands
/// ends the other.
#[tokio::test(flavor = "multi_thread")]
async fn first_relayer_refuses_second_build_bound_to_the_second_both_live() {
    let mut o = Ops::new(false, &[2, 5]).await;
    o.answers(0, Gw::Refuse);
    let c = o.w.sdk.confidential();
    let list = c.pqz_anon_withdraw_relayers(o.w.r.clone(), false).await;
    let said: Vec<_> = list
        .unwrap()
        .into_iter()
        .map(|r| (r.relayer, r.fee))
        .collect();
    assert_eq!(
        said,
        [(hex(&lane(0)), "2".into()), (hex(&lane(1)), "5".into())]
    );
    let first = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    assert_eq!(text(&first.t.message["relayer"]), hex(&lane(0)));
    assert_eq!(shown(&first, "fee").as_deref(), Some("2"));
    assert_eq!(shown(&first, "change").as_deref(), Some("98"));
    let a = o.send(&first).await;
    assert_eq!(o.posts(), [1, 0], "to its gateway alone");
    assert!(matches!(o.state(&a).await.state, OpState::InFlight { .. }));

    let second = o.next(&a, None).await.unwrap();
    assert_eq!(text(&second.t.message["relayer"]), hex(&lane(1)));
    assert_eq!(text(&second.t.message["fee"]), "5");
    for (n, v) in [
        ("fee", "5"),
        ("change", "95"),
        ("live.0.fee", "2"),
        ("live.0.change", "98"),
        ("live.0.amount", "300"),
    ] {
        assert_eq!(shown(&second, n).as_deref(), Some(v), "{n}");
    }
    assert_eq!(o.posts(), [1, 0], "prepared alone");
    let b = o.send(&second).await;
    assert_eq!(o.posts(), [1, 1]);
    let st = o.state(&b).await;
    let fees: Vec<_> = st.attempts.iter().map(|a| &a.fee[..]).collect();
    assert_eq!(fees, ["2", "5"]);
    assert!(st.attempts.iter().all(flying), "neither is dead");

    o.land(&second);
    let st = o.state(&a).await;
    assert!(matches!(st.attempts[0].state, OpState::Consumed { .. }));
    assert!(matches!(st.attempts[1].state, OpState::Landed { .. }));
    assert!(matches!(st.state, OpState::Landed { .. }));
    let before = o.now().await;
    o.nothing(o.next(&a, None).await, "Argument", &before, "ended")
        .await;
}

/// PQP-0093, one rule with ZAP-0060: a relayer that refused at its intake was given the whole entry, so it holds the attempt while that
/// one can still land. With every relayer of the list holding one, nothing is built, named or not, and the refusal says the first
/// block at which one is free; from that block on the next attempt is its own again.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusing_relayer_is_free_after_its_last_block() {
    let o = Ops::new(false, &[2, 5]).await;
    o.answers(0, Gw::Refuse);
    o.answers(1, Gw::Refuse);
    let a = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    let a = o.send(&a).await;
    // the second one's last block is a later one
    o.w.later();
    o.send(&o.next(&a, None).await.unwrap()).await;
    let last = |st: &PqzAnonWithdrawState| -> Vec<u64> {
        let of = st.attempts.iter();
        of.map(|a| a.valid_until_block.unwrap()).collect()
    };
    let last = last(&o.state(&a).await);
    assert!(last[0] < last[1], "{last:?}");
    let before = o.now().await;
    let to = |n: u64| {
        let mut c = o.w.node.c.lock().unwrap();
        (c.finalized, c.head) = (n, n);
    };
    for (what, at, by) in [
        ("the next one", None, None),
        ("a named one", None, Some(o.by(0, 2))),
        ("its last block", Some(last[0]), None),
    ] {
        if let Some(n) = at {
            to(n);
        }
        let r = o.next(&a, by).await;
        let free = last[0] + 1;
        assert!(
            matches!(r, Err(SdkError::NoFreeRelayer(Some(n))) if n == free),
            "{what}: {}",
            code(r)
        );
        assert_eq!(o.now().await, before, "{what}: nothing proved or sent");
    }
    to(last[0] + 1);
    let p = o.next(&a, None).await.unwrap();
    assert_eq!(text(&p.t.message["relayer"]), hex(&lane(0)));
}

/// PKR-0006: one false record of the first node of the list costs that node's answer alone. Where it was found at once the next node is
/// asked on what was kept before, where it was kept since the last scan everything is read once more from position 0; the same
/// install scans, and withdraws, with no proof spent on the way.
#[tokio::test(flavor = "multi_thread")]
async fn a_lying_first_node_stops_no_withdraw() {
    for lie in ["completion", "past the list", "deposit"] {
        let mut o = Ops::new(false, &[2]).await;
        let (a, _) = (
            o.w.sim.sunk(5, false, (1, 5)),
            o.w.sim.sunk(6, false, (1, 6)),
        );
        o.w.land();
        let first = o.w.second().await;
        let url = o.w.node.url.clone();
        o.w.reopen(&[&first.url, &url], Policy::Failover).await;
        if lie == "deposit" {
            first.s.lock().unwrap().deposits[1].salt.0[0] ^= 1;
            o.w.scan().await;
        }
        o.w.sim.completed(&a);
        o.w.land();
        let mut now = o.w.node.s.lock().unwrap().clone();
        assert_eq!(now.completions, [1]);
        match lie {
            "completion" => now.completions = vec![2],
            "past the list" => now.completions = vec![900],
            _ => {}
        }
        *first.s.lock().unwrap() = now;
        let at = o.w.node.c.lock().unwrap().finalized;
        first.c.lock().unwrap().finalized = at;
        let r = o.w.try_scan().await;
        assert_eq!(code(r), "ok", "{lie}");
        assert_eq!(o.w.sdk.proofs.load(SeqCst), 0, "{lie}");
        let urls = o.urls.clone();
        o.w.over(&urls).await;
        let p = o.prepare(o.ask(o.by(0, 2))).await;
        assert_eq!(code(p), "ok", "{lie}");
    }
}

/// PQP-0093: the caller's own fee and the user's own account in place of the announced terms, each what the proof binds; that
/// account never without the display that names the link.
#[tokio::test(flavor = "multi_thread")]
async fn caller_override_replaces_the_announced_terms() {
    let o = Ops::new(false, &[2]).await;
    let p = o.prepare(o.ask(o.by(0, 7))).await.unwrap();
    assert_eq!(text(&p.t.message["fee"]), "7");
    assert_eq!(shown(&p, "change").as_deref(), Some("93"));
    let a = o.send(&p).await;
    let own = |linked| {
        Some(PqzAnonCarrier::Own {
            account: hex(&LANE),
            linked,
            fee_b: None,
            fee_l: None,
        })
    };
    let before = o.now().await;
    let r = o.next(&a, own(false)).await;
    o.nothing(r, "ConfirmationMissing", &before, "not shown")
        .await;
    let p = o.next(&a, own(true)).await.unwrap();
    assert_eq!(text(&p.t.message["relayer"]), hex(&LANE));
    assert_eq!(text(&p.t.message["fee"]), "0");
    let who = shown(&p, "own-account").unwrap();
    assert_eq!(who.to_lowercase(), hex(&LANE));
    // PQP-0093 "Attempts": the gateway's attempt may still land
    let first = shown(&p, "live.0.first").unwrap();
    assert!(first.contains("take its fee"), "{first}");
    let until = o.w.sdk.op();
    let row = state::row(&o.w.sdk, &a).await.unwrap();
    let last = row.pqz_pool.unwrap().until.unwrap().to_string();
    let said = shown(&p, "live.0.until").unwrap();
    assert!(said.starts_with(&last), "{said}, {last}");
    assert!(shown(&p, "own-account.gateway").is_some());
    assert!(shown(&p, "own-account.stands").is_some());
    let q = until.quote(p, SubmitPath::Gateway).await;
    assert_eq!(code(q), "Argument", "no gateway's");
}

/// PQP-0092 "A job read `dead`": nothing is proved ahead. While the one relayer holds the job, whatever it waits for,
/// `NoFreeRelayer`; once it read `dead`, and whatever is said after, no further first spend, while the attempt itself may still
/// land. A new withdraw is a new operation.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_reason_shown_never_terminal() {
    let mut o = Ops::new(false, &[2]).await;
    let p = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    let a = o.send(&p).await;
    let before = o.now().await;
    o.job(0, &p, "queued", Some("POOL_ROOT_STALE"));
    let r = o.next(&a, None).await;
    o.nothing(r, "NoFreeRelayer", &before, "held").await;
    let st = o.state(&a).await;
    assert_eq!(
        st.attempts[0].job_reason.as_deref(),
        Some("POOL_ROOT_STALE")
    );
    assert!(flying(&st.attempts[0]) && !st.dead);
    for (state, what) in [("dead", "dead"), ("queued", "dead once")] {
        o.job(0, &p, state, None);
        o.nothing(o.next(&a, None).await, "Argument", &before, what)
            .await;
        let st = o.state(&a).await;
        assert!(flying(&st.attempts[0]) && st.dead, "{what}");
    }
    let new = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    let b = o.send(&new).await;
    assert_ne!(o.state(&b).await.group, st.group);
    o.land(&p);
    let st = o.state(&a).await;
    assert!(
        matches!(st.state, OpState::Landed { .. }),
        "whatever was said"
    );
}

/// BCF-0005 at the SDK: a withdraw previewed and never sent leaves no row and no sealed record; the same one submitted leaves both.
#[tokio::test(flavor = "multi_thread")]
async fn cancelled_pool_preview_leaves_nothing() {
    let o = Ops::new(false, &[2]).await;
    let names = || {
        let mut n: Vec<_> = o.w.mem.items().keys().cloned().collect();
        n.sort();
        n
    };
    let (was, before) = (names(), o.now().await);
    let p = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    let op = o.w.sdk.op();
    op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
    op.end_preview();
    assert_eq!(names(), was);
    let now = o.now().await;
    assert_eq!((now.1, now.2), (before.1.clone(), before.2));
    o.send(&p).await;
    assert_ne!(names(), was);
    let now = o.now().await;
    assert_eq!((now.1, now.2), (vec![1], before.2 + 1));
}

/// PQP-0093's chosen change: every build hands it as chosen or makes no proof; the person revises it or the payout; only a
/// `submit` keeps a revision, sealed, for the next process too, and no public row holds it.
#[tokio::test(flavor = "multi_thread")]
async fn chosen_change_kept_and_revised() {
    let mut o = Ops::new(true, &[2, 5, 6]).await;
    for i in 0..3 {
        o.answers(i, Gw::Refuse);
    }
    let before = o.now().await;
    let r = o.prepare(o.passing(o.by(0, 2), 97).await).await;
    o.nothing(r, "Argument", &before, "98 is left").await;
    let first = o.passing(o.by(0, 2), 98).await;
    let first = o.prepare(first).await.unwrap();
    assert_eq!(shown(&first, "payee.amount").as_deref(), Some("98"));
    assert!(shown(&first, "payee.delivery").is_some());
    let learns = shown(&first, "payee.learns");
    assert_eq!(
        learns, None,
        "a public deposit's note tells its payee nothing"
    );
    let a = o.send(&first).await;
    let before = o.now().await;
    o.nothing(o.next(&a, None).await, "Argument", &before, "fee 5")
        .await;
    let r = o.revise(&a, Some(96), None).await;
    o.nothing(r, "Argument", &before, "no such sum").await;
    // made and declined: nothing kept
    for (q, w, change, paid) in [
        (Some(95), None, "95", "300"),
        (None, Some(297), "98", "297"),
    ] {
        let p = o.revise(&a, q, w).await.unwrap();
        assert_eq!(shown(&p, "change").as_deref(), Some(change));
        assert_eq!(text(&p.t.message["amount"]), paid);
        assert_eq!(shown(&p, "live.0.change").as_deref(), Some("98"));
    }
    let urls = o.urls.clone();
    o.w.over(&urls).await;
    assert_eq!(
        code(o.next(&a, None).await),
        "WalletLocked",
        "not opened yet"
    );
    o.w.scan().await;
    assert_eq!(code(o.next(&a, None).await), "Argument", "98 is kept");
    let second = o.revise(&a, Some(95), None).await.unwrap();
    let b = o.send(&second).await;
    let rows = serde_json::to_string(&state::rows(&o.w.sdk).await.unwrap()).unwrap();
    assert!(!rows.contains("payee"), "no row holds the choice");
    assert_eq!(code(o.next(&a, None).await), "Argument", "fee 6 leaves 94");
    o.takes(2, 5);
    let third = o.next(&a, None).await.unwrap();
    assert_eq!(shown(&third, "live.1.change").as_deref(), Some("95"));
    // the first one lands: its own record, its own amounts
    o.land(&first);
    let st = o.state(&b).await;
    assert!(matches!(st.attempts[0].state, OpState::Landed { .. }));
    let changes: Vec<_> = st.attempts.iter().map(|a| a.change.as_deref()).collect();
    assert_eq!(changes, [Some("98"), Some("95")]);
    // prepared before it, submitted after
    let op = o.w.sdk.op();
    let q = op.quote(third.clone(), SubmitPath::Gateway).await.unwrap();
    assert_eq!(code(op.submit(third, q).await), "Argument");
}

/// `submit`'s look: another attempt added since, or a head past the last block, is `PreparedStale` and nothing is posted.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_attempt_is_not_sent() {
    let o = Ops::new(false, &[2, 5]).await;
    o.answers(0, Gw::Refuse);
    let p = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    let a = o.send(&p).await;
    let one = o.next(&a, None).await.unwrap();
    let two = o.next(&a, None).await.unwrap();
    let op = o.w.sdk.op();
    let q = op.quote(two.clone(), SubmitPath::Gateway).await.unwrap();
    o.send(&one).await;
    let before = o.now().await;
    let r = op.submit(two, q).await;
    o.nothing(r, "PreparedStale", &before, "another attempt")
        .await;

    let late = o.prepare(o.ask(o.by(1, 5))).await.unwrap();
    let q = op.quote(late.clone(), SubmitPath::Gateway).await.unwrap();
    {
        let mut c = o.w.node.c.lock().unwrap();
        (c.finalized, c.head) = (c.finalized + 200, c.head + 200);
    }
    let before = o.now().await;
    let r = op.submit(late, q).await;
    o.nothing(r, "PreparedStale", &before, "past its last block")
        .await;
}

/// PQP-0092 "A job read `dead`" at the `submit`: an attempt built while the relayer had refused is not sent once a job of its operation
/// read `dead`.
#[tokio::test(flavor = "multi_thread")]
async fn an_attempt_prepared_before_a_job_died_is_not_sent() {
    let o = Ops::new(false, &[2, 5]).await;
    o.answers(0, Gw::Refuse);
    let p = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    let a = o.send(&p).await;
    let next = o.next(&a, None).await.unwrap();
    let op = o.w.sdk.op();
    let q = op.quote(next.clone(), SubmitPath::Gateway).await.unwrap();
    o.job(0, &p, "dead", None);
    let before = o.now().await;
    let r = op.submit(next, q).await;
    o.nothing(r, "Argument", &before, "dead since").await;
}

/// PQP-0093: a relayer-bound entry goes from the account its proof names alone: never self-relayed where a gateway's relayer is named,
/// nor from another account of the user's.
#[tokio::test(flavor = "multi_thread")]
async fn a_bound_entry_is_self_relayed_by_its_own_account_alone() {
    use crate::op::{pool_door::admit, quote::payer_address};
    let o = Ops::new(false, &[2]).await;
    let key = |index| KeyRef::Native {
        seed: o.w.r.seed.clone(),
        network: "evm".into(),
        index,
    };
    let own = o.ask(PqzAnonCarrier::Own {
        account: hex(payer_address(&o.w.sdk, &key(0)).unwrap().as_slice()),
        linked: true,
        fee_b: None,
        fee_l: None,
    });
    let own = o.prepare(own).await.unwrap();
    let bound = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    for (what, p, index, want) in [
        ("its own account", &own, 0, "ok"),
        ("another account", &own, 1, "Argument"),
        ("a gateway's relayer", &bound, 0, "Argument"),
    ] {
        let path = SubmitPath::SelfRelay { payer: key(index) };
        let r = admit(&o.w.sdk, p, &path, None).await;
        assert_eq!(code(r), want, "{what}");
    }
}

/// PQP-0093 `resend`, "Which answer, case by case" (a) to (c): a first spend that names a gateway goes from no account of the user's by any
/// of the three calls; the next attempt on the own account is a row of the same operation, sent again by that account alone and unasked.
#[tokio::test(flavor = "multi_thread")]
async fn resend_answers_case_by_case() {
    use crate::op::{quote::payer_address, ConfirmImportedResign, ConfirmPayerLink, SubmitQuote};
    let mut o = Ops::new(false, &[2]).await;
    let urls = o.urls.clone();
    // no table has a row of this pool's shape (`C` 0), and the calldata of a proof beside an app's figure is over 2^24 alone: a chain
    // with room, for who may send is asked here and not the gas
    let rows = priced(0x0131, 100_000, None);
    let room = |p: &mut crate::ChainProfile| p.tx_gas_cap = Some(1 << 26);
    o.w.over_edited(&urls, rows, room).await;
    o.w.node.c.lock().unwrap().block_gas_limit = 1 << 27;
    o.w.scan().await;
    let path = |i| SubmitPath::SelfRelay {
        payer: native(&o.w.r.seed, i),
    };
    let link = |i| ConfirmPayerLink {
        payer: payer_address(&o.w.sdk, &native(&o.w.r.seed, i))
            .unwrap()
            .to_string(),
    };
    let p = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    let a = o.send(&p).await;
    let own = PqzAnonCarrier::Own {
        account: link(0).payer,
        linked: true,
        fee_b: None,
        fee_l: None,
    };
    let next = o.next(&a, Some(own)).await.unwrap();
    let op = o.w.sdk.op();
    let q = op.quote_with_gas(next.clone(), path(0), 8_000_000);
    let q = q.await.unwrap();
    let sent = || o.w.node.c.lock().unwrap().sent.len();
    let imported = ConfirmImportedResign {
        contract: low(TOKEN),
    };
    let of = || (a.clone(), q.clone());
    let ((a1, q1), (a2, q2), (a3, q3), (a4, q4)) = (of(), of(), of(), of());
    for (what, r) in [
        ("generic", op.resend(a1, q1).await),
        ("imported", op.resend_imported(a2, q2, imported).await),
        ("linked", op.resend_linked(a3, q3, link(0), None).await),
        (
            "a wrong link",
            op.resend_linked(a4, q4, link(1), None).await,
        ),
    ] {
        assert_eq!(code(r), "Argument", "a gateway's first spend, {what}");
    }
    assert_eq!(sent(), 0);

    let b = op.submit(next, q.clone()).await.unwrap();
    state::when(&o.w.sdk, &b, |r| r.state == "sent").await;
    let row = async |id: &str| state::row(&o.w.sdk, id).await.unwrap();
    let (first, second) = (row(&a).await, row(&b).await);
    let (x, y) = (first.pqz_pool.unwrap(), second.pqz_pool.unwrap());
    assert_eq!((&x.group, x.n, y.n), (&y.group, 0, 1));
    let who = y.relayer.map(|r| hex(&r));
    assert_eq!((who, y.fee), (Some(link(0).payer.to_lowercase()), 0));
    op.resend(b.clone(), q.clone()).await.unwrap();
    let again = op.resend_linked(b.clone(), q.clone(), link(0), None);
    again.await.unwrap();
    let r = op.resend_linked(b.clone(), q.clone(), link(1), None).await;
    assert_eq!(code(r), "ConfirmationMissing", "another account named");
    let other = SubmitQuote {
        path: path(1),
        ..q.clone()
    };
    let r = op.resend(b.clone(), other.clone()).await;
    assert_eq!(code(r), "Argument", "a second own account");
    let r = op.resend_linked(b.clone(), other, link(1), None).await;
    assert_eq!(code(r), "Argument", "confirmed too: its send is a rebuild");
    let posts = o.posts();
    let gateway = SubmitQuote {
        path: SubmitPath::Gateway,
        ..q
    };
    let r = op.resend(b.clone(), gateway.clone()).await;
    assert_eq!(code(r), "Argument");
    assert_eq!(o.posts(), posts, "no gateway is given it");
    let mut judged = row(&b).await;
    assert_eq!(judged.payer, second.payer);
    // with a verdict beside it, the same answer before anybody is asked for another
    judged.op_json = json!({});
    judged.verdict =
        Some(json!({"request": {"token": low(TOKEN)}, "attached": {"pqzVerdict": {}}}));
    state::force(&o.w.sdk, &judged).await.unwrap();
    assert_eq!(code(op.resend(b.clone(), gateway).await), "Argument");
    assert_eq!(
        (o.posts(), row(&b).await),
        (posts, judged),
        "with a verdict"
    );
}

/// PQP-0092: a `NAMED_ASP` root that left the window ends nothing. No list at the head includes the label: no new proof whatever
/// relayer is free, the attempt live across a restart; the root posted again, the original lands.
#[tokio::test(flavor = "multi_thread")]
async fn asp_reposts_root_and_original_attempt_lands() {
    let mut o = Ops::new(false, &[2, 5]).await;
    o.answers(0, Gw::Refuse);
    let other = o.w.sim.hist.hash().label(9);
    let own = o.w.sim.hist.hash().label(0);
    let list = |l: &scaas_ua::facade::pqz_pool::Elem| {
        let l: Vec<u8> = l.iter().flat_map(|x| x.to_be_bytes()).collect();
        let b = [&0u32.to_be_bytes()[..], &l].concat();
        let a = super::super::asp::parse(&token_words(), &b, u64::MAX).unwrap();
        (hex(&b), a.root)
    };
    let ((good, root), (bad, left)) = (list(&own), list(&other));
    {
        let mut s = o.w.node.s.lock().unwrap();
        (s.association, s.asp) = (super::super::pages::NAMED_ASP, vec![root]);
    }
    let hand = |o: &mut Ops, l: Option<&String>| {
        o.w.r.asp = l.map(|l| super::super::scan::PqzAnonAspLists {
            limit: 1 << 20,
            lists: vec![l.clone()],
        });
    };
    hand(&mut o, Some(&good));
    o.w.later();
    o.w.scan().await;
    hand(&mut o, None);
    let p = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    let a = o.send(&p).await;
    o.w.node.s.lock().unwrap().asp = vec![left];
    hand(&mut o, Some(&bad));
    o.w.later();
    o.w.scan().await;
    hand(&mut o, None);
    let before = o.now().await;
    let r = o.next(&a, None).await;
    o.nothing(r, "Argument", &before, "no witness").await;
    let urls = o.urls.clone();
    o.w.over(&urls).await;
    o.w.scan().await;
    assert!(flying(&o.state(&a).await.attempts[0]), "after a restart");
    o.w.node.s.lock().unwrap().asp.push(root);
    o.land(&p);
    assert!(matches!(o.state(&a).await.state, OpState::Landed { .. }));
}

/// A withdraw the operations' item has no room for is refused before its proof.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdraw_without_room_for_its_row_is_not_proved() {
    let o = Ops::new(false, &[2]).await;
    let before = o.now().await;
    state::fill(&o.w.sdk, &o.w.mem, Some(10_000)).await;
    let full = o.prepare(o.ask(o.by(0, 2))).await;
    o.nothing(full, "StateFull", &before, "full").await;
    state::fill(&o.w.sdk, &o.w.mem, None).await;
    assert_eq!(code(o.prepare(o.ask(o.by(0, 2))).await), "ok");
}

/// PQP-0092: the same call again once its payment landed and a scan moved the note on is refused by the leaf it names, not paid a second
/// time from the change; the note as the list shows it now pays.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_withdraw_again_is_no_second_payment() {
    let mut o = Ops::new(false, &[2]).await;
    let mut ask = o.ask(o.by(0, 2));
    ask.amount = "30".into();
    let p = o.prepare(ask.clone()).await.unwrap();
    o.send(&p).await;
    o.land(&p);
    let now = named(one(&o.w.scan().await));
    assert_eq!((now.0, now.1 == ask.position), (ask.note, false));
    let before = o.now().await;
    let r = o.prepare(ask.clone()).await;
    o.nothing(r, "Argument", &before, "the leaf it names").await;
    ask.position = now.1;
    assert_eq!(code(o.prepare(ask).await), "ok", "the control");
}

/// PQP-0116 "When an operation ends": a withdraw whose step A landed is not over while its step B is owed, by whatever state of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdraw_ends_with_the_last_transaction_it_needs() {
    let mut o = Ops::new(false, &[2]).await;
    let p = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    let a = o.send(&p).await;
    o.land(&p);
    let st = o.state(&a).await;
    assert!(matches!(st.state, OpState::Landed { .. }), "one alone");
    assert_eq!(st.owes, [""; 0]);

    let row = state::row(&o.w.sdk, &a).await.unwrap();
    assert_eq!(row.state, "landed");
    let owes = |r: &mut state::Row, b, l| r.pqz_pool.as_mut().unwrap().owes = (b, l);
    o.forced(&row, |r| owes(r, true, true)).await;
    let st = o.state(&a).await;
    let included = InFlight::TxIncluded;
    assert_eq!(st.state, OpState::InFlight { detail: included });
    assert_eq!(st.owes, ["mtxPoolWithdrawStepB", "mtxPoolLink"]);
    assert!(matches!(st.attempts[0].state, OpState::Landed { .. }));

    let Ends::FirstSpend { key, .. } = row.pqz_pool.as_ref().unwrap().ends else {
        panic!("a first spend")
    };
    let next = |r: &mut state::Row, op: &str, event| {
        r.op = op.into();
        let p = r.pqz_pool.as_mut().unwrap();
        (p.class, p.ends) = (Class::Continuation, Ends::Continuation { key, event });
    };
    o.forced(&row, |r| next(r, "link", 4)).await;
    let st = o.state(&a).await;
    assert_eq!(st.owes, ["mtxPoolWithdrawStepB"], "its link landed");
    assert!(!matches!(st.state, OpState::Landed { .. }));
    o.forced(&row, |r| next(r, "b", 5)).await;
    let st = o.state(&a).await;
    assert_eq!(st.owes, [""; 0]);
    assert!(matches!(st.state, OpState::Landed { .. }));
}

/// PQP-0116: "nothing is owed" is a committed scan's word: a withdraw that is out may still expire. It is the operation that is out, not an
/// earlier one on the same note that ended without a spend.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdraw_that_is_out_owes_nothing_only_once_a_scan_holds_it() {
    let mut o = Ops::new(false, &[2]).await;
    let first = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    let a = o.send(&first).await;
    let sent = |r: Result<PqzAnonOwed, SdkError>| r.map_err(|e| e.code());
    let got = sent(o.owed(&first).await);
    assert!(matches!(got, Ok(PqzAnonOwed::Waits)), "out: {got:?}");
    let row = state::row(&o.w.sdk, &a).await.unwrap();
    o.forced(&row, |r| {
        (r.state, r.basis) = ("expired".into(), Some("one-endpoint".into()))
    })
    .await;
    let got = sent(o.owed(&first).await);
    assert!(matches!(got, Err("Argument")), "ended: {got:?}");

    let second = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    o.send(&second).await;
    let got = sent(o.owed(&second).await);
    assert!(matches!(got, Ok(PqzAnonOwed::Waits)), "another: {got:?}");
    o.land(&second);
    o.w.scan().await;
    let got = sent(o.owed(&second).await);
    assert!(matches!(got, Ok(PqzAnonOwed::Landed)), "scanned: {got:?}");
}

/// PQP-0093, PQP-0114: every fee, whom it pays and the number of transactions are shown, those of an attempt that may still land too, and
/// the quote names what the relayer of this transaction takes.
#[tokio::test(flavor = "multi_thread")]
async fn every_fee_of_a_withdraw_in_two_transactions_is_shown() {
    let mut o = Ops::new(false, &[2, 5]).await;
    let urls = o.urls.clone();
    o.w.over_at(&urls, two_steps()).await;
    o.w.node.c.lock().unwrap().block_gas_limit = 1 << 27;
    o.takes_two(0, 2, 3);
    o.takes_two(1, 5, 4);
    let mut by = o.by(0, 2);
    let PqzAnonCarrier::Relayer { relayer } = &mut by else {
        panic!("a relayer")
    };
    relayer.fee_b = Some("3".into());
    let to = relayer.fee_recipient.clone();
    let mut ask = o.ask(by);
    ask.payout = PqzAnonPayout::Hidden {
        request: payout_request(),
    };
    let p = o.prepare(ask).await.unwrap();
    assert_eq!(p.entry(), "mtxPoolWithdrawStepA");
    assert_eq!(p.t.pqz_pool.get().unwrap().owes, (true, false));
    for (n, v) in [
        ("fee", "2"),
        ("feeB", "3"),
        ("feeRecipient", &to),
        ("transactions", "2"),
    ] {
        assert_eq!(shown(&p, n).as_deref(), Some(v), "{n}");
    }
    let q = o.w.sdk.op().quote(p.clone(), SubmitPath::Gateway).await;
    assert_eq!(q.unwrap().fee_to_relayer, "2");
    let a = o.send(&p).await;
    assert_eq!(o.state(&a).await.owes, [""; 0], "nothing landed");
    let p = o.next(&a, None).await.unwrap();
    for (n, v) in [
        ("fee", "5"),
        ("feeB", "4"),
        ("live.0.fee", "2"),
        ("live.0.feeB", "3"),
    ] {
        assert_eq!(shown(&p, n).as_deref(), Some(v), "{n}");
    }
}

/// CLI-SDK-0009, PQP-0116, by a gateway on a chain profile without any gas row: what owes a second transaction nobody can price, and a
/// hidden exit, are refused by name with nothing proved, sent or kept. With the reference rows opted in the same calls are prepared (the
/// deposit goes on past its price: this pool has no balance to debit; `tests/confidential_pqz_pool.rs` prepares it).
#[tokio::test(flavor = "multi_thread")]
async fn without_a_gas_row_no_gateway_is_given_what_owes_a_second_transaction() {
    use super::super::ragequit::PqzAnonRagequit;
    use crate::confidential::PqzAnonDepositHidden;
    use crate::wallet::ops::Envelope;
    let (mut w, key) = World::signing(false, KIND).await;
    w.sim.public(V);
    w.land();
    w.keyed(1);
    // the shape that has its rows: a named association list, the spender's change, an auditor
    w.audited([0xa0; 32], None);
    // the hidden exit's two readers hold two keys (`KeyReused`)
    w.auditor_keyed([0xa0; 32]);
    w.node.c.lock().unwrap().block_gas_limit = 1 << 27;
    let g = fake();
    let urls = vec![serve(g.clone()).await];
    let pool = json!({"token": low(TOKEN), "design": "pqz", "relayers": [hex(&lane(0))],
        "fee_min": {"fee": "2", "feeA": "2", "feeB": "3", "feeL": "4"}, "release_margin_blocks": 8,
        "fee0_entries": ["mtxPoolRagequit", "mtxPoolDepositComplete"]});
    g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": "evm:31337",
        "chain_uid": hex(&token().chain_uid), "family": "evm", "routes": ["ops"], "fee_recipient": hex(&TREASURY),
        "pool_tokens": [pool]}]});
    w.over(&urls).await;
    let note = named(one(&w.scan().await));
    let mut o = Ops {
        w,
        at: vec![g],
        urls,
        note,
    };
    let deposit = PqzAnonDepositHidden {
        seed: o.w.r.seed.clone(),
        key: key.clone(),
        key_version: 1,
        chain: "local".into(),
        token: low(TOKEN),
        amount: "5".into(),
        payee: None,
        confirmed: None,
        batch: None,
        valid_until_block: 950,
        envelope: Envelope {
            valid_until: 1 << 40,
            mode: 0,
            relayer: None,
            fee: "0".into(),
            fee_recipient: None,
        },
        payer: None,
        own_steps: None,
        own_link: None,
        submitter: false,
        group: None,
        attestation: None,
        accept_token_key_exposure: None,
    };
    let exit = PqzAnonRagequit {
        scan: o.w.r.clone(),
        key,
        note: o.note.0,
        value: V.to_string(),
        hidden: true,
        valid_blocks: 100,
        own_account: None,
        own_link: None,
    };
    let spend = |o: &Ops, hidden: bool| {
        let mut by = o.by(0, 2);
        if let PqzAnonCarrier::Relayer { relayer } = &mut by {
            relayer.fee_b = hidden.then(|| "3".into());
            relayer.fee_l = (!hidden).then(|| "4".into());
        }
        let mut r = o.ask(by);
        if hidden {
            r.payout = PqzAnonPayout::Hidden {
                request: payout_request(),
            };
        }
        r
    };
    // the token without the link for the payout in two steps alone
    let linked = |o: &Ops, on: bool| o.w.node.s.lock().unwrap().unlinked = !on;
    for priced in [false, true] {
        let urls = o.urls.clone();
        let edit = |p: &mut crate::ChainProfile| {
            if priced {
                p.gas_opt_in = vec![crate::op::gas::REFERENCE.into()];
            }
            // the exit's key is checked in software here
            p.tx_gas_cap = Some(1 << 25);
        };
        o.w.over_edited(&urls, Default::default(), edit).await;
        o.w.scan().await;
        let c = o.w.sdk.confidential();
        let kept = o.w.mem.items().clone();
        let before = o.now().await;
        let got = c.pqz_anon_deposit_hidden(deposit.clone()).await;
        match priced {
            false => o.nothing(got, "GasUnquoted", &before, "deposit").await,
            true => assert_ne!(code(got), "GasUnquoted", "deposit"),
        }
        for (what, entry) in [
            ("in two steps", "mtxPoolWithdrawStepA"),
            ("with the link", "mtxPoolWithdraw"),
            ("a hidden exit", "mtxPoolRagequit"),
        ] {
            linked(&o, what != "in two steps");
            let got = match entry {
                "mtxPoolRagequit" => c.pqz_anon_ragequit(exit.clone()).await,
                _ => o.prepare(spend(&o, entry != "mtxPoolWithdraw")).await,
            };
            if !priced {
                o.nothing(got, "GasUnquoted", &before, what).await;
                continue;
            }
            let p = got.unwrap_or_else(|e| panic!("{what}: {e:?}"));
            assert_eq!(p.entry(), entry, "{what}");
            let q = o.w.sdk.op().quote(p, SubmitPath::Gateway).await;
            assert_eq!(q.unwrap().gateways, [0], "{what}");
        }
        if !priced {
            assert!(*o.w.mem.items() == kept, "written to the store");
        }
    }
}

/// CLI-SDK-0042 in this pool: a first spend above the cap is refused before the pages, on a gateway's path and on the own account's, and
/// so is its next attempt. Under the cap it is built on both, though its figure with the margin is above it: the margin is on the gas
/// limit alone, which the total cap cuts.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_spend_above_the_cap_is_refused_before_the_pages() {
    let mut o = Ops::new(false, &[2, 5]).await;
    let urls = o.urls.clone();
    let payer = native(&o.w.r.seed, 0);
    let account = crate::op::quote::payer_address(&o.w.sdk, &payer).unwrap();
    let own = || PqzAnonCarrier::Own {
        account: hex(account.as_slice()),
        linked: true,
        fee_b: None,
        fee_l: None,
    };
    // a page this wallet has not read, for the scan of a spend that is built
    o.w.sim.public(7);
    o.w.land();
    o.w.capped(&urls, LOW, &[]).await;
    let before = o.now().await;
    o.w.asked();
    for (what, by) in [("a gateway's", o.by(0, 2)), ("the own account's", own())] {
        let r = o.prepare(o.ask(by)).await;
        o.nothing(r, "GasAboveTxCap", &before, what).await;
    }
    assert_eq!(o.w.paged(), [""; 0], "no page");

    o.w.capped(&urls, 1 << 24, &[]).await;
    const BLOCK: u64 = 20_000_000;
    o.w.node.c.lock().unwrap().block_gas_limit = BLOCK;
    let mine = o.prepare(o.ask(own())).await.unwrap();
    assert!(!o.w.paged().is_empty(), "the pages of one that is built");
    let path = SubmitPath::SelfRelay { payer };
    let q = o.w.sdk.op().quote(mine, path).await.unwrap();
    assert_eq!(q.gas_limit, BLOCK, "{q:?}");
    let p = o.prepare(o.ask(o.by(0, 2))).await.unwrap();
    let a = o.send(&p).await;

    o.w.capped(&urls, LOW, &[]).await;
    // what the choice of the first attempt is kept under: the pool opened in this session
    o.w.scan().await;
    let before = o.now().await;
    for by in [None, Some(own())] {
        let r = o.next(&a, by).await;
        o.nothing(r, "GasAboveTxCap", &before, "the next attempt")
            .await;
    }
}

/// Who asks the verdict of a spend's transaction.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Asks {
    /// the caller's own account, which sends it
    Own,
    /// the recipient, a UA of the wallet
    Recipient,
    /// a recipient elsewhere
    Handed,
}

/// [`Ops`] on an `OFFCHAIN` token of its own key over one gateway, its wallet's UA signing by `key`, its verifier reached by a store
/// alone.
struct Asked {
    o: Ops,
    shelf: Arc<Shelf>,
    key: KeyRef,
}

impl Asked {
    async fn new() -> Asked {
        let (mut w, key) = World::signing(false, KIND).await;
        w.sim.public(V);
        w.land();
        w.offchain(VERIFIER);
        w.hash_carry(true);
        let g = fake();
        let urls = vec![serve(g.clone()).await];
        w.over_at(&urls, every_shape(&[])).await;
        let shelf = Shelf::over(w.store.clone(), Some(token().pool_psid));
        configure(&w.sdk, &shelf);
        let note = named(one(&w.scan().await));
        let at = vec![g];
        let o = Ops { w, at, urls, note };
        Asked { o, shelf, key }
    }
    fn payer(&self) -> KeyRef {
        native(&self.o.w.r.seed, 0)
    }
    /// The withdraw that `who` asks for, `hidden` or not, and how it is sent.
    fn withdraw(&self, who: Asks, hidden: bool) -> (PqzAnonWithdraw, SubmitPath) {
        let o = &self.o;
        match hidden {
            true => o.takes_two(0, 2, 0),
            false => o.takes(0, 2),
        }
        let fee_b = hidden.then(|| "0".to_owned());
        let (mut by, mut path) = (o.by(0, 2), SubmitPath::Gateway);
        if let PqzAnonCarrier::Relayer { relayer } = &mut by {
            relayer.fee_b = fee_b.clone();
        }
        if who == Asks::Own {
            by = PqzAnonCarrier::Own {
                account: own_account(&o.w.sdk, &o.w.r.seed).0.unwrap(),
                linked: true,
                fee_b,
                fee_l: None,
            };
            path = SubmitPath::SelfRelay {
                payer: self.payer(),
            };
        }
        let mut r = o.ask(by);
        let to = match who {
            Asks::Recipient => crate::text::unhex(&o.w.r.ua).unwrap().try_into().unwrap(),
            _ => OTHER,
        };
        // a recipient elsewhere: the note's owner holds its own key, which is not the recipient's
        r.scan.signer = (who != Asks::Own).then(|| self.key.clone());
        r.payout = match hidden {
            true => PqzAnonPayout::Hidden {
                request: payout_request_to(Some(to)),
            },
            false => PqzAnonPayout::Public {
                recipient: hex(&to),
            },
        };
        (r, path)
    }
    async fn submit(&self, p: &Arc<Prepared>, path: SubmitPath) -> String {
        let op = self.o.w.sdk.op();
        let q = op.quote(p.clone(), path).await.unwrap();
        op.submit(p.clone(), q).await.unwrap()
    }
    fn sent(&self) -> usize {
        self.o.posts()[0] + self.o.w.node.c.lock().unwrap().sent.len()
    }
    async fn why(&self, op: &str) -> Option<String> {
        let o = self.o.w.sdk.op();
        o.refusal(op.to_owned()).await.unwrap()
    }
    /// `op`, asked by `who` once it was submitted, waits with nothing sent; answered, it leaves with that verdict.
    async fn lands(&self, op: &str, (entry, who): (&str, Asks), what: &str) {
        let put = self.shelf.put.lock().unwrap().clone();
        assert_eq!(self.sent(), 0, "{what}: sent without a verdict");
        if who == Asks::Handed {
            let row = state::row(&self.o.w.sdk, op).await.unwrap();
            let asks = &row.verdict.as_ref().unwrap()["request"]["subject"];
            assert_eq!(asks, &json!(hex(&OTHER)), "{what}: the recipient's");
            assert!(put.is_empty(), "{what}: signed by the note's owner");
            assert_eq!(
                self.why(op).await.as_deref(),
                Some("RequestAuthDue"),
                "{what}"
            );
            let c = self.o.w.sdk.confidential();
            let h = c.pqz_anon_payout_handoff(op.to_owned()).await.unwrap();
            assert_eq!(h.entry, entry, "{what}");
            return;
        }
        assert_eq!(put.len(), 1, "{what}: {:?}", self.why(op).await);
        let r = &put[0].0["request"];
        made("lean", r);
        let account = own_account(&self.o.w.sdk, &self.o.w.r.seed).0.unwrap();
        let subject = match who {
            Asks::Own => format!("0x{:0>64}", account[2..].to_ascii_lowercase()),
            _ => self.o.w.r.ua.clone(),
        };
        assert_eq!(
            (&r["subject"], &r["op"]["entry"]),
            (&json!(subject), &json!(entry)),
            "{what}"
        );
        self.shelf.answers.store(true, SeqCst);
        assert_eq!(self.o.w.sdk.op().resume().await.unwrap(), 1, "{what}");
        for _ in 0..200 {
            if self.sent() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(self.sent(), 1, "{what}: {:?}", self.why(op).await);
        let row = state::row(&self.o.w.sdk, op).await.unwrap();
        super::super::world::pqz_made::posted(&row.op_json, Some(&row.calldata));
        super::super::world::pqz_made::carried(&row.op_json, true);
        let args = &row.op_json["args"];
        assert_eq!(args["proof"], r["proof"], "{what}");
        let v = &args["pqzVerdict"]["pqzVerdict"];
        assert_eq!(v["validUntil"], r["verdictValidUntil"], "{what}");
        assert_eq!(self.o.w.sdk.proofs.load(SeqCst), 1, "{what}");
    }
}

/// VS-0003, PQP-0143 points 1 and 4: a first spend on an `OFFCHAIN` token, public or its step A, asks its verdict once it is submitted, by
/// the account that sends it or by the payout's recipient; a recipient elsewhere is waited for. Nothing leaves without the verdict.
#[tokio::test(flavor = "multi_thread")]
async fn an_offchain_first_spend_is_asked_by_its_party() {
    for hidden in [false, true] {
        for who in [Asks::Own, Asks::Recipient, Asks::Handed] {
            let what = format!("{who:?}, hidden {hidden}");
            let a = Asked::new().await;
            let (r, path) = a.withdraw(who, hidden);
            let p = a.o.prepare(r).await;
            let p = p.unwrap_or_else(|e| panic!("{what}: {}", e.code()));
            assert_eq!(
                shown(&p, "commitment").as_deref(),
                Some("at-request"),
                "{what}"
            );
            let asks = if who == Asks::Own {
                "relayer"
            } else {
                "recipient"
            };
            super::super::learns::said(&p, asks, "args.w.nullifier", "source-deposit");
            let op = a.submit(&p, path).await;
            let entry = match hidden {
                true => "mtxPoolWithdrawStepA",
                false => "mtxPoolWithdraw",
            };
            a.lands(&op, (entry, who), &what).await;
        }
    }
}

/// The merged form is a `PRECOMPILE` token's alone: a node that gives it for an `OFFCHAIN` one gets no proof.
#[tokio::test(flavor = "multi_thread")]
async fn no_merged_spend_is_built_for_an_offchain_token() {
    let a = Asked::new().await;
    let (r, _) = a.withdraw(Asks::Own, true);
    a.o.w.one_step();
    let before = a.o.now().await;
    let lie = code::<()>(Err(super::super::pages::node_fault()));
    a.o.nothing(a.o.prepare(r).await, lie, &before, "merged")
        .await;
}
