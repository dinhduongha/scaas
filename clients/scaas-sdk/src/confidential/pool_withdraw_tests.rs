// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Tasks 22, 23, 25 and 28: both withdraws over the fake chain and its gateways, each landed there as the
//! contract writes it, and an operation over its attempts. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::confidential::pool_deposit::tests::{counted, relayer, with_field, zether_account, D};
use crate::confidential::pool_notes::{
    scan, ZetherAnonAmount, ZetherAnonAspLists, ZetherAnonNoteState,
};
use crate::confidential::pool_read::tests::fake_chain::{self, Gw};
use crate::confidential::pool_read::tests::{
    chain_derived, forget, gateway_asked, get, keyed, log, note_root, pin_row, pin_slot,
    put as put_word, token_slots, FACTORY, REGISTRY,
};
use crate::confidential::pool_read::RUN;
use crate::confidential::pool_receive::tests::code;
use crate::confidential::pool_srs::load_for_tests;
use crate::confidential::words::{add, be, map_slot};
use crate::confidential::zether_tax::tests::second as second_tests;
use crate::op::{ConfirmPayerLink, SubmitPath, SubmitQuote};

const OFFSET: u64 = 1024;

/// What a case asks of either withdraw; the rest is [`Pass`]'s.
#[derive(Clone)]
struct Ask {
    hidden: bool,
    w: u64,
    /// the change paid to the pass's payee: chosen, or the residual
    pay: bool,
    q: Option<u64>,
    /// the gateways confirmed, each at its fee
    to: Vec<(usize, u64)>,
}

fn ask(hidden: bool, w: u64) -> Ask {
    Ask {
        hidden,
        w,
        pay: false,
        q: None,
        to: vec![(0, 2)],
    }
}

/// A wallet with a note of 100 it deposited for itself, over gateways that take both withdraws, and another owner to pay.
struct Pass {
    d: D,
    /// the note's leaf
    at: u64,
    payee: AnonPayee,
    payee_ua: W,
}

impl Pass {
    async fn new(name: &str, fees: &[u64]) -> Pass {
        load_for_tests();
        let d = D::over(name, "final", fees.len()).await;
        for (i, f) in fees.iter().enumerate() {
            d.takes(i, *f);
        }
        let p = d.r.api().zether_anon_deposit_public(d.public(100)).await;
        let at = d.land(&p.unwrap(), None);
        let (payee_ua, h) = d.payee();
        let payee = d.request(&h, 3);
        let s = Pass {
            d,
            at,
            payee,
            payee_ua,
        };
        s.scan(&s.d.r.s.clone()).await;
        s
    }

    async fn scan(&self, s: &Arc<Sdk>) {
        scan(s, &self.d.scan_of(&self.d.r.ua)).await.unwrap();
    }

    fn sdk(&self) -> &Arc<Sdk> {
        &self.d.r.s
    }

    /// Where the note is now, as the list shows it; its root once it is gone.
    async fn live_at(&self) -> u64 {
        let r = self.d.scan_of(&self.d.r.ua);
        let l = self.d.r.api().zether_anon_notes(r).await.unwrap().notes;
        let n = l.iter().find(|n| n.root == self.at);
        n.and_then(|n| n.position).unwrap_or(self.at)
    }

    async fn prepare(&self, a: Ask) -> Result<Arc<Prepared>, SdkError> {
        self.prepare_of(a, |_| ()).await
    }

    /// `a` prepared, its public request edited by `f`; the hidden one takes the same common fields.
    async fn prepare_of(
        &self,
        a: Ask,
        f: impl FnOnce(&mut ZetherAnonWithdraw),
    ) -> Result<Arc<Prepared>, SdkError> {
        let api = self.d.r.api();
        let (payee, confirmed) = match a.pay {
            true => {
                let (c, t) = ("local".to_owned(), self.d.r.token.clone());
                let shown = api
                    .zether_anon_payee_terms(c, t, self.payee.clone())
                    .await?;
                (Some(self.payee.clone()), Some(shown))
            }
            false => (None, None),
        };
        let native = |i| format!("0x{}{}", "00".repeat(12), &relayer(i)[2..]);
        let mut r = ZetherAnonWithdraw {
            own_account: None,
            own_link: None,
            scan: self.d.scan_of(&self.d.r.ua),
            note: ZetherAnonNoteRef::Root { root: self.at },
            position: self.live_at().await,
            leg: ZetherAnonLeg::Public,
            recipient: hex(&[0x77; 32]),
            amount: a.w.to_string(),
            relayers: (a.to.iter())
                .map(|(i, fee)| ZetherAnonRelayer {
                    gateway: *i as u32,
                    relayer: native(*i),
                    fee: fee.to_string(),
                })
                .collect(),
            payee,
            confirmed,
            change: a.q.map(|q| q.to_string()),
            valid_blocks: OFFSET,
            second_auditor: None,
        };
        f(&mut r);
        if !a.hidden {
            return api.zether_anon_withdraw(r).await;
        }
        let (recipient, y_rcpt) = self.account();
        api.zether_anon_withdraw_hidden(ZetherAnonWithdrawHidden {
            own_account: r.own_account,
            own_link: r.own_link,
            scan: r.scan,
            note: r.note,
            position: r.position,
            recipient,
            y_rcpt,
            amount: r.amount,
            relayers: r.relayers,
            auditor: None,
            payee: r.payee,
            confirmed: r.confirmed,
            change: r.change,
            valid_blocks: r.valid_blocks,
            second_auditor: None,
        })
        .await
    }

    /// The wallet's Zether account 0: its UA and its key.
    fn account(&self) -> (String, String) {
        let set = open_set(self.sdk(), &self.d.r.seed).unwrap();
        let use_ = scaas_ua::facade::zether::USE_CONF;
        let k = set.wallet.zether_key(super::super::COIN_EVM, 0, use_);
        let k = k.unwrap();
        (hex(&k.ua()), hex(&k.y()))
    }

    /// `p` sent through its gateway: its operation id once the gateway answered. A row whose gateway is down stays `signed`.
    async fn send(&self, s: &Arc<Sdk>, p: &Arc<Prepared>) -> String {
        let op = s.op();
        let q = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
        let before = self.posts();
        let id = op.submit(p.clone(), q).await.unwrap();
        let down = |i| matches!(self.d.at(i).lock().unwrap().gw, Gw::Down);
        let asked = || {
            self.posts()
                .iter()
                .zip(&before)
                .position(|(now, then)| now > then)
        };
        state::when(s, &id, |r| r.state == "sent" || asked().is_some_and(down)).await;
        id
    }

    async fn state(&self, op: &str) -> ZetherAnonWithdrawState {
        let api = self.d.r.api();
        api.zether_anon_withdraw_state(op.into()).await.unwrap()
    }

    async fn next(&self, op: &str) -> Result<Arc<Prepared>, SdkError> {
        let api = self.d.r.api();
        api.zether_anon_withdraw_next(op.into(), None, None).await
    }

    fn posts(&self) -> Vec<usize> {
        let n = self.d.more.len() + 1;
        let of = |i| self.d.at(i).lock().unwrap().bodies.len();
        (0..n).map(of).collect()
    }

    /// How many status reads its gateways got.
    fn told(&self) -> usize {
        let of = |i| self.d.at(i).lock().unwrap().intent_gets.len();
        (0..self.d.more.len() + 1).map(of).sum()
    }

    fn proofs(&self) -> u32 {
        let n = &self.sdk().proofs;
        n.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// `r` refused with `want`: no proof, no post, no row, no broadcast since `before`.
    async fn nothing<T>(&self, r: Result<T, SdkError>, want: &str, before: &Before, what: &str) {
        assert_eq!(code(r), want, "{what}");
        assert_eq!(self.now().await, *before, "{what}: nothing proved or sent");
    }

    async fn now(&self) -> Before {
        (
            self.proofs(),
            self.posts(),
            state::rows(self.sdk()).await.unwrap().len(),
            self.d.r.c.lock().unwrap().sent.len(),
        )
    }

    /// What the first gateway reports of `p`'s job.
    fn job(&self, p: &Arc<Prepared>, state: &str, reason: Option<&str>) {
        let mut a = json!({"intent_id": p.id(), "state": state});
        if let Some(r) = reason {
            a["reason"] = json!(r);
        }
        self.d.g.lock().unwrap().intent = Some((200, a));
    }

    /// `p`'s withdraw written as the contract writes it.
    fn land(&self, p: &Arc<Prepared>) {
        let (c, t) = (&self.d.r.c, self.d.r.token.to_ascii_lowercase());
        let w = |h: &str| word(h).unwrap();
        let Ends::Withdraw {
            nf,
            leaf,
            fee,
            amount,
            credit,
            ..
        } = p.t.pool.get().unwrap().ends.clone()
        else {
            panic!()
        };
        let nf = w(&nf);
        let counters = get(c, &t, &pin_slot("nextIndex"));
        let (at, counters) = counted(counters, "nextIndex");
        let mut leaves: Vec<W> = (0..at)
            .map(|i| get(c, &t, &keyed("leaves[U]", &be(i))))
            .collect();
        leaves.push(w(&leaf));
        put_word(c, &t, &keyed("leaves[U]", &be(at)), &w(&leaf));
        put_word(c, &t, &pin_slot("roots[0]"), &note_root(&leaves));
        let (i, mut counters) = counted(counters, "spendCount");
        put_word(c, &t, &keyed("spends[U]", &be(i)), &nf);
        let mut r = [0u8; 32];
        r[31] = if credit.is_some() { 3 } else { 1 };
        r[27..31].copy_from_slice(&u32::try_from(at).unwrap().to_be_bytes());
        r[19..27].copy_from_slice(&amount.unwrap_or(0).to_be_bytes());
        r[11..19].copy_from_slice(&fee.to_be_bytes());
        put_word(c, &t, &keyed("nullifiers[V]", &nf), &r);
        if let Some((memo, _)) = &credit {
            put_word(c, &t, &keyed("withdrawMemos[V]", &nf), &w(memo));
            let mut code = unhex(&self.account().1).unwrap();
            for (k, x) in ["cW", "dW", "cWa", "dWa"]
                .iter()
                .flat_map(|k| ["x0", "x1", "y0", "y1"].map(|x| (k, x)))
            {
                let half = p.t.extra["credit"][k][x].as_str().unwrap();
                code.extend(unhex(half).unwrap());
            }
            code.insert(0, 0);
            let ptr = [0xc0 + i as u8; 20];
            c.lock().unwrap().code.insert(hex(&ptr), hex(&code));
            let mut x = [0u8; 32];
            x[12..].copy_from_slice(&ptr);
            put_word(c, &t, &keyed("poolCredits[V].pointer", &nf), &x);
        }
        let d = &p.t.extra["delivery"];
        let of = |k: &str| unhex(d[k].as_str().unwrap()).unwrap();
        if !of("kemCt").is_empty() {
            let (i, more) = counted(counters, "deliveryCount");
            counters = more;
            let ptr = [0xe0 + i as u8; 20];
            let scheme = crate::op::dec(&d["kemScheme"]).unwrap().to::<u64>() as u8;
            let data = [
                vec![0, scheme],
                of("kemCt"),
                of("sealedNote"),
                of("creatorMemo"),
            ];
            let data = hex(&data.concat());
            c.lock().unwrap().code.insert(hex(&ptr), data);
            let mut r = [0u8; 32];
            r[28..].copy_from_slice(&u32::try_from(at).unwrap().to_be_bytes());
            assert_eq!(pin_row("deliveries[U].leafIndex").2, 0);
            let end = 32 - pin_row("deliveries[U].leafIndex").3 as usize;
            r[end - 20..end].copy_from_slice(&ptr);
            put_word(c, &t, &keyed("deliveries[U].leafIndex", &be(i)), &r);
        }
        put_word(c, &t, &pin_slot("nextIndex"), &counters);
        self.d.later();
    }
}

type Before = (u32, Vec<usize>, usize, usize);

fn line(p: &Arc<Prepared>, n: &str) -> Option<String> {
    let f = p.review().into_iter().find(|f| f.name == n)?;
    Some(f.value)
}

fn payer(d: &D) -> KeyRef {
    payer_at(d, 0)
}

fn payer_at(d: &D, index: u32) -> KeyRef {
    KeyRef::Native {
        seed: d.r.seed.clone(),
        network: "evm".into(),
        index,
    }
}

/// The nonces the chain answers by account, `None`: that account's read has no answer. Reads at a named block alone fail: a quote's,
/// at a tag, are answered.
type Counts = Arc<std::sync::Mutex<std::collections::BTreeMap<String, Option<u64>>>>;

/// `s` over a chain that answers each account's own nonce, 0 where [`Counts`] has none.
fn counts(s: &Pass) -> Counts {
    let all = Counts::default();
    let of = all.clone();
    s.d.r.c.lock().unwrap().on_rpc = Some(Arc::new(move |_, q| {
        if q["method"] != "eth_getTransactionCount" {
            return None;
        }
        let who = q["params"][0].as_str()?.to_ascii_lowercase();
        let n = of.lock().unwrap().get(&who).copied().unwrap_or(Some(0));
        Some(match (n, q["params"][1].is_object()) {
            (None, true) => json!({"error": {"code": -32000, "message": "busy"}}),
            (n, _) => json!({"result": format!("{:#x}", n.unwrap_or(0))}),
        })
    }));
    all
}

/// The row of `id` once its send ended in `detail`.
async fn row_at(s: &Pass, id: &str, detail: &str) -> state::Row {
    for _ in 0..200 {
        let r = state::row(s.sdk(), id).await.unwrap();
        if r.detail == detail {
            return r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("no {detail}");
}

/// `p`'s quotes and the confirmation of the account `index` as its payer, with that account's address.
async fn by_own(
    s: &Pass,
    p: &Arc<Prepared>,
    index: u32,
) -> (SubmitQuote, ConfirmPayerLink, String) {
    let payer = payer_at(&s.d, index);
    let from = crate::op::quote::payer_address(s.sdk(), &payer).unwrap();
    let path = SubmitPath::SelfRelay { payer };
    let q = s.sdk().op().quote(p.clone(), path).await.unwrap();
    let link = ConfirmPayerLink {
        payer: from.to_string(),
    };
    (q, link, format!("{from:#x}"))
}

/// ZAP-0078, CLI-SDK-0004: a hidden set's withdraw is its session's alone. Prepared, sent and followed it writes nothing to
/// the store and announces nothing, while its caller reads its state; the lock answers it and counts it, and drops it. The
/// same withdraw of the main set writes its row and announces it (the control). Locked by its own id, the set goes alone.
#[tokio::test(flavor = "multi_thread")]
async fn hidden_set_withdraw_stays_in_the_session() {
    for (hidden, by_id) in [(false, false), (true, false), (true, true)] {
        let s = Pass::new("lineage_bundle", &[2]).await;
        let sdk = s.sdk().clone();
        // the same wallet as a hidden set of its seed: the fixtures' notes are this one's
        let set = open_set(&sdk, &s.d.r.seed).unwrap();
        let of = (s.d.r.seed.clone(), set);
        for h in ["h1", "h2"] {
            sdk.hidden.lock().unwrap().insert(h.into(), of.clone());
        }
        let seed = match hidden {
            true => "h1".to_owned(),
            false => s.d.r.seed.clone(),
        };
        let mut r = s.d.scan_of(&s.d.r.ua);
        r.seed = seed.clone();
        scan(&sdk, &r).await.unwrap();
        let item = || async {
            let i = sdk.store.get("sdk.state".into(), "".into()).await.unwrap();
            i.map(|i| i.bytes)
        };
        let (before, mut rx) = (item().await, sdk.events.subscribe());
        let p = s
            .prepare_of(ask(false, 30), |r| r.scan.seed = seed.clone())
            .await
            .unwrap();
        let op = s.send(&sdk, &p).await;
        assert_eq!(s.posts(), [1], "it is sent");
        let st = s.state(&op).await;
        assert!(matches!(st.state, OpState::InFlight { .. }));
        assert_eq!(st.attempts[0].amount.as_deref(), Some("30"));
        assert_eq!(sdk.op().resume().await.unwrap(), 0, "sent already");
        let told = std::iter::from_fn(|| rx.try_recv().ok()).count();
        assert_eq!(item().await == before, hidden, "hidden {hidden}: the item");
        assert_eq!(told == 0, hidden, "hidden {hidden}: {told} events");
        // one a chain fact ended is not in flight: neither listed nor counted
        let row = state::row(&sdk, &op).await.unwrap();
        assert_eq!(row.hidden.is_some(), hidden);
        let mut done = row.clone();
        (done.op, done.state) = ("done".into(), "landed".into());
        if hidden {
            state::put(&sdk, &done).await.unwrap();
        }
        let which = if by_id { "h1" } else { &s.d.r.seed };
        let ended = sdk.vault().lock(which.into()).await;
        let count = std::iter::from_fn(|| rx.try_recv().ok()).find_map(|e| match e {
            crate::Event::HiddenOpsAbandoned { count } => Some(count),
            _ => None,
        });
        assert_eq!(count, Some(u32::from(hidden)));
        assert_eq!(ended, if hidden { vec![op.clone()] } else { vec![] });
        assert_eq!(state::row(&sdk, &op).await.is_err(), hidden, "dropped");
        let left: Vec<String> = sdk.hidden.lock().unwrap().keys().cloned().collect();
        assert_eq!(left, if by_id { vec!["h2"] } else { vec![] });
        assert_eq!(sdk.open_seed(&s.d.r.seed).is_ok(), by_id);
        if hidden {
            let late = state::put(&sdk, &row).await;
            assert_eq!(code(late), "WalletLocked", "a write after the lock");
        }
        assert_eq!(item().await == before, hidden, "hidden {hidden}: after");
    }
}

/// `n` more records of others counted by the pool under `label`.
fn others(s: &Pass, label: &str, n: u64) {
    let (c, t) = (&s.d.r.c, s.d.r.token.to_ascii_lowercase());
    let w = get(c, &t, &pin_slot("nextIndex"));
    let had = counted(w, label).0;
    put_word(
        c,
        &t,
        &pin_slot("nextIndex"),
        &with_field(w, label, had + n),
    );
}

/// ZAP-0077 "When an operation ends": a withdraw with an in-pool transfer whose delivery record comes a run of others' records
/// before its spend is landed, not consumed.
#[tokio::test(flavor = "multi_thread")]
async fn a_delivery_read_before_its_spend_is_kept() {
    told(RUN + 3, 0, 0).await;
}

/// ZAP-0056 (5): the state reads every record since the prepare once, whichever is the withdraw's, its delivery a run later or
/// nothing of it after the first run: no request tells the node which record was waited for.
#[tokio::test(flavor = "multi_thread")]
async fn a_look_asks_the_same_wherever_the_record_is() {
    told(3, RUN + 3, 0).await;
    told(0, 0, RUN + 3).await;
}

/// A withdraw behind `spends` and `deliveries` records of others, `after` more spends behind it: landed, each asked once.
async fn told(spends: u64, deliveries: u64, after: u64) {
    let s = Pass::new("creator_bundle", &[2]).await;
    let a = Ask {
        pay: true,
        ..ask(false, 30)
    };
    let p = s.prepare(a).await.unwrap();
    let op = s.send(s.sdk(), &p).await;
    let row = p.t.pool.get().unwrap().clone();
    others(&s, "spendCount", spends);
    others(&s, "deliveryCount", deliveries);
    s.land(&p);
    others(&s, "spendCount", after);
    forget(&s.d.r.c);
    let st = s.sdk().op().state(op).await.unwrap();
    assert!(matches!(st, OpState::Landed { .. }), "{st:?}");
    let mut asked = std::collections::BTreeMap::new();
    for r in log(&s.d.r.c) {
        if let Some(slot) = r["params"][1].as_str() {
            let slot = format!("{:0>64}", slot.trim_start_matches("0x"));
            *asked.entry(slot).or_insert(0) += 1;
        }
    }
    let first = row.attempt.unwrap().deliveries;
    for (label, from, n) in [
        ("spends[U]", row.from.1, spends + 1 + after),
        ("deliveries[U].leafIndex", first, deliveries + 1),
    ] {
        for i in from..from + n {
            let times = asked.get(&hex(&keyed(label, &be(i)))[2..]);
            assert_eq!(times, Some(&1), "{label} {i} of {from}+{n}");
        }
    }
}

/// CLI-RPC-0009 over more records than one run: under `strict_majority` a withdraw shown failed at the chain profile's own depth is
/// read again at `finalized` from the prepare's records on, so one whose record stands in the first of them there is landed.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_withdraw_is_read_whole_at_the_finalized_block() {
    use crate::confidential::pool_read::tests::fake_chain::number_of_hash;
    let s = Pass::new("lineage_bundle", &[2]).await;
    let p = s.prepare(ask(false, 30)).await.unwrap();
    let op = s.send(s.sdk(), &p).await;
    let row = state::row(s.sdk(), &op).await.unwrap();
    let own = keyed("spends[U]", &be(p.t.pool.get().unwrap().from.1));
    s.land(&p);
    others(&s, "spendCount", RUN + 3);
    let two = |p: &mut crate::ChainProfile| {
        p.finality = crate::Finality::Depth(1);
        p.rpc.push(p.rpc[0].clone());
        p.rpc[1].url.push_str("/second");
        p.rpc_policy = scaas_rpc::Policy::StrictMajority;
    };
    let (sdk, _) = s.d.r.peer(two).await;
    state::put(&sdk, &row).await.unwrap();
    {
        // past its last block, its record gone from every block above the finalized one
        let mut c = s.d.r.c.lock().unwrap();
        c.head += 2 * OFFSET;
        c.finalized = c.head - 8;
        c.on_rpc = Some(Arc::new(move |cc, r| {
            let p = &r["params"];
            let at = format!("{:0>64}", p[1].as_str()?.trim_start_matches("0x"));
            let n = p[2]["blockHash"].as_str().and_then(number_of_hash)?;
            let gone = at == hex(&own)[2..] && n > cc.finalized;
            gone.then(|| json!({"result": hex(&[0; 32])}))
        }));
    }
    let st = sdk.op().state(op).await.unwrap();
    assert!(matches!(st, OpState::Landed { .. }), "{st:?}");
}

/// ZAP-0077's withdraw row on each leg: proved for its gateway and posted there, in flight until its nullifier's record is
/// there with every field of its own, then landed with the payout unproven; the wallet's scan finds the change. BCF-0003, the
/// trace rule: what the prepare asks is the same for a note, an amount it does not cover and no note at all, none of it names
/// the note, and the quote asks nothing. ZAP-0052: the amount goes as asked, the bound is the head's block and the offset.
#[tokio::test(flavor = "multi_thread")]
async fn withdraw_lands_on_each_leg() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    let notes = scan(s.sdk(), &s.d.scan_of(&s.d.r.ua)).await.unwrap().notes;
    let label = notes.iter().find(|n| n.root == s.at).unwrap().label.clone();
    let token = s.d.r.token.to_ascii_lowercase();
    let (mut traces, mut made) = (vec![], vec![]);
    for (w, root) in [(30, s.at), (99, s.at), (30, 77)] {
        forget(&s.d.r.c);
        forget(&s.d.g);
        let before = s.proofs();
        let got = s
            .prepare_of(ask(false, w), |r| r.note = ZetherAnonNoteRef::Root { root })
            .await;
        assert_eq!(got.is_ok(), (w, root) == (30, s.at), "{w} {root}");
        assert_eq!(s.proofs() - before, u32::from(got.is_ok()));
        let asked = serde_json::to_string(&log(&s.d.r.c)).unwrap();
        let named = fake_chain::left_in(&asked, &label);
        assert!(!named, "a read keyed by the label");
        let n = (log(&s.d.r.c).len(), gateway_asked(&s.d.g));
        traces.push((token_slots(&s.d.r.c, &token), n));
        made.extend(got.ok());
    }
    assert!(traces.iter().all(|t| *t == traces[0]), "the note shows");
    let p = made.remove(0);
    assert_eq!(p.t.message["w"]["fee"], json!("2"));
    assert_eq!(line(&p, "fee").as_deref(), Some("2"));
    assert_eq!(line(&p, "change").as_deref(), Some("68"));
    assert!(line(&p, "relayer.confirmation")
        .unwrap()
        .contains("was confirmed"));
    assert_eq!(line(&p, "warning.recipient"), None);
    let head = s.d.r.c.lock().unwrap().head;
    assert_eq!(p.t.pool.get().unwrap().until, head + OFFSET);
    forget(&s.d.r.c);
    forget(&s.d.g);
    let q = s.sdk().op().quote(p.clone(), SubmitPath::Gateway).await;
    assert_eq!(q.unwrap().gateways, [0]);
    assert_eq!((log(&s.d.r.c).len(), gateway_asked(&s.d.g)), (0, 0));
    let op = s.send(s.sdk(), &p).await;
    assert_eq!(s.posts(), [1]);
    let st = s.state(&op).await;
    assert!(matches!(st.state, OpState::InFlight { .. }));
    let a = &st.attempts[0];
    assert_eq!((a.fee.as_str(), a.amount.as_deref()), ("2", Some("30")));
    s.land(&p);
    let st = s.state(&op).await;
    assert!(matches!(st.state, OpState::Landed { .. }));
    assert_eq!(
        (st.landed, st.payout_proven, st.change_proven),
        (vec![op], false, false)
    );
    let notes = scan(s.sdk(), &s.d.scan_of(&s.d.r.ua)).await.unwrap().notes;
    let n = notes.iter().find(|n| n.root == s.at).unwrap();
    let rest = ZetherAnonAmount::Value {
        amount: "68".into(),
    };
    assert_eq!(
        (&n.live_value, n.state),
        (&rest, ZetherAnonNoteState::Spendable)
    );
    // the other leg, to the depositor itself: warned, sent at the whole amount
    let own = hex(&s.d.r.ua);
    fake_chain::holds(&s.d.r.c, REGISTRY, &own, Some(ZETHER_KIND));
    let p = s
        .prepare_of(ask(false, 66), |r| {
            r.leg = ZetherAnonLeg::Zether;
            r.recipient = own;
        })
        .await;
    let p = p.unwrap();
    assert!(line(&p, "warning.recipient").is_some());
    assert_eq!(
        line(&p, "warning.amount"),
        None,
        "a public deposit hid none"
    );
    assert_eq!(p.t.message["w"]["amount"], json!("66"));
    let op = s.send(s.sdk(), &p).await;
    s.land(&p);
    assert!(matches!(s.state(&op).await.state, OpState::Landed { .. }));
}

/// ZAP-0077 "A public destination is checked before the proof", the SDK spec's §7.1: on each leg a recipient without its registry
/// record, or with one of a kind the leg does not take, is refused by its name with nothing proved or sent and the note live; the two
/// legs take different kinds. A native id has no Zether account, and passes on the public leg with no registry read.
#[tokio::test(flavor = "multi_thread")]
async fn a_public_recipient_is_checked_before_the_proof() {
    use fake_chain::{holder_reads, holds};
    use ZetherAnonLeg::{Public, Zether};
    let s = Pass::new("lineage_bundle", &[2]).await;
    let before = s.now().await;
    let c = &s.d.r.c;
    let to = hex(&[0x77; 32]);
    let (none, other) = ("ReceiverUnregistered", "ReceiverKindNotAccepted");
    for (leg, kind, want) in [
        (Public, None, none),
        (Zether, None, none),
        (Public, Some(0x0142), other),
        (Zether, Some(0x0142), other),
        (Zether, Some(0x0101), other),
    ] {
        holds(c, REGISTRY, &to, kind);
        let p = s.prepare_of(ask(false, 30), |r| r.leg = leg).await;
        s.nothing(p, want, &before, &format!("{leg:?} {kind:?}"))
            .await;
    }
    // a UA of a generation after the token's own is one it does not know (CTR-UA-0073)
    let line = ["0x5ca00000000000000000000000000000000000d3", REGISTRY];
    let late = (to.as_str(), 2, ZETHER_KIND);
    for leg in [Public, Zether] {
        fake_chain::serves(c, &line, (&s.d.r.token, 1), late);
        let p = s.prepare_of(ask(false, 30), |r| r.leg = leg).await;
        s.nothing(p, none, &before, &format!("{leg:?} later")).await;
    }
    fake_chain::serves(c, &line, (&s.d.r.token, 2), late);
    // the kinds each leg takes: the note's own refusal is what follows, no proof made for it
    for (leg, kind) in [
        (Public, 0x0101),
        (Public, ZETHER_KIND),
        (Zether, ZETHER_KIND),
    ] {
        holds(c, REGISTRY, &to, Some(kind));
        let p = s.prepare_of(ask(false, 1_000), |r| r.leg = leg).await;
        s.nothing(p, "Argument", &before, &format!("{leg:?} {kind:#06x}"))
            .await;
    }
    let native = format!("0x{}{}", "00".repeat(12), &relayer(0)[2..]);
    for (leg, want) in [(Public, "Argument"), (Zether, none)] {
        c.lock().unwrap().requests.clear();
        let p = s
            .prepare_of(ask(false, 1_000), |r| {
                r.leg = leg;
                r.recipient = native.clone();
            })
            .await;
        assert_eq!(holder_reads(c, &native), 0, "{leg:?}");
        s.nothing(p, want, &before, &format!("{leg:?} native"))
            .await;
    }
    s.prepare(ask(false, 30)).await.expect("the control");
}

/// ZAP-0052: a full public withdraw of a hidden deposit's note is warned of and goes at exactly the amount asked.
#[tokio::test(flavor = "multi_thread")]
async fn full_withdraw_of_a_hidden_deposit_is_warned_of() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    let l = s.d.r.api().zether_anon_scan(s.d.zether_scan()).await;
    let l = l.unwrap().notes;
    let at = l.iter().find(|n| n.root == 0).and_then(|n| n.position);
    for (w, warned) in [(498, true), (497, false)] {
        let p = s
            .prepare_of(ask(false, w), |r| {
                r.scan = s.d.zether_scan();
                r.note = ZetherAnonNoteRef::Root { root: 0 };
                r.position = at.unwrap();
            })
            .await
            .unwrap();
        assert_eq!(line(&p, "warning.amount").is_some(), warned, "{w}");
        assert_eq!(p.t.message["w"]["amount"], json!(w.to_string()));
    }
}

/// What is refused before a proof: an offset that is none of the `Limits` set's (a set of this test's own; the chain
/// profile's own set wins), another relayer or fee than the gateway's, a change payee where the pool is lineage's, a chosen
/// change without a payee, no relayer.
#[tokio::test(flavor = "multi_thread")]
async fn withdraw_refused_before_a_proof() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    let before = s.now().await;
    type Edit = (&'static str, fn(&mut ZetherAnonWithdraw));
    let edits: [Edit; 6] = [
        ("a free expiry", |r| r.valid_blocks = 1000),
        ("another fee", |r| r.relayers[0].fee = "1".into()),
        ("another relayer", |r| {
            r.relayers[0].relayer = hex(&[9; 32]);
        }),
        ("no relayer", |r| r.relayers.clear()),
        ("a change nobody is paid", |r| {
            r.change = Some("68".into());
        }),
        ("no amount", |r| r.amount = "x".into()),
    ];
    for (what, f) in edits {
        let r = s.prepare_of(ask(false, 30), f).await;
        s.nothing(r, "Argument", &before, what).await;
    }
    let mut a = ask(false, 30);
    a.pay = true;
    let r = s.prepare(a).await;
    s.nothing(r, "Argument", &before, "a payee without CREATOR")
        .await;
    state::fill(s.sdk(), &s.d.r.store, Some(10_000)).await;
    for hidden in [false, true] {
        let r = s.prepare(ask(hidden, 30)).await;
        s.nothing(r, "StateFull", &before, "no room for its row")
            .await;
    }
    state::fill(s.sdk(), &s.d.r.store, None).await;
    // the set is the chain profile's where it has one
    let own = |c: &mut crate::ChainProfile| {
        c.zether_pool = Some(crate::config::ZetherPoolRelease {
            transcript: vec![],
            transcript_sha256: hex(&[0; 32]),
            valid_blocks: Some(vec![7]),
        });
    };
    let (other, _) = s.d.r.peer(own).await;
    assert_eq!(offsets(&other, "local").unwrap(), [7]);
    let set = &s.sdk().limits.pool_valid_blocks;
    assert_eq!(offsets(s.sdk(), "local").unwrap(), *set);
}

/// ZAP-0059, ZAP-0084: a self-relay goes only on the confirmation that names the paying account, zero sends without it, the
/// proof's relayer and fee as they were; the gateway the row was built for is still the only one its bytes may be posted to.
#[tokio::test(flavor = "multi_thread")]
async fn self_relay_only_on_the_confirmed_link() {
    for hidden in [false, true] {
        let s = Pass::new("lineage_bundle", &[2]).await;
        let p = s.prepare(ask(hidden, 30)).await.unwrap();
        let before = s.now().await;
        let op = s.sdk().op();
        let path = SubmitPath::SelfRelay { payer: payer(&s.d) };
        let q: SubmitQuote = op.quote(p.clone(), path).await.unwrap();
        let from = crate::op::quote::payer_address(s.sdk(), &payer(&s.d)).unwrap();
        let named = |a: String| ConfirmPayerLink { payer: a };
        let r = op.submit(p.clone(), q.clone()).await;
        s.nothing(r, "ConfirmationMissing", &before, "unconfirmed")
            .await;
        let r = op.submit_linked(p.clone(), q.clone(), named(relayer(4)));
        s.nothing(r.await, "ConfirmationMissing", &before, "another")
            .await;
        let id = op
            .submit_linked(p.clone(), q, named(from.to_string()))
            .await;
        let (id, one) = (id.unwrap(), p);
        state::when(s.sdk(), &id, |r| r.state == "sent").await;
        assert_eq!(s.now().await, (before.0, vec![0], 1, 1));
        // the gateway it was built for never got it, and is not told of it (ZPX §6.1)
        s.state(&id).await;
        assert_eq!(s.told(), 0, "a gateway that never got the job");
        // a row its gateway holds, sent by the same account: the same bytes, no proof
        let p = s.prepare(ask(hidden, 31)).await.unwrap();
        let path = SubmitPath::SelfRelay { payer: payer(&s.d) };
        let q = op.quote(p.clone(), path).await.unwrap();
        let by = s.send(s.sdk(), &p).await;
        let before = s.now().await;
        let r = op.resend(by.clone(), q.clone()).await;
        s.nothing(r, "ConfirmationMissing", &before, "no link")
            .await;
        let r = op.resend_linked(by.clone(), q.clone(), named(relayer(4)), None);
        s.nothing(r.await, "ConfirmationMissing", &before, "another")
            .await;
        let link = named(from.to_string());
        let held = by.clone();
        op.resend_linked(by, q, link, None).await.unwrap();
        for _ in 0..3_000 {
            if s.d.r.c.lock().unwrap().sent.len() > 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let raw = s.d.r.c.lock().unwrap().sent.get(1).cloned();
        let raw = raw.expect("sent by its own account within a minute");
        let proof = p.t.extra["proof"].as_str().unwrap();
        assert!(raw.contains(&proof[2..]), "the stored call's own proof");
        assert_eq!((s.proofs(), s.posts()), (before.0, before.1));
        s.state(&held).await;
        assert_eq!(s.told(), 1, "control: it got this one");
        s.land(&one);
        let st = s.state(&id).await;
        assert!(matches!(st.state, OpState::Landed { .. }));
        assert_eq!(st.payout_proven, hidden);
    }
}

/// ZAP-0060: a gateway is free of an attempt sent from an own account once that transaction cannot land (refused before it was sent,
/// or final and failed) and the gateway holds no job of it; one that may still land holds its place.
#[tokio::test(flavor = "multi_thread")]
async fn self_relay_holds_its_gateway_while_it_may_land() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    let (op, c) = (s.sdk().op(), &s.d.r.c);
    let from = crate::op::quote::payer_address(s.sdk(), &payer(&s.d)).unwrap();
    let link = || ConfirmPayerLink {
        payer: from.to_string(),
    };
    let path = || SubmitPath::SelfRelay { payer: payer(&s.d) };
    let own = c.lock().unwrap().gas;
    let needs = |n| c.lock().unwrap().gas = n;
    let row = async |id: &str, detail: &str| state::when(s.sdk(), id, |r| r.detail == detail).await;
    let next = async |id: &str| code(s.next(id).await);
    // the nonce the payer's next transaction takes
    let after = async |r: &state::Row| {
        let n = crate::op::quote::payer_nonce(s.sdk(), &r.chain, from).await;
        n.ok()
    };

    let p = s.prepare(ask(false, 30)).await.unwrap();
    let q = op.quote(p.clone(), path()).await.unwrap();
    needs(q.gas_limit * 2);
    let id = op.submit_linked(p, q.clone(), link()).await.unwrap();
    row(&id, "SimRefused").await;
    needs(own);
    assert_eq!(next(&id).await, "Ok", "refused before it was sent");
    // the nonce it gave back is another transaction's by now, final: this one cannot land any more
    let count = |n| std::mem::replace(&mut c.lock().unwrap().tx_count, n);
    let before = count(q.tx_nonce + 1);
    assert_eq!(next(&id).await, "Ok", "its nonce went to another one");
    row(&id, "TxReplaced").await;
    count(before);
    op.resend(id.clone(), q.clone()).await.unwrap();
    assert_eq!(c.lock().unwrap().sent.len(), 1);
    assert_eq!(next(&id).await, "NoFreeRelayer", "sent");
    needs(q.gas_limit * 2);
    op.resend(id.clone(), q).await.unwrap();
    let r = row(&id, "SimRefused").await;
    needs(own);
    assert_eq!(next(&id).await, "NoFreeRelayer", "sent before");
    c.lock().unwrap().tx_count = r.tx_nonce.unwrap() + 1;
    assert_eq!(next(&id).await, "Ok", "replaced");
    c.lock().unwrap().receipts.insert(r.tx_id.unwrap(), false);
    assert_eq!(next(&id).await, "Ok", "final and failed");
    assert_eq!((s.told(), s.posts()), (0, vec![0]), "it never got the job");

    // its gateway got it first
    let p = s.prepare(ask(false, 31)).await.unwrap();
    let q = op.quote(p.clone(), path()).await.unwrap();
    let id = s.send(s.sdk(), &p).await;
    needs(q.gas_limit * 2);
    let moved = op.resend_linked(id.clone(), q, link(), None);
    moved.await.unwrap();
    let r = row(&id, "SimRefused").await;
    needs(own);
    assert_eq!(after(&r).await, r.tx_nonce, "the first one's nonce is free");
    s.job(&p, "queued", None);
    assert_eq!(next(&id).await, "NoFreeRelayer", "its gateway holds it");
    s.d.g.lock().unwrap().intent = None;
    assert_eq!(next(&id).await, "Ok", "its gateway has no such job");

    // sent from an own account, moved to the gateway, and refused when it is signed for the own account again
    let p = s.prepare(ask(false, 32)).await.unwrap();
    let (q, by) = (
        op.quote(p.clone(), path()).await.unwrap(),
        SubmitPath::Gateway,
    );
    let gateway = op.quote(p.clone(), by).await.unwrap();
    // a quote of this payment stays as it was prepared; the first transaction may still land, so the second takes the nonce after it
    let mut other = q.clone();
    other.tx_nonce += 1;
    let id = op.submit_linked(p, q, link()).await.unwrap();
    let first = row(&id, "Sent").await;
    op.resend(id.clone(), gateway).await.unwrap();
    row(&id, "Queued").await;
    needs(other.gas_limit * 2);
    let again = op.resend_linked(id.clone(), other, link(), None);
    again.await.unwrap();
    let r = row(&id, "SimRefused").await;
    needs(own);
    assert_ne!(r.tx_id, first.tx_id, "another transaction");
    assert_eq!(
        after(&r).await,
        r.tx_nonce,
        "the second one's nonce is free"
    );
    assert_eq!(next(&id).await, "NoFreeRelayer", "an earlier one was sent");
    for id in [first.tx_id, r.tx_id] {
        c.lock().unwrap().receipts.insert(id.unwrap(), false);
    }
    c.lock().unwrap().tx_count = first.tx_nonce.unwrap() + 1;
    assert_eq!(next(&id).await, "Ok", "the one that was sent failed");

    // refused, then cut while it is sent again: it may be out
    let p = s.prepare(ask(false, 33)).await.unwrap();
    let q = op.quote(p.clone(), path()).await.unwrap();
    needs(q.gas_limit * 2);
    let id = op.submit_linked(p, q.clone(), link()).await.unwrap();
    row(&id, "SimRefused").await;
    // the call goes on beside a dropped caller and may ask again: it then sends, and is held as sent
    needs(own);
    let asked = {
        let mut c = c.lock().unwrap();
        c.stall = true;
        c.requests.len()
    };
    let (op, of) = (s.sdk().op(), id.clone());
    let cut = tokio::spawn(async move { op.resend(of, q).await });
    row(&id, "Signed").await;
    // its send has asked, and is not answered
    for _ in 0..3_000 {
        if c.lock().unwrap().requests.len() > asked {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    cut.abort();
    c.lock().unwrap().stall = false;
    assert_eq!(next(&id).await, "NoFreeRelayer", "it may still be sent");
}

/// ZAP-0060, review row S-13: an entry two own accounts sent holds its relayer while the first one's transaction may land, whatever
/// became of the second's: over a restart, and where its nonce has no answer. A nonce past at a final block frees it; one record
/// an account, of the higher nonce, which no copy of the row drops; a refused simulation leaves none. A row of an older build is
/// held while it carries an own account's transaction.
#[tokio::test(flavor = "multi_thread")]
async fn pool_relayer_held_by_first_account() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    let (op, c, now) = (s.sdk().op(), &s.d.r.c, counts(&s));
    let set = |who: &str, n: Option<u64>| {
        now.lock().unwrap().insert(who.into(), n);
    };
    let next = async |id: &str| code(s.next(id).await);

    let p = s.prepare(ask(false, 30)).await.unwrap();
    let (q0, link0, a0) = by_own(&s, &p, 0).await;
    let (q1, link1, a1) = by_own(&s, &p, 1).await;
    assert_ne!(a0, a1);
    let gateway = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
    let id = op.submit_linked(p, q0.clone(), link0.clone()).await;
    let id = id.unwrap();
    let n0 = row_at(&s, &id, "Sent").await.tx_nonce.unwrap();
    op.resend(id.clone(), gateway.clone()).await.unwrap();
    row_at(&s, &id, "Queued").await;
    let again = op.resend_linked(id.clone(), q1, link1, None);
    again.await.unwrap();
    let r = row_at(&s, &id, "Sent").await;
    let n1 = r.tx_nonce.unwrap();
    let both = std::collections::BTreeMap::from([(a0.clone(), n0), (a1.clone(), n1)]);
    assert_eq!(r.tried, Some(both), "each account, its nonce");
    c.lock().unwrap().receipts.insert(r.tx_id.unwrap(), false);
    set(&a1, Some(n1 + 1));
    assert_eq!(next(&id).await, "NoFreeRelayer", "the first one's stands");
    let after = s.d.r.reopened().await;
    s.scan(&after).await;
    let api = after.confidential();
    let r = api.zether_anon_withdraw_next(id.clone(), None, None).await;
    assert_eq!(code(r), "NoFreeRelayer", "after a restart");
    set(&a0, None);
    assert_eq!(next(&id).await, "NoFreeRelayer", "no answer");
    set(&a0, Some(n0 + 1));
    assert_eq!(next(&id).await, "Ok", "both are past");

    // the first account again, at a later nonce
    op.resend(id.clone(), gateway).await.unwrap();
    row_at(&s, &id, "Queued").await;
    let mut later = q0;
    later.tx_nonce = n0 + 1;
    let again = op.resend_linked(id.clone(), later, link0, None);
    again.await.unwrap();
    let mut held = row_at(&s, &id, "Sent").await;
    let one = std::collections::BTreeMap::from([(a0.clone(), n0 + 1), (a1.clone(), n1)]);
    assert_eq!(held.tried, Some(one.clone()), "one record an account");
    assert_eq!(next(&id).await, "NoFreeRelayer", "its later one stands");
    set(&a0, Some(n0 + 2));
    assert_eq!(next(&id).await, "Ok", "its later one is past");
    // signed again at a further nonce and not out yet: what is past says nothing of it, and the send still to come holds
    let mut signed = held.clone();
    (signed.state, signed.detail) = ("signed".into(), "Signed".into());
    signed.tx_nonce = Some(n0 + 2);
    state::force(s.sdk(), &signed).await.unwrap();
    assert_eq!(next(&id).await, "NoFreeRelayer", "still to be sent");
    state::force(s.sdk(), &held).await.unwrap();
    assert_eq!(next(&id).await, "Ok", "control: as it was");
    let other = format!("0x{}", "77".repeat(20));
    held.tried = Some([(a0.clone(), n0), (other.clone(), 7)].into());
    assert!(state::put(s.sdk(), &held).await.unwrap());
    let kept = state::row(s.sdk(), &id).await.unwrap().tried.unwrap();
    let mut all = one;
    all.insert(other, 7);
    assert_eq!(kept, all, "what either copy holds");

    // refused at its simulation
    let p = s.prepare(ask(false, 31)).await.unwrap();
    let (q, link, _) = by_own(&s, &p, 0).await;
    let (sent, own) = {
        let mut c = c.lock().unwrap();
        let own = std::mem::replace(&mut c.gas, q.gas_limit * 2);
        (c.sent.len(), own)
    };
    let id = op.submit_linked(p, q, link).await.unwrap();
    let mut r = row_at(&s, &id, "SimRefused").await;
    c.lock().unwrap().gas = own;
    assert_eq!(r.tried, Some(Default::default()), "nothing went out");
    assert_eq!(c.lock().unwrap().sent.len(), sent);
    assert_eq!(next(&id).await, "Ok", "refused");
    // exported before its first send: the device it came from may send it yet
    let mut brought = r.clone();
    (brought.state, brought.detail) = ("imported".into(), "Signed".into());
    state::force(s.sdk(), &brought).await.unwrap();
    assert_eq!(next(&id).await, "NoFreeRelayer", "imported, never sent");
    brought.detail = "SimRefused".into();
    state::force(s.sdk(), &brought).await.unwrap();
    assert_eq!(next(&id).await, "Ok", "imported, refused");
    r.tried = None;
    state::force(s.sdk(), &r).await.unwrap();
    assert_eq!(next(&id).await, "NoFreeRelayer", "an older build's row");
    r.raw = None;
    state::force(s.sdk(), &r).await.unwrap();
    assert_eq!(next(&id).await, "Ok", "no own account's transaction");
}

/// ZAP-0060: past the entry's last block no transaction of it may land, so a nonce that still stands holds its relayer no more. The
/// group goes on by its other attempt.
#[tokio::test(flavor = "multi_thread")]
async fn pool_relayer_free_past_the_last_block() {
    let s = Pass::new("lineage_bundle", &[2, 5]).await;
    let (op, c, _now) = (s.sdk().op(), &s.d.r.c, counts(&s));
    let p = s.prepare(ask(false, 30)).await.unwrap();
    let (q, link, _) = by_own(&s, &p, 0).await;
    let one = op.submit_linked(p, q, link).await.unwrap();
    let until = row_at(&s, &one, "Sent").await.pool.unwrap().until;
    s.d.later();
    let two = s.next(&one).await.unwrap();
    let two = s.send(s.sdk(), &two).await;
    assert_eq!(code(s.next(&two).await), "NoFreeRelayer", "both held");
    {
        let mut c = c.lock().unwrap();
        (c.head, c.finalized) = (until + 1, until);
    }
    assert_eq!(code(s.next(&two).await), "NoFreeRelayer", "its last block");
    c.lock().unwrap().finalized = until + 1;
    assert_eq!(code(s.next(&two).await), "Ok", "past it");
}

/// ZAP-0060: the recorded nonces are read before the row's state, at no later block. A transaction that lands as they are asked
/// for ends the operation: the relayer is never freed beside it. One that stands in that read holds the relayer, and the next
/// call finds the row landed. An endpoint whose final block went back for the row's own read settles nothing.
#[tokio::test(flavor = "multi_thread")]
async fn pool_relayer_nonces_read_before_the_row() {
    for (case, want) in [
        ("lands as asked", "Argument"),
        ("stands", "NoFreeRelayer"),
        ("behind", "NoFreeRelayer"),
        ("past", "Ok"),
    ] {
        let s = Pass::new("lineage_bundle", &[2]).await;
        let (op, c, now) = (s.sdk().op(), &s.d.r.c, counts(&s));
        let p = s.prepare(ask(false, 30)).await.unwrap();
        let (q, link, who) = by_own(&s, &p, 0).await;
        let id = op.submit_linked(p.clone(), q, link).await.unwrap();
        let n = row_at(&s, &id, "Sent").await.tx_nonce.unwrap();
        s.d.later();
        let before = c.lock().unwrap().storage.clone();
        s.land(&p);
        let landed = std::mem::replace(&mut c.lock().unwrap().storage, before);
        let inner = c.lock().unwrap().on_rpc.clone().unwrap();
        let (of, count) = (now.clone(), who.clone());
        let words = landed.clone();
        c.lock().unwrap().on_rpc = Some(Arc::new(move |c, q| {
            if q["method"] == "eth_getTransactionCount" && q["params"][1].is_object() {
                match case {
                    "stands" => (),
                    "behind" => c.finalized -= 2,
                    "lands as asked" => c.storage = words.clone(),
                    _ => (),
                }
                if case != "stands" {
                    of.lock().unwrap().insert(count.clone(), Some(n + 1));
                }
            }
            inner(c, q)
        }));
        if case == "lands as asked" {
            // told here: a later look at the note refuses too, whatever this one said of the relayer
            let row = state::row(s.sdk(), &id).await.unwrap();
            let of = &attempt(&row).unwrap().group;
            let g = Group::read(s.sdk(), of, true).await.unwrap();
            let freed = g.settled.contains(&id) && g.live().next().is_some();
            assert!(!freed, "{case}: freed while its row looks live");
        }
        assert_eq!(code(s.next(&id).await), want, "{case}");
        if case == "stands" {
            c.lock().unwrap().storage = landed;
            assert_eq!(code(s.next(&id).await), "Argument", "{case}: landed");
        }
        let ended = matches!(s.state(&id).await.state, OpState::Landed { .. });
        assert_eq!(
            ended,
            case == "stands" || case == "lands as asked",
            "{case}"
        );
    }
}

/// ZAP-0077's hidden-amount row: the key is held to the recipient's UA here, the recipient named in no read, the credit found
/// by its Zether account, the payout proven.
#[tokio::test(flavor = "multi_thread")]
async fn hidden_withdraw_credits_its_recipient() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    let before = s.now().await;
    let (recipient, y_rcpt) = s.account();
    let of = |recipient: String, auditor| ZetherAnonWithdrawHidden {
        own_account: None,
        own_link: None,
        scan: s.d.scan_of(&s.d.r.ua),
        note: ZetherAnonNoteRef::Root { root: s.at },
        position: s.at,
        recipient,
        y_rcpt: y_rcpt.clone(),
        amount: "30".into(),
        relayers: vec![ZetherAnonRelayer {
            gateway: 0,
            relayer: format!("0x{}{}", "00".repeat(12), &relayer(0)[2..]),
            fee: "2".into(),
        }],
        auditor,
        payee: None,
        confirmed: None,
        change: None,
        valid_blocks: OFFSET,
        second_auditor: None,
    };
    let api = s.d.r.api();
    forget(&s.d.r.c);
    forget(&s.d.g);
    let r = api.zether_anon_withdraw_hidden(of(hex(&s.d.r.ua), None));
    s.nothing(r.await, "AnonRecipientKeyMismatch", &before, "the key")
        .await;
    let read = (log(&s.d.r.c).len(), gateway_asked(&s.d.g));
    assert_eq!(read, (0, 0), "nothing read");
    let p = api.zether_anon_withdraw_hidden(of(recipient.clone(), None));
    let p = p.await.unwrap();
    let asked = serde_json::to_string(&log(&s.d.r.c)).unwrap();
    for part in [&recipient[2..], &y_rcpt[2..66]] {
        assert!(!asked.contains(part), "a read keyed by the recipient");
    }
    assert_eq!(line(&p, "warning.amount"), None);
    let op = s.send(s.sdk(), &p).await;
    let row = serde_json::to_string(&state::row(s.sdk(), &op).await.unwrap()).unwrap();
    assert!(!row.contains(&hex(&s.d.r.ua)[2..]), "the wallet's UA");
    s.land(&p);
    let st = s.state(&op).await;
    assert!(matches!(st.state, OpState::Landed { .. }));
    assert!(st.payout_proven);
    let got = scan(s.sdk(), &s.d.zether_scan()).await.unwrap().credits;
    let thirty = ZetherAnonAmount::Value {
        amount: "30".into(),
    };
    assert!(got.iter().any(|c| c.amount == thirty), "{got:?}");
}

/// ZAP-0040, ZAP-0077's hidden-amount row: the review says whether the auditor reads the amount, and the credit carries the
/// copy as it says, at an auditor key replaced once (epoch 1); a choice the token's mode refuses proves nothing. A public
/// amount has no such line.
#[tokio::test(flavor = "multi_thread")]
async fn hidden_withdraw_shows_the_auditor_copy() {
    use ZetherAuditorChoice::{Include, Omit};
    let s = Pass::new("lineage_bundle", &[2]).await;
    let (c, t) = (&s.d.r.c, s.d.r.token.to_ascii_lowercase());
    let row = |l: &str| {
        let x = zether_prover::state::LAYOUT.iter().find(|r| r.0 == l);
        *x.unwrap()
    };
    let (recipient, y_rcpt) = s.account();
    for (mode, auditor, want) in [
        (1, None, Some("include")),
        (2, Some(Include), Some("include")),
        (2, Some(Omit), Some("omit")),
        (1, Some(Omit), None),
        (0, None, Some("omit")),
        (0, Some(Include), None),
    ] {
        zether_account(&s.d, 1000, mode);
        let e = row("auditorEpoch");
        let at = crate::confidential::words::add(&zether_prover::state::ROOT, e.1);
        let mut w = get(c, &t, &at);
        w[31 - e.3] = 1;
        put_word(c, &t, &at, &w);
        let before = s.now().await;
        let r = ZetherAnonWithdrawHidden {
            own_account: None,
            own_link: None,
            scan: s.d.scan_of(&s.d.r.ua),
            note: ZetherAnonNoteRef::Root { root: s.at },
            position: s.at,
            recipient: recipient.clone(),
            y_rcpt: y_rcpt.clone(),
            amount: "30".into(),
            relayers: vec![ZetherAnonRelayer {
                gateway: 0,
                relayer: format!("0x{}{}", "00".repeat(12), &relayer(0)[2..]),
                fee: "2".into(),
            }],
            auditor,
            payee: None,
            confirmed: None,
            change: None,
            valid_blocks: OFFSET,
            second_auditor: None,
        };
        let r = s.d.r.api().zether_anon_withdraw_hidden(r).await;
        let Some(want) = want else {
            s.nothing(r, "Argument", &before, "mode and choice").await;
            continue;
        };
        let p = r.unwrap();
        assert_eq!(line(&p, "auditor").as_deref(), Some(want), "mode {mode}");
        let sealed = unhex(p.t.extra["credit"]["cWa"]["x1"].as_str().unwrap()).unwrap();
        let copied = sealed.iter().any(|b| *b != 0);
        assert_eq!(copied, want == "include", "mode {mode}: the copy");
        let proved = s.sdk().proved_auditor.lock().unwrap().clone();
        assert_eq!(proved.is_null(), mode == 0, "mode {mode}");
        if mode != 0 {
            let of = (&proved["epoch"], &proved["full"]);
            assert_eq!(of, (&json!(1), &json!(mode == 1)), "the token's words");
        }
    }
    let p = s.prepare(ask(false, 30)).await.unwrap();
    assert_eq!(line(&p, "auditor"), None);
}

/// ZAP-0078, CLI-UAL-0037: the head's read of a withdraw leaves before the scan's records are tried, so no request's moment
/// tells what the wallet holds.
#[tokio::test(flavor = "multi_thread")]
async fn head_read_leaves_before_anything_is_tried() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Pass::new("lineage_bundle", &[2]).await;
    let sdk = s.sdk().clone();
    let (was, seen) = (
        sdk.trials.load(SeqCst),
        Arc::new(std::sync::Mutex::new(vec![])),
    );
    let at = seen.clone();
    s.d.r.c.lock().unwrap().on_rpc = Some(Arc::new(move |_, r| {
        if r["method"] == "eth_getStorageAt" {
            at.lock().unwrap().push(sdk.trials.load(SeqCst));
        }
        None
    }));
    s.prepare(ask(false, 30)).await.unwrap();
    let seen = seen.lock().unwrap();
    assert!(!seen.is_empty() && seen.iter().all(|n| *n == was));
    assert!(s.sdk().trials.load(SeqCst) > was, "control");
}

/// ZAP-0059: another operation of this wallet over the note, still able to land, is shown before this one is confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn another_operation_over_the_note_is_shown() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    let p = s.prepare(ask(false, 30)).await.unwrap();
    assert_eq!(line(&p, "live.other.0"), None);
    s.send(s.sdk(), &p).await;
    let p = s.prepare(ask(false, 31)).await.unwrap();
    let shown = line(&p, "live.other.0").unwrap();
    assert!(shown.contains("fee 2"), "{shown}");
    assert_eq!(line(&p, "live.other.1"), None);
}

/// ZAP-0077: an attempt that lands after its own look and before the next one's ends the operation at that same look: the
/// group is never answered with one attempt consumed and none landed.
#[tokio::test(flavor = "multi_thread")]
async fn landing_between_two_looks_is_seen() {
    let s = Pass::new("lineage_bundle", &[2, 5]).await;
    s.d.at(0).lock().unwrap().gw = Gw::Down;
    let p = s.prepare(ask(false, 30)).await.unwrap();
    let one = s.send(s.sdk(), &p).await;
    let two = s.next(&one).await.unwrap();
    s.send(s.sdk(), &two).await;
    let c = &s.d.r.c;
    let before = c.lock().unwrap().storage.clone();
    s.land(&p);
    let after = std::mem::replace(&mut c.lock().unwrap().storage, before);
    let looks = std::sync::atomic::AtomicU32::new(0);
    c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
        let look = r["method"] == "eth_getBlockByNumber" && r["params"][0] == "finalized";
        if look && looks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            cc.storage = after.clone();
        }
        None
    }));
    let st = s.state(&one).await;
    assert!(matches!(st.attempts[1].state, OpState::Consumed { .. }));
    assert!(matches!(st.state, OpState::Landed { .. }), "{:?}", st.state);
    assert_eq!(st.landed, [one]);
}

/// ZAP-0044 over ZAP-0060: under each association mode the witness is the head's, more records behind the final block than a
/// ring holds; a label with none there makes no proof and no post.
#[tokio::test(flavor = "multi_thread")]
async fn withdraw_with_the_heads_association() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    let t = s.d.r.token.to_ascii_lowercase();
    let c = &s.d.r.c;
    let notes = scan(s.sdk(), &s.d.scan_of(&s.d.r.ua)).await.unwrap().notes;
    let label = notes.iter().find(|n| n.root == s.at).unwrap().label.clone();
    // deposits above the final block
    for _ in 0..3 {
        let p = s.d.r.api().zether_anon_deposit_public(s.d.public(1)).await;
        s.d.land(&p.unwrap(), None);
    }
    c.lock().unwrap().finalized -= 6;
    chain_derived(c, &t, 0);
    let p = s.prepare(ask(false, 30)).await.unwrap();
    let root = get(c, &t, &pin_slot("assocRoots[0]"));
    assert_eq!(p.t.message["w"]["aspRoot"], json!(hex(&root)));
    // excluded at the head
    let slot = keyed("deposits[V].excluded", &word(&label).unwrap());
    let honest = get(c, &t, &slot);
    let mut x = honest;
    x[31 - pin_row("deposits[V].excluded").2 as usize] = 1;
    put_word(c, &t, &slot, &x);
    chain_derived(c, &t, 1);
    let before = s.now().await;
    let r = s.prepare(ask(false, 30)).await;
    s.nothing(r, "Argument", &before, "excluded").await;
    put_word(c, &t, &slot, &honest);
    // NAMED_ASP: the held list of a head root, then no list with the label
    let m = pin_slot("associationMode");
    let mut x = get(c, &t, &m);
    x[31 - pin_row("associationMode").2 as usize] = 2;
    put_word(c, &t, &m, &x);
    let list = |l: W| {
        let bytes = [&[0u8; 4][..], &l].concat();
        let e = [scaas_ua::facade::zether_pool::tree::AspEntry {
            position: 0,
            label: l,
        }];
        let run = scaas_ua::facade::zether_pool::tree::asp_tree(&e, None);
        (bytes, run.unwrap().0)
    };
    let (with, without) = (list(word(&label).unwrap()), list(be(7)));
    let post = |seq: u64, root: &W| {
        let at = crate::confidential::words::add(&pin_slot("aspRoots[0]"), seq - 1);
        put_word(c, &t, &at, root);
        let mut w = [0u8; 32];
        w[16..24].copy_from_slice(&seq.to_be_bytes());
        put_word(c, &t, &pin_slot("aspSeq"), &w);
    };
    let hand = |l: &[u8]| {
        Some(ZetherAnonAspLists {
            limit: 1 << 20,
            lists: vec![hex(l)],
        })
    };
    post(1, &without.1);
    let before = s.now().await;
    let r = s
        .prepare_of(ask(false, 30), |r| r.scan.asp = hand(&without.0))
        .await;
    s.nothing(r, "Argument", &before, "in no list").await;
    post(2, &with.1);
    let p = s
        .prepare_of(ask(false, 30), |r| r.scan.asp = hand(&with.0))
        .await;
    let p = p.unwrap();
    assert_eq!(p.t.message["w"]["aspRoot"], json!(hex(&with.1)));
}

/// ZAP-0059, ZAP-0060 "Another relayer" for both withdraws, over a `CREATOR` pool with the change paid to another owner. No
/// change chosen: a first relayer that refuses, the second's build at its own fee shown to be confirmed again, handing the
/// payee what that fee leaves, one group, both attempts live until the second lands and consumes the first; the change
/// proven, the public payout not.
#[tokio::test(flavor = "multi_thread")]
async fn next_relayer_takes_the_operation_on() {
    for hidden in [false, true] {
        let s = Pass::new("creator_bundle", &[2, 5]).await;
        // refused, or no answer: the bytes may have reached it
        s.d.at(0).lock().unwrap().gw = if hidden { Gw::Down } else { Gw::Refuse };
        let a = Ask {
            pay: true,
            ..ask(hidden, 30)
        };
        let p = s.prepare(a).await.unwrap();
        assert_eq!(line(&p, "payee.amount").as_deref(), Some("68"));
        assert_eq!(line(&p, "payee.k").as_deref(), Some("3"));
        assert!(line(&p, "payee.kemPkHash").is_some());
        assert!(line(&p, "payee.rest").unwrap().contains("leaves the pool"));
        let one = s.send(s.sdk(), &p).await;
        assert!(matches!(
            s.state(&one).await.state,
            OpState::InFlight { .. }
        ));
        let two = s.next(&one).await.unwrap();
        assert_eq!(line(&two, "payee.amount").as_deref(), Some("65"));
        assert!(line(&two, "relayer.confirmation")
            .unwrap()
            .contains("confirm it again"));
        assert!(line(&two, "live.0").unwrap().contains("fee 2"));
        assert_eq!(line(&two, "live.0.change").as_deref(), Some("68"));
        assert_eq!(s.posts()[1], 0, "prepared alone");
        let id = s.send(s.sdk(), &two).await;
        assert_eq!(s.posts()[1], 1);
        let st = s.state(&id).await;
        let fees: Vec<_> = st.attempts.iter().map(|a| a.fee.as_str()).collect();
        assert_eq!(fees, ["2", "5"]);
        let live = |a: &ZetherAnonAttempt| matches!(a.state, OpState::InFlight { .. });
        assert!(st.attempts.iter().all(live), "neither is dead");
        s.land(&two);
        let st = s.state(&one).await;
        assert!(matches!(st.attempts[0].state, OpState::Consumed { .. }));
        assert!(matches!(st.state, OpState::Landed { .. }));
        assert_eq!(st.landed, [id]);
        assert_eq!((st.payout_proven, st.change_proven), (hidden, true));
        let got = scan(s.sdk(), &s.d.scan_of(&s.payee_ua))
            .await
            .unwrap()
            .notes;
        let v = ZetherAnonAmount::Value {
            amount: "65".into(),
        };
        let n = got.iter().find(|n| n.value == v);
        // the payer gives that opening again, from what its `submit` kept
        let (own, at) = (s.d.scan_of(&s.d.r.ua), n.expect("the payee's note").root);
        scan(s.sdk(), &own).await.unwrap();
        let api = s.d.r.api();
        api.zether_anon_resend_opening(own.clone(), at)
            .await
            .unwrap();
        let r = api.zether_anon_resend_opening(own, 0).await;
        assert_eq!(code(r), "Argument", "nobody was paid there");
        let r = s.next(&one).await;
        assert_eq!(code(r), "Argument", "ended");
    }
}

/// ZAP-0060: nothing is proved ahead. A job every relayer holds: `NoFreeRelayer`; a job read `dead`, whatever its gateway
/// says after: `Argument` for the next attempt and for one prepared before; the attempt itself is still live, and the
/// caller's new call is a new operation. An intake refusal queues nothing: once its root left the window the same relayer
/// takes the next attempt at once.
#[tokio::test(flavor = "multi_thread")]
async fn no_attempt_while_a_relayer_holds_the_job() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    let p = s.prepare(ask(false, 30)).await.unwrap();
    let op = s.send(s.sdk(), &p).await;
    s.job(&p, "queued", Some("POOL_ROOT_STALE"));
    let before = s.now().await;
    s.nothing(s.next(&op).await, "NoFreeRelayer", &before, "held")
        .await;
    // its root left the head's window: the job is held on
    let other = s.d.r.api().zether_anon_deposit_public(s.d.public(1)).await;
    s.d.land(&other.unwrap(), None);
    s.nothing(s.next(&op).await, "NoFreeRelayer", &before, "stale")
        .await;
    s.job(&p, "dead", Some("POOL_REPROVE"));
    s.nothing(s.next(&op).await, "Argument", &before, "dead")
        .await;
    let st = s.state(&op).await;
    assert!(st.dead && matches!(st.state, OpState::InFlight { .. }));
    assert_eq!(st.attempts[0].job.as_deref(), Some("dead"));
    // read by a poll that began before the user sent it by an own account: that word alone is written, over what it was sent as
    let poll = state::row(s.sdk(), &op).await.unwrap();
    let mut now = poll.clone();
    (now.path, now.raw) = ("self".into(), Some("0x01".into()));
    let dead = |r: &mut state::Row, v| r.pool.as_mut().unwrap().attempt.as_mut().unwrap().dead = v;
    dead(&mut now, false);
    state::force(s.sdk(), &now).await.unwrap();
    assert!(!state::put(s.sdk(), &poll).await.unwrap());
    dead(&mut now, true);
    assert_eq!(state::row(s.sdk(), &op).await.unwrap(), now);
    state::force(s.sdk(), &poll).await.unwrap();
    s.job(&p, "queued", None);
    s.nothing(s.next(&op).await, "Argument", &before, "dead once")
        .await;
    let again = s.prepare(ask(false, 30)).await.unwrap();
    let new = s.send(s.sdk(), &again).await;
    assert_ne!(s.state(&new).await.group, st.group);
    assert_eq!(s.posts(), [2]);

    let s = Pass::new("lineage_bundle", &[2]).await;
    s.d.g.lock().unwrap().gw = Gw::Refuse;
    let p = s.prepare(ask(false, 30)).await.unwrap();
    let op = s.send(s.sdk(), &p).await;
    let before = s.now().await;
    s.nothing(s.next(&op).await, "NoFreeRelayer", &before, "refused")
        .await;
    let other = s.d.r.api().zether_anon_deposit_public(s.d.public(1)).await;
    s.d.land(&other.unwrap(), None);
    s.d.g.lock().unwrap().gw = Gw::Queue;
    let p = s.next(&op).await.unwrap();
    s.send(s.sdk(), &p).await;
    assert_eq!(s.posts(), [2], "at once");
}

/// ZAP-0059's chosen change for both withdraws: the first build and every later one hand it as chosen or make no proof; the
/// person revises it, or the payout, on the kept operation; only a `submit` keeps a revision; the next process finds it
/// sealed, and no row holds it. A landed attempt is told by its own record and reports its own amounts.
#[tokio::test(flavor = "multi_thread")]
async fn chosen_change_kept_and_revised() {
    for hidden in [false, true] {
        let s = Pass::new("creator_bundle", &[2, 5, 6]).await;
        for i in [0, 1, 2] {
            s.d.at(i).lock().unwrap().gw = Gw::Refuse;
        }
        let a = |w| Ask {
            pay: true,
            q: Some(7),
            ..ask(hidden, w)
        };
        let before = s.now().await;
        let r = s.prepare(a(90)).await;
        s.nothing(r, "Argument", &before, "the residual is 8").await;
        let one = s.prepare(a(91)).await.unwrap();
        let op = s.send(s.sdk(), &one).await;
        // the next relayer's fee leaves 4
        let before = s.now().await;
        s.nothing(s.next(&op).await, "Argument", &before, "fee 5")
            .await;
        let revise = |s: &Arc<Sdk>, q: Option<u64>, w: Option<u64>| {
            let (s, op) = (s.clone(), op.clone());
            let text = |x: Option<u64>| x.map(|x| x.to_string());
            async move { s.op().revise(op, text(q), text(w), None, None).await }
        };
        // its requests are a made one's (BCF-0003)
        let trace = || {
            let t = token_slots(&s.d.r.c, &s.d.r.token.to_ascii_lowercase());
            (t, log(&s.d.r.c).len(), gateway_asked(&s.d.g))
        };
        let clear = || {
            forget(&s.d.r.c);
            forget(&s.d.g);
        };
        clear();
        let r = revise(s.sdk(), Some(6), None).await;
        let refused = trace();
        s.nothing(r, "Argument", &before, "no such sum").await;
        clear();
        // made and declined: nothing kept
        for (q, w, both) in [(Some(4), None, ("91", "4")), (None, Some(88), ("88", "7"))] {
            let p = revise(s.sdk(), q, w).await.unwrap();
            assert_eq!(trace(), refused, "a refusal shows");
            // a crash after the sealed choice, before its row: no attempt, no choice
            keep(s.sdk(), &p, "no-row").await.unwrap();
            clear();
            let shown = (line(&p, "request.amount"), line(&p, "change"));
            let both = (Some(both.0.to_owned()), Some(both.1.to_owned()));
            assert_eq!(shown, both);
            assert_eq!(line(&p, "live.0.change").as_deref(), Some("7"));
        }
        let again = s.d.r.reopened().await;
        let next = |s: &Arc<Sdk>| {
            let (api, op) = (s.confidential(), op.clone());
            async move { api.zether_anon_withdraw_next(op, None, None).await }
        };
        assert_eq!(code(next(&again).await), "WalletLocked", "not scanned yet");
        s.scan(&again).await;
        assert_eq!(code(next(&again).await), "Argument", "7 is kept");
        assert_eq!(s.posts(), [1, 0, 0]);
        // confirmed: kept, in the operation
        let two = revise(&again, Some(4), None).await.unwrap();
        let id = s.send(&again, &two).await;
        let rows = serde_json::to_string(&state::rows(&again).await.unwrap()).unwrap();
        assert!(!rows.contains("\"change\""), "no row holds the choice");
        assert_eq!(code(next(&again).await), "Argument", "fee 6 leaves 3");
        s.d.takes(2, 5);
        let three = next(&again).await.unwrap();
        assert_eq!(line(&three, "change").as_deref(), Some("4"));
        assert_eq!(line(&three, "live.1.change").as_deref(), Some("4"));
        // the first one lands: its own record, its own amounts
        s.land(&one);
        let api = again.confidential();
        let st = api.zether_anon_withdraw_state(id).await.unwrap();
        assert_eq!(st.landed, std::slice::from_ref(&op));
        let amounts = |a: &ZetherAnonAttempt| (a.amount.clone(), a.change.clone());
        let want = |w: &str, q: &str| (Some(w.to_owned()), Some(q.to_owned()));
        assert_eq!(amounts(&st.attempts[0]), want("91", "7"));
        assert_eq!(amounts(&st.attempts[1]), want("91", "4"));
        let r = revise(&again, Some(4), None).await;
        assert_eq!(code(r), "Argument", "landed");
        // prepared before it, submitted after
        let o = again.op();
        let q = o.quote(three.clone(), SubmitPath::Gateway).await.unwrap();
        assert_eq!(code(o.submit(three, q).await), "Argument");
        assert_eq!(s.posts(), [1, 1, 0]);
    }
}

/// `Op::revise` is a withdraw's with a chosen change alone, and an attempt prepared before another was sent is refused at its
/// `submit`.
#[tokio::test(flavor = "multi_thread")]
async fn revise_and_submit_refused_elsewhere() {
    let s = Pass::new("lineage_bundle", &[2, 2]).await;
    let dep = s.d.r.api().zether_anon_deposit_public(s.d.public(1)).await;
    let dep = s.send(s.sdk(), &dep.unwrap()).await;
    s.d.at(0).lock().unwrap().gw = Gw::Refuse;
    let mut a = ask(false, 30);
    a.to.push((1, 2));
    let p = s.prepare(a).await.unwrap();
    let op = s.send(s.sdk(), &p).await;
    let before = s.now().await;
    for id in [&dep, &op] {
        let o = s.sdk().op();
        let r = o
            .revise(id.clone(), Some("68".into()), None, None, None)
            .await;
        s.nothing(r, "Argument", &before, "no chosen change").await;
    }
    let x = s.next(&op).await.unwrap();
    s.d.later();
    let y = s.next(&op).await.unwrap();
    let said = line(&x, "relayer.confirmation").unwrap();
    assert!(said.contains("was confirmed"), "the list was confirmed");
    s.send(s.sdk(), &x).await;
    let o = s.sdk().op();
    let q = o.quote(y.clone(), SubmitPath::Gateway).await.unwrap();
    let before = s.now().await;
    let r = o.submit(y, q).await;
    s.nothing(r, "PreparedStale", &before, "another was added")
        .await;
    // two attempts of one fee: both named, the relayer paid not told
    s.land(&x);
    let st = s.state(&op).await;
    assert_eq!(st.landed.len(), 2, "state does not tell which");
}

/// ZAP-0078 on a plain store (review S-3, owner 2026-12-25): a deposit, a withdraw that pays another owner its change, a
/// confirmed dedication, a restart and a recovery after the index is lost write no name but 32 random hex digits, and no
/// item tells a line's root beside its live leaf, a label or a nullifier. A second wallet of the same words shares no item's name but the
/// ones its key gives.
#[tokio::test(flavor = "multi_thread")]
async fn names_on_a_plain_store_are_random() {
    let run = || async {
        let s = Pass::new("creator_bundle", &[2]).await;
        let mut a = ask(false, 30);
        a.pay = true;
        let p = s.prepare(a).await.unwrap();
        s.send(s.sdk(), &p).await;
        s.land(&p);
        s.scan(s.sdk()).await;
        s.d.r.lists(&s.d.r.c, &[1]);
        assert_eq!(s.d.r.confirm(vec![s.d.r.entry(1)]).await, "Ok");
        let again = s.d.r.reopened().await;
        s.scan(&again).await;
        (s, p)
    };
    let ((s, p), (t, _)) = (run().await, run().await);
    let own = ["keystore", "keystore.prev", "keystore.head", "sdk.state"];
    let named = |s: &Pass| -> std::collections::BTreeSet<String> {
        let all = s.d.r.store.named.lock().unwrap();
        let pool = all.iter().filter(|n| !own.contains(&n.as_str()));
        pool.cloned().collect()
    };
    let (ours, theirs) = (named(&s), named(&t));
    assert!(ours.len() > 10, "the control: {ours:?}");
    let hex_digits = |n: &str| n.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    for n in ours.iter().chain(&theirs) {
        assert!(n.len() == 32 && hex_digits(n), "a name that reads: {n}");
    }
    // an index and its head for the pool and for the UA
    let both = ours.intersection(&theirs).count();
    assert_eq!(both, 4, "a name of both stores");
    let Ends::Withdraw { nf, leaf, .. } = p.t.pool.get().unwrap().ends.clone() else {
        panic!()
    };
    let notes = scan(s.sdk(), &s.d.scan_of(&s.d.r.ua)).await.unwrap().notes;
    let label = &notes.iter().find(|n| n.root == s.at).unwrap().label;
    let items = s.d.r.store.items();
    for (n, b) in items.iter().filter(|(n, _)| !own.contains(&n.as_str())) {
        let b = String::from_utf8_lossy(b);
        for x in [
            nf.as_str(),
            leaf.as_str(),
            label.as_str(),
            "line-",
            "ckpts",
            "paid-",
        ] {
            let x = x.trim_start_matches("0x");
            assert!(!b.contains(x) && !n.contains(x), "{x} in clear in {n}");
        }
    }
}

/// CLI-SDK-0042: a pool entry above the block's gas limit is refused before the scan tries anything and before the proof, by
/// the entry's own gas row; a limit out of the way is the control.
#[tokio::test(flavor = "multi_thread")]
async fn entry_above_the_block_refused_before_the_scan() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Pass::new("lineage_bundle", &[2]).await;
    zether_account(&s.d, 1000, 1);
    // its gateway takes a hidden deposit too
    let pool = "/chains/0/pool_tokens/0/fee_min";
    *s.d.at(0).lock().unwrap().gw_info.pointer_mut(pool).unwrap() =
        json!({"withdraw": "2", "withdraw_hidden": "2", "deposit_hidden": "2"});
    let api = s.d.r.api();
    let deposit = crate::confidential::pool_deposit::tests::hidden(&s.d, 100).await;
    let exit = crate::confidential::pool_ragequit::ZetherAnonRagequit {
        own_account: None,
        scan: s.d.scan_of(&s.d.r.ua),
        key: s.d.public(100).key,
        note: ZetherAnonNoteRef::Root { root: s.at },
        value: "100".into(),
        valid_until_block: deposit.valid_until_block,
    };
    let was = s.d.r.c.lock().unwrap().block_gas_limit;
    for (limit, want) in [(1, "GasAboveTxCap"), (was, "Ok")] {
        s.d.r.c.lock().unwrap().block_gas_limit = limit;
        let seen = || (s.proofs(), s.sdk().trials.load(SeqCst));
        let before = seen();
        let got = [
            ("withdraw", code(s.prepare(ask(false, 30)).await)),
            ("hidden", code(s.prepare(ask(true, 30)).await)),
            (
                "ragequit",
                code(api.zether_anon_ragequit(exit.clone()).await),
            ),
            (
                "deposit",
                code(api.zether_anon_deposit_hidden(deposit.clone()).await),
            ),
        ];
        assert!(got.iter().all(|(_, e)| *e == want), "{limit}: {got:?}");
        assert_eq!(seen() == before, want != "Ok", "{limit}: tried or proved");
        assert!(state::rows(s.sdk()).await.unwrap().is_empty());
    }
}

/// ZAP-0060: the same call again once its payment landed and a scan moved the note on is refused by the position it names, on both
/// forms, not paid a second time from the change; the note as the list shows it now pays.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_withdraw_again_is_no_second_payment() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    let p = s.prepare(ask(false, 30)).await.unwrap();
    s.send(s.sdk(), &p).await;
    s.land(&p);
    s.scan(s.sdk()).await;
    assert_ne!(s.live_at().await, s.at);
    let before = s.now().await;
    for hidden in [false, true] {
        let r = s.prepare_of(ask(hidden, 30), |r| r.position = s.at).await;
        s.nothing(r, "Argument", &before, "the position it names")
            .await;
    }
    s.prepare(ask(false, 30)).await.unwrap();
}

impl Pass {
    /// The same wallet over a chain profile, edited by `edit`, that lists no gateway.
    async fn alone(name: &str, edit: impl FnOnce(&mut crate::ChainProfile)) -> Pass {
        let s = Pass::new(name, &[2]).await;
        let d = s.d.alone(edit).await;
        let s = Pass { d, ..s };
        s.scan(s.sdk()).await;
        s
    }

    /// `a` for the own account `index`, on the confirmation of the account `link`.
    async fn own(
        &self,
        a: Ask,
        index: u32,
        link: Option<u32>,
        f: impl FnOnce(&mut ZetherAnonWithdraw),
    ) -> Result<Arc<Prepared>, SdkError> {
        let payer = |i: u32| self.d.own(i).1;
        let r = self.prepare_of(Ask { to: vec![], ..a }, |r| {
            r.own_account = Some(payer(index));
            r.own_link = link.map(|i| ConfirmPayerLink { payer: payer(i) });
            f(r);
        });
        r.await
    }

    /// The next attempt of `op` from the own account 0, on the confirmation of the account `link`.
    async fn next_own(&self, op: &str, link: Option<u32>) -> Result<Arc<Prepared>, SdkError> {
        let payer = |i: u32| self.d.own(i).1;
        let link = link.map(|i| ConfirmPayerLink { payer: payer(i) });
        let api = self.d.r.api();
        api.zether_anon_withdraw_next(op.into(), Some(payer(0)), link)
            .await
    }
}

/// ZAP-0059 "The own account" (1), (3), (7): with no gateway in the chain profile each form and leg goes from the account the person chose
/// and confirmed, no relayer and no fee in it, no gateway asked; unconfirmed, or confirmed for another account, nothing is read of the
/// pool, proved or sent, and no other path takes it.
#[tokio::test(flavor = "multi_thread")]
async fn own_account_withdraws_with_no_gateway() {
    let s = Pass::alone("lineage_bundle", |_| ()).await;
    let own = s.d.own(0).1;
    // the recipient of both public legs: the Zether one credits its account
    let to = hex(&[0x77; 32]);
    fake_chain::holds(&s.d.r.c, REGISTRY, &to, Some(ZETHER_KIND));
    for (hidden, leg) in [
        (false, ZetherAnonLeg::Public),
        (false, ZetherAnonLeg::Zether),
        (true, ZetherAnonLeg::Public),
    ] {
        let before = s.now().await;
        let token = s.d.r.token.to_ascii_lowercase();
        for (what, link) in [("unconfirmed", None), ("another", Some(1))] {
            forget(&s.d.r.c);
            let r = s.own(ask(hidden, 10), 0, link, |r| r.leg = leg).await;
            s.nothing(r, "ConfirmationMissing", &before, what).await;
            let read = token_slots(&s.d.r.c, &token).1;
            assert_eq!(read, 0, "{what}: the pool was read");
        }
        let p = s.own(ask(hidden, 10), 0, Some(0), |r| r.leg = leg);
        let p = p.await.unwrap();
        let w = &p.t.message["w"];
        let nobody = (&json!(hex(&[0; 32])), &json!("0"));
        assert_eq!((&w["relayer"], &w["fee"]), nobody);
        assert_eq!(line(&p, "own-account").as_deref(), Some(own.as_str()));
        assert_eq!(line(&p, "relayer.confirmation"), None, "no relayer");
        s.d.one_path(&p, 0).await;
        let op = s.d.own_send(&p, 0, None).await.unwrap();
        s.land(&p);
        let st = s.state(&op).await;
        assert!(matches!(st.state, OpState::Landed { .. }), "{:?}", st.state);
        let a = &st.attempts[0];
        assert_eq!((&a.fee, &a.relayer), (&"0".into(), &hex(&[0; 32])));
        s.scan(s.sdk()).await;
    }
    s.d.unasked();
}

/// (1): a note received from another wallet, which only its depositor's signature exits, is withdrawn with no gateway.
#[tokio::test(flavor = "multi_thread")]
async fn own_account_withdraws_a_received_note() {
    let s = Pass::alone("creator_bundle", |_| ()).await;
    let paid = s.d.paying(40, s.payee.clone()).await;
    let p = s.d.r.api().zether_anon_deposit_public(paid).await.unwrap();
    let at = s.d.land(&p, None);
    let of = s.d.scan_of(&s.payee_ua);
    let got = scan(s.sdk(), &of).await.unwrap().notes;
    let n = got.iter().find(|n| n.root == at);
    let position = n.unwrap().position.unwrap();
    let p = s.own(ask(false, 40), 0, Some(0), |r| {
        r.scan = of;
        r.note = ZetherAnonNoteRef::Root { root: at };
        r.position = position;
    });
    let p = p.await.unwrap();
    let op = s.d.own_send(&p, 0, None).await.unwrap();
    s.land(&p);
    let st = s.state(&op).await.state;
    assert!(matches!(st, OpState::Landed { .. }), "{st:?}");
    s.d.unasked();
}

/// (2): with no gateway and no choice the answer is `SubmitPathNone` before a proof; a gateway that refuses the job is not followed by the
/// payer `Auto` named; a relayer beside the own account is `Argument`.
#[tokio::test(flavor = "multi_thread")]
async fn own_account_is_never_a_fallback() {
    let s = Pass::alone("lineage_bundle", |_| ()).await;
    let before = s.now().await;
    for hidden in [false, true] {
        let r = s.prepare(ask(hidden, 30)).await;
        s.nothing(r, "SubmitPathNone", &before, "no choice").await;
    }
    let s = Pass::new("lineage_bundle", &[2]).await;
    let before = s.now().await;
    for hidden in [false, true] {
        let r = s.own(ask(hidden, 30), 0, Some(0), |r| {
            r.relayers = vec![ZetherAnonRelayer {
                gateway: 0,
                relayer: format!("0x{}{}", "00".repeat(12), &relayer(0)[2..]),
                fee: "2".into(),
            }];
        });
        s.nothing(r.await, "Argument", &before, "both named").await;
    }
    let p = s.prepare(ask(false, 30)).await.unwrap();
    let payer = Some(payer(&s.d));
    let q = s
        .sdk()
        .op()
        .quote(p.clone(), SubmitPath::Auto { payer })
        .await;
    let q = q.unwrap();
    assert_eq!((&q.path, &q.payer), (&SubmitPath::Gateway, &None));
    s.d.g.lock().unwrap().gw = Gw::Down;
    let op = s.sdk().op().submit(p, q).await.unwrap();
    s.sdk().op().resume().await.unwrap();
    s.state(&op).await;
    assert_eq!(s.now().await.3, before.3, "no transaction of its own");
}

/// (4): another account sends the pending call first: the user's transaction fails, the operation is landed by the record.
#[tokio::test(flavor = "multi_thread")]
async fn own_account_call_sent_first_by_another() {
    let s = Pass::alone("lineage_bundle", |_| ()).await;
    let p = s.own(ask(false, 30), 0, Some(0), |_| ()).await.unwrap();
    let op = s.d.own_send(&p, 0, None).await.unwrap();
    // the copy lands: the same words, whoever sent it
    s.land(&p);
    let tx = state::row(s.sdk(), &op).await.unwrap().tx_id.unwrap();
    s.d.r.c.lock().unwrap().receipts.insert(tx, false);
    let st = s.state(&op).await;
    assert!(matches!(st.state, OpState::Landed { .. }), "{:?}", st.state);
    assert_eq!(st.landed, [op]);
}

/// (5): every gateway holds a job: `NoFreeRelayer`, nothing sent; the own account, chosen, is the next attempt of the same operation at no
/// fee, the earlier one shown, and a gateway's after it is told what it can tie. A chosen change a fee of 0 does not leave is `Argument`
/// until it is revised.
#[tokio::test(flavor = "multi_thread")]
async fn own_account_is_the_next_attempt_when_chosen() {
    let paying = |w, q| Ask {
        pay: true,
        q,
        ..ask(false, w)
    };
    let s = Pass::new("creator_bundle", &[2, 3]).await;
    s.d.g.lock().unwrap().gw = Gw::Down;
    let one = s.prepare(paying(30, None)).await.unwrap();
    let op = s.send(s.sdk(), &one).await;
    let before = s.now().await;
    for link in [None, Some(1)] {
        let r = s.next_own(&op, link).await;
        s.nothing(r, "ConfirmationMissing", &before, "unconfirmed")
            .await;
    }
    let two = s.next_own(&op, Some(0)).await.unwrap();
    assert_eq!(two.t.message["w"]["fee"], json!("0"));
    assert_eq!(line(&two, "payee.amount").as_deref(), Some("70"));
    assert_eq!(line(&two, "live.0.change").as_deref(), Some("68"));
    let id = s.d.own_send(&two, 0, None).await.unwrap();
    let st = s.state(&id).await;
    let live = |a: &ZetherAnonAttempt| matches!(a.state, OpState::InFlight { .. });
    assert!(st.attempts.len() == 2 && st.attempts.iter().all(live));
    let three = s.next(&op).await.unwrap();
    assert_eq!(line(&three, "fee").as_deref(), Some("3"));
    let tied = line(&three, "live.1").unwrap();
    let who = s.d.own(0).1.to_ascii_lowercase();
    assert!(
        tied.contains(&who) && tied.contains("tie its client"),
        "{tied}"
    );
    s.land(&two);
    let st = s.state(&op).await;
    assert_eq!(st.landed, [id]);
    assert!(matches!(st.attempts[0].state, OpState::Consumed { .. }));

    let s = Pass::new("creator_bundle", &[2]).await;
    s.d.g.lock().unwrap().gw = Gw::Down;
    let one = s.prepare(paying(91, Some(7))).await.unwrap();
    let op = s.send(s.sdk(), &one).await;
    let before = s.now().await;
    let r = s.next(&op).await;
    s.nothing(r, "NoFreeRelayer", &before, "held").await;
    let r = s.next_own(&op, Some(0)).await;
    s.nothing(r, "Argument", &before, "a fee of 0 leaves 9")
        .await;
    let revise = |link: u32| {
        let (own, link) = (s.d.own(0).1, s.d.own(link).1);
        let link = ConfirmPayerLink { payer: link };
        let (op, all) = (op.clone(), s.sdk().op());
        async move {
            all.revise(op, Some("9".into()), None, Some(own), Some(link))
                .await
        }
    };
    s.nothing(revise(1).await, "ConfirmationMissing", &before, "another")
        .await;
    let two = revise(0).await.unwrap();
    assert_eq!(line(&two, "change").as_deref(), Some("9"));
}

/// (6): the same bytes again, from the account that sent them or from a second one, each on the confirmation that names it; no gateway is
/// ever given them.
#[tokio::test(flavor = "multi_thread")]
async fn own_account_resend() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    s.d.forget_gateways();
    let p = s.own(ask(false, 30), 0, Some(0), |_| ()).await.unwrap();
    let id = s.d.own_send(&p, 0, None).await.unwrap();
    s.d.unasked();
    // quotes of one shape with its own, of an operation both paths take
    let other = s.prepare(ask(false, 31)).await.unwrap();
    let op = s.sdk().op();
    let gateway = op.quote(other.clone(), SubmitPath::Gateway).await.unwrap();
    let (first, link0, _) = by_own(&s, &other, 0).await;
    let (q, link1, from) = by_own(&s, &other, 1).await;
    let before = s.now().await;
    let r = op.resend(id.clone(), gateway).await;
    s.nothing(r, "Argument", &before, "to a gateway").await;
    for q in [&first, &q] {
        let r = op.resend(id.clone(), q.clone()).await;
        s.nothing(r, "ConfirmationMissing", &before, "no link")
            .await;
    }
    let r = op
        .resend_linked(id.clone(), q.clone(), link0.clone(), None)
        .await;
    s.nothing(r, "ConfirmationMissing", &before, "the first account's")
        .await;
    let raw = |n: usize| s.d.r.c.lock().unwrap().sent.get(n).cloned();
    op.resend_linked(id.clone(), first, link0, None)
        .await
        .unwrap();
    assert_eq!(raw(before.3), raw(before.3 - 1), "its own transaction");
    op.resend_linked(id.clone(), q, link1, None).await.unwrap();
    let to = |r: &state::Row| r.payer.as_ref() == Some(&from) && r.state == "sent";
    state::when(s.sdk(), &id, to).await;
    let proof = p.t.extra["proof"].as_str().unwrap()[2..].to_owned();
    assert!(raw(before.3 + 1).unwrap().contains(&proof), "the same call");
    let now = s.now().await;
    assert_eq!((now.0, &now.1, now.2), (before.0, &before.1, before.2));
}

/// docs/clients/scaas-sdk.md#linea-local-quote: a cost that rose for a second own account leaves the first one's transaction what the row
/// has. It is sent again by a restart's `resume` and by that account's own resend, the same bytes and no second transaction of it; the
/// second account sends its own once it confirmed the new quote.
#[tokio::test(flavor = "multi_thread")]
async fn a_raise_for_a_second_account_leaves_the_first_ones_transaction() {
    let linea = |p: &mut crate::ChainProfile| p.l1_fee = Some(crate::L1Fee::Linea);
    let s = Pass::alone("lineage_bundle", linea).await;
    let c = &s.d.r.c;
    let asks = |n| c.lock().unwrap().linea = Some(fake_chain::linea_asks(n));
    c.lock().unwrap().extra_data = fake_chain::linea_header();
    asks(1_000);
    let p = s.own(ask(false, 30), 0, Some(0), |_| ()).await.unwrap();
    let (first, link0, a0) = by_own(&s, &p, 0).await;
    // a quote of its shape by the other account
    let payer = payer_at(&s.d, 1);
    let a1 = crate::op::quote::payer_address(s.sdk(), &payer).unwrap();
    let link1 = ConfirmPayerLink {
        payer: a1.to_string(),
    };
    let a1 = format!("{a1:#x}");
    let q = SubmitQuote {
        path: SubmitPath::SelfRelay { payer },
        payer: Some(a1.clone()),
        ..first.clone()
    };
    let op = s.sdk().op();
    let id = op.submit_linked(p, first.clone(), link0.clone()).await;
    let id = id.unwrap();
    let was = state::when(s.sdk(), &id, |r| r.state == "sent").await;
    let cost: u128 = q.max_cost.parse().unwrap();
    asks(cost / u128::from(q.gas_limit) + 1);
    let r = op.resend_linked(id.clone(), q, link1.clone(), None).await;
    let Err(SdkError::QuoteRaised(new)) = r else {
        panic!("{r:?}");
    };
    let now = state::row(s.sdk(), &id).await.unwrap();
    assert!(now.raised.is_some());
    assert_eq!((&now.raw, &now.payer), (&was.raw, &Some(a0)));
    // cut before its send was answered
    let mut cut = now;
    (cut.state, cut.detail) = ("signed".into(), "Signed".into());
    state::force(s.sdk(), &cut).await.unwrap();
    let sent = |n: usize| c.lock().unwrap().sent.get(n).cloned();
    assert_eq!(op.resume().await.unwrap(), 1);
    state::when(s.sdk(), &id, |r| r.state == "sent").await;
    assert_eq!(sent(1), sent(0), "its own bytes");
    op.resend_linked(id.clone(), first, link0, None)
        .await
        .unwrap();
    assert_eq!(sent(2), sent(0), "the same again");
    op.resend_linked(id.clone(), *new, link1, None)
        .await
        .unwrap();
    let to = |r: &state::Row| r.payer.as_ref() == Some(&a1) && r.state == "sent";
    state::when(s.sdk(), &id, to).await;
    assert_ne!(sent(3).unwrap(), sent(0).unwrap());
}

/// (8): with no gas row the proof is made and the own account's quote refuses, zero sends; a row above a cap refuses before the scan.
#[tokio::test(flavor = "multi_thread")]
async fn own_account_gas() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Pass::alone("lineage_bundle", |p| p.gas_opt_in.clear()).await;
    let p = s.own(ask(false, 30), 0, Some(0), |_| ()).await.unwrap();
    assert_eq!(code(s.d.own_send(&p, 0, None).await), "GasUnquoted");
    assert_eq!(s.now().await.3, 0, "zero sends");
    let s = Pass::alone("lineage_bundle", |_| ()).await;
    let was = s.d.r.c.lock().unwrap().block_gas_limit;
    for (limit, want) in [(1, "GasAboveTxCap"), (was, "Ok")] {
        s.d.r.c.lock().unwrap().block_gas_limit = limit;
        let seen = || (s.proofs(), s.sdk().trials.load(SeqCst));
        let before = seen();
        let r = s.own(ask(false, 30), 0, Some(0), |_| ()).await;
        assert_eq!(code(r), want);
        assert_eq!(seen() == before, want != "Ok", "tried or proved");
    }
}

/// The gas rows of the hidden payout under the name of the one with a second auditor: figures of this file, for no chain has any yet.
fn second_rows(p: &mut crate::ChainProfile) {
    let t = crate::GasTable::parse_own(crate::op::gas::reference_file()).unwrap();
    let rows = t.rows.base.into_iter();
    let rows = rows.filter(|r| r.entry == "mtxPoolWithdrawHidden" && r.kind == "zether");
    p.gas.base.extend(rows.map(|r| crate::GasBase {
        entry: "mtxPoolWithdrawHiddenSecondAuditor".into(),
        ..r
    }));
}

/// The wallet's Zether account 5 with a registry record: a second auditor, of no part in the token. Its UA.
fn second_auditor(s: &Pass) -> W {
    let set = open_set(s.sdk(), &s.d.r.seed).unwrap();
    let use_ = scaas_ua::facade::zether::USE_CONF;
    let k = set.wallet.zether_key(super::super::COIN_EVM, 5, use_);
    let (ua, y) = k.map(|k| (k.ua(), k.y())).unwrap();
    let ptr = [0x95; 20];
    let mut r = [0u8; 32];
    r[5..25].copy_from_slice(&ptr);
    (r[30], r[31]) = (0x01, 0x41);
    put_word(&s.d.r.c, REGISTRY, &map_slot(&ua, &be(0)), &r);
    let code = hex(&[&[0u8][..], &y].concat());
    let mut c = s.d.r.c.lock().unwrap();
    c.code.insert(hex(&ptr), code);
    ua
}

impl Pass {
    /// 30 of the note to the wallet's Zether account from its own account 0, `ua` the second auditor.
    fn to_second(&self, ua: &W) -> ZetherAnonWithdrawHidden {
        let (recipient, y_rcpt) = self.account();
        let payer = self.d.own(0).1;
        ZetherAnonWithdrawHidden {
            own_account: Some(payer.clone()),
            own_link: Some(ConfirmPayerLink { payer }),
            scan: self.d.scan_of(&self.d.r.ua),
            note: ZetherAnonNoteRef::Root { root: self.at },
            position: self.at,
            recipient,
            y_rcpt,
            amount: "30".into(),
            relayers: vec![],
            auditor: None,
            payee: None,
            confirmed: None,
            change: None,
            valid_blocks: OFFSET,
            second_auditor: Some(ZetherSecondAuditor {
                ua: hex(ua),
                pay_id: Some(hex(&[0x5a; 32])),
                confirm: None,
            }),
        }
    }

    async fn second_review(
        &self,
        r: &ZetherAnonWithdrawHidden,
    ) -> Result<ZetherSecondReview, SdkError> {
        let api = self.d.r.api();
        api.zether_anon_withdraw_hidden_second_auditor_review(r.clone())
            .await
    }

    /// `p`'s payout, with a second auditor, written as the contract writes it: another kind, another record, three words and the list.
    fn land_second(&self, p: &Arc<Prepared>, ua: &W) -> W {
        self.land(p);
        let (c, t) = (&self.d.r.c, self.d.r.token.to_ascii_lowercase());
        let nf = word(p.t.message["w"]["nullifier"].as_str().unwrap()).unwrap();
        let kind = keyed("nullifiers[V]", &nf);
        let mut r = get(c, &t, &kind);
        assert_eq!(r[31], 3);
        r[31] = 5;
        put_word(c, &t, &kind, &r);
        let (from, to) = (
            keyed("poolCredits[V].pointer", &nf),
            keyed("poolCreditsSecondAuditor[V].pointer", &nf),
        );
        let ptr = get(c, &t, &from);
        put_word(c, &t, &from, &[0; 32]);
        put_word(c, &t, &to, &ptr);
        let copy = ["x0", "x1", "y0", "y1"].map(|x| {
            let half = p.t.extra["a"]["cWa2"][x].as_str().unwrap();
            half[2..].to_owned()
        });
        let at = hex(&ptr[12..]);
        let mut chain = c.lock().unwrap();
        chain.code.get_mut(&at).unwrap().push_str(&copy.concat());
        drop(chain);
        let root = |n| add(&zether_prover::state::ROOT, n);
        let meta = second_tests::meta_word(0, true, true, 1, 4, 9);
        let pay_id = word(p.t.message["w"]["payId"].as_str().unwrap()).unwrap();
        for (n, w) in [(26, ua), (27, &meta), (28, &pay_id)] {
            put_word(c, &t, &map_slot(&nf, &root(n)), w);
        }
        let list = map_slot(ua, &root(29));
        put_word(c, &t, &list, &be(1));
        put_word(c, &t, &scaas_ua::keccak256(&list), &nf);
        nf
    }
}

/// Rows 24 and 25 on the pool: the payer is told each statement of the second auditor before anything is proved, what naming it costs a
/// payer from a note among them; each refusal before a proof beside the payment that is made; the next attempt names the same one.
#[tokio::test(flavor = "multi_thread")]
async fn second_hidden_withdraw_shown_built_and_read() {
    use crate::confidential::{
        ZetherSecondAuditorDisclosureRequest, ZetherSecondAuditorPlace,
        ZetherSecondAuditorReadRequest,
    };
    let s = Pass::alone("lineage_bundle", second_rows).await;
    zether_account(&s.d, 1000, 1);
    let ua = second_auditor(&s);
    let before = s.now().await;
    let r = s.to_second(&ua);
    let v = s.second_review(&r).await.unwrap();
    let of = |k: &str| {
        let f = v.fields.iter().find(|f| f.name == k);
        f.unwrap_or_else(|| panic!("no {k}")).value.clone()
    };
    for (k, want) in [
        ("secondAuditor.ua", hex(&ua)),
        ("secondAuditor.payId", hex(&[0x5a; 32])),
        ("payment.recipient", r.recipient.clone()),
        ("payment.amount", "30".into()),
        ("payment.auditor", "include".into()),
    ] {
        assert_eq!(of(k), want, "{k}");
    }
    for (k, says) in [
        ("secondAuditor.key", "from the registry"),
        ("secondAuditor.public", "in public"),
        ("secondAuditor.reads", "the amount"),
        ("secondAuditor.reads", "not who paid"),
        ("secondAuditor.group", "no decryption of its own"),
        ("secondAuditor.cost", "counts you"),
        ("secondAuditor.private", "without a second auditor"),
    ] {
        assert!(of(k).contains(says), "{k}: {says}");
    }
    let api = s.d.r.api();
    let pay = |r: ZetherAnonWithdrawHidden| api.zether_anon_withdraw_hidden(r);
    s.nothing(pay(r.clone()).await, "ConfirmationMissing", &before, "word")
        .await;
    let mut ok = r.clone();
    ok.second_auditor.as_mut().unwrap().confirm = Some(v.confirm.clone());
    let mut other = ok.clone();
    other.amount = "31".into();
    s.nothing(pay(other).await, "ConfirmationMissing", &before, "another")
        .await;
    let (recipient, auditor) = {
        let set = open_set(s.sdk(), &s.d.r.seed).unwrap();
        let use_ = scaas_ua::facade::zether::USE_CONF;
        let k = |a| set.wallet.zether_key(super::super::COIN_EVM, a, use_);
        (k(0).unwrap().ua(), k(1).unwrap().ua())
    };
    for (what, who, want) in [
        ("nobody", [0; 32], "SecondAuditorRequired"),
        ("no key", [7; 32], "SecondAuditorKeyMissing"),
        ("the payee", recipient, "SecondAuditorAsParty"),
        ("the token's", auditor, "SecondAuditorAsParty"),
    ] {
        let mut r = ok.clone();
        r.second_auditor.as_mut().unwrap().ua = hex(&who);
        s.nothing(pay(r.clone()).await, want, &before, what).await;
        s.nothing(s.second_review(&r).await, want, &before, what)
            .await;
    }
    // no gateway has a job of this entry
    let mut relayed = ok.clone();
    (relayed.own_account, relayed.own_link) = (None, None);
    relayed.relayers = vec![ZetherAnonRelayer {
        gateway: 0,
        relayer: hex(&[1; 32]),
        fee: "2".into(),
    }];
    assert!(pay(relayed).await.is_err());
    // a block one gas of any figure cannot hold
    let was = s.d.r.c.lock().unwrap().block_gas_limit;
    s.d.r.c.lock().unwrap().block_gas_limit = 1;
    s.nothing(pay(ok.clone()).await, "GasAboveTxCap", &before, "the block")
        .await;
    s.d.r.c.lock().unwrap().block_gas_limit = was;

    let p = pay(ok).await.unwrap();
    assert_eq!(p.entry(), "mtxPoolWithdrawHiddenSecondAuditor");
    assert_eq!(p.t.message["w"]["secondAuditorUA"], json!(hex(&ua)));
    assert_eq!(p.t.message["w"]["payId"], json!(hex(&[0x5a; 32])));
    assert_eq!(line(&p, "secondAuditor.ua"), Some(hex(&ua)));
    let op = s.d.own_send(&p, 0, None).await.unwrap();
    let two = s.next_own(&op, Some(0)).await.unwrap();
    for k in ["secondAuditorUA", "payId"] {
        assert_eq!(
            two.t.message["w"][k], p.t.message["w"][k],
            "the next attempt: {k}"
        );
    }
    let nf = s.land_second(&p, &ua);
    let st = s.state(&op).await;
    assert!(matches!(st.state, OpState::Landed { .. }), "{:?}", st.state);
    assert!(st.payout_proven, "its record is the one proved");

    // the payee's scan, which names the second auditor beside the credit
    let got = scan(s.sdk(), &s.d.zether_scan()).await.unwrap().credits;
    let thirty = ZetherAnonAmount::Value {
        amount: "30".into(),
    };
    let one = got.iter().find(|c| c.amount == thirty).unwrap();
    assert_eq!(one.second_auditor.as_ref().unwrap().ua, hex(&ua));

    // SAU-0077: read by reference alone; the answer says the location is the read's
    let q = ZetherSecondAuditorReadRequest {
        seed: s.d.r.seed.clone(),
        account: 5,
        chain: "local".into(),
        token: s.d.r.token.clone(),
        entry_ref: hex(&nf),
        table_bits: Some(18),
        bound_bits: Some(18),
    };
    forget(&s.d.r.c);
    let got = api.zether_second_auditor_read(q.clone()).await.unwrap();
    let from = second_tests::one_read(&log(&s.d.r.c));
    let mut want = vec![FACTORY.to_owned(), s.d.r.token.to_ascii_lowercase()];
    want.sort();
    assert_eq!(from, want, "no word of the entry from a third address");
    assert_eq!(
        (got.legs[0].amount.as_deref(), got.payer),
        (Some("30"), None)
    );
    assert!(got.place.of_the_read);
    let token = s.d.r.token.to_ascii_lowercase();
    assert_eq!(
        (&got.place.token, &got.place.chain_uid),
        (&token, &s.d.r.uid)
    );
    let open = |entry| {
        let d = ZetherSecondAuditorDisclosureRequest { entry, index: 0 };
        api.zether_second_auditor_disclose(d)
    };
    let one = open(q.clone()).await.unwrap();
    assert_eq!((&*one.amount, one.place.of_the_read), ("30", true));
    // a node that serves this payout's words under another token's name: read, and the answer names the token that was asked, by its own
    // read. What it opens to someone else is of that name, and no proof of the token the payout was made on (`ua-rs`, `zpool_second`)
    let records = (FACTORY, second_tests::records(&token));
    fake_chain::twin(&s.d.r.c, &token, second_tests::OTHER, records);
    let there = ZetherSecondAuditorReadRequest {
        token: second_tests::OTHER.into(),
        ..q
    };
    let got = api.zether_second_auditor_read(there.clone()).await.unwrap();
    let place = |p: &ZetherSecondAuditorPlace| (p.token.clone(), p.of_the_read);
    assert_eq!(place(&got.place), (second_tests::OTHER.into(), true));
    let two = open(there).await.unwrap();
    assert_eq!(place(&two.place), (second_tests::OTHER.into(), true));
    // each proves the amount on the token it names, and on no other
    let (w, a) = (&p.t.extra["credit"]["dWa"], &p.t.extra["a"]["cWa2"]);
    let copy = [a, w].map(second_tests::point);
    let holds = |d, on: &str, n| second_tests::opens(d, on, &ua, &copy, n);
    assert_eq!([30, 31].map(|n| holds(&one, &token, n)), [true, false]);
    let other = second_tests::OTHER;
    assert_eq!([&*token, other].map(|t| holds(&two, t, 30)), [false, true]);

    // the control on a chain without a row of this form: nothing is guessed. The key gone: named, nothing proved
    let bare = Pass::alone("lineage_bundle", |p| {
        let t = crate::GasTable::parse_own(crate::op::gas::reference_file()).unwrap();
        (p.gas, p.gas_opt_in) = (t.rows, vec![]);
        let form = "mtxPoolWithdrawHiddenSecondAuditor";
        p.gas.base.retain(|b| b.entry != form);
    })
    .await;
    let ua = second_auditor(&bare);
    let before = bare.now().await;
    let r = bare.second_review(&bare.to_second(&ua)).await;
    bare.nothing(r, "GasUnquoted", &before, "no row").await;
    put_word(&bare.d.r.c, REGISTRY, &map_slot(&ua, &be(0)), &[0; 32]);
    let r = bare.second_review(&bare.to_second(&ua)).await;
    bare.nothing(r, "SecondAuditorKeyMissing", &before, "no record")
        .await;
}

/// SAU-0070: a call that has no form with a second auditor says so and reads nothing.
#[tokio::test(flavor = "multi_thread")]
async fn second_auditor_of_a_public_withdraw_is_unsupported() {
    let s = Pass::new("lineage_bundle", &[2]).await;
    let before = s.now().await;
    forget(&s.d.r.c);
    let r = s.prepare_of(ask(false, 30), |r| r.second_auditor = Some(hex(&[5; 32])));
    s.nothing(r.await, "SecondAuditorFormUnsupported", &before, "public")
        .await;
    let api = s.d.r.api();
    let who = Some(hex(&[5; 32]));
    let mut public = s.d.public(100);
    public.second_auditor = who.clone();
    let r = api.zether_anon_deposit_public(public.clone()).await;
    s.nothing(r, "SecondAuditorFormUnsupported", &before, "a deposit")
        .await;
    let r = api.zether_anon_deposit_propose(public, None, true, None);
    s.nothing(
        r.await,
        "SecondAuditorFormUnsupported",
        &before,
        "a group's",
    )
    .await;
    assert_eq!(log(&s.d.r.c).len(), 0, "nothing read");
    let hidden = crate::confidential::pool_deposit::ZetherAnonDepositHidden {
        own_account: None,
        own_link: None,
        seed: s.d.r.seed.clone(),
        account: 0,
        chain: "local".into(),
        token: s.d.r.token.clone(),
        amount: "100".into(),
        payee: None,
        confirmed: None,
        valid_until_block: 1_000,
        dummy: false,
        relayer: None,
        auditor: None,
        table_bits: Some(18),
        bound_bits: Some(20),
        second_auditor: who,
    };
    let r = api.zether_anon_deposit_hidden(hidden).await;
    s.nothing(r, "SecondAuditorFormUnsupported", &before, "a hidden one")
        .await;
    s.prepare(ask(false, 30)).await.unwrap();
}
