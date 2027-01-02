// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 11: the signer's mailbox (VS-0030 to VS-0036), rows in and results out, by passes the test calls under the clock it sets.
#![recursion_limit = "256"]

mod common;
#[path = "common/lean.rs"]
mod lean;
#[path = "common/world.rs"]
mod world;

use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;

use alloy::sol_types::SolValue;
use lean::*;
use scaas_pqz_verifier::lean::{row_limit, Encoding, SIG_MAX_LEAST};
use scaas_pqz_verifier::mailbox::Store;
use scaas_pqz_verifier::records::{RecordStore, Sqlite};
use scaas_rpc::verify::{
    listed, results, Mailbox, PqzOutcome, StoreFuture, StoreReply, VerifyStore,
};
use scaas_rpc::verify_store::{Memory, StoreLimits};
use scaas_rpc::FailureKind;
use serde_json::{json, Value};
use tokio::time::Instant;
use world::*;

type W = [u8; 32];

/// A store and what a test makes of it.
struct Shop {
    at: Memory,
    lists: Mutex<Vec<Instant>>,
    /// the result rows put, whole
    put: Mutex<Vec<Vec<u8>>>,
    /// how long a listing takes
    slow: Mutex<Duration>,
    /// no call is answered
    silent: AtomicBool,
    /// the next result is kept and its answer lost
    lost: AtomicBool,
    /// every result is answered with this
    refuses: Mutex<Option<FailureKind>>,
}

impl Shop {
    fn new(now: &Arc<AtomicU64>) -> Arc<Self> {
        let now = now.clone();
        let at = Memory::with_credentials(StoreLimits {
            request_json: row_limit(Encoding::Json, SIG_MAX_LEAST),
            request_abi: row_limit(Encoding::Abi, SIG_MAX_LEAST),
            request_max_secs: 600,
            clock: Arc::new(move || now.load(SeqCst)),
        });
        Arc::new(Self {
            at: at.signer(signer().ua().0),
            lists: Mutex::default(),
            put: Mutex::default(),
            slow: Mutex::default(),
            silent: AtomicBool::new(false),
            lost: AtomicBool::new(false),
            refuses: Mutex::default(),
        })
    }
    async fn answers(&self) {
        if self.silent.load(SeqCst) {
            std::future::pending::<()>().await;
        }
    }
    async fn leave(&self, row: &[u8]) -> W {
        self.at.put_request(row, encoding(row)).await.unwrap();
        keccak256(row).0
    }
    async fn rows(&self) -> usize {
        let l = listed(&self.at, &signer().ua().0, 99).await;
        l.unwrap().len()
    }
    fn put(&self) -> Vec<Vec<u8>> {
        self.put.lock().unwrap().clone()
    }
    /// `q` has its verdict here, once.
    async fn holds(&self, q: &Value) -> bool {
        let (ua, id) = (signer().ua().0, decoded(q).unwrap().id.0);
        let all = results(&self.at, &ua, &id, 9).await.unwrap();
        assert!(all.len() <= 1);
        all.iter()
            .any(|r| matches!(r.outcome, PqzOutcome::Verdict { .. }))
    }
}

impl VerifyStore for Shop {
    fn put_request<'a>(&'a self, row: &'a [u8], e: Encoding) -> StoreFuture<'a, ()> {
        self.at.put_request(row, e)
    }
    fn results<'a>(&'a self, writer: &'a W, id: &'a W) -> StoreFuture<'a, StoreReply> {
        self.at.results(writer, id)
    }
}

impl Mailbox for Shop {
    fn list_requests<'a>(&'a self, verifier: &'a W) -> StoreFuture<'a, StoreReply> {
        self.lists.lock().unwrap().push(Instant::now());
        let slow = *self.slow.lock().unwrap();
        Box::pin(async move {
            self.answers().await;
            tokio::time::sleep(slow).await;
            self.at.list_requests(verifier).await
        })
    }
    fn request<'a>(&'a self, id: &'a W) -> StoreFuture<'a, Option<(StoreReply, Encoding)>> {
        Box::pin(async move {
            self.answers().await;
            self.at.request(id).await
        })
    }
    fn delete_request<'a>(&'a self, id: &'a W) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.answers().await;
            self.at.delete_request(id).await
        })
    }
    fn put_result<'a>(&'a self, row: &'a [u8], e: Encoding) -> StoreFuture<'a, ()> {
        self.put.lock().unwrap().push(row.to_vec());
        Box::pin(async move {
            self.answers().await;
            if let Some(e) = *self.refuses.lock().unwrap() {
                return Err(e);
            }
            self.at.put_result(row, e).await?;
            match self.lost.swap(false, SeqCst) {
                true => Err(FailureKind::Transport),
                false => Ok(()),
            }
        })
    }
    fn delete_result<'a>(&'a self, writer: &'a W, id: &'a W) -> StoreFuture<'a, ()> {
        self.at.delete_result(writer, id)
    }
}

/// A signer over the stores `a` and `b`, all of one clock.
struct Post {
    l: Lean,
    now: Arc<AtomicU64>,
    a: Arc<Shop>,
    b: Arc<Shop>,
    proofs: Arc<AtomicUsize>,
}

impl Post {
    fn new(w: World) -> Self {
        Self::with(w, &CONFIG)
    }
    fn with(w: World, config: &str) -> Self {
        let now = Arc::new(AtomicU64::new(NOW));
        let (a, b) = (Shop::new(&now), Shop::new(&now));
        Self::over(&Arc::new(Dir::new()), w, config, now, a, b)
    }
    /// The same signer started again: its record store and the stores as they stand.
    fn again(&self, w: World) -> Self {
        let now = self.now.clone();
        Self::over(&self.l.dir, w, &CONFIG, now, self.a.clone(), self.b.clone())
    }
    fn over(
        dir: &Arc<Dir>,
        w: World,
        config: &str,
        now: Arc<AtomicU64>,
        a: Arc<Shop>,
        b: Arc<Shop>,
    ) -> Self {
        let proofs = Arc::new(AtomicUsize::new(0));
        let n = proofs.clone();
        let pqz: Pqz = Arc::new(move |i: &[u8]| {
            n.fetch_add(usize::from(i[0] != stmt::OP_REGISTER), SeqCst);
            Ok(VALID)
        });
        let store = |name: &str, s: &Arc<Shop>| Store {
            name: name.into(),
            at: s.clone(),
        };
        let stores = vec![store("a", &a), store("b", &b)];
        let clock = now.clone();
        let l = Lean::at(dir, w, pqz, config, signer(), |s| {
            s.with_stores(stores)
                .with_clock(Arc::new(move || clock.load(SeqCst)))
        });
        Self {
            l,
            now,
            a,
            b,
            proofs,
        }
    }
    /// One pass over the store `i`.
    async fn pass(&self, i: usize) {
        self.l.svc.pass(&self.l.svc.stores()[i]).await.unwrap();
    }
    async fn publish(&self) {
        self.l.svc.publish().await.unwrap();
    }
    fn proofs(&self) -> usize {
        self.proofs.load(SeqCst)
    }
}

fn encoding(row: &[u8]) -> Encoding {
    match row[0] {
        b'{' => Encoding::Json,
        _ => Encoding::Abi,
    }
}

fn payment() -> (Value, World) {
    let (st, proof) = vector("TRANSFER", None);
    let q = asking_op(&single(A, 0, B), &st, &proof);
    (q, world(&st, &[A, B, AUD]))
}

/// VS-0032's row of `q`.
fn row(q: &Value) -> Value {
    json!({"v": 1, "verifier": q["verifier"], "expiresAt": q["expiresAt"], "request": q})
}

/// The row with a `signedForm` whose signature is `sig`.
fn formed(mut row: Value, sig: &str) -> Value {
    row["signedForm"] = json!({"envelope": {"from": B256::repeat_byte(1), "batch": "0", "nonce": "5", "validUntil": "9", "mode": 1,
        "relayer": Address::repeat_byte(0x22), "fee": "0", "feeRecipient": Address::ZERO},
        "auth": {"keyData": "0x", "signature": sig, "members": []}});
    row
}

fn text(row: &Value) -> Vec<u8> {
    row.to_string().into_bytes()
}

fn row_abi(q: &Value) -> Vec<u8> {
    let r = decoded(q).unwrap();
    let (whole, n) = (r.abi(), |n: usize| U256::from(n).to_be_bytes::<32>());
    let mut b = n(32).to_vec();
    b.extend((U256::from(1), r.verifier, U256::from(r.expires_at)).abi_encode());
    b.extend([n(160), n(160 + whole.len() - 32)].concat());
    b.extend(&whole[32..]);
    // an empty `signedForm`: eight words, the offset of its `auth`, an empty `UASig`
    b.extend([0; 256]);
    b.extend([288, 96, 128, 160, 0, 0, 0].map(n).concat());
    b
}

// ------------------------------------------------------------------ rows in, results out

#[tokio::test]
async fn single_verifiers_row_processed_published_deleted() {
    let (q, w) = payment();
    let p = Post::new(w);
    p.a.leave(&text(&row(&q))).await;
    p.pass(0).await;
    assert_eq!((p.a.rows().await, p.proofs()), (0, 1));
    // final, and nowhere but in the record until the records' own pass
    let kept = p.l.left(&q).await.unwrap();
    assert_verdict(&result(&kept).unwrap(), &q);
    assert!(!p.a.holds(&q).await);
    p.publish().await;
    assert!(p.a.holds(&q).await);
    let v: Value = serde_json::from_slice(&p.a.put()[0]).unwrap();
    // the record's own result; its retention ends at NOW + 600 + 86,400, and the row lives to the hour after
    assert_eq!(v["result"], result(&kept).unwrap());
    assert_eq!(
        (&v["v"], uint(&v["expiresAt"])),
        (&json!(1), NOW + 25 * 3_600)
    );
    assert_eq!(
        (&v["requestId"], &v["writer"]),
        (&v["result"]["requestId"], &v["result"]["writer"])
    );
    p.publish().await;
    assert_eq!((p.a.put().len(), p.b.put().len()), (1, 0));
}

#[tokio::test]
async fn identical_rows_in_two_stores_one_proof_check_a_result_row_in_each() {
    let (q, w) = payment();
    let p = Post::new(w);
    for s in [&p.a, &p.b] {
        s.leave(&text(&row(&q))).await;
    }
    p.pass(0).await;
    p.pass(1).await;
    p.publish().await;
    assert!(p.a.holds(&q).await && p.b.holds(&q).await);
    assert_eq!((p.proofs(), p.a.rows().await, p.b.rows().await), (1, 0, 0));
}

#[tokio::test]
async fn json_and_abi_row_two_row_ids_one_record() {
    let (q, w) = payment();
    let p = Post::new(w);
    let abi = p.a.leave(&row_abi(&q)).await;
    p.pass(0).await;
    let json = p.a.leave(&text(&row(&q))).await;
    assert_ne!(abi, json);
    p.pass(0).await;
    p.publish().await;
    assert_eq!((p.a.rows().await, p.proofs()), (0, 1));
    // one row, in the encoding of the copy that created the record
    let kept = p.l.left(&q).await.unwrap();
    assert_eq!(kept.encoding, Encoding::Abi);
    assert!(p.a.holds(&q).await);
    assert!(p.a.put()[0].ends_with(&kept.result.unwrap()[32..]));
}

/// VS-0030: the amount of a disclosure is in its request, so a row of one is no row.
#[tokio::test]
async fn disclosure_row_skipped_no_record_no_result_row() {
    let (st, proof) = vector("DISCLOSE-RECEIVER", None);
    let twin = disclosure_2((&st, &proof), (0, 1, 0), 2, C);
    for q in [by(disclosure(&st, &proof, 0, 1, 2, C), C), twin] {
        let p = Post::new(world(&st, &[]));
        p.a.leave(&text(&row(&q))).await;
        p.pass(0).await;
        p.publish().await;
        assert_eq!((p.a.rows().await, p.l.asked(), p.proofs()), (0, 0, 0));
        assert_eq!(p.l.left(&q).await, None);
        assert_eq!(p.a.put().len(), 0);
    }
}

#[tokio::test]
async fn row_of_another_outer_version_skipped() {
    let (q, w) = payment();
    let p = Post::new(w);
    let mut other = row(&q);
    other["v"] = json!(2);
    p.a.leave(&text(&other)).await;
    p.pass(0).await;
    assert_eq!((p.a.rows().await, p.l.asked()), (0, 0));
    assert_eq!(p.l.left(&q).await, None);
}

#[tokio::test]
async fn list_max_junk_rows_then_a_valid_one_junk_deleted_valid_processed() {
    let (q, w) = payment();
    let p = Post::with(w, &CONFIG.replace("list_max = 100", "list_max = 2"));
    for salt in 0..2 {
        let junk = json!({"v": 1, "verifier": q["verifier"], "expiresAt": (NOW + 60).to_string(), "request": salt});
        p.a.leave(&text(&junk)).await;
    }
    p.a.leave(&text(&row(&q))).await;
    p.pass(0).await;
    assert_eq!((p.a.rows().await, p.proofs()), (1, 0));
    p.pass(0).await;
    p.publish().await;
    assert_eq!(p.a.rows().await, 0);
    assert!(p.a.holds(&q).await);
}

/// VS-0032: the row's own field, which the service reads and uses for nothing.
#[tokio::test]
async fn signed_form_changes_nothing() {
    let mut q = payment().0;
    q["op"]["binding"] = json!(B256::repeat_byte(0x31));
    let mut kept = vec![];
    let mut ids = vec![];
    for x in [row(&q), formed(row(&q), "0x77"), formed(row(&q), "0x78")] {
        let p = Post::new(payment().1);
        ids.push(p.a.leave(&text(&x)).await);
        p.pass(0).await;
        p.publish().await;
        assert!(p.a.holds(&q).await);
        kept.push((p.l.asked(), p.l.left(&q).await));
    }
    assert!(kept[0] == kept[1] && kept[1] == kept[2]);
    assert!(ids[0] != ids[1] && ids[1] != ids[2], "each its own row");
}

#[tokio::test]
async fn step_4_refusal_of_a_row_publishes_nothing() {
    let (mut q, w) = payment();
    q["pqzAuth"]["signature"] = json!("0x01");
    let p = Post::new(w);
    p.a.leave(&text(&row(&q))).await;
    p.pass(0).await;
    p.publish().await;
    assert_eq!((p.a.rows().await, p.proofs()), (0, 0));
    assert_eq!((p.l.left(&q).await, p.a.put().len()), (None, 0));
}

/// No node answers: the row waits where it is, and the next pass that finds one serves it.
#[tokio::test]
async fn row_left_for_the_next_pass_when_no_node_answers() {
    let (q, w) = payment();
    let p = Post::new(w);
    p.a.leave(&text(&row(&q))).await;
    p.l.world().down.insert(0, 0);
    p.pass(0).await;
    assert_eq!((p.a.rows().await, p.l.left(&q).await), (1, None));
    p.l.world().down.clear();
    p.pass(0).await;
    p.publish().await;
    assert!(p.a.holds(&q).await);
}

/// Rows that no node answers hold no place of the listing: a pass goes on past them, and takes each again in its turn. They need no
/// signature, so anyone leaves them.
#[tokio::test]
async fn list_max_rows_put_off_then_a_valid_one_behind_them_answered() {
    let (st, proof) = tax_vector("S0F1A1");
    let (q, mut w) = payment();
    let tax = X::proofSystemIdTaxCall::SELECTOR;
    w.reverts.insert(tax, vec![0]);
    w.revert_data = hex!("baadf00d").into();
    let p = Post::with(w, &CONFIG.replace("list_max = 100", "list_max = 2"));
    for salt in 0..3 {
        let mut off = asking_op(&tax_op(&st, false), &st, &proof);
        off["expiresAt"] = json!((NOW + 60).to_string());
        off["op"]["binding"] = json!(B256::repeat_byte(salt));
        p.a.leave(&text(&row(&off))).await;
    }
    p.a.leave(&text(&row(&q))).await;
    p.pass(0).await;
    assert_eq!((p.a.rows().await, p.proofs()), (4, 0));
    p.pass(0).await;
    p.publish().await;
    assert!(p.a.holds(&q).await);
    assert_eq!(p.a.rows().await, 3, "the rows put off are still there");
    // each has its turn again: once the node answers, all three end, two a pass
    p.l.world().reverts.clear();
    p.pass(0).await;
    assert_eq!(p.a.rows().await, 1);
    p.pass(0).await;
    assert_eq!(p.a.rows().await, 0);
}

/// VS-0080's `tax_request_auth_both_transports`, its mailbox half: an `msig` buyer whose member is an `msig`.
#[tokio::test]
async fn tax_request_through_a_mailbox_row() {
    let (st, proof) = tax_vector("S0F1A1");
    let q = asking_op(&tax_op(&st, false), &st, &proof);
    let sig = q["pqzAuth"]["signature"].clone();
    let slot = |deeper: bool| match deeper {
        false => json!({"index": 1, "sig": sig}),
        true => json!({"index": 1, "sig": sig, "members": []}),
    };
    let nested = |deeper: bool| {
        let mut q = q.clone();
        let member = json!({"index": 0, "members": [slot(deeper)], "sig": "0x"});
        q["pqzAuth"] = json!({"keyData": "0x", "signature": "0x", "members": [member]});
        row(&q)
    };
    assert_ne!(q["op"]["binding"], json!(B256::ZERO));
    let rows = [
        (nested(false), 1),
        (formed(nested(false), "0x77"), 1),
        (nested(true), 0),
        (formed(nested(true), "0x77"), 0),
    ];
    for (x, verdicts) in rows {
        let p = Post::new(tax_world(&st, false));
        // the store itself takes a row as deep as a request goes, and none deeper
        let put = p.a.at.put_request(&text(&x), Encoding::Json).await;
        assert_eq!(put.is_ok(), verdicts == 1, "{put:?}");
        p.pass(0).await;
        p.publish().await;
        assert_eq!(p.a.put().len(), verdicts);
        assert_eq!(p.l.asked() > 0, verdicts == 1);
    }
}

// ------------------------------------------------------------------ the outbox

#[tokio::test]
async fn stopped_between_commit_and_publication_publishes_after_the_restart() {
    let (q, w) = payment();
    let p = Post::new(w);
    p.a.leave(&text(&row(&q))).await;
    p.pass(0).await;
    let p = p.again(payment().1);
    p.publish().await;
    assert!(p.a.holds(&q).await);
    assert_eq!(p.l.asked(), 0);
}

/// R29-5: the row stands once, and its destination is cleared by the second try.
#[tokio::test]
async fn stopped_after_the_store_accepted_before_the_mark_one_copy_destination_cleared() {
    let (q, w) = payment();
    let p = Post::new(w);
    p.a.leave(&text(&row(&q))).await;
    p.pass(0).await;
    p.a.lost.store(true, SeqCst);
    p.publish().await;
    let p = p.again(payment().1);
    p.publish().await;
    p.publish().await;
    let put = p.a.put();
    assert!(put.len() == 2 && put[0] == put[1]);
    assert!(p.a.holds(&q).await);
}

#[tokio::test]
async fn repeat_through_a_second_store_published_after_the_restart() {
    let (q, w) = payment();
    let p = Post::new(w);
    p.a.leave(&text(&row(&q))).await;
    p.pass(0).await;
    p.publish().await;
    p.b.leave(&text(&row(&q))).await;
    p.pass(1).await;
    assert!(p.a.holds(&q).await && !p.b.holds(&q).await);
    let p = p.again(payment().1);
    p.publish().await;
    assert!(p.b.holds(&q).await);
    assert_eq!((p.a.put().len(), p.b.put().len()), (1, 1));
}

/// A record a direct request created goes to no store of itself.
/// A store that refuses a result for good is no longer owed it; one that does not answer, or takes this signer's results only later, is.
#[tokio::test]
async fn result_refused_for_good_ends_its_destination() {
    use FailureKind::*;
    for (refusal, final_) in [
        (RowExpiry, true),
        (AnswerTooLarge, true),
        (AnswerTooDeep, true),
        (AnswerMalformed, true),
        (Transport, false),
        (Timeout, false),
        (NoCredential, false),
        (Http, false),
    ] {
        let (q, w) = payment();
        let p = Post::new(w);
        p.a.leave(&text(&row(&q))).await;
        p.pass(0).await;
        *p.a.refuses.lock().unwrap() = Some(refusal);
        p.publish().await;
        *p.a.refuses.lock().unwrap() = None;
        p.publish().await;
        let puts = if final_ { 1 } else { 2 };
        assert_eq!(p.a.put().len(), puts, "{refusal:?}");
        assert_eq!(p.a.holds(&q).await, !final_, "{refusal:?}");
    }
}

/// What one pass reads of the results owed is bounded, for each store its own, and those that end first go first; a store that is
/// down holds none of another's back.
#[tokio::test]
async fn results_owed_leave_in_their_order_a_bounded_number_a_pass() {
    let p = Post::new(payment().1);
    let store = Sqlite::open(&p.l.dir.0.join("records.sqlite"));
    let n: u64 = 70;
    for i in 0..n {
        let id = B256::from(U256::from(i));
        let until = NOW + 600 * (n - i);
        store.create(&id, Encoding::Json, until).await.unwrap();
        store.finalise(&id, b"{}").await.unwrap();
        for s in ["a", "b"] {
            store.add_destination(&id, s).await.unwrap();
        }
    }
    *p.a.refuses.lock().unwrap() = Some(FailureKind::Transport);
    p.publish().await;
    let ids = |s: &Shop| -> Vec<u64> {
        let v = |b: &Vec<u8>| serde_json::from_slice::<Value>(b).unwrap();
        let id = |v: Value| U256::from_be_bytes(word(&v["requestId"]).0).to::<u64>();
        s.put().iter().map(|b| id(v(b))).collect()
    };
    let last_first = |of: std::ops::Range<u64>| of.rev().collect::<Vec<_>>();
    assert_eq!(ids(&p.b), last_first(n - 64..n));
    p.publish().await;
    assert_eq!(ids(&p.b), last_first(0..n));
}

#[tokio::test]
async fn direct_answer_is_no_destination() {
    let (q, w) = payment();
    let p = Post::new(w);
    p.l.answer(&q).await.unwrap();
    p.publish().await;
    assert_eq!((p.a.put().len(), p.b.put().len()), (0, 0));
}

#[tokio::test]
async fn mailbox_row_served_to_the_retention_end_then_gone() {
    let (q, w) = payment();
    let p = Post::new(w);
    p.a.leave(&text(&row(&q))).await;
    p.pass(0).await;
    p.publish().await;
    // the record is kept to NOW + 600 + 86,400, the row to the hour after
    p.now.store(NOW + 87_000 - 1, SeqCst);
    p.l.svc.upkeep().await.unwrap();
    assert!(p.a.holds(&q).await && p.l.left(&q).await.is_some());
    p.now.store(NOW + 87_000, SeqCst);
    p.l.svc.upkeep().await.unwrap();
    assert_eq!(p.l.left(&q).await, None);
    p.now.store(NOW + 90_000 - 1, SeqCst);
    assert!(p.a.holds(&q).await);
    p.now.store(NOW + 90_000, SeqCst);
    assert!(!p.a.holds(&q).await);
}

// ------------------------------------------------------------------ passes and loops

#[tokio::test]
async fn one_pass_lists_once() {
    let (q, w) = payment();
    let p = Post::new(w);
    p.pass(0).await;
    p.a.leave(&text(&row(&q))).await;
    p.pass(0).await;
    p.publish().await;
    assert_eq!(p.a.lists.lock().unwrap().len(), 2);
    assert_eq!(p.b.lists.lock().unwrap().len(), 0);
}

#[tokio::test(start_paused = true)]
async fn next_pass_starts_poll_ms_after_the_last_ended() {
    let p = Post::new(payment().1);
    *p.a.slow.lock().unwrap() = Duration::from_secs(5);
    let start = Instant::now();
    let polling =
        p.l.svc
            .poll(&p.l.svc.stores()[0], Duration::from_millis(2_000));
    let _ = tokio::time::timeout(Duration::from_secs(20), polling).await;
    let lists = p.a.lists.lock().unwrap().clone();
    let at: Vec<_> = lists.iter().map(|t| (*t - start).as_secs()).collect();
    assert_eq!(at, [0, 7, 14]);
}

/// Every loop as the binary runs them, for as long as `until` takes.
async fn running<T>(p: &Post, until: impl std::future::Future<Output = T>) -> T {
    let pause = Duration::from_millis(5);
    let s = &p.l.svc;
    tokio::select! {
        _ = s.poll(&s.stores()[0], pause) => unreachable!(),
        _ = s.poll(&s.stores()[1], pause) => unreachable!(),
        _ = s.keep(pause) => unreachable!(),
        t = tokio::time::timeout(Duration::from_secs(8), until) => t.expect("in time"),
    }
}

#[tokio::test]
async fn unavailable_store_does_not_delay_a_direct_request() {
    let (q, w) = payment();
    let p = Post::new(w);
    p.a.silent.store(true, SeqCst);
    running(&p, async { p.l.answer(&q).await.unwrap() }).await;
}

/// Even one that owes the silent store a row publishes to the other.
#[tokio::test]
async fn dead_store_delays_only_its_own_loop() {
    let (q, w) = payment();
    let p = Post::new(w);
    p.a.leave(&text(&row(&q))).await;
    p.pass(0).await;
    p.a.silent.store(true, SeqCst);
    p.b.leave(&text(&row(&q))).await;
    p.pass(1).await;
    running(&p, async {
        while !p.b.holds(&q).await {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(!p.a.holds(&q).await);
}

#[tokio::test]
async fn record_pass_runs_without_a_mailbox() {
    let (q, w) = payment();
    let l = Lean::new(w, no_proof(), &CONFIG);
    let id = decoded(&q).unwrap().id;
    let records = Sqlite::open(&l.dir.0.join("records.sqlite"));
    // its creator never came back
    let lost = records.create(&id, Encoding::Json, NOW - 1).await;
    assert_eq!(lost.unwrap(), None);
    let looked = async {
        while records.get(&id).await.unwrap().unwrap().result.is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let kept = records.get(&id).await.unwrap().unwrap();
        assert_eq!(result(&kept), Err("VERIFIER_FAULT".into()));
        l.now.store(NOW + 86_400, SeqCst);
        while records.get(&id).await.unwrap().is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        _ = l.svc.keep(Duration::from_millis(5)) => unreachable!(),
        t = tokio::time::timeout(Duration::from_secs(8), looked) => t.expect("in time"),
    }
}

// ------------------------------------------------------------------ the configuration

#[test]
fn config_poll_ms_default_2000() {
    let c = Config::parse(&CONFIG).unwrap();
    assert_eq!((c.poll_ms, c.mailbox.len()), (2_000, 0));
    let with =
        |line: &str| Config::parse(&CONFIG.replace("[releases]", &format!("{line}\n[releases]")));
    assert_eq!(with("poll_ms = 500").unwrap().poll_ms, 500);
    assert!(with("poll_ms = 0").is_err());
    // the bound of a listing has no default
    let without = CONFIG.replace("list_max = 100\n", "");
    let e = format!("{:#}", Config::parse(&without).unwrap_err());
    assert!(e.contains("list_max"), "{e}");
    assert!(Config::parse(&CONFIG.replace("list_max = 100", "list_max = 0")).is_err());
}

#[tokio::test]
async fn config_opens_the_stores_it_names() {
    let dir = Dir::new();
    let path = dir.0.join("mail");
    let with = |table: &str| Config::parse(&format!("{}\n[mailbox.{table}\n", *CONFIG));
    let c = with(&format!("near]\nadapter = \"dir\"\npath = {path:?}")).unwrap();
    let stores = c.stores().unwrap();
    assert_eq!((stores.len(), &*stores[0].name), (1, "near"));
    let l = listed(&*stores[0].at, &signer().ua().0, 9).await;
    assert_eq!(l.unwrap(), []);
    assert!(path.join("requests").is_dir());
    // no other adapter, and none by a key it does not have
    assert!(with("x]\nadapter = \"memory\"").is_err());
    assert!(with(&format!(
        "x]\nadapter = \"dir\"\npath = {path:?}\nkey = \"s\""
    ))
    .is_err());
}
