// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 7: steps 5 to 9 of VS-0018. The record and its one creator, the quota, the statement, the keys, the proof, the signature
//! (VS-0010, VS-0011, VS-0024, VS-0025, CTR-PQZ-0030). The failover after admission is `lean_failover.rs`.
#![recursion_limit = "256"]

mod common;
#[path = "common/lean.rs"]
mod lean;
#[path = "common/world.rs"]
mod world;

use lean::*;
use pqz_ffi::{stmt, INVALID};
use scaas_pqz_verifier::lean::Encoding;
use scaas_pqz_verifier::records::{Record, RecordStore, Sqlite};
use scaas_pqz_verifier::Quota;
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use world::*;

type Count = Arc<AtomicUsize>;

fn n(c: &Count) -> usize {
    c.load(SeqCst)
}

/// A signer's endpoint on the store of `dir`, with what it did counted.
struct Counted {
    l: Lean,
    /// proof checks but the keys' own, hook calls, signatures
    proofs: Count,
    hooks: Count,
    signed: Count,
}

impl Counted {
    fn counts(&self) -> [usize; 3] {
        [n(&self.proofs), n(&self.hooks), n(&self.signed)]
    }
}

/// The quota of a test: its answer, each call counted.
struct Hook(Count, Result<(), String>);

#[async_trait]
impl Quota for Hook {
    async fn quota(
        &self,
        subject: &B256,
        r: &scaas_pqz_verifier::lean::Request,
        id: &B256,
    ) -> Result<(), String> {
        assert_eq!((subject, id), (&r.subject, &r.id));
        self.0.fetch_add(1, SeqCst);
        self.1.clone()
    }
}

fn counting(proofs: Count, pqz: Pqz) -> Pqz {
    Arc::new(move |i: &[u8]| {
        if i[0] != stmt::OP_REGISTER {
            proofs.fetch_add(1, SeqCst);
        }
        pqz(i)
    })
}

fn endpoint_with(
    dir: &Arc<Dir>,
    w: World,
    pqz: Pqz,
    config: &str,
    hook: Result<(), String>,
) -> Counted {
    let [proofs, hooks, signed] = [(); 3].map(|_| Count::default());
    let key = Signing {
        count: signed.clone(),
        len: 0,
    };
    let quota = Arc::new(Hook(hooks.clone(), hook));
    let pqz = counting(proofs.clone(), pqz);
    let l = Lean::at(dir, w, pqz, config, key, |s| s.with_quota(quota));
    Counted {
        l,
        proofs,
        hooks,
        signed,
    }
}

fn endpoint(dir: &Arc<Dir>, w: World, pqz: Pqz) -> Counted {
    endpoint_with(dir, w, pqz, &CONFIG, Ok(()))
}

fn over(w: World, pqz: Pqz) -> Counted {
    endpoint(&Arc::new(Dir::new()), w, pqz)
}

/// A single transfer of the set's vector: its statement and proof, `A` to `B` with the auditor's copy.
fn paid() -> (Vec<u8>, Vec<u8>) {
    vector("TRANSFER", None)
}

fn payment() -> (Value, World) {
    let (st, proof) = paid();
    let q = asking_op(&single(A, 0, B), &st, &proof);
    (q, world(&st, &[A, B, AUD]))
}

/// `q` of another `requestId`: one more minute to its end.
fn later(q: &Value) -> Value {
    let mut q = q.clone();
    q["expiresAt"] = json!((uint(&q["expiresAt"]) + 60).to_string());
    assert!(
        q["requestSig"].is_null(),
        "a payment's authentication names no request"
    );
    q
}

fn err<T>(code: &str) -> Result<T, String> {
    Err(code.into())
}

/// A proof check that waits: each one says that it began and goes on when the test lets it.
struct Gate {
    began: Arc<Semaphore>,
    go: std::sync::mpsc::Sender<()>,
}

impl Gate {
    /// The first `held` checks of an operation wait; every answer is `VALID`.
    fn new(held: usize) -> (Self, Pqz) {
        let began = Arc::new(Semaphore::new(0));
        let (go, wait) = std::sync::mpsc::channel();
        let (at, wait, left) = (began.clone(), Mutex::new(wait), AtomicUsize::new(held));
        let pqz: Pqz = Arc::new(move |i: &[u8]| {
            let mine = i[0] != stmt::OP_REGISTER
                && left
                    .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                    .is_ok();
            if mine {
                at.add_permits(1);
                wait.lock().unwrap().recv().unwrap();
            }
            Ok(VALID)
        });
        (Self { began, go }, pqz)
    }
    /// `work` is at its proof check; not where it ended before one.
    async fn began(&self, work: &mut tokio::task::JoinHandle<Record>) {
        tokio::select! {
            at = self.began.acquire() => at.unwrap().forget(),
            r = work => panic!("no proof check: {r:?}"),
        }
    }
}

fn started(l: &Lean, q: &Value) -> tokio::task::JoinHandle<Record> {
    let (svc, r) = (l.svc.clone(), decoded(q).unwrap());
    tokio::spawn(async move {
        svc.run(&r, Encoding::Json)
            .await
            .map_err(|e| e.error)
            .unwrap()
    })
}

// ------------------------------------------------------------------ the proof and the statement

#[tokio::test]
async fn valid_auth_over_an_invalid_proof_is_verdict_zero_nothing_signed() {
    let (mut q, w) = payment();
    let c = over(w, real_op());
    c.l.answer(&q).await.unwrap();
    assert_eq!(c.counts(), [1, 1, 1]);
    let mut proof = bytes(&q["proof"]);
    let at = proof.len() / 2;
    proof[at] ^= 1;
    q["proof"] = json!(hx(&proof));
    sign(&mut q);
    assert_eq!(c.l.answer(&q).await, err("VERDICT_ZERO"));
    assert_eq!(c.counts(), [2, 2, 1]);
    // the final record holds the refusal
    let kept = c.l.left(&q).await.unwrap();
    assert_eq!(result(&kept), err("VERDICT_ZERO"));
}

/// `q` with statement word `word` changed, signed again; the token's view keeps what it built.
fn changed(q: &Value, word: usize) -> Value {
    let mut st = bytes(&q["statement"]);
    st[32 * word + 31] ^= 1;
    let mut q = q.clone();
    q["statement"] = json!(hx(&st));
    sign(&mut q);
    q
}

#[tokio::test]
async fn changed_statement_with_a_valid_auth_is_statement_mismatch() {
    let (q, w) = payment();
    let c = over(w, all_valid());
    let last = bytes(&q["statement"]).len() / 32 - 1;
    // the header, the first key, the last word
    for word in [stmt::H_SHIELD_IN, 20, last] {
        assert_eq!(
            c.l.answer(&changed(&q, word)).await,
            err("STATEMENT_MISMATCH"),
            "{word}"
        );
    }
    assert_eq!([n(&c.proofs), n(&c.signed)], [0, 0]);
    c.l.answer(&q).await.unwrap();
}

/// VS-0025, D-V3: a fee word is the view's or it is nothing.
#[tokio::test]
async fn fee_word_differing_from_the_view_is_statement_mismatch() {
    let (q, w) = payment();
    let c = over(w, all_valid());
    assert_eq!(c.l.answer(&changed(&q, 8)).await, err("STATEMENT_MISMATCH"));
}

/// The token refuses these itself, and the service checks none of them (VS-0018's end): the view of a token whose statement holds the
/// word is a verdict, whatever `pqzVerifyConfig` or the block says.
#[tokio::test]
async fn fee_word_differing_from_the_configuration_is_signed() {
    signed_with(8).await;
}

#[tokio::test]
async fn stale_valid_until_block_is_signed() {
    signed_with(stmt::H_VALID_UNTIL).await;
}

async fn signed_with(word: usize) {
    let (q, mut w) = payment();
    let q = changed(&q, word);
    w.statement = bytes(&q["statement"]);
    over(w, all_valid()).l.answer(&q).await.unwrap();
}

// ------------------------------------------------------------------ the record

#[tokio::test]
async fn repeat_answered_from_the_record_after_its_own_step_4() {
    let (q, w) = payment();
    let c = over(w, all_valid());
    let first = c.l.run(&q).await.unwrap();
    let reads = c.l.world().seen.len();
    // what would refuse it now is not looked at: the view, the keys
    c.l.world().statement.clear();
    c.l.world().keys.clear();
    assert_eq!(c.l.run(&q).await.unwrap(), first);
    assert_eq!(c.counts(), [1, 1, 1]);
    // the token's code, its configuration, its proof system, the subject's signature
    assert_eq!(c.l.world().seen.len() - reads, 4);
}

#[tokio::test]
async fn repeat_with_an_invalid_auth_is_refused_not_answered_from_the_record() {
    let (q, w) = payment();
    let c = over(w, all_valid());
    let mut bad = q.clone();
    bad["pqzAuth"]["signature"] = json!("0x01");
    assert_eq!(decoded(&bad).unwrap().id, decoded(&q).unwrap().id);
    // before the record: refused, and nothing is kept
    assert_eq!(c.l.answer(&bad).await, err("SUBJECT_SIG_INVALID"));
    assert_eq!((c.l.left(&bad).await, c.counts()), (None, [0, 0, 0]));
    c.l.answer(&q).await.unwrap();
    assert_eq!(c.l.answer(&bad).await, err("SUBJECT_SIG_INVALID"));
}

/// The creator's verdict against the refusal another endpoint writes at the record's bound: whichever is first stays.
#[tokio::test]
async fn two_endpoints_race_a_refusal_and_a_verdict_one_final_record() {
    for refusal_first in [true, false] {
        let (q, w) = payment();
        let (gate, pqz) = Gate::new(1);
        let a = over(w, pqz);
        let b = endpoint(&a.l.dir, payment().1, no_proof());
        let mut work = started(&a.l, &q);
        gate.began(&mut work).await;
        b.l.now.store(NOW + 600, SeqCst);
        if refusal_first {
            b.l.svc.upkeep().await.unwrap();
        }
        gate.go.send(()).unwrap();
        let answered = work.await.unwrap();
        b.l.svc.upkeep().await.unwrap();
        let kept = b.l.left(&q).await.unwrap();
        assert_eq!(answered, kept);
        assert_eq!(a.l.left(&q).await.unwrap(), kept);
        match result(&kept) {
            Err(code) => assert!(refusal_first && code == "VERIFIER_FAULT", "{code}"),
            Ok(v) => {
                assert!(!refusal_first);
                assert_verdict(&v, &q);
            }
        }
    }
}

#[tokio::test]
async fn two_copies_at_two_endpoints_one_record_one_hook_call() {
    let (q, w) = payment();
    let a = over(w, all_valid());
    let b = endpoint(&a.l.dir, payment().1, all_valid());
    let r = tokio::join!(started(&a.l, &q), started(&b.l, &q), started(&a.l, &q));
    let kept = a.l.left(&q).await.unwrap();
    // a copy that lost is answered pending, or final once the winner was done
    for r in [r.0, r.1, r.2].map(Result::unwrap) {
        assert!(r.result.is_none() || r == kept);
    }
    assert_verdict(&result(&kept).unwrap(), &q);
    let both = [0, 1, 2].map(|i| a.counts()[i] + b.counts()[i]);
    assert_eq!(both, [1, 1, 1]);
    assert_eq!(b.l.run(&q).await.unwrap(), kept);
}

/// R25-12: a record whose creator went away between its creation and the hook.
#[tokio::test]
async fn creator_stopped_before_the_hook_verifier_fault_zero_hook_calls() {
    let (q, w) = payment();
    let c = over(w, all_valid());
    let r = decoded(&q).unwrap();
    let store = Sqlite::open(&c.l.dir.0.join("records.sqlite"));
    let until = r.verdict_valid_until.max(r.expires_at);
    let made = store.create(&r.id, Encoding::Json, until).await.unwrap();
    assert_eq!(made, None);
    // after the restart: pending still, taken up by nobody
    assert_eq!(c.l.run(&q).await.unwrap().result, None);
    c.l.now.store(until - 1, SeqCst);
    c.l.svc.upkeep().await.unwrap();
    assert_eq!(c.l.left(&q).await.unwrap().result, None);
    c.l.now.store(until, SeqCst);
    c.l.svc.upkeep().await.unwrap();
    let kept = c.l.left(&q).await.unwrap();
    assert_eq!(result(&kept), err("VERIFIER_FAULT"));
    assert_eq!(c.counts(), [0, 0, 0]);
    // and kept for its time
    c.l.now.store(until + 86_399, SeqCst);
    c.l.svc.upkeep().await.unwrap();
    assert!(c.l.left(&q).await.is_some());
    c.l.now.store(until + 86_400, SeqCst);
    c.l.svc.upkeep().await.unwrap();
    assert_eq!(c.l.left(&q).await, None);
}

/// R29-4; its control, a creator that never returns, is the test above.
#[tokio::test]
async fn restart_of_b_does_not_finalise_as_pending_work() {
    let (q, w) = payment();
    let (gate, pqz) = Gate::new(1);
    let a = over(w, pqz);
    let mut work = started(&a.l, &q);
    gate.began(&mut work).await;
    assert_eq!(n(&a.hooks), 1);
    let b = endpoint(&a.l.dir, payment().1, no_proof());
    b.l.svc.upkeep().await.unwrap();
    assert_eq!(b.l.run(&q).await.unwrap().result, None, "pending");
    gate.go.send(()).unwrap();
    let r = work.await.unwrap();
    assert_verdict(&result(&r).unwrap(), &q);
    assert_eq!(b.l.run(&q).await.unwrap(), r);
    assert_eq!(b.counts(), [0, 0, 0]);
}

#[tokio::test]
async fn a_store_that_fails_signs_nothing() {
    let (q, w) = payment();
    let c = over(w, all_valid());
    let nowhere = c.l.dir.0.join("none/records.sqlite");
    let signed = Count::default();
    let key = Signing {
        count: signed.clone(),
        len: 0,
    };
    let l = Lean::at(&c.l.dir, payment().1, no_proof(), &CONFIG, key, |s| {
        s.with_records(Arc::new(Sqlite::open(&nowhere)))
    });
    assert_eq!(l.answer(&q).await, err("VERIFIER_FAULT"));
    assert_eq!(n(&signed), 0);
}

async fn encoded(l: &Lean, q: &Value, e: Encoding) -> Record {
    let r = l.svc.run(&decoded(q).unwrap(), e).await;
    r.map_err(|e| e.error).unwrap()
}

#[tokio::test]
async fn json_then_abi_copy_one_record_in_the_first_encoding() {
    for (first, then) in [
        (Encoding::Json, Encoding::Abi),
        (Encoding::Abi, Encoding::Json),
    ] {
        let (q, w) = payment();
        let c = over(w, all_valid());
        let r = encoded(&c.l, &q, first).await;
        assert_eq!(r.encoding, first);
        assert_eq!(encoded(&c.l, &q, then).await, r);
        assert_eq!(c.counts(), [1, 1, 1]);
        let json = r.result.unwrap()[0] == b'{';
        assert_eq!(json, first == Encoding::Json);
    }
}

/// D-V11: the token's verifier reassigned away and back between two requests over one proof.
#[tokio::test]
async fn epoch_7_work_finishing_late_never_answers_the_epoch_9_request() {
    let (q, w) = payment();
    let [seven, nine] = [7, 9].map(|epoch| {
        let mut q = q.clone();
        q["pqzVerifierEpoch"] = json!(epoch);
        q
    });
    let (gate, pqz) = Gate::new(1);
    let c = over(w, pqz);
    let mut work = started(&c.l, &seven);
    gate.began(&mut work).await;
    let at_nine = c.l.answer(&nine).await.unwrap();
    gate.go.send(()).unwrap();
    assert_verdict(&result(&work.await.unwrap()).unwrap(), &seven);
    assert_eq!(c.l.answer(&nine).await.unwrap(), at_nine);
    c.l.answer(&seven).await.unwrap();
}

// ------------------------------------------------------------------ the quota

#[tokio::test]
async fn refusing_hook_finalises_with_its_code() {
    let (q, w) = payment();
    let refuse = |code: &str| Err(code.to_string());
    let c = endpoint_with(
        &Arc::new(Dir::new()),
        w,
        no_proof(),
        &CONFIG,
        refuse("QUOTA_2"),
    );
    assert_eq!(c.l.answer(&q).await, err("QUOTA_2"));
    assert_eq!(c.l.answer(&q).await, err("QUOTA_2"));
    assert_eq!(c.counts(), [0, 1, 0]);
    // nothing of the steps after it was read
    assert_eq!(c.l.world().seen.len(), 8);
}

#[tokio::test]
async fn hook_code_of_33_kib_or_lower_case_is_verifier_fault() {
    let long = "A".repeat(33 * 1024);
    for (code, want) in [
        (&*"Z".repeat(64), &*"Z".repeat(64)),
        (&*"A".repeat(65), "VERIFIER_FAULT"),
        (&long, "VERIFIER_FAULT"),
        ("quota", "VERIFIER_FAULT"),
        ("", "VERIFIER_FAULT"),
        ("QUOTA\", \"x\": \"", "VERIFIER_FAULT"),
    ] {
        let (q, w) = payment();
        let hook = Err(code.to_string());
        let c = endpoint_with(&Arc::new(Dir::new()), w, no_proof(), &CONFIG, hook);
        assert_eq!(c.l.answer(&q).await, err(want));
        assert_eq!(n(&c.signed), 0);
    }
}

// ------------------------------------------------------------------ the keys

fn pk(st: &[u8], i: usize) -> Vec<u8> {
    st[640 + i * PK..640 + (i + 1) * PK].to_vec()
}

#[tokio::test]
async fn key_owner_names_another_ua_refused() {
    let (st, _) = paid();
    for (i, own) in [A, B, AUD].into_iter().enumerate() {
        let (q, w) = payment();
        let c = over(w, all_valid());
        let h = pqz_key_hash(&pk(&st, i));
        c.l.world().owner.insert(h, own);
        c.l.answer(&q).await.unwrap();
        // proven for another UA since: the cached key and its claim do not answer for the chain
        c.l.world().owner.insert(h, D);
        assert_eq!(
            c.l.answer(&later(&q)).await,
            err("KEY_OWNED_ELSEWHERE"),
            "key {i}"
        );
        assert_eq!(n(&c.signed), 1);
    }
}

/// The payment to `to`, over a chain where `B` and `C` hold one key, proven for neither.
fn shared_key(to: B256) -> (Value, World) {
    let (st, proof) = paid();
    let mut w = world(&st, &[A, B, AUD]);
    let k = w.keys[&(B, 0)].clone();
    w.keys.insert((C, 0), k);
    (asking_op(&single(A, 0, to), &st, &proof), w)
}

#[tokio::test]
async fn checked_none_key_under_two_uas_second_refused() {
    for (first, second) in [(B, C), (C, B)] {
        let (q, w) = shared_key(first);
        let other = shared_key(second).0;
        let a = over(w, all_valid());
        a.l.answer(&q).await.unwrap();
        assert_eq!(a.l.answer(&other).await, err("KEY_OWNED_ELSEWHERE"));
        // at another endpoint of the signer, and after a restart of both
        for _ in 0..2 {
            let b = endpoint(&a.l.dir, shared_key(second).1, all_valid());
            let again = later(&later(&other));
            assert_eq!(b.l.answer(&later(&other)).await, err("KEY_OWNED_ELSEWHERE"));
            assert_eq!(b.l.answer(&again).await, err("KEY_OWNED_ELSEWHERE"));
            assert_eq!(n(&b.signed), 0);
            // the refused one left no trace: the key is still the first one's
            b.l.answer(&later(&q)).await.unwrap();
        }
        // another signer has its own claims
        let c = over(shared_key(second).1, all_valid());
        c.l.answer(&other).await.unwrap();
    }
}

/// R27-1: one endpoint reads after the key was proven for `B`, the other one block earlier, for `C`.
#[tokio::test]
async fn overlapping_requests_at_adjacent_blocks_at_most_one_verdict() {
    let h = pqz_key_hash(&pk(&paid().0, 1));
    for (first, second) in [(B, C), (C, B)] {
        let world_of = |ua: B256| {
            let (q, mut w) = shared_key(ua);
            if ua == B {
                w.owner.insert(h, B);
            }
            (q, w)
        };
        let ((q, w), (other, x)) = (world_of(first), world_of(second));
        let (gate, pqz) = Gate::new(1);
        let a = over(w, pqz);
        let b = endpoint(&a.l.dir, x, all_valid());
        // the first is at its proof, unsigned, while the second runs to its end
        let mut work = started(&a.l, &q);
        gate.began(&mut work).await;
        assert_eq!(b.l.answer(&other).await, err("KEY_OWNED_ELSEWHERE"));
        gate.go.send(()).unwrap();
        assert_verdict(&result(&work.await.unwrap()).unwrap(), &q);
        assert_eq!([n(&a.signed), n(&b.signed)], [1, 0]);
    }
}

#[tokio::test]
async fn full_claims_refuse_a_new_key_and_pass_a_known_one() {
    let config = CONFIG.replace("key_claims_max = 1000", "key_claims_max = 3");
    let (q, w) = shared_key(B);
    let c = endpoint_with(&Arc::new(Dir::new()), w, all_valid(), &config, Ok(()));
    c.l.answer(&q).await.unwrap();
    // `D` holds a fourth key, and the token's view is the one of a payment to it
    let mut st = bytes(&q["statement"]);
    st[640 + PK] ^= 1;
    let to_d = asking_op(&single(A, 0, D), &st, b"proof");
    {
        let mut w = c.l.world();
        w.keys.insert((D, 0), key(&pk(&st, 1), &[9; 8]));
        w.statement = st;
    }
    assert_eq!(c.l.answer(&to_d).await, err("KEY_RECORD_FULL"));
    assert_eq!(n(&c.signed), 1);
    c.l.world().statement = bytes(&q["statement"]);
    c.l.answer(&later(&q)).await.unwrap();
}

/// A view of a party's record takes a UA or a version of the request: its revert is the key's refusal, and no other node is asked.
#[tokio::test]
async fn a_key_view_that_reverts_is_key_not_stored() {
    let views = [
        R::keyOwnerCall::SELECTOR,
        R::pqzScopedKeyOfCall::SELECTOR,
        R::pqzScopedKeyAtCall::SELECTOR,
        R::pqzScopedPopOfCall::SELECTOR,
        R::pqzScopedKeyDigestCall::SELECTOR,
        R::uaMessageCall::SELECTOR,
    ];
    let unknown = keccak256("UANotIndexed(bytes32)")[..4].to_vec();
    for view in views {
        for data in [vec![], unknown.clone()] {
            let (q, mut w) = payment();
            (w.nodes, w.revert_data) = (2, data);
            w.reverts.insert(view, vec![0]);
            let c = over(w, no_op());
            assert_eq!(c.l.answer(&q).await, err("KEY_NOT_STORED"), "{view:?}");
            assert!(c.l.world().seen.iter().all(|s| s.0 == 0));
        }
        // data no contract declares is a node's failure
        let (q, mut w) = payment();
        (w.nodes, w.revert_data) = (2, b"busy".to_vec());
        w.reverts.insert(view, vec![0]);
        over(w, all_valid()).l.answer(&q).await.unwrap();
    }
}

/// The keys' own proofs pass; a proof of an operation is not reached.
fn no_op() -> Pqz {
    Arc::new(|i: &[u8]| {
        assert_eq!(i[0], stmt::OP_REGISTER);
        Ok(VALID)
    })
}

// ------------------------------------------------------------------ the auditor a payment names (ABS-0001, ABS-0007, ABS-0010)

/// `audited(op)`'s request with the flag `check` and the key version `signed`, over its world after `set`, whose arguments are the world
/// and the payment's parties, the sender first.
async fn naming_answer(
    (op, strict): (u8, bool),
    (check, signed): (u8, u64),
    set: impl Fn(&mut World, &[B256]),
    pqz: Pqz,
) -> Result<Value, String> {
    let (mut o, st, proof, _, mut w) = audited(op);
    let parties = match op {
        1 => vec![A, B],
        7 => vec![A, C, D],
        _ => vec![st_word(&st, stmt::H_FROM), st_word(&st, 20)],
    };
    (o["auditorCheck"], o["auditorKeyVersion"]) = (json!(check), json!(signed));
    set(&mut w, &parties);
    let config = if strict {
        w.nodes = 3;
        strict_config()
    } else {
        CONFIG.clone()
    };
    let l = Lean::new(w, pqz, &config);
    l.answer(&asking_op(&o, &st, &proof)).await
}

const PAYMENTS: [(u8, bool); 6] = [
    (1, false),
    (1, true),
    (7, false),
    (7, true),
    (16, false),
    (16, true),
];

#[tokio::test]
async fn auditor_not_listed_is_auditor_refused() {
    for of in PAYMENTS {
        let clear = |w: &mut World, _: &[B256]| w.listed.clear();
        let r = naming_answer(of, (0, 4), clear, no_proof()).await;
        assert_eq!(r, err("AUDITOR_REFUSED"), "{of:?}");
        // under a flag, and with everyone assigned, too
        let assigned = |w: &mut World, p: &[B256]| {
            w.assigned.extend(p.iter().map(|u| (*u, LISTED)));
            w.listed.clear();
        };
        let r = naming_answer(of, (2, 4), assigned, no_proof()).await;
        assert_eq!(r, err("AUDITOR_REFUSED"), "{of:?}");
        naming_answer(of, (0, 4), |_, _| {}, real_offchain())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn auditor_not_assigned_is_auditor_refused() {
    let sender = |w: &mut World, p: &[B256]| {
        w.assigned.insert(p[0], LISTED);
    };
    let receivers =
        |w: &mut World, p: &[B256]| w.assigned.extend(p[1..].iter().map(|u| (*u, LISTED)));
    let all_but_the_last = |w: &mut World, p: &[B256]| {
        w.assigned
            .extend(p[1..p.len() - 1].iter().map(|u| (*u, LISTED)))
    };
    for of in PAYMENTS {
        let refused = err("AUDITOR_REFUSED");
        let r = naming_answer(of, (1, 4), receivers, no_proof()).await;
        assert_eq!(r, refused, "{of:?}");
        let r = naming_answer(of, (2, 4), sender, no_proof()).await;
        assert_eq!(r, refused, "{of:?}");
        let r = naming_answer(of, (2, 4), all_but_the_last, no_proof()).await;
        assert_eq!(r, refused, "{of:?}");
        naming_answer(of, (1, 4), sender, all_valid())
            .await
            .unwrap();
        naming_answer(of, (2, 4), receivers, all_valid())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn auditor_key_moved_is_auditor_key_moved() {
    let rotated = |w: &mut World, _: &[B256]| {
        w.current.insert(LISTED, 5);
    };
    for of in PAYMENTS {
        let moved = err("AUDITOR_KEY_MOVED");
        let r = naming_answer(of, (0, 4), rotated, no_proof()).await;
        assert_eq!(r, moved, "{of:?}");
        let r = naming_answer(of, (0, 5), |_, _| {}, no_proof()).await;
        assert_eq!(r, moved, "{of:?}: a version not there yet");
    }
}

/// The refusal's text is the contract's error, both versions in it.
#[tokio::test]
async fn auditor_refusal_names_the_contracts_error() {
    let (o, st, proof, _, mut w) = audited(1);
    w.current.insert(LISTED, 5);
    let l = Lean::new(w, no_proof(), &CONFIG);
    let r = l.run(&asking_op(&o, &st, &proof)).await.unwrap();
    let v: Value = serde_json::from_slice(&r.result.unwrap()).unwrap();
    let detail = v["refusal"]["detail"].as_str().unwrap();
    for part in ["AuditorKeyMoved", "signedVersion: 4", "currentVersion: 5"] {
        assert!(detail.contains(part), "{detail}");
    }
}

/// `AuditorForbidden`, an auditor named on a statement without the copies, and any error of the token's own.
#[tokio::test]
async fn another_view_revert_is_statement_view_reverted() {
    let (st, proof) = vector("TRANSFER-MULTI", Some("M2-off"));
    let ask = |k: &str, v: Value| {
        let mut o = multi(A, &[C, D], false);
        o[k] = v;
        asking_op(&o, &st, &proof)
    };
    let token = || {
        let mut w = world(&st, &[A, C, D]);
        w.listed.insert(LISTED);
        w
    };
    let reverted = err("STATEMENT_VIEW_REVERTED");
    for (k, v) in [
        ("auditorUA", json!(LISTED)),
        ("auditorKeyVersion", json!(1)),
        ("auditorCheck", json!(1)),
    ] {
        let l = Lean::new(token(), no_proof(), &CONFIG);
        assert_eq!(l.answer(&ask(k, v)).await, reverted, "{k}");
    }
    let q = ask("auditorUA", json!(B256::ZERO));
    // a revert is an answer: whatever its data, the next node is not asked
    for data in [vec![], b"other".to_vec()] {
        let mut w = token();
        (w.nodes, w.revert_data) = (2, data);
        let view = T::transferStatementCall::SELECTOR;
        w.reverts.insert(view, vec![0]);
        let l = Lean::new(w, no_proof(), &CONFIG);
        assert_eq!(l.answer(&q).await, reverted);
        assert!(l.world().seen.iter().all(|s| s.0 == 0));
    }
    let l = Lean::new(token(), all_valid(), &CONFIG);
    l.answer(&q).await.unwrap();
}

/// The token's own auditor was rotated and holds another key, or none: the statement's key is the named auditor's.
#[tokio::test]
async fn named_auditors_key_at_its_version_checked_not_the_current_epochs() {
    type Set = fn(&mut World, &[B256]);
    let refused: [(Set, &str); 5] = [
        (
            |w, _| w.keys.get_mut(&(LISTED, 4)).unwrap().pop.clear(),
            "POP_NOT_STORED",
        ),
        (
            |w, _| w.keys.get_mut(&(LISTED, 4)).unwrap().pop = vec![9; 8],
            "POP_HASH",
        ),
        (
            |w, _| w.keys.get_mut(&(LISTED, 4)).unwrap().pk[0] ^= 1,
            "KEY_MISMATCH",
        ),
        (|w, _| drop(w.keys.remove(&(LISTED, 4))), "KEY_NOT_STORED"),
        (
            |w, _| {
                let h = pqz_key_hash(&w.keys[&(LISTED, 4)].pk);
                w.owner.insert(h, AUD);
            },
            "KEY_OWNED_ELSEWHERE",
        ),
    ];
    let none: Set = |w, _| drop(w.keys.remove(&(AUD, 4)));
    for of in PAYMENTS {
        naming_answer(of, (0, 4), |_, _| {}, all_valid())
            .await
            .unwrap();
        naming_answer(of, (0, 4), none, all_valid()).await.unwrap();
        for (set, code) in refused {
            let r = naming_answer(of, (0, 4), set, no_op()).await;
            assert_eq!(r, err(code), "{of:?}");
        }
    }
}

// ------------------------------------------------------------------ the taxed payment

/// PTX-0033 step 3: for each named party, a key whose stored proof does not verify and one whose record holds only the proof's hash.
#[tokio::test]
async fn tax_key_of_each_named_party_checked() {
    for (case, keys) in [("S0F0A0", 3), ("S0F1A1", 5)] {
        let (st, proof) = tax_vector(case);
        let parties = tax_parties(&st);
        assert_eq!(parties.len(), keys);
        let q = asking_op(&tax_op(&st, false), &st, &proof);
        let l = Lean::new(tax_world(&st, false), all_valid(), &CONFIG);
        l.answer(&q).await.unwrap();
        for i in 0..keys {
            let related = st[1024 + i * PK..1024 + (i + 1) * PK].to_vec();
            // `u8(op) ‖ be32(len) ‖ opTag ‖ id ‖ message ‖ pk ‖ proof`
            let pqz: Pqz = Arc::new(move |x: &[u8]| {
                assert_eq!(x[0], stmt::OP_REGISTER);
                let bad = x[5 + 96..5 + 96 + PK] == related[..];
                Ok(if bad { INVALID } else { VALID })
            });
            let mut hash_only = tax_world(&st, false);
            let version = if i == 0 { 1 } else { 3 };
            let held = hash_only.keys.get_mut(&(parties[i], version));
            held.unwrap().pop.clear();
            for (w, pqz, code) in [
                (tax_world(&st, false), pqz, "POP_INVALID"),
                (hash_only, no_op(), "POP_NOT_STORED"),
            ] {
                let r = Lean::new(w, pqz, &CONFIG).answer(&q).await;
                assert_eq!(r, err(code), "key {i}");
            }
        }
    }
}

/// PTX-0021, by the real proofs of both classes; the verdict under the token's `proofSystemId()` is another one.
#[tokio::test]
async fn tax_verdict_carries_the_tax_id() {
    for (case, opening, base) in [
        ("S0F1A1", false, stmt::PQZL_ID),
        ("S1F1A1", true, stmt::PQZL_SPLIT_ID),
    ] {
        let (st, proof) = tax_vector(case);
        let l = Lean::new(tax_world(&st, opening), real_offchain(), &CONFIG);
        let q = asking_op(&tax_op(&st, opening), &st, &proof);
        let v = l.answer(&q).await.unwrap();
        assert_eq!(v["pqzVerdict"]["proofSystemId"], json!(tax_id(opening)));
        assert_ne!(tax_id(opening), B256::from(base));
        let mut verdict = PqzVerdict {
            proofSystemId: tax_id(opening),
            ..Default::default()
        };
        let digest = verdict_digest(&verdict, CHAIN_UID);
        verdict.proofSystemId = base.into();
        assert_ne!(verdict_digest(&verdict, CHAIN_UID), digest);
    }
}

// ------------------------------------------------------------------ the disclosure

/// The op byte of each kind, the leg's owner's key alone, by the set's real proofs.
#[tokio::test]
async fn disclosure_by_its_kind_over_the_owners_key() {
    let at = stmt::DISC_WORDS * 32;
    for (form, kind, role, owner, op) in [
        ("DISCLOSE-RECEIVER", 1, 2, D, stmt::OP_DISCLOSE_RECEIVER),
        ("DISCLOSE-AUDITOR", 2, 3, AUD, stmt::OP_DISCLOSE_RECEIVER),
    ] {
        let (st, proof) = vector(form, None);
        let token = || {
            let mut w = world(&st, &[]);
            w.blob = blob(false, true, &[C, D]);
            w.keys.insert((owner, 0), key(&st[at..at + PK], &[7; 8]));
            w
        };
        let ops: Arc<Mutex<Vec<u8>>> = Arc::default();
        let (seen, real) = (ops.clone(), real_op());
        let pqz: Pqz = Arc::new(move |i: &[u8]| {
            seen.lock().unwrap().push(i[0]);
            real(i)
        });
        let q = disclosure(&st, &proof, 1, kind, role, owner);
        Lean::new(token(), pqz, &CONFIG).answer(&q).await.unwrap();
        assert_eq!(*ops.lock().unwrap(), [stmt::OP_REGISTER, op], "{form}");
        let mut w = token();
        w.keys.get_mut(&(owner, 0)).unwrap().pk[0] ^= 1;
        let r = Lean::new(w, no_proof(), &CONFIG).answer(&q).await;
        assert_eq!(r, err("KEY_MISMATCH"), "{form}");
    }
}

/// Of a taxed entry the auditor's key is the one the record names; what the record lacks is the view's to refuse, and is refused the
/// same where the view answers.
#[tokio::test]
async fn disclosure_of_a_taxed_entry_by_its_record() {
    let (st, proof) = vector("DISCLOSE-AUDITOR", None);
    let q = disclosure(&st, &proof, 0, 2, 3, AUD);
    let l = Lean::new(
        disclosing(&st, tax_entry(false, true, true), AUD),
        real_op(),
        &CONFIG,
    );
    l.world().auditor = B;
    l.answer(&q).await.unwrap();
    let mut held_by_b = disclosing(&st, tax_entry(false, true, true), B);
    held_by_b.auditor = B;
    let l = Lean::new(held_by_b, no_proof(), &CONFIG);
    assert_eq!(l.answer(&q).await, err("KEY_MISMATCH"));
    // the auditor asks for a fee leg that is not there
    let q = disclosure(&st, &proof, 2, 2, 3, AUD);
    for view_refuses in [true, false] {
        let mut w = disclosing(&st, tax_entry(false, false, true), AUD);
        w.view_refuses = view_refuses;
        let r = Lean::new(w, no_proof(), &CONFIG).answer(&q).await;
        assert_eq!(r, err("STATEMENT_VIEW_REVERTED"), "{view_refuses}");
    }
}

// ------------------------------------------------------------------ the proof's kept answer

/// R30-9: one statement and one proof under op 1 and op 7.
#[tokio::test]
async fn two_entries_with_two_op_bytes_never_share_a_proof_answer() {
    let (q, w) = payment();
    let only_op_1: Pqz = Arc::new(|i: &[u8]| {
        let good = matches!(i[0], stmt::OP_REGISTER | stmt::OP_TRANSFER);
        Ok(if good { VALID } else { INVALID })
    });
    let c = over(w, only_op_1);
    c.l.answer(&q).await.unwrap();
    // another request over the same proof: its answer is kept
    c.l.answer(&later(&q)).await.unwrap();
    assert_eq!(c.counts(), [1, 2, 2]);
    let (st, proof) = paid();
    let seven = asking_op(&multi(A, &[B], true), &st, &proof);
    assert_eq!(c.l.answer(&seven).await, err("VERDICT_ZERO"));
    assert_eq!(n(&c.proofs), 2);
}

/// The proof system is the token's: a kept answer under one is none under another.
#[tokio::test]
async fn two_proof_systems_never_share_a_proof_answer() {
    let (q, w) = payment();
    let c = over(w, all_valid());
    c.l.answer(&q).await.unwrap();
    {
        let mut w = c.l.world();
        (w.opening, w.own, w.psid) = (true, true, stmt::PQZL_SPLIT_ID.into());
    }
    c.l.run(&later(&q)).await.unwrap();
    assert_eq!(n(&c.proofs), 2);
}

// ------------------------------------------------------------------ the result

/// What a service writes to its log while `f` runs.
async fn logged<F: std::future::Future>(f: F) -> (F::Output, String) {
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let to = log.clone();
    let s = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || to.clone())
        .finish();
    let on = tracing::subscriber::set_default(s);
    let out = f.await;
    drop(on);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// VS-0011, step 9: a signature of 40,000 B is measured in the encoding its record has.
#[tokio::test]
async fn result_fits_abi_not_json_signed_for_abi_result_too_large_for_json() {
    let (q, _) = payment();
    let long = |encoding: Encoding| {
        let count = Count::default();
        let key = Signing {
            count: count.clone(),
            len: 40_000,
        };
        let dir = Arc::new(Dir::new());
        let l = Lean::at(&dir, payment().1, all_valid(), &CONFIG, key, |s| s);
        let q = q.clone();
        async move {
            let (r, log) = logged(encoded(&l, &q, encoding)).await;
            assert_eq!((n(&count), l.left(&q).await.as_ref()), (1, Some(&r)));
            (r.result.unwrap(), log)
        }
    };
    let filling = [LONG; 32];
    let (kept, _) = long(Encoding::Abi).await;
    assert!(kept.len() <= 64 * 1024 && kept.windows(32).any(|w| w == filling));
    let (kept, log) = long(Encoding::Json).await;
    let kept = String::from_utf8(kept).unwrap();
    let v: Value = serde_json::from_str(&kept).unwrap();
    assert_eq!(v["refusal"]["code"], "RESULT_TOO_LARGE");
    assert!(log.contains("pqz verdict signed"), "the log is read: {log}");
    let sig = hex::encode(filling);
    assert!(!kept.contains(&sig) && !log.contains(&sig));
}
