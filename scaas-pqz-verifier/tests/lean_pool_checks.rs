// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 14: the pool entries through steps 4 to 9 (VS-0003, VS-0018, VS-0080 "Pool"): who may ask, by the token's own records;
//! the ragequit's `poolAuth`; the sink key; every key of the statement, and the keys a later step will name.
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
use pqz_ffi::stmt::pool::{Flags, PoolName};
use pqz_ffi::{stmt, INVALID};
use world::*;

const DEPOSITOR: B256 = A;
const RECIPIENT: B256 = B;
/// The auditor of the epoch before the token's.
const PAST: B256 = B256::repeat_byte(0xaf);
const RELAYER: Address = address!("00000000000000000000000000000000000e1a7e");
const EPOCH_NOW: u32 = 4;

/// A key of nobody else's: `PK` bytes of `n`.
fn pk(n: u8) -> Vec<u8> {
    vec![n; PK]
}

fn sink() -> Vec<u8> {
    pqz_ffi::pool::sink_key(&CHAIN_UID.0).unwrap()
}

/// `ua`'s key at `version`, which becomes its current one.
fn hold(w: &mut World, ua: B256, version: u64, pk: &[u8]) {
    w.keys.insert((ua, version), key(pk, &[pk[0]; 8]));
    w.current.insert(ua, version);
}

/// The object of `q`'s operation that holds its named fields.
fn args(q: &mut Value) -> &mut Value {
    let args = q["op"]["args"].as_object_mut().unwrap();
    let mut k = ["n", "w", "b", "r", "l", "t"].into_iter();
    let k = k.find(|k| args.contains_key(*k)).unwrap();
    &mut args[k]
}

fn nf(q: &Value) -> B256 {
    let mut q = q.clone();
    let n = &args(&mut q)["nullifier"];
    let w = ["w0", "w1"].map(|w| n[w].as_str().unwrap().parse().unwrap());
    nf_key(&PqzPoolDigest { w0: w[0], w1: w[1] })
}

/// A request of `entry` that gets its verdict, on the chain where it does: the depositor's at version 5, the recipient's at 6, the
/// auditor's at 7, one key each; the auditor's copy where the relation has one; the records of the step before.
fn case(entry: &str) -> (Value, World) {
    let relation = |name| RELATIONS.iter().find(|r| r.0 == name).unwrap().1;
    let (mine, his, aud, fee, tax) = (pk(1), pk(2), pk(3), pk(4), pk(5));
    let audited = |n: PoolName, keys: &[(&str, &[u8])]| statement(n, AUDITED, keys);
    let st = match entry {
        HIDDEN => {
            let mut st = hidden(true);
            for (i, k) in [&mine, &sink(), &aud].into_iter().enumerate() {
                st[640 + i * PK..][..PK].copy_from_slice(k);
            }
            st[32 * stmt::H_FROM..][..32].copy_from_slice(&DEPOSITOR[..]);
            st
        }
        COMPLETE => statement(PoolName::NoteIn, NONE, &[("pk_pool", &sink())]),
        WITHDRAW | STEP_A => statement(relation(entry), Flags { l: true, ..NONE }, &[]),
        WITHDRAW_HIDDEN => audited(PoolName::WithdrawHidden, &[("pk_R", &his), ("pk_a", &aud)]),
        STEP_B => audited(PoolName::NoteOut, &[("pk_R", &his), ("pk_a", &aud)]),
        RAGEQUIT => audited(PoolName::RagequitHid, &[("pk_D", &mine), ("pk_a", &aud)]),
        LINK => statement(PoolName::Link, NONE, &[("pk_a", &aud)]),
        PAY_TAX => audited(
            PoolName::NoteOutTaxFee,
            &[
                ("pk_payee", &his),
                ("pk_tax", &tax),
                ("pk_fee", &fee),
                ("pk_a", &aud),
            ],
        ),
        _ => unreachable!(),
    };
    let mut q = asking(entry, &st, b"proof");
    let a = args(&mut q);
    for (f, v) in [
        ("depositor", json!(DEPOSITOR)),
        ("fromUA", json!(DEPOSITOR)),
        ("recipient", json!(RECIPIENT)),
        ("relayer", json!(RELAYER)),
        ("keyVersion", json!("5")),
        ("recipientKeyVersion", json!("6")),
        ("payeeKeyVersion", json!("6")),
        ("feePayee", json!(C)),
        ("feeKeyVersion", json!("8")),
        ("taxAccount", json!(D)),
        ("taxKeyVersion", json!("9")),
        ("depositNo", json!("17")),
    ] {
        if a.get(f).is_some() {
            a[f] = v;
        }
    }
    let mut w = pool_world(&st);
    for (ua, v, k) in [
        (DEPOSITOR, 5, mine),
        (RECIPIENT, 6, his),
        (AUD, 7, aud),
        (C, 8, fee),
        (D, 9, tax),
    ] {
        hold(&mut w, ua, v, &k);
    }
    (w.audits, w.auditor_epoch) = (2, EPOCH_NOW);
    let deposit = PqzPoolDepositRecord {
        depositor: DEPOSITOR,
        ..Default::default()
    };
    w.deposits.insert(17, deposit);
    if [STEP_B, PAY_TAX, LINK].contains(&entry) {
        let k = nf(&q);
        let step = PqzPoolStepARecord {
            recipient: RECIPIENT,
            auditorEpoch: EPOCH_NOW,
            ..Default::default()
        };
        if entry == LINK {
            let spend = PqzPoolNullifierRecord {
                recipient: RECIPIENT,
                ..Default::default()
            };
            let link = PqzPoolLinkRecord {
                auditorEpoch: EPOCH_NOW,
                ..Default::default()
            };
            w.spends.insert(k, spend);
            w.links.insert(k, link);
        } else {
            w.steps.insert(k, step);
        }
    }
    let subject = match entry {
        HIDDEN | COMPLETE | RAGEQUIT => DEPOSITOR,
        _ => RECIPIENT,
    };
    (by(q, subject), w)
}

const ALL: [&str; 9] = [
    HIDDEN,
    COMPLETE,
    WITHDRAW,
    STEP_A,
    WITHDRAW_HIDDEN,
    STEP_B,
    RAGEQUIT,
    LINK,
    PAY_TAX,
];

async fn answer(w: World, q: &Value) -> Result<Value, String> {
    Lean::new(w, all_valid(), &POOL).answer(q).await
}

/// `case(entry)` with `change`: `want`, beside the case itself, which is signed.
async fn changed(entry: &str, change: impl Fn(&mut Value, &mut World), want: &str) {
    let (mut q, mut w) = case(entry);
    change(&mut q, &mut w);
    assert_eq!(answer(w, &q).await.err().as_deref(), Some(want), "{entry}");
    let (q, w) = case(entry);
    assert!(answer(w, &q).await.is_ok(), "{entry}: control");
}

/// `R_REG` holds for every key but those of the bytes `bad`.
fn no_rreg(bad: &'static [u8]) -> Pqz {
    Arc::new(move |i: &[u8]| {
        let of = 5 + 96;
        if i[0] == stmt::OP_REGISTER && bad.iter().any(|b| i[of..of + PK] == pk(*b)[..]) {
            return Ok(INVALID);
        }
        Ok(VALID)
    })
}

// ------------------------------------------------------------------ the verdict of each entry

#[tokio::test]
async fn step_1_verdict_carries_the_value_id_op_8_the_pool_id() {
    for (entry, id) in [
        (HIDDEN, B256::from(stmt::PQZL_ID)),
        (COMPLETE, pool_ids(8)[0]),
    ] {
        let (q, w) = case(entry);
        let v = answer(w, &q).await.unwrap();
        assert_eq!(v["pqzVerdict"]["proofSystemId"], json!(id), "{entry}");
    }
}

#[tokio::test]
async fn op_17_verdict_carries_the_pool_tax_id() {
    let (q, w) = case(PAY_TAX);
    let v = answer(w, &q).await.unwrap();
    assert_eq!(v["pqzVerdict"]["proofSystemId"], json!(pool_ids(17)[0]));
}

/// The signature of the subject says nothing of the proof: the checker's no is the answer, over the entry's own op byte.
#[tokio::test]
async fn per_pool_entry_valid_auth_over_an_invalid_proof_is_verdict_zero() {
    // the service's start: before it a pool input is a fault of the node, never a verdict
    pqz_ffi::pool::init().unwrap();
    for entry in ALL {
        let (q, w) = case(entry);
        assert!(answer(w, &q).await.is_ok(), "{entry}: control");
        let op = RELATIONS.iter().find(|r| r.0 == entry).map_or(1, |r| r.2);
        let checked = Arc::new(Mutex::new(Vec::new()));
        let kept = checked.clone();
        let pqz: Pqz = Arc::new(move |i: &[u8]| {
            if i[0] == stmt::OP_REGISTER {
                return Ok(VALID);
            }
            kept.lock().unwrap().push(i[0]);
            scaas_pqz_verifier::offchain(i)
        });
        let l = Lean::new(case(entry).1, pqz, &POOL);
        let got = l.answer(&q).await.err();
        assert_eq!(got.as_deref(), Some("VERDICT_ZERO"), "{entry}");
        assert_eq!(*checked.lock().unwrap(), [op], "{entry}");
    }
}

#[tokio::test]
async fn statement_differing_in_the_fee_word_is_statement_mismatch() {
    let fee = |_: &mut Value, w: &mut World| {
        let at = offset(&w.statement, 9, "fee");
        w.statement[at + 7] ^= 1;
    };
    changed(WITHDRAW, fee, "STATEMENT_MISMATCH").await;
}

#[tokio::test]
async fn statement_differing_in_the_context_word_is_statement_mismatch() {
    for (entry, _, op) in RELATIONS {
        let ctx = |_: &mut Value, w: &mut World| {
            let at = offset(&w.statement, op, "ctx");
            w.statement[at + 31] ^= 1;
        };
        changed(entry, ctx, "STATEMENT_MISMATCH").await;
    }
}

// ------------------------------------------------------------------ step 4: who may ask

#[tokio::test]
async fn step_2_by_the_recorded_depositor_accepted() {
    let other = |q: &mut Value, _: &mut World| *q = by(q.clone(), RECIPIENT);
    changed(COMPLETE, other, "SUBJECT_MISMATCH").await;
    let none = |_: &mut Value, w: &mut World| w.deposits.clear();
    changed(COMPLETE, none, "SUBJECT_MISMATCH").await;
}

#[tokio::test]
async fn step_2_carrying_pool_auth_refused() {
    let moved = |q: &mut Value, _: &mut World| {
        let sig = q["requestSig"].take();
        q.as_object_mut().unwrap().remove("requestSig");
        q["poolAuth"] = sig;
    };
    changed(COMPLETE, moved, "BAD_REQUEST").await;
}

/// The lean rule: that the deposit is complete already is the token's to refuse.
#[tokio::test]
async fn consumed_deposit_is_signed() {
    let (q, mut w) = case(COMPLETE);
    w.deposits.get_mut(&17).unwrap().status = 2;
    assert!(answer(w, &q).await.is_ok());
    for entry in [STEP_B, PAY_TAX] {
        let (q, mut w) = case(entry);
        w.steps.get_mut(&nf(&q)).unwrap().consumed = true;
        assert!(answer(w, &q).await.is_ok(), "{entry}");
    }
}

/// The relayer the operation names, as a native id, or the recipient; the note's owner is no party, nor is a relayer not named.
#[tokio::test]
async fn public_withdraw_by_neither_relayer_nor_recipient() {
    for entry in [WITHDRAW, STEP_A, WITHDRAW_HIDDEN] {
        let (q, w) = case(entry);
        let relayed = by(q, RELAYER.into_word());
        assert!(answer(w, &relayed).await.is_ok(), "{entry}: the relayer");
        let owner = |q: &mut Value, _: &mut World| *q = by(q.clone(), DEPOSITOR);
        changed(entry, owner, "SUBJECT_MISMATCH").await;
        let open = |q: &mut Value, _: &mut World| {
            args(q)["relayer"] = json!(Address::ZERO);
            *q = by(q.clone(), B256::ZERO);
        };
        changed(entry, open, "SUBJECT_MISMATCH").await;
    }
}

const LATER: [&str; 2] = [STEP_B, LINK];

/// A record's recipient or the relayer named.
async fn by_the_recorded_recipient(entry: &str) {
    let (q, w) = case(entry);
    assert!(answer(w, &q).await.is_ok(), "{entry}: the recipient");
    let (q, w) = case(entry);
    let relayed = by(q, RELAYER.into_word());
    assert!(answer(w, &relayed).await.is_ok(), "{entry}: the relayer");
}

#[tokio::test]
async fn step_b_and_link_by_the_recorded_recipient_accepted() {
    for entry in LATER {
        by_the_recorded_recipient(entry).await;
    }
}

#[tokio::test]
async fn op_17_by_the_recorded_recipient_accepted() {
    by_the_recorded_recipient(PAY_TAX).await;
}

#[tokio::test]
async fn step_b_and_link_by_another_ua() {
    for entry in LATER.into_iter().chain([PAY_TAX]) {
        let other = |q: &mut Value, _: &mut World| *q = by(q.clone(), DEPOSITOR);
        changed(entry, other, "SUBJECT_MISMATCH").await;
    }
}

#[tokio::test]
async fn step_b_and_link_with_no_record() {
    for entry in LATER.into_iter().chain([PAY_TAX]) {
        let none = |_: &mut Value, w: &mut World| {
            w.steps.clear();
            w.spends.clear();
        };
        changed(entry, none, "SUBJECT_MISMATCH").await;
    }
}

/// `poolAuth` is over the operation and the proof: either moved after the signature, the registry refuses it.
#[tokio::test]
async fn ragequit_signature_covers_the_operation_and_the_proof() {
    let amount = |q: &mut Value, _: &mut World| args(q)["amount"] = json!("9");
    changed(RAGEQUIT, amount, "SUBJECT_SIG_INVALID").await;
    let proof = |q: &mut Value, _: &mut World| q["proof"] = json!("0x00");
    changed(RAGEQUIT, proof, "SUBJECT_SIG_INVALID").await;
}

// ------------------------------------------------------------------ step 7: the sink key and the statement's keys

/// A key of the sink's place that a record would answer for is still not the sink's.
#[tokio::test]
async fn sink_key_not_the_seeds_expansion_is_key_sink_mismatch() {
    for (entry, at) in [(HIDDEN, 640 + PK), (COMPLETE, 0)] {
        let other = |q: &mut Value, w: &mut World| {
            let at = at.max(if entry == COMPLETE {
                offset(&w.statement, 8, "pk_pool")
            } else {
                0
            });
            w.statement[at..at + PK].copy_from_slice(&pk(2));
            let subject = word(&q["subject"]);
            q["statement"] = json!(hx(&w.statement));
            *q = by(q.clone(), subject);
        };
        changed(entry, other, "KEY_SINK_MISMATCH").await;
    }
}

/// Every key a statement names, by the field it stands in: its owner's record, the version the operation or the registry names.
#[tokio::test]
async fn every_key_of_a_pool_statement_is_checked() {
    let named: [(&str, &[u8]); 5] = [
        (HIDDEN, &[1, 3]),
        (WITHDRAW_HIDDEN, &[2, 3]),
        (STEP_B, &[2, 3]),
        (RAGEQUIT, &[1, 3]),
        (LINK, &[3]),
    ];
    for (entry, keys) in named {
        each_key(entry, keys).await;
    }
}

#[tokio::test]
async fn op_17_key_of_each_named_party_checked() {
    each_key(PAY_TAX, &[2, 3, 4, 5]).await;
}

/// The keys of `entry` are those of the bytes `keys`: one whose `R_REG` fails is `POP_INVALID`, one another UA owns is
/// refused, and no other key of the world matters.
async fn each_key(entry: &str, keys: &[u8]) {
    static BAD: [[u8; 1]; 6] = [[0], [1], [2], [3], [4], [5]];
    for n in 1..=5 {
        let (q, w) = case(entry);
        let l = Lean::new(w, no_rreg(&BAD[n as usize]), &POOL);
        let got = l.answer(&q).await;
        if keys.contains(&n) {
            assert_eq!(got.err().as_deref(), Some("POP_INVALID"), "{entry}: {n}");
            let (q, mut w) = case(entry);
            w.owner.insert(pqz_key_hash(&pk(n)), LISTED);
            let got = answer(w, &q).await.err();
            assert_eq!(got.as_deref(), Some("KEY_OWNED_ELSEWHERE"), "{entry}: {n}");
        } else {
            assert!(got.is_ok(), "{entry}: {n}");
        }
    }
}

/// Without the auditor's copy no auditor's key is asked for; a payout without the fee leg names no fee payee's.
#[tokio::test]
async fn forms_without_the_copy_name_no_auditor() {
    let (his, tax) = (pk(2), pk(5));
    for (entry, st) in [
        (
            STEP_B,
            statement(PoolName::NoteOut, NONE, &[("pk_R", &his)]),
        ),
        (RAGEQUIT, statement(PoolName::RagequitPub, NONE, &[])),
        (
            PAY_TAX,
            statement(
                PoolName::NoteOutTax,
                NONE,
                &[("pk_payee", &his), ("pk_tax", &tax)],
            ),
        ),
    ] {
        let (mut q, mut w) = case(entry);
        w.statement = st.clone();
        q["statement"] = json!(hx(&st));
        let subject = word(&q["subject"]);
        let q = by(q, subject);
        let l = Lean::new(w, no_rreg(&[1, 3, 4]), &POOL);
        assert!(l.answer(&q).await.is_ok(), "{entry}");
    }
}

/// A later step's copy goes to the auditor of the epoch on record, whom only the token's storage still names after a replacement.
#[tokio::test]
async fn auditor_of_the_recorded_epoch() {
    for (entry, _, op) in RELATIONS {
        if ![STEP_B, PAY_TAX, LINK].contains(&entry) {
            continue;
        }
        let past = |epoch: u32| {
            let (mut q, mut w) = case(entry);
            let k = nf(&q);
            if let Some(r) = w.steps.get_mut(&k) {
                r.auditorEpoch = epoch;
            }
            if let Some(r) = w.links.get_mut(&k) {
                r.auditorEpoch = epoch;
            }
            w.auditors.insert(2, PAST);
            hold(&mut w, PAST, 1, &pk(6));
            let at = offset(&w.statement, op, "pk_a");
            w.statement[at..at + PK].copy_from_slice(&pk(6));
            q["statement"] = json!(hx(&w.statement));
            (by(q, RECIPIENT), w)
        };
        let (q, w) = past(2);
        assert!(answer(w, &q).await.is_ok(), "{entry}: epoch 2");
        // the token's auditor of today holds another key
        let (q, w) = past(EPOCH_NOW);
        let got = answer(w, &q).await.err();
        assert_eq!(got.as_deref(), Some("KEY_MISMATCH"), "{entry}: now");
        // no record can hold an epoch the token has not reached: the node's answers do not fit together
        let (q, w) = past(EPOCH_NOW + 1);
        let l = Lean::new(w, all_valid(), &POOL);
        let got = l.answer(&q).await.err();
        assert_eq!(got.as_deref(), Some("RPC_UNAVAILABLE"), "{entry}: ahead");
    }
}

// ------------------------------------------------------------------ the keys of the step after (VS-0080, S-4, R-3)

/// A spend whose next step names a key that has no valid `R_REG` gets no verdict.
async fn next_key(entry: &str, bad: &'static [u8]) {
    let (q, w) = case(entry);
    let l = Lean::new(w, no_rreg(bad), &POOL);
    let got = l.answer(&q).await.err();
    assert_eq!(got.as_deref(), Some("POP_INVALID"), "{entry}");
}

#[tokio::test]
async fn step_a_recipient_key_with_a_failing_r_reg_is_pop_invalid() {
    next_key(STEP_A, &[2]).await;
}

#[tokio::test]
async fn step_a_auditor_key_with_a_failing_r_reg_is_pop_invalid() {
    next_key(STEP_A, &[3]).await;
}

/// Both keys valid, and nobody else's asked for.
#[tokio::test]
async fn step_a_with_valid_keys_signed() {
    let (q, w) = case(STEP_A);
    let l = Lean::new(w, no_rreg(&[1, 4, 5]), &POOL);
    assert!(l.answer(&q).await.is_ok());
}

/// The key on record is what is held: a recipient without one has no step B.
#[tokio::test]
async fn step_a_recipient_without_a_key_is_key_not_stored() {
    let none = |_: &mut Value, w: &mut World| {
        w.keys.retain(|k, _| k.0 != RECIPIENT);
    };
    changed(STEP_A, none, "KEY_NOT_STORED").await;
}

fn asked_for_the_auditor(l: &Lean) -> bool {
    let w = l.world();
    let c = T::auditorUACall::SELECTOR;
    w.calls.contains(&(TOKEN, c))
}

#[tokio::test]
async fn step_a_on_a_none_token_reads_no_auditor_key() {
    for (mode, read) in [(0, false), (1, true), (2, true)] {
        let (q, mut w) = case(STEP_A);
        w.audits = mode;
        let l = Lean::new(w, no_rreg(&[3]), &POOL);
        let got = l.answer(&q).await;
        assert_eq!(got.is_ok(), !read, "mode {mode}");
        assert_eq!(asked_for_the_auditor(&l), read, "mode {mode}");
    }
}

#[tokio::test]
async fn step_a_keys_read_at_the_pinned_block() {
    let (q, mut w) = case(STEP_A);
    w.nodes = 2;
    let l = Lean::new(w, all_valid(), &POOL);
    assert!(l.answer(&q).await.is_ok());
    assert!(asked_for_the_auditor(&l));
    let w = l.world();
    let current = w
        .calls
        .iter()
        .filter(|c| c.1 == R::pqzScopedKeyOfCall::SELECTOR);
    assert_eq!(current.count(), 2, "the recipient's and the auditor's");
    assert!(w.seen.iter().all(|s| *s == w.seen[0]), "{:?}", w.seen);
}

/// A rotation after step A's block stops step B, not the verdict that stands; the next valid key lets step B through.
#[tokio::test]
async fn recipient_rotating_after_step_a_stops_step_b_until_a_valid_key() {
    let (a, w) = case(STEP_A);
    let l = Lean::new(w, no_rreg(&[8]), &POOL);
    let first = l.answer(&a).await.unwrap();

    let (b, step) = case(STEP_B);
    let to_step_b = |version: u64, n: u8| {
        let (mut q, mut st) = (b.clone(), step.statement.clone());
        let at = offset(&st, 11, "pk_R");
        st[at..at + PK].copy_from_slice(&pk(n));
        args(&mut q)["recipientKeyVersion"] = json!(version.to_string());
        q["statement"] = json!(hx(&st));
        let mut w = l.world();
        hold(&mut w, RECIPIENT, version, &pk(n));
        (w.statement, w.steps) = (st, step.steps.clone());
        by(q, RECIPIENT)
    };
    let q = to_step_b(7, 8);
    assert_eq!(l.answer(&q).await.err().as_deref(), Some("POP_INVALID"));
    assert_eq!(
        l.answer(&a).await.unwrap(),
        first,
        "step A's verdict stands"
    );
    let q = to_step_b(8, 9);
    assert!(l.answer(&q).await.is_ok());
}

#[tokio::test]
async fn linked_withdraw_with_a_failing_auditor_key_is_pop_invalid() {
    next_key(WITHDRAW, &[3]).await;
}

#[tokio::test]
async fn linked_withdraw_with_a_valid_auditor_key_signed() {
    let (q, w) = case(WITHDRAW);
    let l = Lean::new(w, no_rreg(&[1, 2, 4, 5]), &POOL);
    assert!(l.answer(&q).await.is_ok());
    assert!(asked_for_the_auditor(&l));
}

#[tokio::test]
async fn withdraw_with_a_zero_link_commit_reads_no_auditor_key() {
    let (mut q, w) = case(WITHDRAW);
    args(&mut q)["linkCommit"] = json!({"w0": "0", "w1": "0"});
    let l = Lean::new(w, no_rreg(&[3]), &POOL);
    assert!(l.answer(&by(q, RECIPIENT)).await.is_ok());
    assert!(!asked_for_the_auditor(&l));
}
