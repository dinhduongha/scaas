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
use pqz_ffi::stmt::pool::PoolName;
use pqz_ffi::{stmt, INVALID};
use world::*;

const ALL: [&str; 13] = [
    HIDDEN,
    COMPLETE,
    WITHDRAW,
    STEP_A,
    WITHDRAW_HIDDEN,
    STEP_B,
    RAGEQUIT,
    LINK,
    PAY_TAX,
    WITHDRAW_HIDDEN_2,
    STEP_A_2,
    STEP_B_2,
    PAY_TAX_2,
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

/// SAU-0073: a payout with a second auditor under its own id, step A under the built pool id.
#[tokio::test]
async fn second_auditor_verdicts_carry_their_own_ids() {
    for (entry, op) in [
        (STEP_A_2, 9),
        (STEP_B_2, 20),
        (WITHDRAW_HIDDEN_2, 21),
        (PAY_TAX_2, 22),
    ] {
        let (q, w) = case(entry);
        let v = answer(w, &q).await.unwrap();
        let id = json!(pool_ids(op)[0]);
        assert_eq!(v["pqzVerdict"]["proofSystemId"], id, "{entry}");
    }
}

/// A step A's record is one kind's: a later step asked by the other kind's entry finds none, so nobody is its party.
#[tokio::test]
async fn a_step_b_takes_no_step_a_of_the_other_kind() {
    for (entry, other) in [(STEP_B, STEP_B_2), (PAY_TAX, PAY_TAX_2)] {
        for (entry, other) in [(entry, other), (other, entry)] {
            let theirs = |q: &mut Value, w: &mut World| {
                let (key, (_, o)) = (nf(q), case(other));
                w.steps = HashMap::new();
                w.second_steps = HashMap::new();
                w.steps.extend(o.steps.into_values().map(|s| (key, s)));
                let s = o.second_steps.into_values().map(|s| (key, s));
                w.second_steps.extend(s);
            };
            changed(entry, theirs, "SUBJECT_MISMATCH").await;
        }
    }
}

/// The four payouts with C, the three whose statement holds C's key behind step A.
const SECONDS: [&str; 4] = [STEP_A_2, STEP_B_2, WITHDRAW_HIDDEN_2, PAY_TAX_2];

/// `ua` is the second auditor of `entry`'s case `(q, w)`, where the payout names it: in the request, or in its step A's record; its
/// key at `version`, which the statement holds as the token's view loads it.
fn second_is(entry: &str, q: &mut Value, w: &mut World, ua: B256, version: u64) {
    let holder = if entry == PAY_TAX_2 { "b" } else { "a" };
    let args = &mut q["op"]["args"][holder];
    if [STEP_A_2, WITHDRAW_HIDDEN_2].contains(&entry) {
        args["secondAuditorUA"] = json!(ua);
    }
    if entry != STEP_A_2 {
        args["secondAuditorKeyVersion"] = json!(version.to_string());
        let op = RELATIONS.iter().find(|r| r.0 == entry).unwrap().2;
        let at = offset(&w.statement, op, "pk_c");
        if let Some(k) = w.keys.get(&(ua, version)).filter(|k| k.pk.len() == PK) {
            w.statement[at..at + PK].copy_from_slice(&k.pk);
        }
        q["statement"] = json!(hx(&w.statement));
    }
    for r in w.second_steps.values_mut() {
        r.secondAuditorUA = ua;
    }
    *q = by(q.clone(), RECIPIENT);
}

/// `case(entry)` with `change`: refused by `class` and the contract's error `name` in the detail, all of it read at one block and
/// before any proof is looked at; beside the case itself, which is signed.
async fn second_refused(
    entry: &str,
    change: impl Fn(&mut Value, &mut World),
    class: &str,
    name: &str,
) {
    let (q, w) = case(entry);
    assert!(answer(w, &q).await.is_ok(), "{entry}: control");
    let (mut q, mut w) = case(entry);
    change(&mut q, &mut w);
    let l = Lean::new(w, no_proof(), &POOL);
    let r = l.run(&q).await.unwrap();
    assert_eq!(result(&r).err().as_deref(), Some(class), "{entry}: {name}");
    let v: Value = serde_json::from_slice(&r.result.unwrap()).unwrap();
    let detail = v["refusal"]["detail"].as_str().unwrap();
    assert!(detail.contains(name), "{entry}: {name}: {detail}");
    let w = l.world();
    assert!(w.seen.iter().all(|s| *s == w.seen[0]), "{:?}", w.seen);
}

/// SAU-0004 at the payouts, whose views check no state: no key of C's, or none of the set's length, is the landing's
/// `SecondAuditorKeyMissing`, at step A too, which names no version.
#[tokio::test]
async fn second_auditor_without_a_usable_key() {
    let (class, name) = ("SECOND_AUDITOR_REFUSED", "SecondAuditorKeyMissing");
    for entry in SECONDS {
        let none = |_: &mut Value, w: &mut World| {
            w.keys.retain(|k, _| k.0 != SECOND);
        };
        second_refused(entry, none, class, name).await;
        let short = |_: &mut Value, w: &mut World| {
            w.keys.insert((SECOND, 10), key(&pk(7)[1..], &[7; 8]));
        };
        second_refused(entry, short, class, name).await;
    }
}

/// A version of C's key that is not its current one is the landing's `SecondAuditorKeyMoved`, although its record still stands and the
/// view builds the request's own statement from it; the current one is signed, and a step A names none.
#[tokio::test]
async fn second_auditor_key_at_another_version_than_the_current() {
    let rotated = |w: &mut World| hold(w, SECOND, 11, &pk(8));
    for entry in [STEP_B_2, WITHDRAW_HIDDEN_2, PAY_TAX_2] {
        let (class, name) = ("SECOND_AUDITOR_KEY_MOVED", "SecondAuditorKeyMoved");
        let past = |_: &mut Value, w: &mut World| rotated(w);
        second_refused(entry, past, class, name).await;
        let ahead = |q: &mut Value, w: &mut World| second_is(entry, q, w, SECOND, 11);
        second_refused(entry, ahead, class, name).await;
    }
    for entry in SECONDS {
        let (mut q, mut w) = case(entry);
        rotated(&mut w);
        second_is(entry, &mut q, &mut w, SECOND, 11);
        assert!(answer(w, &q).await.is_ok(), "{entry}: the current one");
    }
}

/// C is none of the payout's other parties: the payee, the token's auditor, and of a taxed payout the tax account and the fee payee.
#[tokio::test]
async fn second_auditor_who_is_another_party() {
    for entry in SECONDS {
        let mut parties = vec![(RECIPIENT, 6), (AUD, 7)];
        if entry == PAY_TAX_2 {
            parties.extend([(D, 9), (C, 8)]);
        }
        for (ua, version) in parties {
            let party = |q: &mut Value, w: &mut World| second_is(entry, q, w, ua, version);
            let name = "SecondAuditorAsParty";
            second_refused(entry, party, "STATEMENT_VIEW_REVERTED", name).await;
        }
    }
}

/// The token's auditor is the one of the epoch the payout's copy is for: on record at a step B, today's at a step A, none without one.
#[tokio::test]
async fn second_auditor_and_the_auditor_of_the_epoch() {
    for (entry, op) in [(STEP_B_2, 20), (PAY_TAX_2, 22)] {
        let past = |q: &mut Value, w: &mut World| {
            w.second_steps
                .values_mut()
                .for_each(|r| r.stepA.auditorEpoch = 2);
            w.auditors.insert(2, PAST);
            hold(w, PAST, 1, &pk(6));
            let at = offset(&w.statement, op, "pk_a");
            w.statement[at..at + PK].copy_from_slice(&pk(6));
            second_is(entry, q, w, AUD, 7);
        };
        let (mut q, mut w) = case(entry);
        past(&mut q, &mut w);
        assert!(answer(w, &q).await.is_ok(), "{entry}: today's auditor");
        let his = |q: &mut Value, w: &mut World| {
            past(q, w);
            second_is(entry, q, w, PAST, 1);
        };
        let (class, name) = ("STATEMENT_VIEW_REVERTED", "SecondAuditorAsParty");
        second_refused(entry, his, class, name).await;
    }
    let (mut q, mut w) = case(STEP_A_2);
    second_is(STEP_A_2, &mut q, &mut w, AUD, 7);
    w.audits = 0;
    assert!(answer(w, &q).await.is_ok(), "a token without an auditor");
}

/// Where the request names C, it names one: step A and the payout in one step.
#[tokio::test]
async fn second_auditor_of_zero() {
    for entry in [STEP_A_2, WITHDRAW_HIDDEN_2] {
        let zero = |q: &mut Value, w: &mut World| second_is(entry, q, w, B256::ZERO, 0);
        let (class, name) = ("STATEMENT_VIEW_REVERTED", "SecondAuditorRequired");
        second_refused(entry, zero, class, name).await;
    }
}

/// The contract's order: C's key, its version, then the parties.
#[tokio::test]
async fn second_auditor_refusals_in_the_contracts_order() {
    for entry in [STEP_B_2, WITHDRAW_HIDDEN_2, PAY_TAX_2] {
        let moved = |q: &mut Value, w: &mut World| second_is(entry, q, w, RECIPIENT, 5);
        let (class, name) = ("SECOND_AUDITOR_KEY_MOVED", "SecondAuditorKeyMoved");
        second_refused(entry, moved, class, name).await;
    }
    for entry in SECONDS {
        let none = |q: &mut Value, w: &mut World| {
            second_is(entry, q, w, RECIPIENT, 6);
            w.keys.retain(|k, _| k.0 != RECIPIENT);
        };
        let (class, name) = ("SECOND_AUDITOR_REFUSED", "SecondAuditorKeyMissing");
        second_refused(entry, none, class, name).await;
    }
}

/// SAU-0021: a relation of the opening tokens alone is refused on a token whose own flag is off, and taken where it is on.
#[tokio::test]
async fn opening_only_relation_refused_without_the_opening() {
    let all = stmt::pool::variants();
    let only = all.filter(|&(n, f)| stmt::pool::opening_only(&stmt::pool::op_tag(n, f)));
    let mut met = 0;
    for (n, f) in only {
        assert_eq!(n.op(), 22);
        let mut st = blank(stmt::pool::stmt_len(n, f), pool_ids(22)[0].0);
        st[..32].copy_from_slice(&stmt::pool::op_tag(n, f));
        // C's, which the view loads
        let at = offset(&st, 22, "pk_c");
        st[at..at + PK].copy_from_slice(&pk(7));
        let (mut q, mut w) = case(PAY_TAX_2);
        q["statement"] = json!(hx(&st));
        let q = by(q, RECIPIENT);
        w.statement = st.clone();
        let got = answer(w, &q).await.err();
        assert_eq!(got.as_deref(), Some("PROOF_SYSTEM"), "{n:?}");
        // past step 3 on an opening token: no other key of this statement is anybody's
        let mut w = case(PAY_TAX_2).1;
        (w.statement, w.opening) = (st, true);
        let got = answer(w, &q).await.err();
        assert_eq!(got.as_deref(), Some("KEY_MISMATCH"), "{n:?}");
        met += 1;
    }
    // the one set with such a tag (SAU-0028)
    assert_eq!(met > 0, stmt::SET == "n2048-kmax1024");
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
    for entry in [
        WITHDRAW,
        STEP_A,
        WITHDRAW_HIDDEN,
        STEP_A_2,
        WITHDRAW_HIDDEN_2,
    ] {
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

/// A step A's record names its recipient; its nullifier's record names none, as the token writes them (`spendStepA`, `checkLink`).
#[tokio::test]
async fn link_of_a_step_a_by_the_step_a_recipient_accepted() {
    let two_steps = |w: &mut World, k: B256, kind: u8| {
        let spend = PqzPoolNullifierRecord {
            kind,
            ..Default::default()
        };
        let step = PqzPoolStepARecord {
            recipient: RECIPIENT,
            ..Default::default()
        };
        w.spends.insert(k, spend);
        w.steps.insert(k, step);
    };
    let (q, mut w) = case(LINK);
    two_steps(&mut w, nf(&q), 3);
    assert!(answer(w, &q).await.is_ok());
    let not_a_step_a = |q: &mut Value, w: &mut World| two_steps(w, nf(q), 1);
    changed(LINK, not_a_step_a, "SUBJECT_MISMATCH").await;
    let by_another = |q: &mut Value, w: &mut World| {
        two_steps(w, nf(q), 3);
        *q = by(q.clone(), DEPOSITOR);
    };
    changed(LINK, by_another, "SUBJECT_MISMATCH").await;
}

/// PQP-0008: a nullifier's word with a lane of `q` or more is none, and no node is asked about it.
#[tokio::test]
async fn nullifier_over_q_refused_before_any_read() {
    let with = |entry: &str, w: &str, lane: usize, v: u64| {
        let (mut q, world) = case(entry);
        let word = U256::from(v) << (64 * lane);
        args(&mut q)["nullifier"][w] = json!(word.to_string());
        (q, world)
    };
    let mut carrying = 0;
    for entry in ALL {
        if args(&mut case(entry).0).get("nullifier").is_none() {
            continue;
        }
        carrying += 1;
        for w in ["w0", "w1"] {
            for lane in 0..4 {
                let (q, world) = with(entry, w, lane, stmt::Q);
                let l = Lean::new(world, all_valid(), &POOL);
                assert_eq!(l.ask(&q).await, Err("BAD_REQUEST"), "{entry} {w} {lane}");
                assert_eq!(l.asked(), 0);
                let (q, _) = with(entry, w, lane, stmt::Q - 1);
                let admitted = l.svc.admit(&decoded(&q).unwrap());
                assert!(admitted.is_ok(), "{entry} {w} {lane}: control");
            }
        }
    }
    assert_eq!(carrying, 11);
}

#[tokio::test]
async fn op_17_by_the_recorded_recipient_accepted() {
    by_the_recorded_recipient(PAY_TAX).await;
    by_the_recorded_recipient(PAY_TAX_2).await;
}

#[tokio::test]
async fn step_b_and_link_by_another_ua() {
    for entry in LATER.into_iter().chain([PAY_TAX, STEP_B_2, PAY_TAX_2]) {
        let other = |q: &mut Value, _: &mut World| *q = by(q.clone(), DEPOSITOR);
        changed(entry, other, "SUBJECT_MISMATCH").await;
    }
}

#[tokio::test]
async fn step_b_and_link_with_no_record() {
    for entry in LATER.into_iter().chain([PAY_TAX, STEP_B_2, PAY_TAX_2]) {
        let none = |_: &mut Value, w: &mut World| {
            w.steps.clear();
            w.second_steps.clear();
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
    let named: [(&str, &[u8]); 9] = [
        (HIDDEN, &[1, 3]),
        (WITHDRAW_HIDDEN, &[2, 3]),
        (STEP_B, &[2, 3]),
        (RAGEQUIT, &[1, 3]),
        (LINK, &[3]),
        (WITHDRAW_HIDDEN_2, &[2, 3, 7]),
        (STEP_A_2, &[2, 3, 7]),
        (STEP_B_2, &[2, 3, 7]),
        (PAY_TAX_2, &[2, 3, 4, 5, 7]),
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
    static BAD: [[u8; 1]; 8] = [[0], [1], [2], [3], [4], [5], [6], [7]];
    for n in [1, 2, 3, 4, 5, 7] {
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
    let (his, tax, second) = (pk(2), pk(5), pk(7));
    for (entry, st) in [
        (
            STEP_B_2,
            statement(
                PoolName::NoteOutAud2,
                NONE,
                &[("pk_R", &his), ("pk_c", &second)],
            ),
        ),
        (
            PAY_TAX_2,
            statement(
                PoolName::NoteOutTaxAud2,
                NONE,
                &[("pk_payee", &his), ("pk_tax", &tax), ("pk_c", &second)],
            ),
        ),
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
        if ![STEP_B, PAY_TAX, LINK, STEP_B_2, PAY_TAX_2].contains(&entry) {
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
            if let Some(r) = w.second_steps.get_mut(&k) {
                r.stepA.auditorEpoch = epoch;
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
    for entry in [STEP_A, STEP_A_2] {
        for (mode, read) in [(0, false), (1, true), (2, true)] {
            let (q, mut w) = case(entry);
            w.audits = mode;
            let l = Lean::new(w, no_rreg(&[3]), &POOL);
            let got = l.answer(&q).await;
            assert_eq!(got.is_ok(), !read, "{entry}: mode {mode}");
            assert_eq!(asked_for_the_auditor(&l), read, "{entry}: mode {mode}");
        }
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
