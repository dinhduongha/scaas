// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 13: the pool entries in VS-0003's map: the op byte and its lengths, the one signature, the proof system and its proof
//! bound, by entry. The digests against clientkeys' rows are `src/auth.rs`'s.
#![cfg(not(feature = "set-n2816-kmax65536"))] // no pool at this set: `lean_admission.rs` has its refusal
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
use pqz_ffi::stmt;
use world::*;

/// The code of steps 2 and 3 for `q`, `None` where it passed them.
async fn refused(w: World, q: &Value) -> Option<&'static str> {
    let l = Lean::new(w, all_valid(), &POOL);
    let r = l.run(q).await;
    r.err().filter(|c| {
        [
            "BAD_REQUEST",
            "OP_NOT_SERVED",
            "STATEMENT_LENGTH",
            "STATEMENT_PROOF_SYSTEM",
            "PROOF_TOO_LARGE",
            "PROOF_SYSTEM",
        ]
        .contains(c)
            && !(*c == "OP_NOT_SERVED" && l.asked() > 0)
    })
}

/// The row of `entry` (VS-0003): the lengths of the op byte `op` and no other's; the signature's field `auth`, as clientkeys writes it;
/// the proof system: of the token's six, the one at `id` alone.
async fn row(entry: &str, st: &[u8], op: u8, auth: &str, id: usize) {
    let q = asking(entry, st, b"proof");
    assert_eq!(refused(pool_world(st), &q).await, None, "{entry}: control");

    for r in pqz_ffi::pool::rows() {
        let own = pqz_ffi::pool::rows()
            .iter()
            .any(|x| x.op == op && x.stmt_len == r.stmt_len);
        let own = own || entry == HIDDEN && r.stmt_len == st.len();
        let other = blank(r.stmt_len, st[32..64].try_into().unwrap());
        let want = (!own).then_some("STATEMENT_LENGTH");
        // step 2 reads no signature
        let mut q = q.clone();
        q["statement"] = json!(hx(&other));
        let svc = Lean::new(pool_world(&other), all_valid(), &POOL).svc;
        let got = svc.admit(&decoded(&q).unwrap()).err().map(|e| e.error);
        assert_eq!(got, want, "{entry}: {} B of op {}", r.stmt_len, r.op);
    }

    let wire = common::request(entry);
    for f in ["pqzAuth", "poolAuth", "requestSig"] {
        assert_eq!(wire.get(f).is_some(), f == auth, "{entry}: clientkeys' {f}");
        let mut q = q.clone();
        let sig = q[auth].take();
        q.as_object_mut().unwrap().remove(auth);
        q[f] = sig;
        let want = if f == auth {
            Ok(())
        } else {
            Err("BAD_REQUEST")
        };
        assert_eq!(decoded(&q).map(|_| ()), want, "{entry}: {f}");
    }

    for other in 0..6 {
        let mut w = pool_world(st);
        let wrong = B256::repeat_byte(0x99);
        match other {
            0 => w.psid = wrong,
            1 => w.pool_psid = Some(wrong),
            2 => w.pool_tax_psid = Some(wrong),
            3 => w.second_psid = Some(wrong),
            4 => w.pool_second_psid = Some(wrong),
            _ => w.pool_tax_second_psid = Some(wrong),
        }
        let want = (other == id).then_some("PROOF_SYSTEM");
        assert_eq!(refused(w, &q).await, want, "{entry}: id {other}");
    }
}

macro_rules! rows {
    ($($name:ident: $entry:expr, $auth:expr, $id:expr;)*) => {$(
        #[tokio::test]
        async fn $name() {
            let (_, n, op) = RELATIONS.into_iter().find(|r| r.0 == $entry).unwrap();
            assert_eq!(n.op(), op);
            row($entry, &statement(n, NONE, &[]), op, $auth, $id).await;
        }
    )*};
}
rows! {
    pool_map_row_complete: COMPLETE, "requestSig", 1;
    pool_map_row_withdraw: WITHDRAW, "requestSig", 1;
    pool_map_row_step_a: STEP_A, "requestSig", 1;
    pool_map_row_withdraw_hidden: WITHDRAW_HIDDEN, "requestSig", 1;
    pool_map_row_step_b: STEP_B, "requestSig", 1;
    pool_map_row_ragequit: RAGEQUIT, "poolAuth", 1;
    pool_map_row_link: LINK, "requestSig", 1;
    pool_map_row_pay_with_tax: PAY_TAX, "requestSig", 2;
    pool_map_row_step_a_second_auditor: STEP_A_2, "requestSig", 1;
    pool_map_row_step_b_second_auditor: STEP_B_2, "requestSig", 4;
    pool_map_row_withdraw_hidden_second_auditor: WITHDRAW_HIDDEN_2, "requestSig", 4;
    pool_map_row_pay_with_tax_second_auditor: PAY_TAX_2, "requestSig", 5;
}

/// Step 1 is a transfer of the token: op byte 1, `pqzAuth`, the value's id.
#[tokio::test]
async fn pool_map_row_hidden() {
    row(HIDDEN, &hidden(false), 1, "pqzAuth", 0).await;
}

/// Either hash matrix's id serves; an id of the pool does not serve the taxed payment, nor the tax id another entry, nor either one a
/// payout with a second auditor.
#[tokio::test]
async fn an_entry_takes_both_ids_of_its_own_and_not_the_other_pairs() {
    let pair = |op: u8| match op {
        17 => 17,
        20 | 21 => 20,
        22 => 22,
        _ => 9,
    };
    for (entry, n, op) in RELATIONS {
        let st = statement(n, NONE, &[]);
        let q = asking(entry, &st, b"");
        for of in [9, 17, 20, 22] {
            for id in pool_ids(of) {
                let mut w = pool_world(&st);
                only_id(&mut w, id);
                let want = (of != pair(op)).then_some("PROOF_SYSTEM");
                assert_eq!(refused(w, &q).await, want, "{entry}: an id of op {of}");
            }
        }
    }
}

/// A token of a kind without a pool has no such view: its revert is the request's, and no second node is asked.
#[tokio::test]
async fn token_without_a_pool_is_proof_system_on_one_node() {
    for (entry, n, _) in RELATIONS {
        let st = statement(n, NONE, &[]);
        let w = World {
            pool_psid: None,
            pool_tax_psid: None,
            pool_second_psid: None,
            pool_tax_second_psid: None,
            nodes: 2,
            ..pool_world(&st)
        };
        let l = Lean::new(w, all_valid(), &POOL);
        assert_eq!(l.ask(&asking(entry, &st, b"")).await, Err("PROOF_SYSTEM"));
        assert!(l.world().seen.iter().all(|s| s.0 == 0), "{entry}");
    }
}

/// The bound is the relation's under the token's matrix; step 1's is a payment's.
#[tokio::test]
async fn pool_proof_one_byte_over_max_proof_len_refused() {
    let mut cases = vec![(HIDDEN, hidden(false), stmt::MAX_PROOF_PQZL, B256::ZERO)];
    for (entry, n, op) in RELATIONS {
        for id in pool_ids(op) {
            let st = statement(n, NONE, &[]);
            let tag = st[..32].try_into().unwrap();
            let max = pqz_ffi::pool::max_proof_len(op, tag, &id.0).unwrap();
            cases.push((entry, st, max, id));
        }
    }
    for (entry, st, max, id) in cases {
        for (n, want) in [(max, None), (max + 1, Some("PROOF_TOO_LARGE"))] {
            let mut w = pool_world(&st);
            if !id.is_zero() {
                only_id(&mut w, id);
            }
            let q = asking(entry, &st, &vec![0; n]);
            assert_eq!(refused(w, &q).await, want, "{entry}: {n} B");
        }
    }
}
