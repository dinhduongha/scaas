// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's entries, their statements and a token with a pool, over `world.rs` and `lean.rs`.
#![allow(dead_code)] // each test file takes its part

use std::sync::LazyLock;

use pqz_ffi::stmt::pool::{
    from_op_tag, layout, op_tag, stmt_len, Flags, PoolName, PQZH_POOL_AUD2_ID_MDS,
    PQZH_POOL_AUD2_ID_P2, PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2, PQZH_POOL_TAX_AUD2_ID_MDS,
    PQZH_POOL_TAX_AUD2_ID_P2, PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2,
};
use pqz_ffi::stmt::{self, Form};

use crate::lean::{asking, blank, by};
use crate::world::*;

pub const HIDDEN: &str = "mtxPoolDepositHidden";
pub const COMPLETE: &str = "mtxPoolDepositComplete";
pub const WITHDRAW: &str = "mtxPoolWithdraw";
pub const STEP_A: &str = "mtxPoolWithdrawStepA";
pub const WITHDRAW_HIDDEN: &str = "mtxPoolWithdrawHidden";
pub const STEP_B: &str = "mtxPoolWithdrawStepB";
pub const RAGEQUIT: &str = "mtxPoolRagequit";
pub const LINK: &str = "mtxPoolLink";
pub const PAY_TAX: &str = "mtxPoolPayWithTax";
// the payouts with a second auditor
pub const WITHDRAW_HIDDEN_2: &str = "mtxPoolWithdrawHiddenSecondAuditor";
pub const STEP_A_2: &str = "mtxPoolWithdrawStepASecondAuditor";
pub const STEP_B_2: &str = "mtxPoolWithdrawStepBSecondAuditor";
pub const PAY_TAX_2: &str = "mtxPoolPayWithTaxSecondAuditor";

/// Every pool entry with a relation of its own, that relation and its op byte (VS-0003).
pub const RELATIONS: [(&str, PoolName, u8); 12] = [
    (COMPLETE, PoolName::NoteIn, 8),
    (WITHDRAW, PoolName::Withdraw, 9),
    (STEP_A, PoolName::WithdrawCommit, 9),
    (WITHDRAW_HIDDEN, PoolName::WithdrawHidden, 10),
    (STEP_B, PoolName::NoteOut, 11),
    (RAGEQUIT, PoolName::RagequitPub, 12),
    (LINK, PoolName::Link, 14),
    (PAY_TAX, PoolName::NoteOutTax, 17),
    (STEP_A_2, PoolName::WithdrawCommit, 9),
    (STEP_B_2, PoolName::NoteOutAud2, 20),
    (WITHDRAW_HIDDEN_2, PoolName::WithdrawHiddenAud2, 21),
    (PAY_TAX_2, PoolName::NoteOutTaxAud2, 22),
];

pub const NONE: Flags = Flags {
    a: false,
    c: false,
    l: false,
    u: false,
};
/// With the auditor's copy.
pub const AUDITED: Flags = Flags { u: true, ..NONE };

/// `CONFIG` with every pool entry served.
pub static POOL: LazyLock<String> = LazyLock::new(|| {
    let all: Vec<&str> = RELATIONS.iter().map(|r| r.0).chain([HIDDEN]).collect();
    let last = r#""verifyTransferAmount"]"#;
    assert_eq!(CONFIG.matches(last).count(), 1);
    CONFIG.replace(
        last,
        &format!("\"verifyTransferAmount\", \"{}\"]", all.join("\", \"")),
    )
});

/// The two ids that serve the entry of op `op`, MDS first.
pub fn pool_ids(op: u8) -> [B256; 2] {
    let ids = match op {
        17 => [PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2],
        20 | 21 => [PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2],
        22 => [PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2],
        _ => [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2],
    };
    ids.map(B256::from)
}

/// Each of the token's pool ids is `id`.
pub fn only_id(w: &mut World, id: B256) {
    (w.pool_psid, w.pool_tax_psid) = (Some(id), Some(id));
    (w.pool_second_psid, w.pool_tax_second_psid) = (Some(id), Some(id));
}

/// The statement of `n` in the form `f` under the MDS id, blank but for the keys, each at its field.
pub fn statement(n: PoolName, f: Flags, keys: &[(&str, &[u8])]) -> Vec<u8> {
    let mut st = blank(stmt_len(n, f), pool_ids(n.op())[0].0);
    st[..32].copy_from_slice(&op_tag(n, f));
    for (name, pk) in keys {
        let o = offset(&st, n.op(), name);
        st[o..o + PK].copy_from_slice(pk);
    }
    st
}

/// Where the field `name` of the pool statement `st` stands.
pub fn offset(st: &[u8], op: u8, name: &str) -> usize {
    let (n, f) = from_op_tag(op, st[..32].try_into().unwrap()).unwrap();
    let l = layout(n, f);
    let i = l.iter().position(|x| x.0 == name).expect(name);
    l[..i].iter().map(|x| x.1).sum()
}

/// The statement of the hidden deposit's first step, a transfer to the sink, with the auditor's copy or without.
pub fn hidden(aud: bool) -> Vec<u8> {
    let form = if aud { Form::Transfer } else { Form::Transfer0 };
    let mut st = blank(form.stmt_len(), stmt::PQZL_ID);
    st[32 * stmt::H_AUDITOR_ON + 31] = aud.into();
    st
}

/// The chain where the token has a pool: `st` is what every view answers.
pub fn pool_world(st: &[u8]) -> World {
    World {
        pool_psid: Some(pool_ids(8)[0]),
        pool_tax_psid: Some(pool_ids(17)[0]),
        pool_second_psid: Some(pool_ids(20)[0]),
        pool_tax_second_psid: Some(pool_ids(22)[0]),
        ..world(st, &[])
    }
}

// ------------------------------------------------------------------ a request that gets its verdict

pub const DEPOSITOR: B256 = A;
pub const RECIPIENT: B256 = B;
/// The auditor of the epoch before the token's.
pub const PAST: B256 = B256::repeat_byte(0xaf);
pub const RELAYER: Address = address!("00000000000000000000000000000000000e1a7e");
pub const EPOCH_NOW: u32 = 4;

/// A key of nobody else's: `PK` bytes of `n`.
pub fn pk(n: u8) -> Vec<u8> {
    vec![n; PK]
}

pub fn sink() -> Vec<u8> {
    pqz_ffi::pool::sink_key(&CHAIN_UID.0).unwrap()
}

/// `ua`'s key at `version`, which becomes its current one.
pub fn hold(w: &mut World, ua: B256, version: u64, pk: &[u8]) {
    w.keys.insert((ua, version), key(pk, &[pk[0]; 8]));
    w.current.insert(ua, version);
}

/// The object of `q`'s operation that holds its named fields.
pub fn args(q: &mut Value) -> &mut Value {
    let args = q["op"]["args"].as_object_mut().unwrap();
    let mut k = ["n", "w", "b", "r", "l", "t"].into_iter();
    let k = k.find(|k| args.contains_key(*k)).unwrap();
    &mut args[k]
}

pub fn nf(q: &Value) -> B256 {
    let mut q = q.clone();
    let n = &args(&mut q)["nullifier"];
    let w = ["w0", "w1"].map(|w| n[w].as_str().unwrap().parse().unwrap());
    nf_key(&PqzPoolDigest { w0: w[0], w1: w[1] })
}

/// A request of `entry` that gets its verdict, on the chain where it does: the depositor's at version 5, the recipient's at 6, the
/// auditor's at 7, one key each; the auditor's copy where the relation has one; the records of the step before. The second auditor's
/// at version 10, of the bytes 7.
pub fn case(entry: &str) -> (Value, World) {
    let relation = |name| RELATIONS.iter().find(|r| r.0 == name).unwrap().1;
    let (mine, his, aud, fee, tax, second) = (pk(1), pk(2), pk(3), pk(4), pk(5), pk(7));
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
        WITHDRAW | STEP_A | STEP_A_2 => statement(relation(entry), Flags { l: true, ..NONE }, &[]),
        WITHDRAW_HIDDEN => audited(PoolName::WithdrawHidden, &[("pk_R", &his), ("pk_a", &aud)]),
        STEP_B => audited(PoolName::NoteOut, &[("pk_R", &his), ("pk_a", &aud)]),
        WITHDRAW_HIDDEN_2 | STEP_B_2 => audited(
            relation(entry),
            &[("pk_R", &his), ("pk_a", &aud), ("pk_c", &second)],
        ),
        PAY_TAX_2 => audited(
            // the shape a token without the opening takes at this set
            stmt::pool::aud2_tax_shape(false, true, true).unwrap(),
            &[
                ("pk_payee", &his),
                ("pk_tax", &tax),
                ("pk_fee", &fee),
                ("pk_a", &aud),
                ("pk_c", &second),
            ],
        ),
        RAGEQUIT => audited(PoolName::RagequitHid, &[("pk_D", &mine), ("pk_a", &aud)]),
        LINK => statement(PoolName::Link, NONE, &[("pk_a", &aud)]),
        PAY_TAX => audited(
            // the shape with the fee leg and the copies that this set has: one group of three, or the fee's own beside two
            stmt::pool::tax_variants()
                .find(|&(n, f)| f == AUDITED && n != PoolName::NoteOutTax)
                .unwrap()
                .0,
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
        ("secondAuditorKeyVersion", json!("10")),
    ] {
        if a.get(f).is_some() {
            a[f] = v;
        }
    }
    if let Some(a) = q["op"]["args"].get_mut("a") {
        for (f, v) in [
            ("secondAuditorUA", json!(SECOND)),
            ("secondAuditorKeyVersion", json!("10")),
        ] {
            if a.get(f).is_some() {
                a[f] = v;
            }
        }
    }
    let mut w = pool_world(&st);
    for (ua, v, k) in [
        (DEPOSITOR, 5, mine),
        (RECIPIENT, 6, his),
        (AUD, 7, aud),
        (C, 8, fee),
        (D, 9, tax),
        (SECOND, 10, second),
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
            // of a withdraw in one step
            let spend = PqzPoolNullifierRecord {
                kind: 1,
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
    if [STEP_B_2, PAY_TAX_2].contains(&entry) {
        let step = PqzPoolStepASecondAuditorRecord {
            stepA: PqzPoolStepARecord {
                recipient: RECIPIENT,
                auditorEpoch: EPOCH_NOW,
                ..Default::default()
            },
            secondAuditorUA: SECOND,
            ..Default::default()
        };
        w.second_steps.insert(nf(&q), step);
    }
    let subject = match entry {
        HIDDEN | COMPLETE | RAGEQUIT => DEPOSITOR,
        _ => RECIPIENT,
    };
    (by(q, subject), w)
}
