// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's entries, their statements and a token with a pool, over `world.rs` and `lean.rs`.
#![allow(dead_code)] // each test file takes its part

use std::sync::LazyLock;

use pqz_ffi::stmt::pool::{
    from_op_tag, layout, op_tag, stmt_len, Flags, PoolName, PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2,
    PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2,
};
use pqz_ffi::stmt::{self, Form};

use crate::lean::blank;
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

/// Every pool entry with a relation of its own, that relation and its op byte (VS-0003).
pub const RELATIONS: [(&str, PoolName, u8); 8] = [
    (COMPLETE, PoolName::NoteIn, 8),
    (WITHDRAW, PoolName::Withdraw, 9),
    (STEP_A, PoolName::WithdrawCommit, 9),
    (WITHDRAW_HIDDEN, PoolName::WithdrawHidden, 10),
    (STEP_B, PoolName::NoteOut, 11),
    (RAGEQUIT, PoolName::RagequitPub, 12),
    (LINK, PoolName::Link, 14),
    (PAY_TAX, PoolName::NoteOutTax, 17),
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
    let ids = if op == 17 {
        [PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2]
    } else {
        [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2]
    };
    ids.map(B256::from)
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
        ..world(st, &[])
    }
}
