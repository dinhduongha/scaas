// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The builders of tests/pool_creator.rs (pqz-pool L0 Task 20b: moved verbatim behind `test-hooks`, the items made `pub`,
//! so the vector generator writes the cheat rows from the same code). UNAUDITED.

use crate::fq::Fq;
use crate::pool::hooks::Cheat;
use crate::pool::rel::{ChangeWit, Keys, Wit, WithdrawWit};
use crate::pool::{self as h, PoolMatrix, D8, DEPTH};
use pqz_stmt::pool::{
    op_tag, Amount, Body, Flags, Header, PoolName, PoolStmt, Withdraw, PQZH_POOL_ID_MDS,
};

pub const OP: u8 = 9;
pub const M32: u64 = 0xffff_ffff;
pub const M: PoolMatrix = PoolMatrix::Mds;
pub const SALT: [u64; 2] = [0x01_2345_6789, 0x0f_edcb_a987]; // each word < q at every set (q >= 2^42 - 215)
pub const IDX: u32 = 0x0123_4567;
pub const V_NOTE: u64 = 1_000_000_007_123;
pub const AMOUNT: u64 = 400_000_000_000;
pub const FEE: u64 = 12_345;

pub fn w8(s: &str) -> D8 {
    h::expand(s.as_bytes(), 8).try_into().unwrap()
}

pub fn bump(x: &D8) -> D8 {
    let mut y = *x;
    y[0] += Fq::ONE;
    y
}

pub fn words(x: &D8) -> [u64; 8] {
    x.map(|f| f.0)
}

pub fn pi() -> h::Dom {
    h::pool_dom(&[7; 32], &[0x11; 20])
}

pub fn salt() -> [Fq; 2] {
    SALT.map(Fq)
}

/// a statement change made here (the intact circuit refuses the statement)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum T {
    Honest,
    /// the `LINEAGE` nullifier `C_10(ρ, nk)` in a `C1` statement
    NfLineage,
    /// the memo padded under another salt
    MemoOtherSalt,
    /// the memo padded under bare `π`
    MemoBarePi,
    /// the memo padded over the nullifier of the next index
    MemoOtherNf,
}

/// the statement, the witness and the change's `ρ′` of a `C1` withdraw of a note with flag `beta`, its change
/// `passed` or kept, under `cheat`'s values and the statement change `t`
pub fn fixture(beta: u64, passed: bool, cheat: Option<Cheat>, t: T) -> (Vec<u8>, Wit, D8) {
    let pi = pi();
    let z6 = [Fq::ZERO; 6];
    let on = |x: Cheat| cheat == Some(x);
    let keys = Keys {
        ask: w8("ask"),
        nk: w8("nk"),
        d_k: w8("d_k"),
    };
    let (rho, rho2_free, payee) = (w8("rho"), w8("rho2"), w8("payee"));
    let label = h::sponge(M, h::TAG_LABEL, &pi, &[Fq(4242)]);
    let mut o = keys.o(M);
    if on(Cheat::Ivk) {
        o = bump(&o);
    }
    let mut a = h::tcompress(M, h::TAG_ADDR, &z6, &o, &keys.d_k);
    if on(Cheat::Addr) {
        a = bump(&a);
    }
    let leaf = |v: u64, beta: u64, p: &D8| {
        let msg: Vec<Fq> = [Fq(v & M32), Fq(v >> 32), Fq(beta)]
            .into_iter()
            .chain(label)
            .chain(*p)
            .collect();
        h::sponge(M, h::TAG_LEAF, &pi, &msg)
    };
    let p = h::tcompress(M, h::TAG_PRE, &pi, &a, &rho);
    let path: [D8; DEPTH] = std::array::from_fn(|i| w8(&format!("path{i}")));
    let root = h::root_of(M, &leaf(V_NOTE, beta, &p), IDX, &path);
    let nf = h::sponge(M, h::TAG_NF, &h::nf_dom(&pi, IDX), &rho);
    let nf_stmt = if t == T::NfLineage {
        h::nf_lineage(M, &pi, IDX, &keys.nk, &rho)
    } else {
        nf
    };
    // the change: x, β′ = β + x, a′, ρ′
    let x = if on(Cheat::X2) { 2 } else { u64::from(passed) };
    let beta2 = beta + x + u64::from(on(Cheat::BetaPrimeFlag));
    let a2 = if passed {
        payee
    } else if on(Cheat::KeptOwner) {
        bump(&a)
    } else {
        a
    };
    let s = salt();
    let mut hd = pi;
    hd[0] += Fq(x) * s[0];
    hd[1] += Fq(x) * s[1];
    let mut rho2 = if beta2 == 0 {
        rho2_free
    } else {
        h::sponge(M, h::TAG_RHO_NEXT, &hd, &rho)
    };
    if on(Cheat::RhoNext) {
        rho2 = bump(&rho2);
    }
    if on(Cheat::H8BarePi) {
        rho2 = h::sponge(M, h::TAG_RHO_NEXT, &pi, &rho);
    }
    let change_v = V_NOTE - AMOUNT - FEE;
    let p2 = h::tcompress(M, h::TAG_PRE, &pi, &a2, &rho2);
    let change_leaf = leaf(change_v, beta2, &p2);
    // the memo
    let (pad_salt, pad_nf) = match t {
        T::MemoOtherSalt => ([s[0] + Fq::ONE, s[1]], nf),
        T::MemoBarePi => ([Fq::ZERO; 2], nf),
        T::MemoOtherNf => (s, h::sponge(M, h::TAG_NF, &h::nf_dom(&pi, IDX + 1), &rho)),
        _ => (s, nf),
    };
    let pad = h::tcompress(M, h::TAG_PAD, &h::pad_dom(&pi, pad_salt), &rho2, &pad_nf);
    let memo = [
        (Fq(change_v & M32) + pad[0]).0,
        (Fq(change_v >> 32) + pad[1]).0,
    ];
    let body = Withdraw {
        pi: pi.map(|f| f.0),
        root: words(&root),
        asp_root: None,
        nf: words(&nf_stmt),
        change_leaf: words(&change_leaf),
        v_memo_salt: Some((memo, SALT)),
        amount: Amount::Public(AMOUNT),
        fee: FEE,
        link: None,
    };
    let f = Flags {
        a: false,
        c: true,
        l: false,
        u: false,
    };
    let stmt = PoolStmt {
        header: Header {
            op_tag: op_tag(PoolName::Withdraw, f),
            psid: PQZH_POOL_ID_MDS,
            chain_id: [1; 32],
            token: [0x11; 20],
            chain_uid: [7; 32],
            ctx: [9; 32],
        },
        body: Body::Withdraw(body),
    }
    .encode()
    .expect("a canonical statement");
    let wit = WithdrawWit {
        keys,
        rho,
        v: V_NOTE,
        beta,
        label,
        idx: IDX,
        path,
        asp: None,
        change_v,
        change: if passed {
            ChangeWit::Passed { a2: payee }
        } else {
            ChangeWit::Kept { rho2: rho2_free }
        },
        link: None,
        cw: None,
        out: None,
    };
    (stmt, Wit::Withdraw(wit), rho2)
}
