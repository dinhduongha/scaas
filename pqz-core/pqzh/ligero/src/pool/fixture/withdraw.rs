// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The builders of tests/pool_withdraw.rs (pqz-pool L0 Task 20b: moved verbatim behind `test-hooks`, the items made `pub`,
//! so the vector generator writes the cheat rows from the same code). UNAUDITED.

use crate::fq::Fq;
use crate::pool::hooks::Cheat;
use crate::pool::rel::{ChangeWit, Keys, Wit, WithdrawWit};
use crate::pool::{self as h, PoolMatrix, D8, DEPTH};
use pqz_stmt::pool::PQZH_POOL_ID_P2;
use pqz_stmt::pool::{
    op_tag, Amount, Body, Flags, Header, PoolName, PoolStmt, Withdraw, PQZH_POOL_ID_MDS,
};

pub const OP: u8 = 9;
pub const M32: u64 = 0xffff_ffff;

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

pub fn sibs(tag: &str) -> [D8; DEPTH] {
    std::array::from_fn(|i| w8(&format!("{tag}{i}")))
}

/// what a case varies: step A or the public amount, `A`, `L`, the matrix
#[derive(Clone, Copy, Debug)]
pub struct Case {
    pub step_a: bool,
    pub a: bool,
    pub l: bool,
    pub m: PoolMatrix,
}

/// the amounts: `amount` (or step A's `w`), `fee`, `feeB` (step A), `feeL` (`L1`), the change; `v` their sum
#[derive(Clone, Copy, Debug)]
pub struct Amounts {
    pub w: u64,
    pub fee: u64,
    pub fee_b: u64,
    pub fee_l: u64,
    pub change: u64,
}

impl Amounts {
    pub fn of(c: Case) -> Amounts {
        Amounts {
            w: 400_000_000_000,
            fee: 12_345,
            fee_b: if c.step_a { 777 } else { 0 },
            fee_l: if c.l { 99 } else { 0 },
            change: 600_000_123_456,
        }
    }
    pub fn v(&self) -> u64 {
        self.w + self.fee + self.fee_b + self.fee_l + self.change
    }
}

/// a statement change made here (no hook needed: the intact circuit refuses the statement)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum T {
    Honest,
    Root,
    AspRoot,
    AspRaw,
    Nf,
    Cw,
    LinkCommit,
}

pub const N_DEP: u32 = 4242;

/// the statement and the witness of case `c` with the cheat's values: `cheat` names the hook whose value the statement
/// follows (`v` overrides the spent value when the amounts do not sum)
pub fn fixture(c: Case, am: Amounts, v: u64, cheat: Option<Cheat>, t: T) -> (Vec<u8>, Wit) {
    let m = c.m;
    let pi = pi();
    let z6 = [Fq::ZERO; 6];
    let on = |x: Cheat| cheat == Some(x);
    let keys = Keys {
        ask: w8("ask"),
        nk: w8("nk"),
        d_k: w8("d_k"),
    };
    let (rho, rho2, rho_l, rho_w) = (w8("rho"), w8("rho2"), w8("rho_l"), w8("rho_w"));
    let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(u64::from(N_DEP))]);
    let (idx, asp_idx) = (0x0123_4567u32, 0x89abu32);
    // the key chain as the hook leaves it
    let mut o = keys.o(m);
    if on(Cheat::Ivk) {
        o = bump(&o);
    }
    let mut a = h::tcompress(m, h::TAG_ADDR, &z6, &o, &keys.d_k);
    if on(Cheat::Addr) {
        a = bump(&a);
    }
    let mut p = h::tcompress(m, h::TAG_PRE, &pi, &a, &rho);
    if on(Cheat::SpentP) {
        p = bump(&p);
    }
    // a value's two limbs; `raw` the ChangeLimb / WLimb cheat's: the low limb the whole field element, the high 0
    let lim = |v: u64, raw: bool| {
        if raw {
            [Fq(v), Fq::ZERO]
        } else {
            [Fq(v & M32), Fq(v >> 32)]
        }
    };
    let leaf_l = |l: [Fq; 2], beta: u64, p: &D8| {
        let msg: Vec<Fq> = [l[0], l[1], Fq(beta)]
            .into_iter()
            .chain(label)
            .chain(*p)
            .collect();
        h::sponge(m, h::TAG_LEAF, &pi, &msg)
    };
    let leaf = |v: u64, beta: u64, p: &D8| leaf_l(lim(v, false), beta, p);
    let cm = leaf(v, 0, &p);
    let path = sibs("path");
    let mut root = h::root_of(m, &cm, idx, &path);
    let nk_nf = if on(Cheat::NfNk) {
        bump(&keys.nk)
    } else {
        keys.nk
    };
    let nf_idx = if on(Cheat::NfIdx) { idx + 1 } else { idx };
    let mut nf = h::nf_lineage(m, &pi, nf_idx, &nk_nf, &rho);
    let asp_path = sibs("asp");
    let asp_leaf = if t == T::AspRaw {
        label
    } else {
        h::sponge(m, h::TAG_ASP, &pi, &label)
    };
    let mut asp_root = if on(Cheat::AspBit) {
        root_sel(m, &asp_leaf, asp_idx, &asp_path, Fq(2))
    } else {
        h::root_of(m, &asp_leaf, asp_idx, &asp_path)
    };
    let mut cw = h::sponge(
        m,
        h::TAG_CW,
        &pi,
        &[&lim(am.w, on(Cheat::WLimb))[..], &rho_w].concat(),
    );
    let n = if on(Cheat::LinkLabel) {
        N_DEP + 1
    } else {
        N_DEP
    };
    let mut lc = h::tcompress(
        m,
        h::TAG_LINK,
        &pi,
        &rho_l,
        &std::array::from_fn(|i| if i == 0 { Fq(u64::from(n)) } else { Fq::ZERO }),
    );
    let a2 = if on(Cheat::Owner2) { bump(&a) } else { a };
    let mut p2 = h::tcompress(m, h::TAG_PRE, &pi, &a2, &rho2);
    if on(Cheat::ChangeP) {
        p2 = bump(&p2);
    }
    let change_leaf = leaf_l(
        lim(am.change, on(Cheat::ChangeLimb)),
        u64::from(on(Cheat::BetaPrimeOne)),
        &p2,
    );
    match t {
        T::Root => root = bump(&root),
        T::AspRoot => asp_root = bump(&asp_root),
        T::Nf => nf = bump(&nf),
        T::Cw => cw = bump(&cw),
        T::LinkCommit => lc = bump(&lc),
        T::Honest | T::AspRaw => {}
    }
    let body = Withdraw {
        pi: pi.map(|f| f.0),
        root: words(&root),
        asp_root: c.a.then(|| words(&asp_root)),
        nf: words(&nf),
        change_leaf: words(&change_leaf),
        v_memo_salt: None,
        amount: if c.step_a {
            Amount::Commit {
                cw: words(&cw),
                fee_b: am.fee_b,
            }
        } else {
            Amount::Public(am.w)
        },
        fee: am.fee,
        link: c.l.then(|| (words(&lc), am.fee_l)),
    };
    let name = if c.step_a {
        PoolName::WithdrawCommit
    } else {
        PoolName::Withdraw
    };
    let f = Flags {
        a: c.a,
        c: false,
        l: c.l,
        u: false,
    };
    let stmt = PoolStmt {
        header: Header {
            op_tag: op_tag(name, f),
            psid: if m == PoolMatrix::Mds {
                PQZH_POOL_ID_MDS
            } else {
                PQZH_POOL_ID_P2
            },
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
        v,
        beta: 0,
        label,
        idx,
        path,
        asp: c.a.then_some((asp_idx, asp_path)),
        change_v: am.change,
        change: ChangeWit::Kept { rho2 },
        link: c.l.then_some((N_DEP, rho_l)),
        cw: c.step_a.then_some((am.w, rho_w)),
        out: None,
    };
    (stmt, Wit::Withdraw(wit))
}

/// the root with level 0's selection `s` (a bit, or a cheat's other value), the levels above by `idx`'s bits
pub fn root_sel(m: PoolMatrix, leaf: &D8, idx: u32, path: &[D8; DEPTH], s: Fq) -> D8 {
    path.iter().enumerate().fold(*leaf, |cur, (i, sib)| {
        let s = if i == 0 {
            s
        } else {
            Fq(u64::from((idx >> i) & 1))
        };
        let l: D8 = std::array::from_fn(|j| cur[j] + s * (sib[j] - cur[j]));
        let r: D8 = std::array::from_fn(|j| sib[j] - s * (sib[j] - cur[j]));
        h::compress(m, &l, &r)
    })
}

pub const PUB: Case = Case {
    step_a: false,
    a: true,
    l: true,
    m: PoolMatrix::Mds,
};
pub const STEP_A: Case = Case {
    step_a: true,
    a: true,
    l: true,
    m: PoolMatrix::Mds,
};
