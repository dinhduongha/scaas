// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The builders of tests/pool_hidden.rs (pqz-pool L0 Task 20b: moved verbatim behind `test-hooks`, the items made `pub`,
//! so the vector generator writes the cheat rows from the same code). UNAUDITED.

use crate::fq::Fq;
use crate::pool::hooks::Cheat;
use crate::pool::rel::{pool_id, ChangeWit, Keys, NoteOutWit, OutWit, Wit, WithdrawWit};
use crate::pool::{self as h, PoolMatrix, D8, DEPTH};
use crate::ring::{digits, encrypt, keypair, polys, Poly, N};
use pqz_stmt::pool::{
    op_tag, Body, Flags, Header, NoteOut, PoolName, PoolStmt, SecondCopy, WithdrawHidden,
};

pub const OP_H: u8 = 10;
pub const OP_O: u8 = 11;
pub const M32: u64 = 0xffff_ffff;
pub const SALT: [u64; 2] = [0x01_2345_6789, 0x0f_edcb_a987];
pub const IDX: u32 = 0x0123_4567;
pub const V_NOTE: u64 = 1_000_000_007_123;
pub const W: u64 = 0x0012_3456_789a;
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

pub fn canon(p: &[Poly]) -> Vec<u64> {
    p.iter().flatten().map(|&c| Fq::from_i64(c).0).collect()
}

pub fn v16(p: &Poly) -> [u64; 16] {
    std::array::from_fn(|i| Fq::from_i64(p[i]).0)
}

/// `n` values, every `step`-th `±x` alternately, the rest 0
pub fn small(n: usize, step: usize, x: i64) -> Vec<i64> {
    (0..n)
        .map(|i| match (i % step, i % (2 * step)) {
            (0, 0) => x,
            (0, _) => -x,
            _ => 0,
        })
        .collect()
}

pub fn digits_of(v: u64) -> [u64; 16] {
    digits(v).map(u64::from)
}

pub fn value(d: &[u64; 16]) -> u64 {
    d.iter().enumerate().map(|(i, x)| x << (4 * i)).sum()
}

pub fn pi() -> h::Dom {
    h::pool_dom(&[7; 32], &[0x11; 20])
}

/// the payout's encryption and the cheat's changes to it, the conservation's `w`, step B's `cw`
#[derive(Clone)]
pub struct Fx {
    pub c1: bool,
    pub u1: bool,
    pub m: PoolMatrix,
    /// the witness's payout digits `δ`
    pub digits: [u64; 16],
    /// the `w` the change is built with (`v′ = v - w - fee`)
    pub w_cons: u64,
    /// `v_R` encrypts these digits
    pub enc_r: Option<[u64; 16]>,
    /// `v_a` encrypts these digits
    pub enc_a: Option<[u64; 16]>,
    pub r: Vec<i64>,
    pub e1: Vec<i64>,
    pub e2_r: Vec<i64>,
    pub e2_a: Vec<i64>,
    /// ops 20 and 21: the second auditor's copy, over these digits or the witness's
    pub c2: bool,
    pub enc_c: Option<[u64; 16]>,
    pub e2_c: Vec<i64>,
    /// `v_c` under `r` with `r_0 + 1`
    pub r_c_bump: bool,
    /// `v_a` under `r` with `r_0 + 1` (the mutant's second `r` reads the hook)
    pub r_a_bump: bool,
    /// the value a key-chain hook places, the statement built from it
    pub cheat: Option<Cheat>,
    /// step B's `cw` over another `ρ_w`
    pub cw_other: bool,
}

impl Fx {
    pub fn new(c1: bool, u1: bool) -> Fx {
        let mut e2_r = vec![0i64; 16];
        e2_r[2] = 9;
        let mut e2_a = vec![0i64; 16];
        e2_a[5] = -11;
        let mut e2_c = vec![0i64; 16];
        e2_c[8] = 13;
        Fx {
            c1,
            u1,
            m: PoolMatrix::Mds,
            digits: digits_of(W),
            w_cons: W,
            enc_r: None,
            enc_a: None,
            r: small(N, 4, 1),
            e1: small(N, 3, 2),
            e2_r,
            e2_a,
            c2: false,
            enc_c: None,
            e2_c,
            r_c_bump: false,
            r_a_bump: false,
            cheat: None,
            cw_other: false,
        }
    }

    /// `(pk_R, pk_a, u, v_R, v_a)` as statement words, and the witness's encryption
    #[allow(clippy::type_complexity)]
    pub fn enc(
        &self,
    ) -> (
        Vec<u64>,
        Option<Vec<u64>>,
        Vec<u64>,
        [u64; 16],
        Option<[u64; 16]>,
        OutWit,
    ) {
        let pk_r = keypair(&polys(&small(N, 5, 1)), &polys(&small(N, 7, 1)));
        let pk_a = keypair(&polys(&small(N, 6, 1)), &polys(&small(N, 9, 1)));
        let msg = |d: [u64; 16]| -> [u8; 16] { std::array::from_fn(|i| d[i] as u8) };
        let (u, vr) = encrypt(
            &[&pk_r],
            &[msg(self.enc_r.unwrap_or(self.digits))],
            &polys(&self.r),
            &polys(&self.e1),
            std::slice::from_ref(&self.e2_r),
        );
        let mut ra = self.r.clone();
        if self.r_a_bump {
            ra[0] += 1;
        }
        let (_, va) = encrypt(
            &[&pk_a],
            &[msg(self.enc_a.unwrap_or(self.digits))],
            &polys(&ra),
            &polys(&self.e1),
            std::slice::from_ref(&self.e2_a),
        );
        let out = OutWit {
            digits: self.digits,
            r: self.r.clone(),
            e1: self.e1.clone(),
            e2_r: self.e2_r.clone(),
            e2_a: self.u1.then(|| self.e2_a.clone()),
            e2_c: self.c2.then(|| self.e2_c.clone()),
        };
        (
            canon(&pk_r),
            self.u1.then(|| canon(&pk_a)),
            canon(&u),
            v16(&vr[0]),
            self.u1.then(|| v16(&va[0])),
            out,
        )
    }

    /// the second auditor's key and copy, `None` for ops 10 and 11
    fn second(&self) -> Option<SecondCopy> {
        let pk = keypair(&polys(&small(N, 12, 1)), &polys(&small(N, 15, 1)));
        let d: [u8; 16] = self.enc_c.unwrap_or(self.digits).map(|x| x as u8);
        let mut r = self.r.clone();
        r[0] += i64::from(self.r_c_bump);
        let (_, v) = encrypt(
            &[&pk],
            &[d],
            &polys(&r),
            &polys(&self.e1),
            std::slice::from_ref(&self.e2_c),
        );
        self.c2.then(|| SecondCopy {
            pk_c: canon(&pk),
            v_c: v16(&v[0]),
        })
    }

    pub fn header(&self, name: PoolName) -> Header {
        let f = Flags {
            a: false,
            c: self.c1,
            l: false,
            u: self.u1,
        };
        Header {
            op_tag: op_tag(name, f),
            psid: pool_id(name, self.m),
            chain_id: [1; 32],
            token: [0x11; 20],
            chain_uid: [7; 32],
            ctx: [9; 32],
        }
    }

    /// op 10's (`c2`: op 21's) statement and witness: a `β = 0` note at `IDX`, its change kept
    pub fn hidden(&self) -> (Vec<u8>, Wit) {
        let (m, pi) = (self.m, pi());
        let on = |x: Cheat| self.cheat == Some(x);
        let z6 = [Fq::ZERO; 6];
        let keys = Keys {
            ask: w8("ask"),
            nk: w8("nk"),
            d_k: w8("d_k"),
        };
        let (rho, rho2) = (w8("rho"), w8("rho2"));
        let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(4242)]);
        let mut o = keys.o(m);
        if on(Cheat::Ivk) {
            o = bump(&o);
        }
        let mut a = h::tcompress(m, h::TAG_ADDR, &z6, &o, &keys.d_k);
        if on(Cheat::Addr) {
            a = bump(&a);
        }
        let leaf = |v: u64, p: &D8| {
            let msg: Vec<Fq> = [Fq(v & M32), Fq(v >> 32), Fq::ZERO]
                .into_iter()
                .chain(label)
                .chain(*p)
                .collect();
            h::sponge(m, h::TAG_LEAF, &pi, &msg)
        };
        let p = h::tcompress(m, h::TAG_PRE, &pi, &a, &rho);
        let path: [D8; DEPTH] = std::array::from_fn(|i| w8(&format!("path{i}")));
        let root = h::root_of(m, &leaf(V_NOTE, &p), IDX, &path);
        let nf = if self.c1 {
            h::sponge(m, h::TAG_NF, &h::nf_dom(&pi, IDX), &rho)
        } else {
            let nk = if on(Cheat::NfNk) {
                bump(&keys.nk)
            } else {
                keys.nk
            };
            h::nf_lineage(m, &pi, IDX, &nk, &rho)
        };
        let change_v = V_NOTE - self.w_cons - FEE;
        let p2 = h::tcompress(m, h::TAG_PRE, &pi, &a, &rho2);
        let change_leaf = leaf(change_v, &p2);
        let v_memo_salt = self.c1.then(|| {
            let pad = h::tcompress(m, h::TAG_PAD, &h::pad_dom(&pi, SALT.map(Fq)), &rho2, &nf);
            let memo = [
                (Fq(change_v & M32) + pad[0]).0,
                (Fq(change_v >> 32) + pad[1]).0,
            ];
            (memo, SALT)
        });
        let (pk_r, pk_a, u, v_r, v_a, out) = self.enc();
        let body = WithdrawHidden {
            pi: pi.map(|f| f.0),
            root: words(&root),
            nf: words(&nf),
            change_leaf: words(&change_leaf),
            v_memo_salt,
            fee: FEE,
            pk_r,
            pk_a,
            u,
            v_r,
            v_a,
        };
        let (name, body) = match self.second() {
            Some(c) => (
                PoolName::WithdrawHiddenAud2,
                Body::WithdrawHiddenAud2(body, c),
            ),
            None => (PoolName::WithdrawHidden, Body::WithdrawHidden(body)),
        };
        let stmt = PoolStmt {
            header: self.header(name),
            body,
        }
        .encode()
        .expect("a canonical statement");
        let wit = WithdrawWit {
            keys,
            rho,
            v: V_NOTE,
            beta: 0,
            label,
            idx: IDX,
            path,
            asp: None,
            change_v,
            change: ChangeWit::Kept { rho2 },
            link: None,
            cw: None,
            out: Some(out),
        };
        (stmt, Wit::Withdraw(wit))
    }

    /// op 11's (`c2`: op 20's) statement and witness
    pub fn note_out(&self) -> (Vec<u8>, Wit) {
        let (m, pi) = (self.m, pi());
        let rho_w = w8("rho_w");
        let w = value(&self.digits);
        let rc = if self.cw_other { bump(&rho_w) } else { rho_w };
        let msg: Vec<Fq> = [Fq(w & M32), Fq(w >> 32)].into_iter().chain(rc).collect();
        let cw = h::sponge(m, h::TAG_CW, &pi, &msg);
        let (pk_r, pk_a, u, v_r, v_a, out) = self.enc();
        let body = NoteOut {
            pi: pi.map(|f| f.0),
            cw: words(&cw),
            pk_r,
            pk_a,
            u,
            v_r,
            v_a,
        };
        let (name, body) = match self.second() {
            Some(c) => (PoolName::NoteOutAud2, Body::NoteOutAud2(body, c)),
            None => (PoolName::NoteOut, Body::NoteOut(body)),
        };
        let stmt = PoolStmt {
            header: self.header(name),
            body,
        }
        .encode()
        .expect("a canonical statement");
        (stmt, Wit::NoteOut(NoteOutWit { rho_w, out }))
    }
}
