// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The builders of tests/pool_ragequit_link.rs (pqz-pool L0 Task 20b: moved verbatim behind `test-hooks`, the items made `pub`,
//! so the vector generator writes the cheat rows from the same code). UNAUDITED.

use crate::fq::Fq;
use crate::pool::hooks::Cheat;
use crate::pool::rel::{Keys, LinkWit, OutWit, Owner, RagequitWit, Wit};
use crate::pool::{self as h, PoolMatrix, D8};
use crate::ring::{digits, encrypt, keypair, polys, Poly, N};
use pqz_stmt::pool::{
    op_tag, Body, Flags, Header, Link, Payout, PoolName, PoolStmt, Ragequit, PQZH_POOL_ID_MDS,
    PQZH_POOL_ID_P2,
};

pub const OP_RQ: u8 = 12;
pub const OP_LN: u8 = 14;
pub const M32: u64 = 0xffff_ffff;
pub const IDX: u32 = 0x0123_4567;
pub const V_NOTE: u64 = 0x0012_3456_789a;
pub const N_DEP: u32 = 0x0abc_def1;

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

pub fn pi() -> h::Dom {
    h::pool_dom(&[7; 32], &[0x11; 20])
}

pub fn msg(d: [u64; 16]) -> [u8; 16] {
    std::array::from_fn(|i| d[i] as u8)
}

pub fn header(name: PoolName, c: bool, u: bool, m: PoolMatrix) -> Header {
    Header {
        op_tag: op_tag(
            name,
            Flags {
                a: false,
                c,
                l: false,
                u,
            },
        ),
        psid: if m == PoolMatrix::Mds {
            PQZH_POOL_ID_MDS
        } else {
            PQZH_POOL_ID_P2
        },
        chain_id: [1; 32],
        token: [0x11; 20],
        chain_uid: [7; 32],
        ctx: [9; 32],
    }
}

/// a ragequit and the cheat's changes
#[derive(Clone)]
pub struct Rq {
    pub c1: bool,
    pub hid: bool,
    pub u1: bool,
    pub m: PoolMatrix,
    /// the note's value
    pub v: u64,
    pub beta: u64,
    /// the statement's `cm` over another `ρ`
    pub cm_other: bool,
    /// the statement's `nf` at `idx + 1`
    pub nf_other: bool,
    /// `PUB`: the statement's amount
    pub amount: u64,
    /// `HID`: the witness's digits (default those of `v`; also the ciphertexts' unless `enc_d` / `enc_a`; L0+L1
    /// review Fable C-1: a digit 16 of the same value)
    pub digits: Option<[u64; 16]>,
    /// `HID`: `v_D` / `v_a` encrypt these digits
    pub enc_d: Option<[u64; 16]>,
    pub enc_a: Option<[u64; 16]>,
    /// `v_a` under `r_0 + 1`
    pub r_a_bump: bool,
    pub cheat: Option<Cheat>,
}

impl Rq {
    pub fn new(c1: bool, hid: bool, u1: bool) -> Rq {
        Rq {
            c1,
            hid,
            u1,
            m: PoolMatrix::Mds,
            v: V_NOTE,
            beta: 0,
            cm_other: false,
            nf_other: false,
            amount: V_NOTE,
            digits: None,
            enc_d: None,
            enc_a: None,
            r_a_bump: false,
            cheat: None,
        }
    }

    pub fn make(&self) -> (Vec<u8>, Wit) {
        let (m, pi) = (self.m, pi());
        let on = |x: Cheat| self.cheat == Some(x);
        let z6 = [Fq::ZERO; 6];
        let keys = Keys {
            ask: w8("ask"),
            nk: w8("nk"),
            d_k: w8("d_k"),
        };
        let rho = w8("rho");
        let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(u64::from(N_DEP))]);
        let a = if self.c1 {
            w8("an address")
        } else {
            let mut o = keys.o(m);
            if on(Cheat::Ivk) {
                o = bump(&o);
            }
            let mut a = h::tcompress(m, h::TAG_ADDR, &z6, &o, &keys.d_k);
            if on(Cheat::Addr) {
                a = bump(&a);
            }
            a
        };
        let rc = if self.cm_other { bump(&rho) } else { rho };
        let p = h::tcompress(m, h::TAG_PRE, &pi, &a, &rc);
        let lm: Vec<Fq> = [Fq(self.v & M32), Fq(self.v >> 32), Fq(self.beta)]
            .into_iter()
            .chain(label)
            .chain(p)
            .collect();
        let cm = h::sponge(m, h::TAG_LEAF, &pi, &lm);
        let ni = IDX + u32::from(self.nf_other);
        let nf = if self.c1 {
            h::sponge(m, h::TAG_NF, &h::nf_dom(&pi, ni), &rho)
        } else {
            let nk = if on(Cheat::NfNk) {
                bump(&keys.nk)
            } else {
                keys.nk
            };
            h::nf_lineage(m, &pi, ni, &nk, &rho)
        };
        let (payout, out) = if self.hid {
            let pk_d = keypair(&polys(&small(N, 5, 1)), &polys(&small(N, 7, 1)));
            let pk_a = keypair(&polys(&small(N, 6, 1)), &polys(&small(N, 9, 1)));
            let (r, e1) = (small(N, 4, 1), small(N, 3, 2));
            let (mut e2_d, mut e2_a) = (vec![0i64; 16], vec![0i64; 16]);
            e2_d[1] = 4;
            e2_a[7] = -6;
            let d = self.digits.unwrap_or(digits_of(self.v));
            let (u, vd) = encrypt(
                &[&pk_d],
                &[msg(self.enc_d.unwrap_or(d))],
                &polys(&r),
                &polys(&e1),
                std::slice::from_ref(&e2_d),
            );
            let mut ra = r.clone();
            if self.r_a_bump {
                ra[0] += 1;
            }
            let (_, va) = encrypt(
                &[&pk_a],
                &[msg(self.enc_a.unwrap_or(d))],
                &polys(&ra),
                &polys(&e1),
                std::slice::from_ref(&e2_a),
            );
            (
                Payout::Hidden {
                    pk_d: canon(&pk_d),
                    pk_a: self.u1.then(|| canon(&pk_a)),
                    u: canon(&u),
                    v_d: v16(&vd[0]),
                    v_a: self.u1.then(|| v16(&va[0])),
                },
                Some(OutWit {
                    digits: d,
                    r,
                    e1,
                    e2_r: e2_d,
                    e2_a: self.u1.then_some(e2_a),
                    e2_c: None,
                }),
            )
        } else {
            (Payout::Public(self.amount), None)
        };
        let body = Ragequit {
            depositor: [0x5a; 32],
            pi: pi.map(|f| f.0),
            idx: IDX,
            cm: words(&cm),
            label: words(&label),
            nf: words(&nf),
            payout,
        };
        let name = if self.hid {
            PoolName::RagequitHid
        } else {
            PoolName::RagequitPub
        };
        let stmt = PoolStmt {
            header: header(name, self.c1, self.u1, m),
            body: Body::Ragequit(body),
        }
        .encode()
        .expect("a canonical statement");
        let wit = RagequitWit {
            v: self.v,
            beta: self.beta,
            rho,
            owner: if self.c1 {
                Owner::Addr(a)
            } else {
                Owner::Keys(keys)
            },
            out,
        };
        (stmt, Wit::Ragequit(wit))
    }
}

/// a link and the cheat's changes
#[derive(Clone)]
pub struct Ln {
    pub m: PoolMatrix,
    /// the witness's digits (also the ciphertext's unless `enc`)
    pub digits: [u64; 16],
    pub enc: Option<[u64; 16]>,
    pub commit_other: bool,
}

#[allow(clippy::new_without_default)] // a test fixture, built by its tests only
impl Ln {
    pub fn new() -> Ln {
        Ln {
            m: PoolMatrix::Mds,
            digits: digits_of(u64::from(N_DEP)),
            enc: None,
            commit_other: false,
        }
    }

    pub fn make(&self) -> (Vec<u8>, Wit) {
        let (m, pi) = (self.m, pi());
        let pk_a = keypair(&polys(&small(N, 6, 1)), &polys(&small(N, 9, 1)));
        let (r, e1) = (small(N, 4, 1), small(N, 3, 2));
        let mut e2 = vec![0i64; 16];
        e2[11] = 3;
        let (u, vl) = encrypt(
            &[&pk_a],
            &[msg(self.enc.unwrap_or(self.digits))],
            &polys(&r),
            &polys(&e1),
            std::slice::from_ref(&e2),
        );
        let rho_l = w8("rho_l");
        let n: u64 = self.digits[..8]
            .iter()
            .enumerate()
            .map(|(i, x)| x << (4 * i))
            .sum();
        let mut nw = [Fq::ZERO; 8];
        nw[0] = Fq(n);
        let rc = if self.commit_other {
            bump(&rho_l)
        } else {
            rho_l
        };
        let lc = h::tcompress(m, h::TAG_LINK, &pi, &rc, &nw);
        let body = Link {
            pi: pi.map(|f| f.0),
            link_commit: words(&lc),
            pk_a: canon(&pk_a),
            u_l: canon(&u),
            v_l: v16(&vl[0]),
        };
        let stmt = PoolStmt {
            header: header(PoolName::Link, false, false, m),
            body: Body::Link(body),
        }
        .encode()
        .expect("a canonical statement");
        let wit = LinkWit {
            digits: self.digits,
            rho_l,
            r,
            e1,
            e2,
        };
        (stmt, Wit::Link(wit))
    }
}
