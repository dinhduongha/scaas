// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The builders of tests/pool_note_in.rs (pqz-pool L0 Task 20b: moved verbatim behind `test-hooks`, the items made `pub`,
//! so the vector generator writes the cheat rows from the same code). UNAUDITED.

use crate::fq::Fq;
use crate::pool::rel::{NoteInWit, Wit};
use crate::pool::{self as h, PoolMatrix, D8};
use crate::ring::{digits, encrypt, keypair, polys, Poly, N};
use pqz_stmt::pool::{
    op_tag, Body, Flags, Header, NoteIn, PoolName, PoolStmt, PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2,
};

pub const OP: u8 = 8;
pub const M32: u64 = 0xffff_ffff;
/// the deposit's value: digit 1 is not zero (cheat_ni_digit_16 borrows from it)
pub const VALUE: u64 = 0x0000_1234_5678_9abc;

pub fn w8(s: &str) -> D8 {
    h::expand(s.as_bytes(), 8).try_into().unwrap()
}

pub fn words(x: &D8) -> [u64; 8] {
    x.map(|f| f.0)
}

pub fn canon(p: &[Poly]) -> Vec<u64> {
    p.iter().flatten().map(|&c| Fq::from_i64(c).0).collect()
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

/// `Σ d_i 16^i`
pub fn value(d: &[u64; 16]) -> u64 {
    d.iter().enumerate().map(|(i, x)| x << (4 * i)).sum()
}

pub fn digits_of(v: u64) -> [u64; 16] {
    digits(v).map(u64::from)
}

/// a note-in: the witness, and the statement changes a cheat makes (the intact circuit refuses each)
#[derive(Clone)]
pub struct Fx {
    pub c1: bool,
    pub m: PoolMatrix,
    pub beta: u64,
    pub digits: [u64; 16],
    pub r: Vec<i64>,
    pub e1: Vec<i64>,
    pub e2: Vec<i64>,
    /// `v_t` encrypts these digits instead of the witness's
    pub enc_digits: Option<[u64; 16]>,
    /// `c` over another `β`
    pub c_beta: Option<u64>,
    /// `c` over another `p`
    pub c_p: bool,
    /// `cm` over another value
    pub cm_v: Option<u64>,
}

impl Fx {
    pub fn new(c1: bool) -> Fx {
        let mut e2 = vec![0i64; 16];
        e2[3] = 5;
        e2[9] = -7;
        Fx {
            c1,
            m: PoolMatrix::Mds,
            beta: 0,
            digits: digits_of(VALUE),
            r: small(N, 4, 1),
            e1: small(N, 3, 2),
            e2,
            enc_digits: None,
            c_beta: None,
            c_p: false,
            cm_v: None,
        }
    }

    /// the statement and the witness
    pub fn make(&self) -> (Vec<u8>, Wit) {
        let m = self.m;
        let pi = h::pool_dom(&[7; 32], &[0x11; 20]);
        let pk = keypair(&polys(&small(N, 5, 1)), &polys(&small(N, 7, 1)));
        let enc = self.enc_digits.unwrap_or(self.digits);
        let msg: [u8; 16] = std::array::from_fn(|i| enc[i] as u8);
        let (u, vs) = encrypt(
            &[&pk],
            &[msg],
            &polys(&self.r),
            &polys(&self.e1),
            std::slice::from_ref(&self.e2),
        );
        let p = w8("p");
        let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(17)]);
        let mut pc = p;
        if self.c_p {
            pc[0] += Fq::ONE;
        }
        let mut bw = [Fq::ZERO; 8];
        bw[0] = Fq(self.c_beta.unwrap_or(self.beta));
        let c = h::tcompress(m, h::TAG_COMMIT, &pi, &pc, &bw);
        let v = self.cm_v.unwrap_or(value(&self.digits));
        let msg: Vec<Fq> = [Fq(v & M32), Fq(v >> 32), Fq(self.beta)]
            .into_iter()
            .chain(label)
            .chain(p)
            .collect();
        let cm = h::sponge(m, h::TAG_LEAF, &pi, &msg);
        let body = NoteIn {
            pi: pi.map(|f| f.0),
            label: words(&label),
            c: words(&c),
            cm: words(&cm),
            pk_pool: canon(&pk),
            u: canon(&u),
            v_t: std::array::from_fn(|i| Fq::from_i64(vs[0][i]).0),
        };
        let f = Flags {
            a: false,
            c: self.c1,
            l: false,
            u: false,
        };
        let stmt = PoolStmt {
            header: Header {
                op_tag: op_tag(PoolName::NoteIn, f),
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
            body: Body::NoteIn(body),
        }
        .encode()
        .expect("a canonical statement");
        let wit = NoteInWit {
            r: self.r.clone(),
            e1: self.e1.clone(),
            e2: self.e2.clone(),
            digits: self.digits,
            beta: self.beta,
            p,
        };
        (stmt, Wit::NoteIn(wit))
    }
}
