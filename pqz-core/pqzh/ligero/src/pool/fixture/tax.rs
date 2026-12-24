// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 17's fixtures (spec 2026-12-22-pqz-pool-taxed-payment §4): the statement and witness of a taxed payout of chosen
//! amounts and terms, and one deviation of a lying sender at a time ([`Lie`]). UNAUDITED.

use super::{canon, header, small, v16, w8, words, At, Fixture, M32};
use crate::fq::Fq;
use crate::pool::hash::{self as h, PoolMatrix};
use crate::pool::rel::Wit;
use crate::pool::tax::{NoteOutTaxWit, TaxGroupWit, TaxLegWit};
use crate::ring::{digits, encrypt, polys, xinv, Poly, N};
use pqz_stmt::pool::{Body, Flags, NoteOutTax, PoolName, PoolStmt, TaxLeg};
use pqz_stmt::tax::TaxBlock;

/// what a lying sender changes in the statement, the witness staying the one the other rows accept
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lie {
    None,
    /// `cw` opens to one unit more than the legs' sum
    Sum,
    /// leg `j`'s ciphertext encrypts one unit more than its digits
    Leg(usize),
    /// leg `j`'s auditor copy encrypts one unit more
    Copy(usize),
    /// leg `j`'s auditor copy is made at the window after its own
    Window(usize),
    /// group `g`'s `u` under another `r`
    U(usize),
}

/// a taxed payout: its variant, its terms (the parties and references are [`terms`]'s) and its amounts `N, T[, F]`
#[derive(Clone, Debug)]
pub struct Tax {
    pub name: PoolName,
    pub aud: bool,
    pub m: PoolMatrix,
    pub block: TaxBlock,
    pub amounts: Vec<u64>,
}

/// the block of the honest case: 10 % of the net rounded down, a net of 500 or more and, with the fee leg, a floor of 7 and
/// 1 %; every party and reference word set
pub fn terms(name: PoolName) -> TaxBlock {
    let fee = name.tax_form().is_some_and(|x| x.0);
    TaxBlock {
        payee: [0x21; 32],
        tax_account: [0x22; 32],
        fee_payee: if fee { [0x23; 32] } else { [0; 32] },
        tax_rate_lo: 100_000,
        tax_floor: 0,
        tax_rate_hi: 100_000,
        tax_cap: 0,
        min_amt: 500,
        fee_rate_lo: if fee { 10_000 } else { 0 },
        fee_floor: if fee { 7 } else { 0 },
        pay_id: [0x24; 32],
        env_hash: [0x25; 32],
    }
}

/// the legs of each group: the payee's, the tax account's and, where there is one group, the fee payee's; else the fee payee's
/// alone in the second (PPX-0012)
pub fn groups(name: PoolName) -> &'static [usize] {
    match name.tax_form() {
        Some((false, _)) => &[2],
        Some((true, 1)) => &[3],
        Some((true, _)) => &[2, 1],
        None => &[],
    }
}

impl Tax {
    /// the honest case of a variant: `N = 1,009`, `T = 100` and, with the fee leg, `F = 17`
    pub fn new(name: PoolName, aud: bool, m: PoolMatrix) -> Tax {
        let mut amounts = vec![1_009, 100];
        if name.tax_form().is_some_and(|x| x.0) {
            amounts.push(17);
        }
        Tax {
            name,
            aud,
            m,
            block: terms(name),
            amounts,
        }
    }

    pub fn build(&self, at: &At, lie: Lie) -> Fixture {
        let (rho_w, pi) = (w8("rho_w"), at.pi);
        let sum = self.amounts.iter().fold(0u64, |a, &x| a.wrapping_add(x));
        let w = sum.wrapping_add(u64::from(lie == Lie::Sum));
        let msg = [&[Fq(w & M32), Fq(w >> 32)][..], &rho_w].concat();
        let cw = h::sponge(self.m, h::TAG_CW, &pi, &msg);
        let pks = [&at.pk_r, &at.pk_tax, &at.pk_fee];
        let (mut us, mut legs, mut lw, mut gw) = (vec![], vec![], vec![], vec![]);
        for (g, &n) in groups(self.name).iter().enumerate() {
            let (r, e1) = (small(N, 4 + g, 1), small(N, 3 + g, 2));
            let mut ru = r.clone();
            ru[0] += i64::from(lie == Lie::U(g));
            us.push(canon(&encrypt(&[], &[], &polys(&ru), &polys(&e1), &[]).0));
            for win in 0..n {
                let j = legs.len();
                let e2 =
                    |x: i64| -> Vec<i64> { (0..16).map(|i| if i == j { x } else { 0 }).collect() };
                let v = |pk: &Vec<Poly>, one: bool, e: &Vec<i64>| {
                    let d = digits(self.amounts[j].wrapping_add(u64::from(one)));
                    let e = std::slice::from_ref(e);
                    v16(&encrypt(&[pk], &[d], &polys(&r), &polys(&e1), e).1[0])
                };
                let (e, ea) = (e2(9), e2(-11));
                let at_win = win + usize::from(lie == Lie::Window(j));
                let pk_a: Vec<Poly> = at.pk_a.iter().map(|p| xinv(p, 16 * at_win)).collect();
                legs.push(TaxLeg {
                    pk: canon(pks[j]),
                    v: v(pks[j], lie == Lie::Leg(j), &e),
                    v_a: self.aud.then(|| v(&pk_a, lie == Lie::Copy(j), &ea)),
                });
                lw.push(TaxLegWit {
                    digits: digits(self.amounts[j]).map(u64::from),
                    e2: e,
                    e2_a: self.aud.then_some(ea),
                });
            }
            gw.push(TaxGroupWit { r, e1 });
        }
        let f = Flags {
            a: false,
            c: false,
            l: false,
            u: self.aud,
        };
        Fixture {
            op: self.name.op(),
            stmt: PoolStmt {
                header: header(self.name, f, self.m, at),
                body: Body::NoteOutTax(NoteOutTax {
                    pi: pi.map(|x| x.0),
                    cw: words(&cw),
                    block: self.block,
                    legs,
                    pk_a: self.aud.then(|| canon(&at.pk_a)),
                    u: us,
                }),
            },
            wit: Wit::NoteOutTax(NoteOutTaxWit {
                w,
                rho_w,
                legs: lw,
                groups: gw,
            }),
        }
    }
}
