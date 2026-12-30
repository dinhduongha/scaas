// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The fixtures of ops 17 and 22 (specs 2026-12-22-pqz-pool-taxed-payment §4, 2026-12-27-second-auditor SAU-0028): the statement and witness of a taxed payout of chosen
//! amounts and terms, and one deviation of a lying sender at a time ([`Lie`]). UNAUDITED.

use super::{canon, header, small, v16, w8, words, At, Fixture, M32};
use crate::fq::Fq;
use crate::pool::hash::{self as h, PoolMatrix};
use crate::pool::rel::Wit;
use crate::pool::tax::{NoteOutTaxWit, TaxGroupWit, TaxLegWit};
use crate::ring::{digits, encrypt, polys, xinv, Poly, N};
use crate::set::BETA_2;
use pqz_stmt::pool::{Body, Flags, NoteOutTax, PoolName, PoolStmt, SecondCopy, TaxLeg};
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
    /// op 22: the second auditor's copy of the payee's leg encrypts one unit more
    Second,
    /// op 22: that copy is made at window 1
    SecondWindow,
    /// op 22: that copy's `e2` is `(BETA_2, x, 0, …)`: at `x` = 0 at the bound, else over it
    SecondE2(i64),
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
    let fee = fee_leg(name);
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
/// alone in the second (PPX-0012). Op 22's (SAU-0028): the same, or the payee's alone in the first
pub fn groups(name: PoolName) -> &'static [usize] {
    match name {
        PoolName::NoteOutTax | PoolName::NoteOutTaxAud2 => &[2],
        PoolName::NoteOutTaxFee | PoolName::NoteOutTaxFeeAud2 => &[3],
        PoolName::NoteOutTaxFee2 | PoolName::NoteOutTaxFee2Aud2 => &[2, 1],
        PoolName::NoteOutTaxSplitAud2 => &[1, 1],
        PoolName::NoteOutTaxFeeSplitAud2 => &[1, 2],
        _ => &[],
    }
}

/// whether the shape has the fee payee's leg
pub fn fee_leg(name: PoolName) -> bool {
    groups(name).iter().sum::<usize>() == 3
}

impl Tax {
    /// the honest case of a variant: `N = 1,009`, `T = 100` and, with the fee leg, `F = 17`
    pub fn new(name: PoolName, aud: bool, m: PoolMatrix) -> Tax {
        let mut amounts = vec![1_009, 100];
        if fee_leg(name) {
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
        let mut second = None;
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
                let ec = (self.name.aud2() && j == 0).then(|| match lie {
                    Lie::SecondE2(x) => [&[BETA_2 as i64, x][..], &[0; 14]].concat(),
                    _ => e2(13),
                });
                if let Some(ec) = &ec {
                    let win = 16 * usize::from(lie == Lie::SecondWindow);
                    let pk: Vec<Poly> = at.pk_c.iter().map(|p| xinv(p, win)).collect();
                    second = Some(SecondCopy {
                        pk_c: canon(&at.pk_c),
                        v_c: v(&pk, lie == Lie::Second, ec),
                    });
                }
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
                    e2_c: ec,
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
        let body = NoteOutTax {
            pi: pi.map(|x| x.0),
            cw: words(&cw),
            block: self.block,
            legs,
            pk_a: self.aud.then(|| canon(&at.pk_a)),
            u: us,
        };
        Fixture {
            op: self.name.op(),
            stmt: PoolStmt {
                header: header(self.name, f, self.m, at),
                body: match second {
                    Some(c) => Body::NoteOutTaxAud2(body, c),
                    None => Body::NoteOutTax(body),
                },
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
