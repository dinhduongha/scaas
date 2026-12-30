// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `R_NOTE_OUT_TAX`, op 17 (spec 2026-12-22-pqz-pool-taxed-payment §4): `cw` opens to `w = N + T (+ F)`, one ciphertext per leg
//! and its auditor copy, and the bound rows L, U, M (and F) over the same digit wires (PPX-0015). Op 22 adds the second
//! auditor's copy of the payee's leg and the shapes whose first group is that leg alone (SAU-0028). UNAUDITED.

use super::cs::{Val, B, V};
use super::gadgets::{
    conserve, digits16, enc_leg, enc_short, eq_pub8, frees8, konst6, limb, sponge,
};
use super::hash::{PoolMatrix, D8, TAG_CW};
use super::rel::{d8, dom, polys_of};
use crate::fq::Fq;
use crate::ring::{xinv, Poly, N};
use crate::Wipe;
use pqz_stmt::pool::{NoteOutTax, SecondCopy};
use pqz_stmt::tax::{TaxBlock, TAX_PPM};

/// the positions of rows L, U and F, base 16: both sides are below `16^22`
const POS: usize = 22;
/// the carries of rows L, U and F: `k + 2^21` in 22 bits (PTX-0023)
const RATE_CARRY: (usize, i64) = (22, 1 << 21);
/// row M's borrow: `k + 1` in one bit
const UNIT_CARRY: (usize, i64) = (1, 1);

/// one leg's secrets: its digits, its `e2` and, with the auditor, the copy's; the second auditor's on the payee's leg (op 22)
#[derive(Clone)]
pub struct TaxLegWit {
    pub digits: [u64; 16],
    pub e2: Vec<i64>,
    pub e2_a: Option<Vec<i64>>,
    pub e2_c: Option<Vec<i64>>,
}

/// one group's short `(r, e1)`
#[derive(Clone)]
pub struct TaxGroupWit {
    pub r: Vec<i64>,
    pub e1: Vec<i64>,
}

/// op 17's witness: the opening `(w, ρ_w)` of `cw`, the legs in the statement's order, the groups
#[derive(Clone)]
pub struct NoteOutTaxWit {
    pub w: u64,
    pub rho_w: D8,
    pub legs: Vec<TaxLegWit>,
    pub groups: Vec<TaxGroupWit>,
}

impl NoteOutTaxWit {
    /// zeros of the statement's shape; `second`: with the second auditor's copy
    pub fn zero(s: &NoteOutTax, second: bool) -> NoteOutTaxWit {
        let leg = |j: usize, a: bool| TaxLegWit {
            digits: [0; 16],
            e2: vec![0; 16],
            e2_a: a.then(|| vec![0; 16]),
            e2_c: (second && j == 0).then(|| vec![0; 16]),
        };
        NoteOutTaxWit {
            w: 0,
            rho_w: [Fq::ZERO; 8],
            legs: (0..)
                .zip(&s.legs)
                .map(|(j, l)| leg(j, l.v_a.is_some()))
                .collect(),
            groups: s
                .u
                .iter()
                .map(|_| TaxGroupWit {
                    r: vec![0; N],
                    e1: vec![0; N],
                })
                .collect(),
        }
    }

    /// the shape of `z`, the statement's zero witness
    pub(super) fn fits(&self, z: &NoteOutTaxWit) -> bool {
        let len = |v: &Option<Vec<i64>>| v.as_ref().map(Vec::len);
        self.legs.len() == z.legs.len()
            && self.groups.len() == z.groups.len()
            && self.legs.iter().zip(&z.legs).all(|(a, b)| {
                a.e2.len() == b.e2.len()
                    && len(&a.e2_a) == len(&b.e2_a)
                    && len(&a.e2_c) == len(&b.e2_c)
            })
            && self
                .groups
                .iter()
                .zip(&z.groups)
                .all(|(a, b)| a.r.len() == b.r.len() && a.e1.len() == b.e1.len())
    }
}

impl Wipe for TaxLegWit {
    fn wipe(&mut self) {
        let TaxLegWit {
            digits,
            e2,
            e2_a,
            e2_c,
        } = self;
        digits.wipe();
        e2.wipe();
        e2_a.wipe();
        e2_c.wipe();
    }
}

impl Wipe for TaxGroupWit {
    fn wipe(&mut self) {
        let TaxGroupWit { r, e1 } = self;
        r.wipe();
        e1.wipe();
    }
}

impl Wipe for NoteOutTaxWit {
    fn wipe(&mut self) {
        let NoteOutTaxWit {
            w,
            rho_w,
            legs,
            groups,
        } = self;
        w.wipe();
        rho_w.wipe();
        legs.iter_mut().for_each(Wipe::wipe);
        groups.iter_mut().for_each(Wipe::wipe);
    }
}

/// Why the honest prover refuses a witness that has the statement's shape (PPX-0046), in the order they are checked: the widths
/// and the sum's, then each bound, then the sum against `w`
const REFUSALS: [&str; 6] = [
    "AMOUNT_RANGE",
    "TAX_BELOW_FLOOR",
    "TAX_ABOVE_CAP",
    "NET_BELOW_MIN",
    "FEE_BELOW_FLOOR",
    "POOL_TAX_SUM",
];

/// `None` when the legs' amounts meet the block's terms and add to `w`, else the first refusal's name; `witness` for another
/// number of legs than the block's, before any is read. The amounts are secret: no branch on one until the answer, which is
/// public (the prove fails, to the witness' holder)
pub fn refusal(t: &TaxBlock, w: &NoteOutTaxWit) -> Option<&'static str> {
    const W: u128 = 1 << 64;
    if w.legs.len() != 2 + t.fee_leg() as usize {
        return Some("witness");
    }
    let p = TAX_PPM as u128;
    // N, T, F, the sum
    let mut v = [0u128; 4];
    let mut wide = false;
    for (j, l) in w.legs.iter().enumerate() {
        // each digit is below q < 2^56: no shift overflows
        let mut x = 0u128;
        for (i, &d) in l.digits.iter().enumerate() {
            x += (d as u128) << (4 * i);
        }
        wide |= x >= W;
        v[j] = x & (W - 1);
        v[3] += v[j];
    }
    let below = |x: u128, n: u128, rate: u64, floor: u64| {
        p * x + (p - 1) < rate as u128 * n + p * floor as u128
    };
    let fails = [
        wide | (v[3] >= W),
        below(v[1], v[0], t.tax_rate_lo, t.tax_floor),
        t.tax_rate_hi as u128 * v[0] + p * (t.tax_cap as u128) < p * v[1],
        v[0] < t.min_amt as u128,
        t.fee_leg() & below(v[2], v[0], t.fee_rate_lo, t.fee_floor),
        v[3] != w.w as u128,
    ];
    let mut code = 0u8;
    for (i, &x) in fails.iter().enumerate().rev() {
        let m = (x as u8).wrapping_neg();
        code = (code & !m) | ((i as u8 + 1) & m);
    }
    v.wipe();
    if !crate::ct::verdict(code != 0) {
        return None;
    }
    crate::ct::public(&code);
    REFUSALS.get(code as usize - 1).copied()
}

/// position `i` of a public number, base 16
fn dg(x: u64, i: usize) -> Fq {
    Fq(if i < 16 { (x >> (4 * i)) & 15 } else { 0 })
}

/// `sum a[i] 16^i = sum s[i] 16^i` over the integers with every `s[i]` in `[0, 16)`: per position `a[i] + k[i-1] = s[i] + 16 k[i]`,
/// the carry into the first and out of the last position the constant 0. So the left sum is not negative
fn nonneg<X: Val>(b: &mut B<X>, a: &[V<X>], (bits, off): (usize, i64)) {
    let mut k = V::konst(Fq::ZERO);
    for (i, ai) in a.iter().enumerate() {
        let lhs = ai.add(&k);
        let (sv, kv) = lhs.v.split16();
        let s = b.int(sv, 4, 0);
        k = V::konst(Fq::ZERO);
        if i + 1 < a.len() {
            k = b.int(kv, bits, off);
        }
        b.eq(&lhs, &s.lin(Fq::ONE, &k, Fq(16)));
    }
}

/// rows L and F: `10^6 x + (10^6 - 1) >= rate n + 10^6 floor`, `x` and `n` two legs' digits
fn lower<X: Val>(b: &mut B<X>, x: &[V<X>; 16], n: &[V<X>; 16], rate: u64, floor: u64) {
    let a: Vec<V<X>> = (0..POS)
        .map(|i| {
            let c = dg(TAX_PPM - 1, i) - Fq(TAX_PPM) * dg(floor, i);
            match i < 16 {
                true => x[i].lin(Fq(TAX_PPM), &n[i], -Fq(rate)).addc(c),
                false => V::konst(c),
            }
        })
        .collect();
    nonneg(b, &a, RATE_CARRY);
}

/// row U: `rate n + 10^6 cap >= 10^6 x`
fn upper<X: Val>(b: &mut B<X>, x: &[V<X>; 16], n: &[V<X>; 16], rate: u64, cap: u64) {
    let a: Vec<V<X>> = (0..POS)
        .map(|i| {
            let c = Fq(TAX_PPM) * dg(cap, i);
            match i < 16 {
                true => n[i].lin(Fq(rate), &x[i], -Fq(TAX_PPM)).addc(c),
                false => V::konst(c),
            }
        })
        .collect();
    nonneg(b, &a, RATE_CARRY);
}

/// Op 17's rows (PPX-0015): E1 per group; E2 per leg and E3 per copy, the copy at the window of the leg's index in its group;
/// S and C, `cw = H_4(w_lo, w_hi, ρ_w; π)` with `w` the exact sum of the legs; L, U, M and, with the fee leg, F. One set of digit
/// wires enters them all. `groups` the legs of each group, the variant's own (PPX-0012, SAU-0028); `c` op 22's copy of the payee's
/// leg, always the first of its group, so at window 0
pub(super) fn note_out_tax<X: Val>(
    b: &mut B<X>,
    m: PoolMatrix,
    groups: &[usize],
    s: &NoteOutTax,
    c: Option<&SecondCopy>,
    x: &NoteOutTaxWit,
) {
    assert_eq!(
        groups.iter().sum::<usize>(),
        s.legs.len(),
        "the variant's legs"
    );
    assert_eq!(groups.len(), s.u.len(), "the variant's groups");
    let pk_a: Option<Vec<Poly>> = s.pk_a.as_ref().map(|p| polys_of(p));
    let (mut d, mut limbs) = (vec![], vec![]);
    for (g, (u, sh)) in s.u.iter().zip(&x.groups).enumerate() {
        let rv = enc_short(b, &polys_of(u), &sh.r, &sh.e1);
        for win in 0..groups[g] {
            let j = d.len();
            let (l, o) = (&s.legs[j], &x.legs[j]);
            let dj: [V<X>; 16] = std::array::from_fn(|i| b.free(Fq(o.digits[i])));
            limbs.push(digits16(b, &dj));
            enc_leg(b, &polys_of(&l.pk), &polys_of(&l.v)[0], &rv, &o.e2, &dj);
            if let (Some(pk), Some(va), Some(e2a)) = (&pk_a, &l.v_a, &o.e2_a) {
                let pk: Vec<Poly> = pk.iter().map(|p| xinv(p, 16 * win)).collect();
                enc_leg(b, &pk, &polys_of(va)[0], &rv, e2a, &dj);
            }
            if let Some(c) = c.filter(|_| j == 0) {
                let e2c = o.e2_c.as_ref().expect("the second auditor's e2");
                enc_leg(b, &polys_of(&c.pk_c), &polys_of(&c.v_c)[0], &rv, e2c, &dj);
            }
            d.push(dj);
        }
    }
    let wl = [limb(b, Fq(x.w & 0xffff_ffff)), limb(b, Fq(x.w >> 32))];
    conserve(b, &limbs, &wl);
    let rho = frees8(b, &x.rho_w);
    let msg: Vec<V<X>> = wl.iter().chain(&rho).cloned().collect();
    let c = sponge(b, m, TAG_CW, &konst6(&dom(&s.pi)), &msg);
    eq_pub8(b, &c, &d8(&s.cw));
    let t = &s.block;
    lower(b, &d[1], &d[0], t.tax_rate_lo, t.tax_floor);
    upper(b, &d[1], &d[0], t.tax_rate_hi, t.tax_cap);
    let net: Vec<V<X>> = (0..16).map(|i| d[0][i].addc(-dg(t.min_amt, i))).collect();
    nonneg(b, &net, UNIT_CARRY);
    if let Some(f) = d.get(2) {
        lower(b, f, &d[0], t.fee_rate_lo, t.fee_floor);
    }
}
