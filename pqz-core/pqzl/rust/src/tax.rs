// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment's rule over the integers (spec 2026-12-22-pqz-taxed-payment, PTX-0002) with the builder's names
//! (PTX-0012), and its bound rows L, U, M, F over base-16 digits (PTX-0023), which `rel.rs` turns into evaluation
//! equations (the verifier) and into digits and carries (the prover). UNAUDITED.
use crate::rel::word64;
use crate::{Error, Wiped, HEADER_BYTES};

/// 10^6 ppm = 100 %
const PPM: u64 = 1_000_000;
/// positions of the rows L, U, F: their slacks are below 2^88 = 16^22 (row U's below 2^85)
pub(crate) const POS: usize = 22;
/// a carry of rows L, U, F plus 2^21, in 22 bits
pub(crate) const CARRY_BITS: usize = 22;
pub(crate) const CARRY_OFF: i64 = 1 << (CARRY_BITS - 1);
/// the binary witness of one of the rows L, U, F: 22 slack digits, then 21 carries (the end carry is no witness)
pub(crate) const BOUND_BITS: usize = POS * 4 + (POS - 1) * CARRY_BITS;
/// row M's: 16 slack digits, then 15 carries of one bit
pub(crate) const MIN_BITS: usize = 16 * 4 + 15;

/// The amounts' words of a rule block (PTX-0001's words 2 to 9), of any value: [`TaxTerms::new`] checks them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaxWords {
    /// `feePayee ≠ 0`
    pub fee_leg: bool,
    pub tax_rate_lo: u64,
    pub tax_floor: u64,
    pub tax_rate_hi: u64,
    pub tax_cap: u64,
    pub min_amt: u64,
    pub fee_rate_lo: u64,
    pub fee_floor: u64,
}

/// [`TaxWords`] in their ranges: every rate at most 10^6, no fee word without a fee payee. Made by [`TaxTerms::new`] and
/// [`TaxTerms::read`] only (the words read through it, never written), so the rule's integers stay below 2^128 and the bound
/// rows inside their digits whoever calls (Codex T4-1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaxTerms(TaxWords);

impl core::ops::Deref for TaxTerms {
    type Target = TaxWords;
    fn deref(&self) -> &TaxWords {
        &self.0
    }
}

impl TaxTerms {
    /// `None` for a rate above 10^6 ppm, or a fee word without a fee payee
    pub fn new(w: TaxWords) -> Option<TaxTerms> {
        let rates = [w.tax_rate_lo, w.tax_rate_hi, w.fee_rate_lo];
        let fee_words = w.fee_leg || (w.fee_rate_lo == 0 && w.fee_floor == 0);
        (rates.iter().all(|&r| r <= PPM) && fee_words).then_some(TaxTerms(w))
    }
    /// The terms of a statement's block, the 384 bytes after the header; `None` for another length, for a word above its
    /// range, or for a fee word set without a fee payee. Prover and verifier take every public coefficient of the bound rows
    /// from here.
    pub fn read(block: &[u8]) -> Option<TaxTerms> {
        if block.len() != 384 {
            return None;
        }
        let word = |i: usize| match word64(&block[32 * i..32 * i + 32]) {
            (x, true) => Some(x),
            _ => None,
        };
        TaxTerms::new(TaxWords {
            fee_leg: block[64..96].iter().any(|&b| b != 0),
            tax_rate_lo: word(3)?,
            tax_floor: word(4)?,
            tax_rate_hi: word(5)?,
            tax_cap: word(6)?,
            min_amt: word(7)?,
            fee_rate_lo: word(8)?,
            fee_floor: word(9)?,
        })
    }
    pub(crate) fn of_stmt(stmt: &[u8]) -> Option<TaxTerms> {
        TaxTerms::read(&stmt[HEADER_BYTES..HEADER_BYTES + 384])
    }
}

/// Why a builder refuses a payment (PTX-0012).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaxRefusal {
    /// an amount of 2^64 or more, or a sum of 2^64 or more (R)
    AmountRange,
    /// the sum is above the sender's balance
    BalanceBelowTotal,
    /// (L)
    TaxBelowFloor,
    /// (U)
    TaxAboveCap,
    /// (M)
    NetBelowMin,
    /// (F)
    FeeBelowFloor,
}

impl TaxRefusal {
    const ALL: [TaxRefusal; 6] = [
        TaxRefusal::AmountRange,
        TaxRefusal::BalanceBelowTotal,
        TaxRefusal::TaxBelowFloor,
        TaxRefusal::TaxAboveCap,
        TaxRefusal::NetBelowMin,
        TaxRefusal::FeeBelowFloor,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            TaxRefusal::AmountRange => "AMOUNT_RANGE",
            TaxRefusal::BalanceBelowTotal => "BALANCE_BELOW_TOTAL",
            TaxRefusal::TaxBelowFloor => "TAX_BELOW_FLOOR",
            TaxRefusal::TaxAboveCap => "TAX_ABOVE_CAP",
            TaxRefusal::NetBelowMin => "NET_BELOW_MIN",
            TaxRefusal::FeeBelowFloor => "FEE_BELOW_FLOOR",
        }
    }
}

/// `Ok(None)` when the amounts `[N, T, F, fee]` meet the terms, else the first refusal: each width, then the sum (R), then the
/// `balance` when it is given, then (L), (U), (M), (F). `Error::Input`, no answer: a hidden fee below 2^64 without a
/// fee payee, a payment no statement can say. No branch on an amount until the answer, and no copy of one is
/// left behind.
pub fn tax_refusal(
    t: &TaxTerms,
    amounts: &[u128; 4],
    balance: Option<&u128>,
) -> Result<Option<TaxRefusal>, Error> {
    const W: u128 = 1 << 64;
    let p = PPM as u128;
    let mut wide = false;
    // N, T, F, fee, their sum
    let mut v = Wiped([0u128; 5]);
    for (i, x) in amounts.iter().enumerate() {
        wide |= *x >= W;
        v[i] = x & (W - 1);
        v[4] += x & (W - 1);
    }
    // a width first, as clientkeys' `taxRefusal` (PTX-0013): 2^64 is AMOUNT_RANGE, fee payee or not
    let lost_fee = !wide & !t.fee_leg & (amounts[2] != 0);
    if crate::ct::verdict(lost_fee) {
        return Err(Error::Input);
    }
    let [n, tax, f, _, total] = &*v;
    let below =
        |x: &u128, rate: u64, floor: u64| p * x + (p - 1) < rate as u128 * n + p * floor as u128;
    let fails = [
        wide | (*total >= W),
        balance.is_some_and(|b| total > b),
        below(tax, t.tax_rate_lo, t.tax_floor),
        t.tax_rate_hi as u128 * n + p * (t.tax_cap as u128) < p * tax,
        *n < t.min_amt as u128,
        t.fee_leg & below(f, t.fee_rate_lo, t.fee_floor),
    ];
    // the first failing condition's index + 1, or 0
    let mut code = 0u8;
    for (i, &x) in fails.iter().enumerate().rev() {
        let m = (x as u8).wrapping_neg();
        code = (code & !m) | ((i as u8 + 1) & m);
    }
    if !crate::ct::verdict(code != 0) {
        return Ok(None);
    }
    crate::ct::public(&code); // a refusal is public: the prove fails, to the key holder
    Ok(TaxRefusal::ALL.get(code as usize - 1).copied())
}

fn digit(x: u64, i: usize) -> i64 {
    if i < 16 {
        ((x >> (4 * i)) & 15) as i64
    } else {
        0
    }
}

/// One of the rows L, U, F: at each position i, `Σ coef · d_leg[i] + pubc[i] + k[i−1] − y[i] − 16 k[i] = 0`, the leg digits
/// at i ≥ 16 constant 0, `k[−1] = k[21] = 0`.
pub(crate) struct Bound {
    /// the first bit slot of the row's slack digits and carries, after the row's base
    pub(crate) base: usize,
    /// (leg, coefficient)
    pub(crate) legs: [(usize, i64); 2],
    pub(crate) pubc: [i64; POS],
}

/// The rows L, U and F, the first [`rows`] of them a statement's (F only with a fee leg). A fixed array: no allocation that
/// could fail.
pub(crate) fn bounds(t: &TaxTerms) -> [Bound; 3] {
    let p = PPM as i64;
    // `10^6 x + (10^6 − 1) ≥ rate N + 10^6 floor`, x the leg's amount
    let floor = |base, leg, rate: u64, fl: u64| Bound {
        base,
        legs: [(leg, p), (0, -(rate as i64))],
        pubc: core::array::from_fn(|i| digit(PPM - 1, i) - p * digit(fl, i)),
    };
    [
        floor(0, 1, t.tax_rate_lo, t.tax_floor),
        Bound {
            base: BOUND_BITS,
            legs: [(0, t.tax_rate_hi as i64), (1, -p)],
            pubc: core::array::from_fn(|i| p * digit(t.tax_cap, i)),
        },
        floor(2 * BOUND_BITS + MIN_BITS, 2, t.fee_rate_lo, t.fee_floor),
    ]
}

/// how many of [`bounds`] a statement has
pub(crate) fn rows(t: &TaxTerms) -> usize {
    2 + usize::from(t.fee_leg)
}

/// row M's first bit slot
pub(crate) const MIN_BASE: usize = 2 * BOUND_BITS;
/// the bound rows' binary witness, without and with the fee leg
pub(crate) const fn bits(fee_leg: bool) -> usize {
    2 * BOUND_BITS + MIN_BITS + if fee_leg { BOUND_BITS } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the reader takes exactly the block's 384 bytes: a shorter one is refused, not read past its end, a longer one too
    #[test]
    fn terms_take_exactly_one_block() {
        let mut b = [0u8; 385];
        b[64] = 1; // a fee payee
        b[3 * 32 + 31] = 7; // taxRateLo
        let t = TaxTerms::read(&b[..384]).expect("384 bytes");
        assert_eq!((t.fee_leg, t.tax_rate_lo), (true, 7));
        // 100: a cut word; 319: the last numeric word cut; 320, 352: payId, envHash missing
        for n in [0, 1, 100, 319, 320, 352, 383, 385] {
            assert_eq!(TaxTerms::read(&b[..n]), None, "{n} bytes");
        }
    }

    /// PTX-0023's shape, by its own count: 22 positions, slack digits of 4 bits, carries of 22 bits around 2^21, 550 bits a
    /// row L, U or F, 79 for row M; and the rows' places in the bit order
    #[test]
    fn bound_rows_have_the_specs_shape() {
        assert_eq!((POS, CARRY_BITS, CARRY_OFF), (22, 22, 1 << 21));
        assert_eq!((BOUND_BITS, MIN_BITS), (22 * 4 + 21 * 22, 16 * 4 + 15));
        assert_eq!((bits(false), bits(true)), (1_179, 1_729));
        let t = TaxTerms(TaxWords {
            fee_leg: true,
            ..Default::default()
        });
        assert_eq!(bounds(&t).map(|b| b.base), [0, 550, 1_179]);
        assert_eq!(MIN_BASE, 1_100);
        assert_eq!((rows(&t), rows(&TaxTerms::default())), (3, 2));
    }
}
