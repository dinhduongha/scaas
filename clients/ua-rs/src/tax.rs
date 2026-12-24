// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed confidential payment's rule and the class of an invoice (spec 2026-12-22-pqz-taxed-payment §3; PTX-0002, PTX-0012,
//! PTX-0013, PTX-0015), over plain numbers and shared by every route: no key, no ciphertext, no feature. Known answers:
//! `smartcontracts/vectors/tax/rule.json`. UNAUDITED.

/// 10^6 ppm = 100 %
const PPM: u128 = 1_000_000;
const MAX: u128 = u64::MAX as u128;

/// Why a builder does not build a taxed payment, by the names of PTX-0012.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TaxRefusal {
    BelowFloor,
    AboveCap,
    NetBelowMin,
    FeeBelowFloor,
    AmountRange,
    BalanceBelowTotal,
    ClassRequired,
    ClassNotLive,
    NoMatchingClass,
    /// The build read was not served by the rule, or lacks an item the payment uses: nothing encrypted, nothing signed.
    ReadUnverified,
    /// A key the payment would encrypt to has no verified `R_REG` evidence in the read.
    KeyRegistrationUnverified,
    EqualKeys,
    EqualOpeningKeys,
    PayEnvelopeNoKey,
    PayEnvelopeKeyUnverified,
    PayEnvelopeMeta,
    PayEnvelopeOpeningToken,
}

impl TaxRefusal {
    pub fn name(self) -> &'static str {
        match self {
            Self::BelowFloor => "TAX_BELOW_FLOOR",
            Self::AboveCap => "TAX_ABOVE_CAP",
            Self::NetBelowMin => "NET_BELOW_MIN",
            Self::FeeBelowFloor => "FEE_BELOW_FLOOR",
            Self::AmountRange => "AMOUNT_RANGE",
            Self::BalanceBelowTotal => "BALANCE_BELOW_TOTAL",
            Self::ClassRequired => "TAX_CLASS_REQUIRED",
            Self::ClassNotLive => "TAX_CLASS_NOT_LIVE",
            Self::NoMatchingClass => "TAX_NO_MATCHING_CLASS",
            Self::ReadUnverified => "TAX_READ_UNVERIFIED",
            Self::KeyRegistrationUnverified => "KEY_REGISTRATION_UNVERIFIED",
            Self::EqualKeys => "EQUAL_KEYS",
            Self::EqualOpeningKeys => "EQUAL_OPENING_KEYS",
            Self::PayEnvelopeNoKey => "PAY_ENVELOPE_NO_KEY",
            Self::PayEnvelopeKeyUnverified => "PAY_ENVELOPE_KEY_UNVERIFIED",
            Self::PayEnvelopeMeta => "PAY_ENVELOPE_META",
            Self::PayEnvelopeOpeningToken => "PAY_ENVELOPE_OPENING_TOKEN",
        }
    }
}

/// A class's four words (PTX-0003): rates in ppm, amounts in shielded units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaxWords {
    pub rate_lo: u32,
    pub floor: u64,
    pub rate_hi: u32,
    pub cap: u64,
}

impl TaxWords {
    /// (L), then (U): `10^6·T + (10^6 − 1) ≥ rate_lo·N + 10^6·floor` and `10^6·T ≤ rate_hi·N + 10^6·cap`.
    fn bounds(&self, net: u64, tax: u64) -> Result<(), TaxRefusal> {
        let (n, t) = (u128::from(net), PPM * u128::from(tax));
        if t + (PPM - 1) < u128::from(self.rate_lo) * n + PPM * u128::from(self.floor) {
            return Err(TaxRefusal::BelowFloor);
        }
        if u128::from(self.rate_hi) * n + PPM * u128::from(self.cap) < t {
            return Err(TaxRefusal::AboveCap);
        }
        Ok(())
    }
}

/// A hidden fee leg: its amount and the token's two floor words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeLeg {
    pub amount: u128,
    pub rate_lo: u32,
    pub floor: u64,
}

/// A payment's amounts in shielded units; `u128` so that a value past 64 bits is refused here and never cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaxedAmounts {
    pub net: u128,
    pub tax: u128,
    /// `None`: no fee leg (`feePayee` 0)
    pub fee_leg: Option<FeeLeg>,
    /// the public fee
    pub fee: u128,
}

impl TaxedAmounts {
    /// Whether the amounts meet the rule of `words` and `min_amt`, by the first name that fails: each width and (R), then the
    /// sender's `balance` when one is given, then (L), (U), (M), (F). The answer without a balance is the row's of `rule.json`.
    pub fn check(
        &self,
        words: &TaxWords,
        min_amt: u64,
        balance: Option<u128>,
    ) -> Result<(), TaxRefusal> {
        let hidden = self.fee_leg.map_or(0, |f| f.amount);
        let total = [self.net, self.tax, hidden, self.fee]
            .iter()
            .try_fold(0u128, |sum, x| sum.checked_add(*x))
            .filter(|t| *t <= MAX)
            .ok_or(TaxRefusal::AmountRange)?;
        if balance.is_some_and(|b| total > b) {
            return Err(TaxRefusal::BalanceBelowTotal);
        }
        // each is at most the total
        let small = |x: u128| u64::try_from(x).map_err(|_| TaxRefusal::AmountRange);
        let net = small(self.net)?;
        words.bounds(net, small(self.tax)?)?;
        if net < min_amt {
            return Err(TaxRefusal::NetBelowMin);
        }
        if let Some(f) = &self.fee_leg {
            let least = u128::from(f.rate_lo) * self.net + PPM * u128::from(f.floor);
            if PPM * f.amount + (PPM - 1) < least {
                return Err(TaxRefusal::FeeBelowFloor);
            }
        }
        Ok(())
    }
}

/// What a relayer may rely on before it relays: `floor + ⌊rate_lo·min_amt / 10^6⌋` (PTX-0004).
pub fn public_fee_floor(rate_lo: u32, floor: u64, min_amt: u64) -> u128 {
    u128::from(floor) + u128::from(rate_lo) * u128::from(min_amt) / PPM
}

/// A tax class of the token with its words in force, as the build read gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaxClass {
    pub id: u8,
    pub retired: bool,
    pub words: TaxWords,
}

/// The token's answer to the class a call names (PTX-0009).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenTaxRefusal {
    ConfTaxClassUnknown(u8),
    ConfTaxClassRetired(u8),
    TaxTermsMismatch,
}

/// What the token answers a call that names class `id` with `words`.
pub fn token_accepts(
    classes: &[TaxClass],
    id: u8,
    words: &TaxWords,
) -> Result<(), TokenTaxRefusal> {
    match classes.iter().find(|c| c.id == id) {
        None => Err(TokenTaxRefusal::ConfTaxClassUnknown(id)),
        Some(c) if c.retired => Err(TokenTaxRefusal::ConfTaxClassRetired(id)),
        Some(c) if c.words != *words => Err(TokenTaxRefusal::TaxTermsMismatch),
        Some(_) => Ok(()),
    }
}

/// The tax an invoice states (PTX-0015).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatedTax {
    /// `tax_rate_ppm`
    Rate(u32),
    /// `amount` and `tax_amount`, in shielded units
    Amount { net: u64, tax: u64 },
    /// neither field, or no invoice: the choice is the person's
    Nothing,
}

/// The ids of every live class the invoice matches, in the order given; never a choice among them. A rate: the words are exactly it.
/// An amount: the class's bounds admit the pair, a class of an exact rate at its exact tax only. Nothing stated: every live class.
pub fn matching_classes(classes: &[TaxClass], stated: StatedTax) -> Vec<u8> {
    classes
        .iter()
        .filter(|c| !c.retired)
        .filter(|c| match stated {
            StatedTax::Rate(r) => {
                c.words
                    == TaxWords {
                        rate_lo: r,
                        floor: 0,
                        rate_hi: r,
                        cap: 0,
                    }
            }
            StatedTax::Amount { net, tax } => c.words.bounds(net, tax).is_ok(),
            StatedTax::Nothing => true,
        })
        .map(|c| c.id)
        .collect()
}

/// The class a payment is built in: `named` when it is live and a match, else the invoice's only match. In this order
/// `ClassNotLive`, `NoMatchingClass`, `ClassRequired`: several matches, or nothing stated even with one live class, are left open.
pub fn payment_class(
    classes: &[TaxClass],
    stated: StatedTax,
    named: Option<u8>,
) -> Result<TaxClass, TaxRefusal> {
    let live = |id: u8| classes.iter().find(|c| c.id == id && !c.retired).copied();
    let named = named
        .map(|id| live(id).ok_or(TaxRefusal::ClassNotLive))
        .transpose()?;
    let matches = matching_classes(classes, stated);
    match (named, matches.as_slice(), stated) {
        (Some(c), m, _) if m.contains(&c.id) => Ok(c),
        (None, [id], StatedTax::Rate(_) | StatedTax::Amount { .. }) => {
            live(*id).ok_or(TaxRefusal::ClassNotLive)
        }
        (None, [_, ..], _) | (None, [], StatedTax::Nothing) => Err(TaxRefusal::ClassRequired),
        _ => Err(TaxRefusal::NoMatchingClass),
    }
}
