// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `Z_TX_TAX`, the taxed payment from the confidential balance (spec 2026-12-22-zether-taxed-payment): its ids (ZTX-0010),
//! the shared rule block and rule (PTX-0001, PTX-0002, PTX-0012), the statement and its decoder (ZTX-0011) and the list of
//! range proofs a block fixes (ZTX-0013). The proof is [`crate::tax_proof`]. UNAUDITED.

use ark_ff::Zero;

use crate::curve::{decode_point, keccak256, point_len, ua_of, Fr, ZCurve, G};
use crate::elgamal::Ciphertext;
use crate::zether::{be32_u64, cat, no_auditor_party, Binding, Header, Leg, HEADER_LEN};
use crate::ZError;

/// 100 % in ppm.
pub const PPM: u128 = 1_000_000;
/// Every amount, floor and cap is below it.
pub const W64: u128 = 1 << 64;
/// A payment whose amounts sum to at most this can exist on a ledger (CTR-ZTH-0026).
pub const LEDGER_MAX: u128 = crate::zether::MAX_TOTAL_SHIELDED as u128;
/// The live class ids are 1 to 16 (PTX-0006).
pub const MAX_TAX_CLASS: u8 = 16;
/// The shared rule block: twelve words (PTX-0001).
pub const BLOCK_LEN: usize = 384;

/// Preimage of the op tag; the suffix names the one stored form, commit-reveal (ZTX-0020).
pub const OP_TAG_LABEL: &[u8] = b"SCAAS-ZETHER-OP-TRANSFER-TAX-V1/HASH";

pub fn op_tag_tax() -> [u8; 32] {
    keccak256(OP_TAG_LABEL)
}

/// `keccak256(label ‖ "/tax")` over the curve's built label (ZTX-0010).
pub fn proof_system_id_tax<C: ZCurve>() -> [u8; 32] {
    keccak256(&[C::PROOF_SYSTEM_LABEL, b"/tax"].concat())
}

/// One check of the statement's decoder or of the verifier. A shipped build runs every one; under `test-hooks`
/// [`crate::tax_proof::hooks`] leaves one out, the positive control of that check's own fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Fee,
    TaxRateLo,
    TaxFloor,
    TaxRateHi,
    TaxCap,
    MinAmt,
    FeeRateLo,
    FeeFloor,
    /// `feeRateLo = feeFloor = 0` without a fee leg.
    FeeWords,
    TaxClass,
    /// Two equal keys among the sender's and the legs' (ZTX-0016).
    EqualKeys,
    /// The range proof of table row 1 to 7 (ZTX-0013).
    Range(u8),
}

/// The rule block (PTX-0001). The numeric words are wider than their ranges so that a word out of range is refused by name
/// ([`Block::check`]) and never cut.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Block {
    pub payee: [u8; 32],
    pub tax_account: [u8; 32],
    /// 0: no fee leg.
    pub fee_payee: [u8; 32],
    pub tax_rate_lo: u128,
    pub tax_floor: u128,
    pub tax_rate_hi: u128,
    pub tax_cap: u128,
    pub min_amt: u128,
    pub fee_rate_lo: u128,
    pub fee_floor: u128,
    pub pay_id: [u8; 32],
    pub env_hash: [u8; 32],
}

fn be32_u128(v: u128) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[16..].copy_from_slice(&v.to_be_bytes());
    o
}

/// A numeric word. `2^96` and above is refused here for every reader: the range arithmetic below then fits `i128` whatever
/// check a test leaves out.
fn num(w: &[u8]) -> Result<u128, ZError> {
    if w.len() != 32 || w[..20].iter().any(|&b| b != 0) {
        return Err(ZError::BadStatement("tax: a word out of range"));
    }
    Ok(w[20..].iter().fold(0u128, |a, b| a << 8 | *b as u128))
}

impl Block {
    pub fn fee_leg(&self) -> bool {
        self.fee_payee != [0u8; 32]
    }

    /// The 384 bytes, in PTX-0001's order.
    pub fn encode(&self) -> Vec<u8> {
        [
            self.payee,
            self.tax_account,
            self.fee_payee,
            be32_u128(self.tax_rate_lo),
            be32_u128(self.tax_floor),
            be32_u128(self.tax_rate_hi),
            be32_u128(self.tax_cap),
            be32_u128(self.min_amt),
            be32_u128(self.fee_rate_lo),
            be32_u128(self.fee_floor),
            self.pay_id,
            self.env_hash,
        ]
        .concat()
    }

    fn decode(b: &[u8]) -> Result<Self, ZError> {
        if b.len() != BLOCK_LEN {
            return Err(ZError::BadStatement("tax statement length"));
        }
        let w = |i: usize| &b[32 * i..32 * i + 32];
        let id = |i: usize| -> [u8; 32] { w(i).try_into().unwrap() };
        Ok(Self {
            payee: id(0),
            tax_account: id(1),
            fee_payee: id(2),
            tax_rate_lo: num(w(3))?,
            tax_floor: num(w(4))?,
            tax_rate_hi: num(w(5))?,
            tax_cap: num(w(6))?,
            min_amt: num(w(7))?,
            fee_rate_lo: num(w(8))?,
            fee_floor: num(w(9))?,
            pay_id: id(10),
            env_hash: id(11),
        })
    }

    /// The ranges the integer argument of ZTX-0015 uses, which the verifier checks itself (ZTX-0011).
    pub fn check(&self) -> Result<(), ZError> {
        self.check_but(None)
    }

    pub(crate) fn check_but(&self, skip: Option<Check>) -> Result<(), ZError> {
        for (check, v, max, name) in [
            (Check::TaxRateLo, self.tax_rate_lo, PPM, "tax: taxRateLo"),
            (Check::TaxFloor, self.tax_floor, W64 - 1, "tax: taxFloor"),
            (Check::TaxRateHi, self.tax_rate_hi, PPM, "tax: taxRateHi"),
            (Check::TaxCap, self.tax_cap, W64 - 1, "tax: taxCap"),
            (Check::MinAmt, self.min_amt, W64 - 1, "tax: minAmt"),
            (Check::FeeRateLo, self.fee_rate_lo, PPM, "tax: feeRateLo"),
            (Check::FeeFloor, self.fee_floor, W64 - 1, "tax: feeFloor"),
        ] {
            if v > max && skip != Some(check) {
                return Err(ZError::BadStatement(name));
            }
        }
        let words = self.fee_rate_lo != 0 || self.fee_floor != 0;
        if !self.fee_leg() && words && skip != Some(Check::FeeWords) {
            return Err(ZError::BadStatement("tax: a fee word without a fee leg"));
        }
        Ok(())
    }

    /// `feeFloor + ⌊feeRateLo·minAmt / 10^6⌋`: what a relayer may rely on before it relays (PTX-0004).
    pub fn public_fee_floor(&self) -> Result<u128, ZError> {
        self.check()?;
        Ok(self.fee_floor + self.fee_rate_lo * self.min_amt / PPM)
    }

    /// Which range proofs the block carries, on which combination, at which width, in wire order (ZTX-0013): a function of
    /// the words alone, total over every block [`Block::check`] admits; another block is an error.
    pub fn ranges(&self) -> Result<Ranges, ZError> {
        self.check()?;
        Ok(self.range_list())
    }

    /// [`Self::ranges`] of a block already checked, by [`Block::check_but`] too: every word is below `2^96` ([`num`]).
    pub(crate) fn range_list(&self) -> Ranges {
        let i = |v: u128| v as i128;
        let ppm = i(PPM);
        let lower_by_shift = self.tax_rate_lo == 0;
        let upper_free = self.tax_rate_hi == PPM && self.tax_cap == W64 - 1;
        let exact = self.tax_rate_lo == self.tax_rate_hi && self.tax_floor == self.tax_cap;
        let fee_by_shift = self.fee_rate_lo == 0;
        let w = if exact { 64 } else { 128 };
        let row = |row, width, v, g| Range {
            row,
            width,
            v,
            vb: false,
            g,
        };
        let shift = |on: bool, floor: u128| if on { -i(floor) } else { 0 };
        let mut l = vec![
            row(1, 64, [1, 0, 0], -i(self.min_amt)),
            row(2, 64, [0, 1, 0], shift(lower_by_shift, self.tax_floor)),
        ];
        if self.fee_leg() {
            l.push(row(3, 64, [0, 0, 1], shift(fee_by_shift, self.fee_floor)));
        }
        l.push(Range {
            vb: true,
            ..row(4, 64, [0, 0, 0], 0)
        });
        if !lower_by_shift {
            let g = ppm - 1 - ppm * i(self.tax_floor);
            l.push(row(5, w, [-i(self.tax_rate_lo), ppm, 0], g));
        }
        if !upper_free {
            let g = ppm * i(self.tax_cap);
            l.push(row(6, w, [i(self.tax_rate_hi), -ppm, 0], g));
        }
        if self.fee_leg() && !fee_by_shift {
            let g = ppm - 1 - ppm * i(self.fee_floor);
            l.push(row(7, 128, [-i(self.fee_rate_lo), 0, ppm], g));
        }
        Ranges(l)
    }

    /// `None` when the amounts meet the block's rule, else the builder's name (PTX-0012), decided from the row alone: each
    /// width first, then (R), then the sender's `balance` when one is given, then (L), (U), (M), (F). An amount for a fee
    /// leg that does not exist is an error, never an answer.
    pub fn refusal(
        &self,
        a: &Amounts,
        balance: Option<u128>,
    ) -> Result<Option<&'static str>, ZError> {
        self.check()?;
        let Amounts { n, t, f, fee } = *a;
        if [n, t, f, fee].iter().any(|v| *v >= W64) {
            return Ok(Some("AMOUNT_RANGE"));
        }
        if !self.fee_leg() && f != 0 {
            return Err(ZError::BadStatement("tax: F without a fee leg"));
        }
        let total = a.total();
        Ok(if total >= W64 {
            Some("AMOUNT_RANGE")
        } else if balance.is_some_and(|b| total > b) {
            Some("BALANCE_BELOW_TOTAL")
        } else if PPM * t + (PPM - 1) < self.tax_rate_lo * n + PPM * self.tax_floor {
            Some("TAX_BELOW_FLOOR")
        } else if self.tax_rate_hi * n + PPM * self.tax_cap < PPM * t {
            Some("TAX_ABOVE_CAP")
        } else if n < self.min_amt {
            Some("NET_BELOW_MIN")
        } else if self.fee_leg()
            && PPM * f + (PPM - 1) < self.fee_rate_lo * n + PPM * self.fee_floor
        {
            Some("FEE_BELOW_FLOOR")
        } else {
            None
        })
    }
}

/// The hidden amounts `N`, `T`, `F` and the public inner fee.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Amounts {
    pub n: u128,
    pub t: u128,
    pub f: u128,
    pub fee: u128,
}

impl Amounts {
    /// `N + T + F + fee` of amounts below `2^64` (saturating above them).
    pub fn total(&self) -> u128 {
        [self.n, self.t, self.f, self.fee]
            .into_iter()
            .fold(0, u128::saturating_add)
    }

    /// Whether a ledger can hold such a payment (`≤ 2^54`); above it a row of `rule.json` is arithmetic only.
    pub fn ledger_reachable(&self) -> bool {
        self.total() <= LEDGER_MAX
    }
}

/// The range proofs of one block, at most seven, in wire order. Made by [`Block::ranges`] alone, so whoever sizes a proof
/// by it ([`crate::tax_proof::TaxProof::decode`]) never meets a list no block gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ranges(Vec<Range>);

impl std::ops::Deref for Ranges {
    type Target = [Range];
    fn deref(&self) -> &[Range] {
        &self.0
    }
}

/// One range proof of the list: its value and commitment are `Σ v[j]·v_j + g` (`vb`: of `b′`), never sent and never
/// absorbed, since both sides form it from absorbed commitments and block words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    /// ZTX-0013's table row, 1 to 7.
    pub row: u8,
    pub width: usize,
    /// The integer coefficients on `V_0`, `V_1`, `V_2`.
    pub v: [i128; 3],
    /// Row 4: on `V_b`.
    pub vb: bool,
    /// The coefficient on `G`.
    pub g: i128,
}

/// A signed integer as a scalar: a negative one is `r −` its magnitude.
pub(crate) fn fr_of<C: ZCurve>(v: i128) -> Fr<C> {
    let m = Fr::<C>::from(v.unsigned_abs());
    if v < 0 {
        -m
    } else {
        m
    }
}

impl Range {
    /// The combination's integer value at `(N, T, F)` and `b′`. Always `Some` for a member of [`Block::ranges`]; `None` when
    /// other coefficients leave `i128`.
    pub fn value(&self, amounts: [u64; 3], b_prime: u64) -> Option<i128> {
        let mut sum = self.g;
        for (c, a) in self.v.iter().zip(amounts) {
            sum = sum.checked_add(c.checked_mul(a as i128)?)?;
        }
        sum.checked_add(if self.vb { b_prime as i128 } else { 0 })
    }

    pub fn holds(&self, value: i128) -> bool {
        value >= 0 && (self.width >= 128 || (value as u128) >> self.width == 0)
    }

    /// `Σ v[j]·x_j` in the scalar field (`x_b` for row 4), without the constant: a blinding, or with
    /// [`Range::value_fr`]'s constant the value.
    pub(crate) fn combine<C: ZCurve>(&self, x: &[Fr<C>], x_b: &Fr<C>) -> Fr<C> {
        let sum: Fr<C> = self.v.iter().zip(x).map(|(c, x)| fr_of::<C>(*c) * x).sum();
        if self.vb {
            sum + x_b
        } else {
            sum
        }
    }

    pub(crate) fn value_fr<C: ZCurve>(&self, x: &[Fr<C>], x_b: &Fr<C>) -> Fr<C> {
        self.combine::<C>(x, x_b) + fr_of::<C>(self.g)
    }
}

/// Whether a list folds over the 128-wide generators (ZTX-0014, the plan's controller call 1): a function of the block.
pub fn is_wide(ranges: &[Range]) -> bool {
    ranges.iter().any(|r| r.width > crate::bulletproofs::NMAX)
}

/// The statement of `Z_TX_TAX` (ZTX-0011): header, block, `taxClass`, then the multi-recipient points without `be32(M)`.
#[derive(Clone, PartialEq, Eq)]
pub struct TaxStatement<C: ZCurve> {
    pub header: Header,
    pub block: Block,
    pub tax_class: u8,
    pub y_f: G<C>,
    /// `O` when the auditor copies are left out.
    pub y_a: G<C>,
    pub acc: Ciphertext<C>,
    pub d_out: G<C>,
    pub c_deb: G<C>,
    /// The payee, the tax account, and the fee payee exactly when `block.fee_payee ≠ 0`.
    pub legs: Vec<Leg<C>>,
}

impl<C: ZCurve> TaxStatement<C> {
    /// `928 + 6P + 4P·M`: 2,720 B or 3,232 B on BLS12-381.
    pub fn len_for(fee_leg: bool) -> usize {
        let m = 2 + usize::from(fee_leg);
        HEADER_LEN + BLOCK_LEN + 32 + (6 + 4 * m) * point_len::<C>()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = self
            .header
            .encode_with(op_tag_tax(), proof_system_id_tax::<C>());
        b.extend(self.block.encode());
        b.extend(be32_u64(self.tax_class as u64));
        b.extend(cat::<C>(&[
            &self.y_f,
            &self.y_a,
            &self.acc.c,
            &self.acc.d,
            &self.d_out,
            &self.c_deb,
        ]));
        for l in &self.legs {
            b.extend(cat::<C>(&[&l.y_t, &l.c_out, &l.c_aud, &l.d_aud]));
        }
        b
    }

    /// ZTX-0011's order: op tag, id, `M` from `feePayee`, the length, the header's fee, the block's ranges, `taxClass`;
    /// then the header's other words; the points last.
    pub fn decode(b: &[u8]) -> Result<Self, ZError> {
        Self::decode_but(b, None).map(|(st, _)| st)
    }

    /// [`Self::decode`] and the header's fee word. With `skip` one check left out; the fee is then the word read, and
    /// `header.fee` 0 when it does not fit.
    pub(crate) fn decode_but(b: &[u8], skip: Option<Check>) -> Result<(Self, u128), ZError> {
        let at = HEADER_LEN + BLOCK_LEN;
        if b.len() < at + 32 {
            return Err(ZError::BadStatement("tax statement length"));
        }
        if b[..32] != op_tag_tax() {
            return Err(ZError::BadStatement("opTag"));
        }
        if b[32..64] != proof_system_id_tax::<C>() {
            return Err(ZError::BadStatement("proofSystemId"));
        }
        let fee_payee = &b[HEADER_LEN + 64..HEADER_LEN + 96];
        let fee_leg = fee_payee.iter().any(|&b| b != 0);
        let m = 2 + usize::from(fee_leg);
        if b.len() != Self::len_for(fee_leg) {
            return Err(ZError::BadStatement("tax statement length"));
        }
        let fee = num(&b[288..320])?;
        if fee >= W64 && skip != Some(Check::Fee) {
            return Err(ZError::BadStatement("tax: fee >= 2^64"));
        }
        let block = Block::decode(&b[HEADER_LEN..at])?;
        block.check_but(skip)?;
        let class = num(&b[at..at + 32])?;
        let in_range = (1..=MAX_TAX_CLASS as u128).contains(&class);
        if class > 255 || !in_range && skip != Some(Check::TaxClass) {
            return Err(ZError::BadStatement("tax: taxClass"));
        }
        let mut head = b[..HEADER_LEN].to_vec();
        if fee >= W64 {
            head[288..320].fill(0);
        }
        let header = Header::decode_with(&head, op_tag_tax(), proof_system_id_tax::<C>())?;
        let mut pts = b[at + 32..].chunks_exact(point_len::<C>());
        let mut point = || decode_point::<C>(pts.next().ok_or(ZError::BadStatement("truncated"))?);
        let (y_f, y_a) = (point()?, point()?);
        let acc = Ciphertext {
            c: point()?,
            d: point()?,
        };
        let (d_out, c_deb) = (point()?, point()?);
        let legs = (0..m)
            .map(|_| {
                Ok(Leg {
                    y_t: point()?,
                    c_out: point()?,
                    c_aud: point()?,
                    d_aud: point()?,
                })
            })
            .collect::<Result<_, ZError>>()?;
        let st = Self {
            header,
            block,
            tax_class: class as u8,
            y_f,
            y_a,
            acc,
            d_out,
            c_deb,
            legs,
        };
        Ok((st, fee))
    }

    pub fn auditor_on(&self) -> bool {
        !self.y_a.is_zero()
    }

    /// The record the token stores (ZTX-0023), byte for byte a multi-recipient one: `R = salt ‖ B_0 ‖ B_1 ‖ [B_2]`,
    /// `B_j = Y_j ‖ C_out_j ‖ D_out ‖ C_aud_j ‖ D_aud_j`.
    pub fn record(&self) -> Vec<u8> {
        let mut b = self.header.salt.to_vec();
        for l in &self.legs {
            b.extend(cat::<C>(&[
                &l.y_t,
                &l.c_out,
                &self.d_out,
                &l.c_aud,
                &l.d_aud,
            ]));
        }
        b
    }

    /// What the verifier refuses outside its equations (ZTX-0016) and the rules the token's own statement always meets.
    pub fn validate(&self) -> Result<(), ZError> {
        self.validate_but(None)
    }

    pub(crate) fn validate_but(&self, skip: Option<Check>) -> Result<(), ZError> {
        let bad = |what| Err(ZError::BadStatement(what));
        let h = &self.header;
        self.block.check_but(skip)?;
        let in_range = (1..=MAX_TAX_CLASS).contains(&self.tax_class);
        if !in_range && skip != Some(Check::TaxClass) {
            return bad("tax: taxClass");
        }
        if self.legs.len() != 2 + usize::from(self.block.fee_leg()) {
            return bad("tax: the leg count is not the block's");
        }
        if h.beneficiary == [0u8; 32] && h.fee != 0 {
            return bad("fee without beneficiary");
        }
        if h.amount != 0 || h.recipient != [0u8; 32] {
            return bad("transfer with amount/recipient");
        }
        if matches!(h.binding, Binding::Unwrap(_)) {
            return bad("tax: a direct call with a binding word");
        }
        if h.memo_hash == [0u8; 32] {
            return bad("a memo hash exactly on commit-reveal");
        }
        if self.d_out.is_zero() {
            return bad("D_out = O");
        }
        let mut keys = vec![self.y_f];
        keys.extend(self.legs.iter().map(|l| l.y_t));
        if keys.iter().any(|k| k.is_zero()) {
            return bad("Y = O");
        }
        let equal = (0..keys.len()).any(|i| keys[..i].contains(&keys[i]));
        if equal && skip != Some(Check::EqualKeys) {
            return bad("tax: two equal keys");
        }
        let words = [
            self.block.payee,
            self.block.tax_account,
            self.block.fee_payee,
        ];
        let uas = self.legs.iter().map(|l| ua_of::<C>(&l.y_t));
        if uas.zip(words).any(|(ua, w)| ua != w) {
            return bad("tax: a party word is not its key's UA");
        }
        for (j, l) in self.legs.iter().enumerate() {
            if !self.auditor_on() && !(l.c_aud.is_zero() && l.d_aud.is_zero()) {
                return bad("auditor off but C_aud or D_aud != O");
            }
            if self.auditor_on() && l.d_aud.is_zero() {
                return bad("auditor on but D_aud = O");
            }
            let shared = |o: &Leg<C>| o.c_aud == l.c_aud || o.d_aud == l.d_aud;
            if self.auditor_on() && self.legs[..j].iter().any(shared) {
                return bad("two legs share C_aud or D_aud");
            }
        }
        no_auditor_party(self.y_a, &keys)
    }
}
