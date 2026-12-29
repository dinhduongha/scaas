// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `Z_TX_TAX`, the taxed payment from the confidential balance (spec 2026-12-22-zether-taxed-payment): its ids (ZTX-0010),
//! the shared rule block and rule (PTX-0001, PTX-0002, PTX-0012), the statement and its decoder (ZTX-0011) and the list of
//! range proofs a block fixes (ZTX-0013). The proof is [`crate::tax_proof`]. UNAUDITED.

use ark_ff::Zero;

use crate::aud2::check_second_key;
use crate::aud2_tax::{op_tag_tax_aud2, proof_system_id_tax_aud2};
use crate::curve::{decode_point, keccak256, point_len, ua_of, Fr, ZCurve, G};
use crate::elgamal::Ciphertext;
use crate::envelope::NamedAuditor;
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
    OpTag,
    ProofSystemId,
    Length,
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
    DOutZero,
    KeyZero,
    /// `C_aud_j` or `D_aud_j` in a statement without the auditor.
    CopyWithoutAuditor,
    DAudZero,
    SharedCopy,
    /// With a second auditor (SAU-0011): `Y_c` that is `O`, a party's key or `Y_a`.
    SecondKey,
    /// `C_aud2_0 = O`.
    SecondCopyZero,
    /// `A_aud_j`, `A_Daud_j` or `z_tj` in a proof without the auditor: no equation reads them.
    ProofWithoutAuditor,
    /// With a second auditor: E6″_0's own power of the merged check's `ρ` (SAU-0010); left out, it takes E6′_0's.
    SecondWeight,
    /// An equation of the Σ part whose scalars all stand in another equation too, for every leg (ZTX-0012).
    Sigma(Equation),
    /// The range proof of table row 1 to 7 (ZTX-0013).
    Range(u8),
    /// The shift of row 1, 2 or 3's commitment (`[minAmt]G`, `[T_lo]G`, `[F_lo]G`; ZTX-0013): the commitment formed without it.
    Shift(u8),
}

/// The equations a changed response or point never singles out: each of their scalars is also in another equation. Only a
/// statement proven over the wrong value shows that one is checked (review OC-1). E7_j and E8 own a scalar each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Equation {
    E1,
    E2,
    E3,
    E4,
    E5,
    E6,
    E6Prime,
    /// Of the second auditor's copy (SAU-0012), leg 0 alone.
    E6Second,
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

    /// The pool route's list (ZPX-0005): [`Self::ranges`] without row 4, whose place the pool's circuit takes (it ranges the
    /// change).
    pub fn pool_ranges(&self) -> Result<Ranges, ZError> {
        self.pool_ranges_but(None)
    }

    pub(crate) fn pool_ranges_but(&self, skip: Option<Check>) -> Result<Ranges, ZError> {
        self.check_but(skip)?;
        let mut l = self.range_list();
        l.0.retain(|r| !r.vb);
        Ok(l)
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

/// The hidden amounts `N`, `T`, `F` and the public inner fee, in shielded units (PTX-0001), never an invoice's base units.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Amounts {
    pub n: u128,
    pub t: u128,
    pub f: u128,
    pub fee: u128,
}

/// The name alone: a log line never holds a hidden amount.
impl core::fmt::Debug for Amounts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Amounts").finish_non_exhaustive()
    }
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

    /// The verifier's decoder ([`Body::decode`]), then the header's words as the token writes them.
    pub fn decode(b: &[u8]) -> Result<Self, ZError> {
        let body = Body::<C>::decode(b, false, None)?;
        let header = Header::decode_with(b, op_tag_tax(), proof_system_id_tax::<C>())?;
        Ok(Self::of(header, body))
    }

    pub(crate) fn of(header: Header, body: Body<C>) -> Self {
        Self {
            header,
            block: body.block,
            tax_class: body.tax_class,
            y_f: body.y_f,
            y_a: body.y_a,
            acc: body.acc,
            d_out: body.d_out,
            c_deb: body.c_deb,
            legs: body.legs,
        }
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

    /// The rules the token keeps by building the statement itself or by its own state, which no verifier checks and
    /// [`crate::tax_proof::verify_tax`] does not either. The builder and a wallet call it with the token's auditor key (`O` on
    /// a token without one). ZTX-0011's decoder order names every check of the verifier; every other word is the token's:
    ///
    /// | Word | Written by | Its check, and the rule that gives it to the token | Here |
    /// |---|---|---|---|
    /// | header 0, 1: op tag, id | the token | the verifier's (ZTX-0011, decoder order) | |
    /// | 2, 3, 4: `chainId`, `chainUid`, token | the token, its own | none needed (ZTX-0011, Header; CTR-ZTH-0036) | |
    /// | 5, 6: `bindingTag`, `envelopeBinding` | the token, from the entry and the envelope | `ZTX_V1_DIRECT` with 0, with the copies the word of the named auditor (ABS-0011), or `ZTX_V1_RELAYED` with the envelope's binding (ZTX-0011, Header; CTR-ZTH-0006, CTR-ZTH-0034) | direct with any other binding word, 0 beside the copies too |
    /// | 7, 8: `sendCounter`, `accSeq` | the caller, `uint64` | equal to state: `StaleSendCounter`, `StaleAccSeq` (ZTX-0022 step 1) | |
    /// | 9: `fee` | the token: `confidentialFee` or 0 | `AmountOutOfRange` (ZTX-0022 step 5); the verifier's `fee < 2^64` beside it | a fee without a beneficiary |
    /// | 10: `beneficiary` | the caller | the unshield's recipient rule (ZTX-0022 step 5) | with word 9 |
    /// | 11, 12: `amount`, `recipient` | the token, the constant 0 | none needed (ZTX-0011, Header) | not 0 |
    /// | 13: the build salt | the caller, `bytes16`, padded by the token | none needed: every salt is one (ZTX-0021's type) | |
    /// | 14: `memoHash` | the token, over `salt ‖ sealedMemo` | the memo's length, `BadPayload` (ZTX-0022 step 4) | 0 |
    /// | 15: `validUntilBlock` | the caller, `uint256` | `TransferExpired` (ZTX-0022 step 1). A value of `2^64` and above is valid on chain; that a prover takes none is the prover's limit (zether.md §7) | |
    /// | block 0, 1, 2: the parties | the token, from the keys | the word is the key's UA (ZTX-0011, Block); `taxAccountOf(payee)` (ZTX-0022 step 2) | not the key's UA |
    /// | block 3 to 9: the terms | the caller | equal to state (ZTX-0022 step 2); the verifier's ranges beside it | |
    /// | block 10, 11, class: `payId`, `envHash`, `taxClass` | the caller; the token; the caller | ZTX-0022 steps 4 and 2; the class's range is the verifier's too | |
    /// | the points | the caller; `C_acc`, `D_acc`, `Y_a` the token | every party a registered key (`AccountNotRegistered`), the parties pairwise distinct (`SelfTransfer`, `TaxRecipientIsPayee`, `DuplicateRecipient`), the copies by the token's auditor mode, and no party holds the auditor's key with the copies or without them (ZTX-0022 step 3, ZTX-0016); the verifier's refusals (`Body::refusals`) | the auditor's key as a party; a `Y_a` neither `O` nor the token's key |
    pub fn token_rules(&self, token_auditor: &G<C>) -> Result<(), ZError> {
        self.token_rules_as(
            token_auditor,
            binds_auditor::<C>(&self.header.binding, &self.y_a),
        )
    }

    /// [`Self::token_rules`] with the entry's own answer on the binding word: `bound`.
    pub(crate) fn token_rules_as(&self, token_auditor: &G<C>, bound: bool) -> Result<(), ZError> {
        let bad = |what| Err(ZError::BadStatement(what));
        let h = &self.header;
        if h.beneficiary == [0u8; 32] && h.fee != 0 {
            return bad("fee without beneficiary");
        }
        if h.amount != 0 || h.recipient != [0u8; 32] {
            return bad("transfer with amount/recipient");
        }
        if !bound {
            return bad("tax: a direct call whose word is not its auditor's");
        }
        if h.memo_hash == [0u8; 32] {
            return bad("a memo hash exactly on commit-reveal");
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
        let mut keys = vec![self.y_f];
        keys.extend(self.legs.iter().map(|l| l.y_t));
        no_auditor_party(self.y_a, &keys)?;
        no_auditor_party(*token_auditor, &keys)?;
        // the copies by the token's mode (ZTX-0022 step 3): under the token's own key or none
        if !(self.y_a.is_zero() || self.y_a == *token_auditor) {
            return bad("tax: an auditor key that is not the token's");
        }
        Ok(())
    }
}

/// ABS-0011: whether `b` is what the token writes beside copies under `y_a` (`O`: none): of a direct payment the word of that
/// auditor and one of its three flags, 0 without the copies; a relayed one's word is its envelope's.
pub(crate) fn binds_auditor<C: ZCurve>(b: &Binding, y_a: &G<C>) -> bool {
    let ua = ua_of::<C>(y_a);
    match b {
        Binding::Relayed(_) => true,
        Binding::Direct => y_a.is_zero(),
        Binding::Unwrap(word) => {
            !y_a.is_zero() && (0..3).any(|check| NamedAuditor { ua, check }.binding() == *word)
        }
    }
}

/// What the verifier reads of a statement: every word and point an equation, a range or a refusal of ZTX-0011 and ZTX-0016
/// uses. The header's other words it only absorbs.
pub(crate) struct Body<C: ZCurve> {
    pub fee: u128,
    pub block: Block,
    pub tax_class: u8,
    pub y_f: G<C>,
    pub y_a: G<C>,
    pub acc: Ciphertext<C>,
    pub d_out: G<C>,
    pub c_deb: G<C>,
    pub legs: Vec<Leg<C>>,
    /// `Y_c` and `C_aud2_0` of the form with a second auditor (SAU-0012).
    pub second: Option<(G<C>, G<C>)>,
}

impl<C: ZCurve> Body<C> {
    /// ZTX-0011's order: op tag, id, `M` from `feePayee`, the length, the header's fee, the block's ranges, `taxClass`; the
    /// points last. `second`: the form with a second auditor, its own tag, id and two points more. `skip`: one check left out.
    pub(crate) fn decode(b: &[u8], second: bool, skip: Option<Check>) -> Result<Self, ZError> {
        let (tag, id) = if second {
            (op_tag_tax_aud2(), proof_system_id_tax_aud2::<C>())
        } else {
            (op_tag_tax(), proof_system_id_tax::<C>())
        };
        let at = HEADER_LEN + BLOCK_LEN;
        if b.len() < at + 32 {
            return Err(ZError::BadStatement("tax statement length"));
        }
        if b[..32] != tag && skip != Some(Check::OpTag) {
            return Err(ZError::BadStatement("opTag"));
        }
        if b[32..64] != id && skip != Some(Check::ProofSystemId) {
            return Err(ZError::BadStatement("proofSystemId"));
        }
        let fee_payee = &b[HEADER_LEN + 64..HEADER_LEN + 96];
        let fee_leg = fee_payee.iter().any(|&b| b != 0);
        let len = TaxStatement::<C>::len_for(fee_leg) + usize::from(second) * 2 * point_len::<C>();
        if b.len() != len && skip != Some(Check::Length) {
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
        let mut pts = b[at + 32..].chunks_exact(point_len::<C>());
        let mut point = || {
            let p = pts
                .next()
                .ok_or(ZError::BadStatement("tax statement length"))?;
            decode_point::<C>(p)
        };
        let (y_f, y_a) = (point()?, point()?);
        let y_c = second.then(&mut point).transpose()?;
        let acc = Ciphertext {
            c: point()?,
            d: point()?,
        };
        let (d_out, c_deb) = (point()?, point()?);
        let mut c_aud2 = None;
        let mut legs = Vec::with_capacity(3);
        for j in 0..2 + usize::from(fee_leg) {
            legs.push(Leg {
                y_t: point()?,
                c_out: point()?,
                c_aud: point()?,
                d_aud: point()?,
            });
            if second && j == 0 {
                c_aud2 = Some(point()?);
            }
        }
        Ok(Self {
            fee,
            block,
            tax_class: class as u8,
            y_f,
            y_a,
            acc,
            d_out,
            c_deb,
            legs,
            second: y_c.zip(c_aud2),
        })
    }

    pub(crate) fn auditor_on(&self) -> bool {
        !self.y_a.is_zero()
    }

    /// The verifier's refusals by the points' bytes (ZTX-0016, CTR-ZTH-0037), each of what would show an amount: a key or
    /// `D_out` that is `O`, two equal keys, an auditor copy without the auditor, and with it a `D_aud_j = O` or a copy two
    /// legs share. The proof's own auditor-off fields are checked beside its equations. With a second auditor also SAU-0011's:
    /// its key, its copy, and `D_aud_0` a point without the state's copy too.
    pub(crate) fn refusals(&self, skip: Option<Check>) -> Result<(), ZError> {
        // with a second auditor leg 0's `D_aud` is there in both forms
        let d_aud_zero = if self.second.is_some() {
            "D_aud = O"
        } else {
            "auditor on but D_aud = O"
        };
        let on = |c: Check| skip != Some(c);
        let bad = |what| Err(ZError::BadStatement(what));
        if self.d_out.is_zero() && on(Check::DOutZero) {
            return bad("D_out = O");
        }
        let mut keys = vec![self.y_f];
        keys.extend(self.legs.iter().map(|l| l.y_t));
        if keys.iter().any(|k| k.is_zero()) && on(Check::KeyZero) {
            return bad("Y = O");
        }
        let equal = (0..keys.len()).any(|i| keys[..i].contains(&keys[i]));
        if equal && on(Check::EqualKeys) {
            return bad("tax: two equal keys");
        }
        if let Some((y_c, c_aud2)) = &self.second {
            if on(Check::SecondKey) {
                check_second_key(y_c, &self.y_a, &keys)?;
            }
            if c_aud2.is_zero() && on(Check::SecondCopyZero) {
                return bad("C_aud2 = O");
            }
        }
        for (j, l) in self.legs.iter().enumerate() {
            if !self.auditor_on() {
                let own = self.second.is_some() && j == 0;
                if !(l.c_aud.is_zero() && (own || l.d_aud.is_zero()))
                    && on(Check::CopyWithoutAuditor)
                {
                    return bad("auditor off but C_aud or D_aud != O");
                }
                if own && l.d_aud.is_zero() && on(Check::DAudZero) {
                    return bad(d_aud_zero);
                }
                continue;
            }
            if l.d_aud.is_zero() && on(Check::DAudZero) {
                return bad(d_aud_zero);
            }
            let shared = |o: &Leg<C>| o.c_aud == l.c_aud || o.d_aud == l.d_aud;
            if self.legs[..j].iter().any(shared) && on(Check::SharedCopy) {
                return bad("two legs share C_aud or D_aud");
            }
        }
        Ok(())
    }
}
