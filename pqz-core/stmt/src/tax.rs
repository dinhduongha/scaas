// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 16 `OP_TRANSFER_TAX`: `R_TX_TAX`, the taxed confidential payment (spec 2026-12-22-pqz-taxed-payment §3.1, §4).
//! Statement: the debit header (20 words) ‖ the rule block (12 words, PTX-0001) ‖ `pk_f ‖ pk_payee ‖ pk_tax ‖ [pk_fee] ‖
//! [pk_a] ‖ u_Σ ‖ v_Σ ‖ u_pay ‖ [u_fee] ‖ [u_f] ‖ v_N ‖ v_T ‖ [v_F] ‖ v_f ‖ [v_aN ‖ v_aT ‖ [v_aF]]`. A form is `(S, F, A)`:
//! `S` the id's (the split id: the sender's own `u_f`), `F` the fee leg (`feePayee ≠ 0`), `A` the auditorOn word. UNAUDITED.
use super::*;

/// the taxed confidential payment (`R_TX_TAX`), under [`PQZL_TAX_ID`] and [`PQZL_TAX_SPLIT_ID`] only
pub const OP_TRANSFER_TAX: u8 = 16;
/// the id of the forms with `S = 0` (PTX-0021): keccak256 of set.toml's `pqzl_tax_id`
pub const PQZL_TAX_ID: Word = set::PQZL_TAX_ID;
pub const PQZL_TAX_LABEL: &str = set::PQZL_TAX_LABEL;
/// the id of the forms with `S = 1`, an opening token's: never the precompile's, as [`PQZL_SPLIT_ID`]
pub const PQZL_TAX_SPLIT_ID: Word = set::PQZL_TAX_SPLIT_ID;
pub const PQZL_TAX_SPLIT_LABEL: &str = set::PQZL_TAX_SPLIT_LABEL;
/// `keccak256("SCAAS-PQZ-OP-TRANSFER-TAX-V1")` (gen_set.py)
pub const OP_TAG_TRANSFER_TAX: Word = set::TAX_OP_TAG.1;
/// the eight forms: `(S, F, A, the ABDLOP code, the statement bytes)` (gen_set.py)
pub const TAX_FORMS: [(bool, bool, bool, u8, usize); 8] = set::TAX_FORMS;
/// the rule block's bytes, after the header
pub const TAX_BLOCK_BYTES: usize = 12 * 32;
/// 10^6 ppm = 100 %: the largest rate word
pub const TAX_PPM: u64 = 1_000_000;

/// The rule block (PTX-0001): twelve named words, in this order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaxBlock {
    pub payee: Word,
    pub tax_account: Word,
    /// 0: no fee leg
    pub fee_payee: Word,
    pub tax_rate_lo: u64,
    pub tax_floor: u64,
    pub tax_rate_hi: u64,
    pub tax_cap: u64,
    pub min_amt: u64,
    pub fee_rate_lo: u64,
    pub fee_floor: u64,
    pub pay_id: Word,
    pub env_hash: Word,
}

impl TaxBlock {
    pub fn fee_leg(&self) -> bool {
        self.fee_payee != [0; 32]
    }
    pub fn words(&self) -> [Word; 12] {
        [
            self.payee,
            self.tax_account,
            self.fee_payee,
            u64_word(self.tax_rate_lo),
            u64_word(self.tax_floor),
            u64_word(self.tax_rate_hi),
            u64_word(self.tax_cap),
            u64_word(self.min_amt),
            u64_word(self.fee_rate_lo),
            u64_word(self.fee_floor),
            self.pay_id,
            self.env_hash,
        ]
    }
    /// The block of twelve words, each in its range; without a fee payee the two fee words are 0. The UA words, `payId` and
    /// `envHash` take any value: who a party is, is the token's check.
    pub fn from_words(w: &[Word; 12]) -> Result<Self, Reject> {
        let num = |i: usize, name, max| match word_u64(&w[i]) {
            Some(x) if x <= max => Ok(x),
            _ => Err(Reject::TaxWord(name)),
        };
        let b = TaxBlock {
            payee: w[0],
            tax_account: w[1],
            fee_payee: w[2],
            tax_rate_lo: num(3, "taxRateLo", TAX_PPM)?,
            tax_floor: num(4, "taxFloor", u64::MAX)?,
            tax_rate_hi: num(5, "taxRateHi", TAX_PPM)?,
            tax_cap: num(6, "taxCap", u64::MAX)?,
            min_amt: num(7, "minAmt", u64::MAX)?,
            fee_rate_lo: num(8, "feeRateLo", TAX_PPM)?,
            fee_floor: num(9, "feeFloor", u64::MAX)?,
            pay_id: w[10],
            env_hash: w[11],
        };
        if !b.fee_leg() {
            for (x, name) in [(b.fee_rate_lo, "feeRateLo"), (b.fee_floor, "feeFloor")] {
                if x != 0 {
                    return Err(Reject::MustBeZero(name));
                }
            }
        }
        Ok(b)
    }
}

/// The statement bytes of the form `(S, F, A)` (§4.3): `1,024 + PK (5 + 2F + A + S) + 128 (4 + F + A (2 + F))`
pub const fn tax_len(split: bool, fee_leg: bool, aud: bool) -> usize {
    let (s, f, a) = (split as usize, fee_leg as usize, aud as usize);
    HEADER_BYTES
        + TAX_BLOCK_BYTES
        + PK_BYTES * (5 + 2 * f + a + s)
        + V_BYTES * (4 + f + a * (2 + f))
}

/// whether `id` is a tax id of this set: `Some(S)`
fn tax_split(id: &[u8]) -> Option<bool> {
    match id {
        x if x == PQZL_TAX_ID => Some(false),
        x if x == PQZL_TAX_SPLIT_ID => Some(true),
        _ => None,
    }
}

/// A taxed statement (`parse_tax`, [`Tax::encode`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tax<'a> {
    pub header: [Word; 20],
    pub block: TaxBlock,
    pub pk_f: &'a [u8],
    pub pk_payee: &'a [u8],
    pub pk_tax: &'a [u8],
    pub pk_fee: Option<&'a [u8]>,
    pub pk_a: Option<&'a [u8]>,
    /// `Σ = u_Σ ‖ v_Σ`, the sender's total ciphertext (`T` of the other forms)
    pub sigma: &'a [u8],
    pub u_pay: &'a [u8],
    pub u_fee: Option<&'a [u8]>,
    pub u_f: Option<&'a [u8]>,
    /// `v_N ‖ v_T ‖ [v_F]`, leg order
    pub vs: &'a [u8],
    pub v_f: &'a [u8],
    /// `v_aN ‖ v_aT ‖ [v_aF]`, leg order, auditor on
    pub v_as: Option<&'a [u8]>,
}

impl<'a> Tax<'a> {
    /// A header with opTag, id and auditorOn set (the rest zero, for the caller to fill; `toUA`, `amount` and `recipient`
    /// stay 0: the parties are block words and no amount is public).
    pub fn header(split: bool, aud: bool) -> [Word; 20] {
        let mut h = [[0u8; 32]; 20];
        h[H_OPTAG] = OP_TAG_TRANSFER_TAX;
        h[H_ID] = if split {
            PQZL_TAX_SPLIT_ID
        } else {
            PQZL_TAX_ID
        };
        h[H_AUDITOR_ON] = u64_word(aud as u64);
        h
    }
    /// `(S, F, A)`, by the objects present
    pub fn form(&self) -> (bool, bool, bool) {
        (
            self.u_f.is_some(),
            self.pk_fee.is_some(),
            self.pk_a.is_some(),
        )
    }
    pub fn legs(&self) -> usize {
        2 + self.pk_fee.is_some() as usize
    }
    /// the form's ABDLOP code
    pub fn code(&self) -> u8 {
        let f = self.form();
        let i = (f.0 as usize) << 2 | (f.1 as usize) << 1 | f.2 as usize;
        TAX_FORMS[i].3
    }
    pub fn fee(&self) -> u64 {
        word_u64(&self.header[H_FEE]).unwrap_or(u64::MAX)
    }
    /// leg `j`'s ciphertext part `v` (0 the payee's, 1 the tax account's, 2 the fee payee's)
    pub fn v(&self, j: usize) -> &'a [u8] {
        &self.vs[j * V_BYTES..(j + 1) * V_BYTES]
    }
    pub fn v_a(&self, j: usize) -> Option<&'a [u8]> {
        self.v_as.map(|v| &v[j * V_BYTES..(j + 1) * V_BYTES])
    }
    /// The statement bytes (`encode(parse_tax(x)) == x`); `Err` if the id is no tax id, an object has the wrong length, or the
    /// optional objects are not those of the form the id, `feePayee` and the auditorOn word say. Other values are not checked
    /// (as `Stmt::encode`).
    pub fn encode(&self) -> Result<Vec<u8>, Reject> {
        let split = tax_split(&self.header[H_ID]).ok_or(Reject::ProofSystemId)?;
        let (fee, aud) = (self.block.fee_leg(), self.pk_a.is_some());
        if self.header[H_AUDITOR_ON] != u64_word(aud as u64) {
            return Err(Reject::AuditorOn);
        }
        let opt = |o: Option<&'a [u8]>, on: bool, n: usize| match (o, on) {
            (Some(b), true) if b.len() == n => Ok(b),
            (None, false) => Ok(&[][..]),
            _ => Err(Reject::Length),
        };
        let vs = self.legs() * V_BYTES;
        let objs = [
            opt(Some(self.pk_f), true, PK_BYTES)?,
            opt(Some(self.pk_payee), true, PK_BYTES)?,
            opt(Some(self.pk_tax), true, PK_BYTES)?,
            opt(self.pk_fee, fee, PK_BYTES)?,
            opt(self.pk_a, aud, PK_BYTES)?,
            opt(Some(self.sigma), true, CT_BYTES)?,
            opt(Some(self.u_pay), true, PK_BYTES)?,
            opt(self.u_fee, fee, PK_BYTES)?,
            opt(self.u_f, split, PK_BYTES)?,
            opt(Some(self.vs), true, vs)?,
            opt(Some(self.v_f), true, V_BYTES)?,
            opt(self.v_as, aud, vs)?,
        ];
        let mut out = Vec::with_capacity(tax_len(split, fee, aud));
        for w in self.header.iter().chain(&self.block.words()) {
            out.extend_from_slice(w);
        }
        objs.iter().for_each(|o| out.extend_from_slice(o));
        Ok(out)
    }
}

/// Decode an op 16 statement, in §4.3's order: opTag, id, header present, auditorOn 0 or 1, `F` from `feePayee`, `S` from the
/// id, the length of `(S, F, A)`, each block word's range (the fee words 0 without a fee payee), `fee`, `amount`, salt, the
/// header words that are 0 (`toUA`, `amount`, `recipient`), coefficients. Borrows `stmt`; allocates nothing.
pub fn parse_tax(stmt: &[u8]) -> Result<Tax<'_>, Reject> {
    let n = stmt.len();
    if stmt[..n.min(32)] != OP_TAG_TRANSFER_TAX[..] {
        return Err(Reject::OpTag);
    }
    let split = tax_split(&stmt[n.min(32)..n.min(64)]).ok_or(Reject::ProofSystemId)?;
    if n < HEADER_BYTES {
        return Err(Reject::Length);
    }
    let mut header = [[0u8; 32]; 20];
    for (i, w) in header.iter_mut().enumerate() {
        *w = word_at(stmt, i);
    }
    let aud = match word_u64(&header[H_AUDITOR_ON]) {
        Some(0) => false,
        Some(1) => true,
        _ => return Err(Reject::AuditorOn),
    };
    if n < HEADER_BYTES + TAX_BLOCK_BYTES {
        return Err(Reject::Length);
    }
    let mut words = [[0u8; 32]; 12];
    for (i, w) in words.iter_mut().enumerate() {
        *w = word_at(stmt, 20 + i);
    }
    let fee = words[2] != [0; 32];
    if n != tax_len(split, fee, aud) {
        return Err(Reject::Length);
    }
    let block = TaxBlock::from_words(&words)?;
    if word_u64(&header[H_FEE]).is_none() {
        return Err(Reject::Fee);
    }
    if word_u64(&header[H_AMOUNT]).is_none() {
        return Err(Reject::Amount);
    }
    if header[H_SALT][..16].iter().any(|&b| b != 0) {
        return Err(Reject::Salt);
    }
    for (i, name) in [
        (H_TO, "toUA"),
        (H_AMOUNT, "amount"),
        (H_RECIPIENT, "recipient"),
    ] {
        if header[i] != [0; 32] {
            return Err(Reject::MustBeZero(name));
        }
    }
    let body = &stmt[HEADER_BYTES + TAX_BLOCK_BYTES..];
    if !coeffs_ok(body) {
        return Err(Reject::Coefficient);
    }
    let mut o = 0;
    let mut take = |len: usize| {
        let s = &body[o..o + len];
        o += len;
        s
    };
    let vlen = (2 + fee as usize) * V_BYTES;
    Ok(Tax {
        header,
        block,
        pk_f: take(PK_BYTES),
        pk_payee: take(PK_BYTES),
        pk_tax: take(PK_BYTES),
        pk_fee: fee.then(|| take(PK_BYTES)),
        pk_a: aud.then(|| take(PK_BYTES)),
        sigma: take(CT_BYTES),
        u_pay: take(PK_BYTES),
        u_fee: fee.then(|| take(PK_BYTES)),
        u_f: split.then(|| take(PK_BYTES)),
        vs: take(vlen),
        v_f: take(V_BYTES),
        v_as: aud.then(|| take(vlen)),
    })
}
