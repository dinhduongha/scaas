// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Ops 18 and 19: the payments from a balance with the second auditor C (spec 2026-12-27-second-auditor, SAU-0020 to
//! SAU-0025). Each is its twin's statement with `pk_c` after the state's auditor's key and one `v_c` per copy after the state's
//! copies; op 18 also carries the word `payId` after the header (op 19 has it in the rule block).
//!
//! - Op 18 under [`PQZL_AUD2_ID`], `R_TXM2`, a form `(M, A)`: header ‖ `payId` ‖ `pk_f ‖ pks ‖ [pk_a] ‖ pk_c ‖ T ‖ us ‖ vs ‖ v_f ‖
//!   [v_as] ‖ v_cs`; the header is op 7's (`recipientsHash`, `M`).
//! - Op 18 under [`PQZL_AUD2_SPLIT_ID`], `R_TXS2`, a form `(A)`: header ‖ `payId` ‖ `pk_f ‖ pk_t ‖ [pk_a] ‖ pk_c ‖ T ‖ u ‖ v_t ‖ v_f ‖
//!   [v_a] ‖ v_c ‖ u_f`; the header is op 1's.
//! - Op 19, `R_TX_TAX2`, a form `(S, F, A)`, `S` the id's: header ‖ rule block ‖ `pk_f ‖ pks ‖ [pk_a] ‖ pk_c ‖ Σ ‖ us ‖ [u_f] ‖ vs ‖ v_f ‖
//!   [v_as] ‖ v_c`; `us` the payment group's `u` and, where the form has a second leg group, `u_fee` or `u_tax`.
//!
//! The groups, windows and lengths are the set's generated forms ([`AUD2_FORMS`]), never read from a length. UNAUDITED.
use super::*;
use crate::tax::{TaxBlock, TAX_BLOCK_BYTES};

/// the transfer with the second auditor (`R_TXM2`, `R_TXS2`)
pub const OP_TRANSFER_AUD2: u8 = 18;
/// the taxed payment with the second auditor (`R_TX_TAX2`)
pub const OP_TRANSFER_TAX_AUD2: u8 = 19;
/// the id of the forms on a token without the opening, and of C's disclosure (SAU-0025)
pub const PQZL_AUD2_ID: Word = set::PQZL_AUD2_ID;
pub const PQZL_AUD2_LABEL: &str = set::PQZL_AUD2_LABEL;
/// the id of the forms on an opening token: never the precompile's, as [`PQZL_SPLIT_ID`]
pub const PQZL_AUD2_SPLIT_ID: Word = set::PQZL_AUD2_SPLIT_ID;
pub const PQZL_AUD2_SPLIT_LABEL: &str = set::PQZL_AUD2_SPLIT_LABEL;
/// `keccak256("SCAAS-PQZ-OP-TRANSFER-AUD2-V1")`, `keccak256("SCAAS-PQZ-OP-TRANSFER-TAX-AUD2-V1")` (gen_set.py)
pub const OP_TAG_TRANSFER_AUD2: Word = set::AUD2_OP_TAG.1;
pub const OP_TAG_TRANSFER_TAX_AUD2: Word = set::TAX_AUD2_OP_TAG.1;
/// `MAX_PROOF` of the two ids (owner 2026-12-29); the built PQZL ids keep [`MAX_PROOF_PQZL`]
pub const MAX_PROOF_AUD2: usize = set::MAX_PROOF_AUD2;
/// legs per randomness group with both auditors (SAU-0021); with C alone [`S_AUD`]
pub const S_AUD2: usize = set::S_AUD2;
pub use set::Aud2Form;
/// the forms this set generates
pub const AUD2_FORMS: &[Aud2Form] = &set::AUD2_FORMS;

/// whether `id` is one of the two PQZL ids with the second auditor
pub fn is_aud2_id(id: &[u8]) -> bool {
    aud2_split(id).is_some()
}

/// `Some(S)` for an id of [`is_aud2_id`]
fn aud2_split(id: &[u8]) -> Option<bool> {
    match id {
        x if x == PQZL_AUD2_ID => Some(false),
        x if x == PQZL_AUD2_SPLIT_ID => Some(true),
        _ => None,
    }
}

/// the set's form of `op` with these parties; `None` for one it does not generate
pub fn aud2_form(
    op: u8,
    split: bool,
    legs: usize,
    fee: bool,
    aud: bool,
) -> Option<&'static Aud2Form> {
    AUD2_FORMS
        .iter()
        .find(|f| (f.op, f.split, f.place.len(), f.fee, f.aud) == (op, split, legs, fee, aud))
}

/// A statement of op 18 or 19 ([`parse_aud2`], [`Aud2::encode`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aud2<'a> {
    pub form: &'static Aud2Form,
    pub header: [Word; 20],
    /// op 18's word after the header, op 19's rule block word
    pub pay_id: Word,
    /// op 19's rule block, its `pay_id` the one above
    pub block: Option<TaxBlock>,
    pub pk_f: &'a [u8],
    /// the legs' keys in leg order (op 19: the payee, the tax account, the fee payee)
    pub pks: &'a [u8],
    pub pk_a: Option<&'a [u8]>,
    pub pk_c: &'a [u8],
    /// `T = u_T ‖ v_T` (op 19's `Σ`)
    pub t: &'a [u8],
    /// the leg groups' `u`, group order
    pub us: &'a [u8],
    /// the sender's own `u_f`, exactly on the split id
    pub u_f: Option<&'a [u8]>,
    pub vs: &'a [u8],
    pub v_f: &'a [u8],
    /// the state's copies in leg order
    pub v_as: Option<&'a [u8]>,
    /// C's copies: one per leg of op 18, the payee's leg of op 19
    pub v_cs: &'a [u8],
}

impl<'a> Aud2<'a> {
    /// A header with opTag, id, auditorOn and, for `R_TXM2`, `M` set (the rest zero, for the caller to fill).
    pub fn header(form: &Aud2Form) -> [Word; 20] {
        let mut h = [[0u8; 32]; 20];
        h[H_OPTAG] = op_tag(form.op);
        h[H_ID] = if form.split {
            PQZL_AUD2_SPLIT_ID
        } else {
            PQZL_AUD2_ID
        };
        h[H_AUDITOR_ON] = u64_word(form.aud as u64);
        if multi(form) {
            h[H_LEGS] = u64_word(form.place.len() as u64);
        }
        h
    }
    pub fn legs(&self) -> usize {
        self.form.place.len()
    }
    pub fn fee(&self) -> u64 {
        word_u64(&self.header[H_FEE]).unwrap_or(u64::MAX)
    }
    pub fn pk(&self, j: usize) -> &'a [u8] {
        &self.pks[j * PK_BYTES..(j + 1) * PK_BYTES]
    }
    /// leg `j`'s `u`: its group's
    pub fn u(&self, j: usize) -> &'a [u8] {
        let g = self.form.place[j].0;
        &self.us[g * PK_BYTES..(g + 1) * PK_BYTES]
    }
    pub fn v(&self, j: usize) -> &'a [u8] {
        &self.vs[j * V_BYTES..(j + 1) * V_BYTES]
    }
    pub fn v_a(&self, j: usize) -> Option<&'a [u8]> {
        self.v_as.map(|v| &v[j * V_BYTES..(j + 1) * V_BYTES])
    }
    /// C's copy of leg `j`, at the leg's window; `None` on a leg without one (op 19's tax and fee legs)
    pub fn v_c(&self, j: usize) -> Option<&'a [u8]> {
        self.v_cs.get(j * V_BYTES..(j + 1) * V_BYTES)
    }
    /// The statement bytes (`encode(parse_aud2(op, x)) == x`); `Err` if the header's id, `M` or auditorOn, or the block, are not
    /// the form's, or an object has the wrong length. Other values are not checked (as `Stmt::encode`).
    pub fn encode(&self) -> Result<Vec<u8>, Reject> {
        let f = self.form;
        if aud2_split(&self.header[H_ID]) != Some(f.split) {
            return Err(Reject::ProofSystemId);
        }
        if self.header[H_AUDITOR_ON] != u64_word(f.aud as u64) {
            return Err(Reject::AuditorOn);
        }
        if multi(f) && self.header[H_LEGS] != u64_word(self.legs() as u64) {
            return Err(Reject::Legs);
        }
        let mut out = Vec::with_capacity(f.stmt);
        self.header.iter().for_each(|w| out.extend_from_slice(w));
        match &self.block {
            Some(b) if f.op == OP_TRANSFER_TAX_AUD2 => {
                if b.fee_leg() != f.fee || b.pay_id != self.pay_id {
                    return Err(Reject::Length);
                }
                b.words().iter().for_each(|w| out.extend_from_slice(w));
            }
            None if f.op == OP_TRANSFER_AUD2 => out.extend_from_slice(&self.pay_id),
            _ => return Err(Reject::Length),
        }
        let opt = |o: Option<&'a [u8]>| o.unwrap_or(&[]);
        let given = [
            self.pk_f,
            self.pks,
            opt(self.pk_a),
            self.pk_c,
            self.t,
            self.us,
            opt(self.u_f),
            self.vs,
            self.v_f,
            opt(self.v_as),
            self.v_cs,
        ];
        if self.pk_a.is_some() != f.aud || self.v_as.is_some() != f.aud {
            return Err(Reject::Length);
        }
        for (o, n) in given.iter().zip(lens(f)) {
            if o.len() != n {
                return Err(Reject::Length);
            }
        }
        // `R_TXS2` alone keeps its twin's order, `u_f` last (SAU-0023)
        let last = f.op == OP_TRANSFER_AUD2;
        for (i, o) in given.iter().enumerate() {
            if !(last && i == U_F) {
                out.extend_from_slice(o);
            }
        }
        if last {
            out.extend_from_slice(given[U_F]);
        }
        Ok(out)
    }
}

/// `u_f`'s place among [`lens`]
const U_F: usize = 6;

/// the bytes of `pk_f, pks, pk_a, pk_c, T, us, u_f, vs, v_f, v_as, v_cs`
fn lens(f: &Aud2Form) -> [usize; 11] {
    let (m, a, s) = (f.place.len(), f.aud as usize, f.split as usize);
    [
        PK_BYTES,
        m * PK_BYTES,
        a * PK_BYTES,
        PK_BYTES,
        CT_BYTES,
        (f.groups - s) * PK_BYTES,
        s * PK_BYTES,
        m * V_BYTES,
        V_BYTES,
        a * m * V_BYTES,
        f.copies * V_BYTES,
    ]
}

/// `R_TXM2`: the header names `M`
fn multi(f: &Aud2Form) -> bool {
    f.op == OP_TRANSFER_AUD2 && !f.split
}

/// the opTag of op 18 or 19
fn op_tag(op: u8) -> Word {
    if op == OP_TRANSFER_AUD2 {
        OP_TAG_TRANSFER_AUD2
    } else {
        OP_TAG_TRANSFER_TAX_AUD2
    }
}

/// Decode a statement of op 18 or 19, in the twins' order: opTag, id, header present, auditorOn 0 or 1, then `M` (`R_TXM2`) or `F`
/// from `feePayee` (op 19), the form's exact length, the rule block's ranges, `fee`, `amount`, salt, the header words that are
/// 0, coefficients. Borrows `stmt`; allocates nothing.
pub fn parse_aud2(op: u8, stmt: &[u8]) -> Result<Aud2<'_>, Reject> {
    if op != OP_TRANSFER_AUD2 && op != OP_TRANSFER_TAX_AUD2 {
        return Err(Reject::Op);
    }
    let (n, taxed) = (stmt.len(), op == OP_TRANSFER_TAX_AUD2);
    if stmt[..n.min(32)] != op_tag(op)[..] {
        return Err(Reject::OpTag);
    }
    let split = aud2_split(&stmt[n.min(32)..n.min(64)]).ok_or(Reject::ProofSystemId)?;
    let head = HEADER_BYTES + if taxed { TAX_BLOCK_BYTES } else { 32 };
    if n < head {
        return Err(Reject::Length);
    }
    let header: [Word; 20] = core::array::from_fn(|i| word_at(stmt, i));
    let aud = match word_u64(&header[H_AUDITOR_ON]) {
        Some(0) => false,
        Some(1) => true,
        _ => return Err(Reject::AuditorOn),
    };
    let words: [Word; 12] = if taxed {
        core::array::from_fn(|i| word_at(stmt, 20 + i))
    } else {
        [[0; 32]; 12]
    };
    let fee = words[2] != [0; 32];
    let legs = if taxed {
        2 + fee as usize
    } else if split {
        1
    } else {
        word_u64(&header[H_LEGS])
            .and_then(|m| usize::try_from(m).ok())
            .ok_or(Reject::Legs)?
    };
    let form = aud2_form(op, split, legs, fee, aud).ok_or(Reject::Legs)?;
    if n != form.stmt {
        return Err(Reject::Length);
    }
    let block = if taxed {
        Some(TaxBlock::from_words(&words)?)
    } else {
        None
    };
    if word_u64(&header[H_FEE]).is_none() {
        return Err(Reject::Fee);
    }
    if word_u64(&header[H_AMOUNT]).is_none() {
        return Err(Reject::Amount);
    }
    if header[H_SALT][..16].iter().any(|&b| b != 0) {
        return Err(Reject::Salt);
    }
    // the twins' zero words: op 16's three, op 1's two, op 7's one
    for (i, name, on) in [
        (H_TO, "toUA", taxed),
        (H_AMOUNT, "amount", true),
        (H_RECIPIENT, "recipient", taxed || split),
    ] {
        if on && header[i] != [0; 32] {
            return Err(Reject::MustBeZero(name));
        }
    }
    let body = &stmt[head..];
    if !coeffs_ok(body) {
        return Err(Reject::Coefficient);
    }
    // the objects in statement order: `u_f` in its place among the `u`s for op 19, last for op 18
    let ls = lens(form);
    let mut o = 0;
    let mut objs = [&[][..]; 11];
    for i in (0..11)
        .filter(|&i| taxed || i != U_F)
        .chain((!taxed).then_some(U_F))
    {
        objs[i] = &body[o..o + ls[i]];
        o += ls[i];
    }
    let [pk_f, pks, pk_a, pk_c, t, us, u_f, vs, v_f, v_as, v_cs] = objs;
    Ok(Aud2 {
        form,
        header,
        pay_id: if taxed { words[10] } else { word_at(stmt, 20) },
        block,
        pk_f,
        pks,
        pk_a: aud.then_some(pk_a),
        pk_c,
        t,
        us,
        u_f: split.then_some(u_f),
        vs,
        v_f,
        v_as: aud.then_some(v_as),
        v_cs,
    })
}
