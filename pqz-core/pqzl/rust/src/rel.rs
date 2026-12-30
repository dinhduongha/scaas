//! `pqz_rel.c`: the relation table (the one table of the crate), statement parsing and the relation builders
//! (R_REG, R_TX / R_TX0 / R_TXS / R_TXS0 / R_BURN / R_TXM, R_DS, R_DR as toolbox statements), the ABDLOP keys per relation, the
//! statement digest, `pqz_verify`'s and `pqz_prove`'s dispatch (op, statement length, the R_TXM header words M /
//! auditorOn), the witness parsers and the hedged prover seeds (CTR-PQZ-0019).
//!
//! What C keeps in static storage (A, the keys of each relation, built at first use) lives in the caller's [`Ctx`].
use crate::arith::int::Int;
use crate::arith::poly::Poly;
use crate::arith::polymat::{Pm, PolyMat};
use crate::arith::polyvec::PolyVec;
use crate::arith::spoly::Sparse;
use crate::coder::{decode_proof, encode_proof, ProofParts};
use crate::keys::{a_of, be8, rd_poly, rd_polyvec};
use crate::params::{self, Tbox};
use crate::proof::tbox::{self, Statement};
use crate::proof::{abdlop, Eq};
use crate::rand::shake::shake128;
use crate::rand::urandom::polyvec_urandom_bnd;
use crate::tax::{self, TaxTerms};
use crate::{
    Ctx, Error, Wiped, HEADER_BYTES, MAX_PROOF, POLYVEC_BYTES as PV, PREFIX_BYTES, V_BYTES,
};
use alloc::vec::Vec;

use crate::params::set;
const K: usize = set::K;
const N: usize = set::N;
const DELTA: i64 = set::DELTA;
const D: usize = 64;
const MB: usize = set::MBITS as usize;
const CB: usize = set::CBITS as usize;
const EB: usize = set::EBITS as usize;
const EOFF: i64 = 1 << (EB - 1);
/// the debit bit layout after the legs' digits (pqz.h PQZ_BITS_*): d' at 0, M_i at 64, c_i + 64, e_T + E, the total
const BITS_M: usize = 64;
const BITS_C: usize = BITS_M + 16 * MB;
const BITS_E: usize = BITS_C + 15 * CB;
const BITS_BURN: usize = BITS_E + 16 * EB;
/// R_DR's binary polys: e'_i + E in EB bits
const DR_NBIN: usize = (16 * EB).div_ceil(64);

/// one relation (`rel_t`): its parameters, the op it serves, its code (the op, 0x81 = R_TX0, 0x41 / 0xc1 = R_TXS /
/// R_TXS0 (`CODE_SPLIT`), 0x70 | auditorOn << 3 | log2 M for R_TXM, or gen_set.py's of a form of R_TX_TAX, R_TXM2, R_TXS2 or
/// R_TX_TAX2; the byte of its ABDLOP keys' tag, the test hook's relation name), the debit shape
pub(crate) struct Rel {
    pub(crate) p: &'static Tbox,
    pub(crate) op: u8,
    pub(crate) code: u8,
    pub(crate) legs: usize,
    pub(crate) aud: usize,
    #[allow(dead_code)] // the oracle tests' parameter list (testkit)
    pub(crate) name: &'static str,
    /// ops 18 and 19: the generated form with the second auditor C, its groups, windows and copies (SAU-0021 to SAU-0024)
    pub(crate) aud2: Option<&'static set::Aud2Form>,
}

const fn rel(
    p: &'static Tbox,
    op: u8,
    code: u8,
    legs: usize,
    aud: usize,
    name: &'static str,
) -> Rel {
    Rel {
        p,
        op,
        code,
        legs,
        aud,
        name,
        aud2: None,
    }
}

const fn txm(p: &'static Tbox, m: usize, lg: u8, a: usize, name: &'static str) -> Rel {
    rel(
        p,
        crate::OP_TRANSFER_MULTI,
        0x70 | (a as u8) << 3 | lg,
        m,
        a,
        name,
    )
}

pub(crate) const NREL: usize = if cfg!(feature = "oversize") { 44 } else { 42 };
/// the split transfer's code bit (three-key spec K3-0004: R_TXS 0x41, R_TXS0 0xc1); among op 1's codes no other has it
/// (R_TXM's 0x70 | .. have it too: test it with the op)
pub(crate) const CODE_SPLIT: u8 = 0x40;

/// a form (S, F, A) of R_TX_TAX (PTX-0020): legs payee, tax account [, fee payee]; its code is gen_set.py's
const fn taxed(p: &'static Tbox, i: usize, name: &'static str) -> Rel {
    let (_, f, a, code, _) = set::TAX_FORMS[i];
    rel(
        p,
        crate::OP_TRANSFER_TAX,
        code,
        2 + f as usize,
        a as usize,
        name,
    )
}

/// the set's form i of R_TXM2, R_TXS2 or R_TX_TAX2 (gen_set.py's `AUD2_FORMS`)
const fn aud2(p: &'static Tbox, i: usize) -> Rel {
    let f = &AUD2[i];
    Rel {
        aud2: Some(f),
        ..rel(p, f.op, f.code, f.place.len(), f.aud as usize, f.name)
    }
}
static AUD2: [set::Aud2Form; 18] = set::AUD2_FORMS;

/// REG, TX, TX0, BURN, DS, DR, TXS, TXS0 (PQZL_SPLIT_ID's op 1: the leg's (r, e1) and the sender's own (r_f, e1_f),
/// two randomness groups; K3-0004), then the eight forms of R_TX_TAX, then
/// the R_TXM shapes (M = 1 on R_TX's / R_TX0's parameters), then the forms with the second auditor, as `pqz_rel.c`
pub(crate) static RELS: [Rel; NREL] = [
    rel(&params::reg::pqz_reg, crate::OP_REGISTER, 3, 0, 0, "reg"),
    rel(&params::tx::pqz_tx, crate::OP_TRANSFER, 1, 1, 1, "tx"),
    rel(&params::tx0::pqz_tx0, crate::OP_TRANSFER, 0x81, 1, 0, "tx0"),
    rel(&params::burn::pqz_burn, crate::OP_BURN, 2, 0, 0, "burn"),
    rel(
        &params::ds::pqz_ds,
        crate::OP_DISCLOSE_SENDER,
        4,
        0,
        0,
        "ds",
    ),
    rel(
        &params::dr::pqz_dr,
        crate::OP_DISCLOSE_RECEIVER,
        5,
        0,
        0,
        "dr",
    ),
    rel(
        &params::txs::pqz_txs,
        crate::OP_TRANSFER,
        CODE_SPLIT | 1,
        1,
        1,
        "txs",
    ),
    rel(
        &params::txs0::pqz_txs0,
        crate::OP_TRANSFER,
        0x80 | CODE_SPLIT | 1,
        1,
        0,
        "txs0",
    ),
    taxed(&params::tax000::pqz_tax000, 0, "tax000"),
    taxed(&params::tax001::pqz_tax001, 1, "tax001"),
    taxed(&params::tax010::pqz_tax010, 2, "tax010"),
    taxed(&params::tax011::pqz_tax011, 3, "tax011"),
    taxed(&params::tax100::pqz_tax100, 4, "tax100"),
    taxed(&params::tax101::pqz_tax101, 5, "tax101"),
    taxed(&params::tax110::pqz_tax110, 6, "tax110"),
    taxed(&params::tax111::pqz_tax111, 7, "tax111"),
    txm(&params::tx::pqz_tx, 1, 0, 1, "tx"),
    txm(&params::txm2::pqz_txm2, 2, 1, 1, "txm2"),
    txm(&params::txm4::pqz_txm4, 4, 2, 1, "txm4"),
    txm(&params::txm8::pqz_txm8, 8, 3, 1, "txm8"),
    txm(&params::tx0::pqz_tx0, 1, 0, 0, "tx0"),
    txm(&params::txm20::pqz_txm20, 2, 1, 0, "txm20"),
    txm(&params::txm40::pqz_txm40, 4, 2, 0, "txm40"),
    txm(&params::txm80::pqz_txm80, 8, 3, 0, "txm80"),
    #[cfg(feature = "oversize")]
    txm(&params::txm16::pqz_txm16, 16, 4, 1, "txm16"),
    #[cfg(feature = "oversize")]
    txm(&params::txm160::pqz_txm160, 16, 4, 0, "txm160"),
    aud2(&params::aud2m10::pqz_aud2m10, 0),
    aud2(&params::aud2m11::pqz_aud2m11, 1),
    aud2(&params::aud2m20::pqz_aud2m20, 2),
    aud2(&params::aud2m21::pqz_aud2m21, 3),
    aud2(&params::aud2m40::pqz_aud2m40, 4),
    aud2(&params::aud2m41::pqz_aud2m41, 5),
    aud2(&params::aud2m80::pqz_aud2m80, 6),
    aud2(&params::aud2m81::pqz_aud2m81, 7),
    aud2(&params::aud2s0::pqz_aud2s0, 8),
    aud2(&params::aud2s1::pqz_aud2s1, 9),
    aud2(&params::aud2t000::pqz_aud2t000, 10),
    aud2(&params::aud2t001::pqz_aud2t001, 11),
    aud2(&params::aud2t010::pqz_aud2t010, 12),
    aud2(&params::aud2t011::pqz_aud2t011, 13),
    aud2(&params::aud2t100::pqz_aud2t100, 14),
    aud2(&params::aud2t101::pqz_aud2t101, 15),
    aud2(&params::aud2t110::pqz_aud2t110, 16),
    aud2(&params::aud2t111::pqz_aud2t111, 17),
];
const TAX0: usize = 8;
const TXM0: usize = 16;
#[cfg(test)]
const AUD20: usize = NREL - AUD2.len();

/// `rel_by_code`
#[allow(dead_code)] // the test hook and the oracle tests
pub(crate) fn by_code(code: u8) -> Option<&'static Rel> {
    RELS.iter().find(|r| r.code == code)
}

/// relation code -> its parameters
#[allow(dead_code)] // the test hook and the oracle tests
pub(crate) fn tbox_by_code(code: u8) -> Option<&'static Tbox> {
    by_code(code).map(|r| r.p)
}

pub(crate) const REG_STMT: usize = PREFIX_BYTES + 32 + PV;
pub(crate) const TX_STMT: usize = HEADER_BYTES + 3 * PV + (PV + V_BYTES) + (PV + 3 * V_BYTES);
pub(crate) const TX0_STMT: usize = HEADER_BYTES + 2 * PV + (PV + V_BYTES) + (PV + 2 * V_BYTES);
/// R_TXS / R_TXS0: R_TX / R_TX0 with u_f appended (K3-0004); no length of op 1 equals another's
pub(crate) const TXS_STMT: usize = TX_STMT + PV;
pub(crate) const TXS0_STMT: usize = TX0_STMT + PV;
const _: () = assert!(TXS0_STMT != TX_STMT && TXS_STMT != TX0_STMT && TXS0_STMT != TX0_STMT);
pub(crate) const BURN_STMT: usize = HEADER_BYTES + PV + 2 * (PV + V_BYTES);
pub(crate) const DISC_AMOUNT: usize = PREFIX_BYTES + 5 * 32;
pub(crate) const DISC_PK: usize = DISC_AMOUNT + 64;
pub(crate) const DISC_STMT: usize = DISC_PK + 2 * PV + V_BYTES;
pub(crate) const HDR_FEE: usize = 256;
pub(crate) const HDR_AMOUNT: usize = 288;
pub(crate) const HDR_LEGS: usize = 320;
pub(crate) const HDR_AUDITOR_ON: usize = 448;

/// `PQZ_TXM_LPG (a)`: legs per randomness group, S_AUD with the auditor (owner 2026-10-25, R0-1), 4 without
pub(crate) const fn lpg(a: usize) -> usize {
    if a > 0 {
        set::S_AUD
    } else {
        4
    }
}
const _: () = assert!(
    set::S_AUD >= 1 && set::S_AUD <= 4,
    "S_AUD windows of 16 in the 64 coefficients of pk_a^T r_g"
);
/// `PQZ_TXM_GROUPS (m, a)`
pub(crate) const fn groups(m: usize, a: usize) -> usize {
    m.div_ceil(lpg(a))
}
/// the R_REG / R_DR z4 filler s[0]'s l2 bound, the specs' Bprime (gen_set.py; review R0-C2)
const BPRIME_S0: i64 = 8;

/// `PQZ_TXM_STMT_BYTES (m, a)`
pub(crate) const fn txm_stmt(m: usize, a: usize) -> usize {
    HEADER_BYTES + (1 + m + a) * PV + (PV + V_BYTES) + groups(m, a) * PV + (m + 1 + a * m) * V_BYTES
}

/// `(S, F)` of a form of R_TX_TAX by its relation's code; `None` for another relation
pub(crate) const fn tax_form(r: &Rel) -> Option<(bool, bool)> {
    if r.op != crate::OP_TRANSFER_TAX {
        return None;
    }
    let mut i = 0;
    while i < 8 {
        let (s, f, _, code, _) = set::TAX_FORMS[i];
        if code == r.code {
            return Some((s, f));
        }
        i += 1;
    }
    None
}

/// R_TX_TAX (spec §4.3): 1,024 + PK (5 + 2F + A + S) + 128 (4 + F + A (2 + F)); pairwise different over the eight forms
pub(crate) const fn tax_stmt(s: bool, f: bool, a: usize) -> usize {
    let (s, f) = (s as usize, f as usize);
    HEADER_BYTES + TAX_BLOCK + PV * (5 + 2 * f + a + s) + V_BYTES * (4 + f + a * (2 + f))
}
/// the rule block of a taxed statement, after the header
pub(crate) const TAX_BLOCK: usize = 384;

/// the word after the header of an op 18 statement (`payId`)
pub(crate) const PAY_ID: usize = 32;

/// the exact statement length of relation r (`pqz_rel.c` `stmt_bytes`)
pub(crate) const fn stmt_bytes(r: &Rel) -> usize {
    if let Some(f) = r.aud2 {
        return f.stmt;
    }
    if let Some((s, f)) = tax_form(r) {
        return tax_stmt(s, f, r.aud);
    }
    match r.code {
        3 => REG_STMT,
        1 => TX_STMT,
        0x81 => TX0_STMT,
        0x41 => TXS_STMT,
        0xc1 => TXS0_STMT,
        2 => BURN_STMT,
        4 | 5 => DISC_STMT,
        _ => txm_stmt(r.legs, r.aud),
    }
}

/// `rd_word64`: a be32 word that must be < 2^64
pub(crate) fn word64(p: &[u8]) -> (u64, bool) {
    (be8(&p[24..]), p[..24].iter().all(|&b| b == 0))
}

/// the forms with the second auditor: whether the statement's id word is the split one, `None` for any other id. The core
/// reads this id itself: at n2048-kmax1024 two forms of R_TX_TAX2, one under each id, have one length (SAU-0024)
pub(crate) fn aud2_split(stmt: &[u8]) -> Option<bool> {
    match stmt.get(32..PREFIX_BYTES)? {
        id if id == set::PQZL_AUD2_ID => Some(false),
        id if id == set::PQZL_AUD2_SPLIT_ID => Some(true),
        _ => None,
    }
}

/// `max_proof (stmt)`: MAX_PROOF of the statement's proofSystemId, pqz-stmt's `max_proof`: the two ids with the second
/// auditor have their own (owner 2026-12-29), every other keeps [`MAX_PROOF`]
pub(crate) fn max_proof(stmt: &[u8]) -> usize {
    if aud2_split(stmt).is_some() {
        set::MAX_PROOF_AUD2
    } else {
        MAX_PROOF
    }
}

/// the proof limit of relation `code`'s statements ([`max_proof`] by the relation). The kit's functions have no statement, so for
/// op 5, which two ids serve, it is the built id's: C's disclosure has the larger limit of its own id, tested with the statement
/// (pqz-ffi tests/aud2.rs `proof_limits_by_id`)
#[allow(dead_code)] // the test kit
pub(crate) fn max_proof_of(code: u8) -> usize {
    match by_code(code) {
        Some(r) if r.aud2.is_some() => set::MAX_PROOF_AUD2,
        _ => MAX_PROOF,
    }
}

/// `rel_of`: the relation of op (op 1 by its length: R_TX0, R_TXS, R_TXS0, else R_TX; op 7 by its header words; ops 18 and 19 by
/// the id, auditorOn and M or feePayee), `None`
/// also when the statement is not exactly that relation's length: every entry (prove, verify, verify_fast) checks the
/// length here, before any cache is built or the statement hashed (review G-3 / H-4, fix A)
pub(crate) fn rel_of(op: u8, stmt: &[u8]) -> Option<usize> {
    let ri = match op {
        crate::OP_REGISTER => 0,
        crate::OP_TRANSFER => match stmt.len() {
            TX0_STMT => 2,
            TXS_STMT => 6,
            TXS0_STMT => 7,
            _ => 1,
        },
        crate::OP_BURN => 3,
        crate::OP_DISCLOSE_SENDER => 4,
        crate::OP_DISCLOSE_RECEIVER => 5,
        crate::OP_TRANSFER_MULTI => {
            if stmt.len() < HEADER_BYTES {
                return None;
            }
            let ((m, ok1), (a, ok2)) = (word64(&stmt[HDR_LEGS..]), word64(&stmt[HDR_AUDITOR_ON..]));
            if !(ok1 && ok2) {
                return None;
            }
            RELS.iter()
                .position(|r| r.op == op && r.legs as u64 == m && r.aud as u64 == a)?
        }
        // the form by its length, as op 1's (the eight differ); `parse_debit` checks auditorOn and feePayee against it
        crate::OP_TRANSFER_TAX => {
            TAX0 + RELS[TAX0..TXM0]
                .iter()
                .position(|r| stmt.len() == stmt_bytes(r))?
        }
        crate::OP_TRANSFER_AUD2 | crate::OP_TRANSFER_TAX_AUD2 => {
            let split = aud2_split(stmt)?;
            if stmt.len() < HEADER_BYTES + TAX_BLOCK {
                return None;
            }
            let ((m, ok1), (a, ok2)) = (word64(&stmt[HDR_LEGS..]), word64(&stmt[HDR_AUDITOR_ON..]));
            let taxed = op == crate::OP_TRANSFER_TAX_AUD2;
            let fee = taxed
                && stmt[HEADER_BYTES + 64..HEADER_BYTES + 96]
                    .iter()
                    .any(|&b| b != 0);
            let legs = match (taxed, split) {
                (true, _) => 2 + u64::from(fee),
                (_, true) => 1,
                _ => m,
            };
            if !(ok2 && (ok1 || taxed || split)) {
                return None;
            }
            RELS.iter().position(|r| {
                r.op == op
                    && r.aud2.is_some_and(|f| f.split == split && f.fee == fee)
                    && r.legs as u64 == legs
                    && r.aud as u64 == a
            })?
        }
        _ => return None,
    };
    (stmt.len() == stmt_bytes(&RELS[ri])).then_some(ri)
}

/// `pqz_stmt_hash`: SHAKE128("SCAAS-PQZ-TRANSCRIPT-V1" || op || be4(len) || stmt); `Error::Input` for a length that
/// does not fit be4 (unreachable after `rel_of`'s exact length, but never truncated)
pub(crate) fn stmt_hash(op: u8, stmt: &[u8]) -> Result<[u8; 32], Error> {
    let len = u32::try_from(stmt.len()).map_err(|_| Error::Input)?;
    let mut h = [0u8; 32];
    shake128(&[b"SCAAS-PQZ-TRANSCRIPT-V1", &[op], &len.to_be_bytes(), stmt]).squeeze(&mut h);
    Ok(h)
}

/// `rel_keys`: A1, A2', B' from SHAKE128("SCAAS-PQZ-ABDLOP-PP-V1" || code), in NTT form
fn rel_keys(r: &Rel) -> Result<[PolyMat; 3], Error> {
    let mut pp = [0u8; 32];
    shake128(&[b"SCAAS-PQZ-ABDLOP-PP-V1", &[r.code]]).squeeze(&mut pp);
    let (mut a1, mut a2p, mut bp) = abdlop::keygen(&pp, r.p.tbox)?;
    crate::arith::polymat::tocrt(&mut a1);
    crate::arith::polymat::tocrt(&mut a2p);
    crate::arith::polymat::tocrt(&mut bp);
    Ok([a1, a2p, bp])
}

fn set_c(p: &mut Poly, j: usize, v: i64) {
    p.set_coeff(j, &Int::from_i64(1, v));
}

fn cval(p: &mut Poly, k: usize) -> i64 {
    p.get_coeff(k).get_i64()
}

fn digit(x: u64, i: usize) -> i64 {
    ((x >> (4 * i)) & 15) as i64
}

fn vec_try<T>(n: usize) -> Result<Vec<T>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| Error::Memory)?;
    Ok(v)
}

fn new_vec() -> Result<PolyVec, Error> {
    PolyVec::new(K)
}

/// `new_sel`: rows x cols, ones at (i, off + i)
fn new_sel(rows: usize, cols: usize, off: usize) -> Result<PolyMat, Error> {
    let mut m = PolyMat::new(rows, cols)?;
    for i in 0..rows {
        m.at(i, off + i).set_one();
    }
    Ok(m)
}

/// `sys_t` under construction
struct Sys<'a> {
    p: &'static Tbox,
    a: &'a mut PolyMat,
    quad: Vec<Eq>,
    eval: Vec<Eq>,
    bits: usize,
    nbin: usize,
}

impl Sys<'_> {
    /// `add_lin_row`: sum_j A'[i][j] x[off_x + j] + y[off_y + i] - rhs = 0, A' = A or A^T
    fn lin_row(
        &mut self,
        transpose: bool,
        i: usize,
        off_x: usize,
        off_y: usize,
        rhs: &mut Poly,
    ) -> Result<(), Error> {
        let n = 2 * (self.p.tbox.m1 + self.p.quad_eval.quad_many.l) as usize;
        let mut r1 = Sparse::new_vec(n);
        for j in 0..K {
            let e = if transpose {
                self.a.at(j, i)
            } else {
                self.a.at(i, j)
            };
            r1.insert_elem(2 * (off_x + j))?.clone_from(e);
        }
        r1.insert_elem(2 * (off_y + i))?.set_one();
        r1.sort()?;
        self.quad.try_reserve(1).map_err(|_| Error::Memory)?;
        self.quad.push(Eq {
            r2: None,
            r1: Some(r1),
            r0: Some(Poly::neg(rhs)),
        });
        Ok(())
    }

    /// `evaleq`: ct(X^-pki (pkrow^T x)) + e2_i + sum (bit terms in acc) + rhs = 0 (pki = i, or 16 w + i for a v at
    /// window w: R0-1)
    fn evaleq(
        &mut self,
        pkrow: Option<&mut PolyVec>,
        off_x: usize,
        pki: usize,
        i: usize,
        e2: Option<usize>,
        acc: &mut [Poly],
        rhs: i64,
    ) -> Result<(), Error> {
        let n = 2 * (self.p.tbox.m1 + self.p.quad_eval.quad_eval.l) as usize;
        let mut r1 = Sparse::new_vec(n);
        if let Some(pk) = pkrow {
            for j in 0..K {
                *r1.insert_elem(2 * (off_x + j))? = mul_xinv(&mut pk[j], pki);
            }
        }
        if let Some(e) = e2 {
            let p = r1.insert_elem(2 * e)?;
            p.set_zero();
            if i == 0 {
                set_c(p, 0, 1);
            } else {
                set_c(p, D - i, -1);
            }
        }
        for (b, a) in acc[..self.nbin].iter().enumerate() {
            let mut t = a.clone();
            *r1.insert_elem(2 * (self.bits + b))? = Poly::redc(&mut t);
        }
        r1.sort()?;
        let mut r0 = Poly::ZERO;
        set_c(&mut r0, 0, rhs);
        self.eval.try_reserve(1).map_err(|_| Error::Memory)?;
        self.eval.push(Eq {
            r2: None,
            r1: Some(r1),
            r0: Some(Poly::redc(&mut r0)),
        });
        Ok(())
    }
}

/// `mul_xinv`: X^-i a (negacyclic)
fn mul_xinv(a: &mut Poly, i: usize) -> Poly {
    a.fromcrt();
    let mut r = Poly::ZERO;
    for m in 0..D {
        let v = a.c(m).get_i64();
        if m >= i {
            set_c(&mut r, m - i, v);
        } else {
            set_c(&mut r, m + D - i, v.wrapping_neg());
        }
    }
    r
}

/// `add_bit`: coef * bit(slot) into the accumulators (ct(X^-a P) = P_a)
fn add_bit(acc: &mut [Poly], slot: usize, coef: i64) {
    let (p, a) = (&mut acc[slot / 64], slot % 64);
    let (k, t) = if a == 0 { (0, coef) } else { (64 - a, -coef) };
    let mut c = p.get_coeff(k);
    c.add(&{ c }, &Int::from_i64(1, t));
    p.set_coeff(k, &c);
}

fn acc_zero(acc: &mut [Poly]) {
    acc.iter_mut().for_each(Poly::set_zero);
}

/// `slot (base, w, i, b)`
fn slot(base: usize, w: usize, i: usize, b: usize) -> usize {
    base + w * i + b
}

fn statement(s: Sys<'_>, es: Vec<PolyMat>, ps: Option<PolyMat>, ds: PolyMat) -> Statement {
    Statement {
        quad: s.quad,
        eval: s.eval,
        es,
        ps,
        ds,
    }
}

/// what the witness parsers read from the statement (`txst_t`): the ciphertext the witness decrypts (the debit
/// relations: (u_T, v_T); R_DR: (u, v)), fee, amount
pub(crate) struct Pub {
    u: PolyVec,
    v: Poly,
    fee: u64,
    amount: u64,
    /// R_DR: the window of v (R0-1)
    win: usize,
    /// R_TX_TAX: the rule block's terms
    tax: Option<TaxTerms>,
}

impl Pub {
    fn none() -> Pub {
        Pub {
            u: PolyVec(Vec::new()),
            v: Poly::ZERO,
            fee: 0,
            amount: 0,
            win: 0,
            tax: None,
        }
    }
}

type Built = Option<(Statement, Pub)>;

/// R_REG: prefix || message || pk; pk = A s + e
fn build_reg(a: &mut PolyMat, stmt: &[u8]) -> Result<Built, Error> {
    let p = RELS[0].p;
    let mut pk = new_vec()?;
    if !rd_polyvec(&mut pk, &stmt[PREFIX_BYTES + 32..]) {
        return Ok(None);
    }
    let mut s = Sys {
        p,
        a,
        quad: vec_try(K)?,
        eval: Vec::new(),
        bits: 0,
        nbin: 0,
    };
    for i in 0..K {
        s.lin_row(false, i, 0, K, &mut pk[i])?;
    }
    let mut es = vec_try(2)?;
    es.push(new_sel(K, 2 * K, 0)?);
    es.push(new_sel(K, 2 * K, K)?);
    Ok(Some((
        statement(s, es, None, new_sel(1, 2 * K, 0)?),
        Pub::none(),
    )))
}

/// the debit shape (`shape_t`): s1 slots, bit bases, exact-l2 blocks
struct Shape {
    legs: usize,
    groups: usize,
    lpg: usize,
    aud: usize,
    burn: bool,
    txm: bool,
    /// R_TXS / R_TXS0: group 0 is the leg's (r, e1), group 1 the sender's (r_f, e1_f) of u_f and v_f
    split: bool,
    /// v_f's group: 0, or the sender's own, the last (R_TXS, R_TX_TAX with S = 1)
    own: usize,
    /// ops 18 and 19: the form's groups, windows and copies
    aud2: Option<&'static set::Aud2Form>,
    /// legs with a copy for the second auditor, from leg 0
    copies: usize,
    /// R_TX_TAX: `F`; the groups are the payment's (legs 0, 1), with F the fee's (leg 2), with S the sender's own
    tax: Option<bool>,
    /// R_TX_TAX: the first bit slot of the bound rows
    tb: usize,
    e: usize,
    e2f: usize,
    bits: usize,
    nbin: usize,
    m1: usize,
    dp: usize,
    m: usize,
    c: usize,
    et: usize,
    blk: Vec<(usize, usize)>,
}

impl Shape {
    /// (randomness group, auditor window) of leg j: the payee's copy at window 0 and the tax account's at 1 of the payment
    /// group, the fee payee's at 0 of its own (PTX-0022); R_TXM: `lpg` legs a group; ops 18 and 19: the form's
    fn leg(&self, j: usize) -> (usize, usize) {
        if let Some(f) = self.aud2 {
            return f.place[j];
        }
        match self.tax {
            Some(_) if j == 2 => (1, 0),
            Some(_) => (0, j),
            None => (j / self.lpg, j % self.lpg),
        }
    }
}

/// `shape_of`
fn shape_of(r: &Rel) -> Result<Shape, Error> {
    let (m, a) = (r.legs, r.aud);
    // (R_TXM's codes 0x7_ have the bit too)
    let split = r.op == crate::OP_TRANSFER && r.code & CODE_SPLIT != 0
        || r.op == crate::OP_TRANSFER_AUD2 && r.aud2.is_some_and(|f| f.split);
    let g = if let Some(f) = r.aud2 {
        f.groups
    } else if r.op == crate::OP_BURN {
        1
    } else if split {
        2
    } else if let Some((s, f)) = tax_form(r) {
        1 + f as usize + s as usize
    } else {
        groups(m, a)
    };
    let own = if let Some(f) = r.aud2 {
        f.own
    } else if split || tax_form(r).is_some_and(|(s, _)| s) {
        g - 1
    } else {
        0
    };
    let taxed = r.op == crate::OP_TRANSFER_TAX_AUD2;
    let tax = r
        .aud2
        .map_or(tax_form(r).map(|(_, f)| f), |f| taxed.then_some(f.fee));
    let copies = r.aud2.map_or(0, |f| f.copies);
    let e = 2 * K + 2 * K * g;
    let e2f = e + m;
    let bits = e2f + 1 + a * m + copies;
    let nbin = (BITS_BURN + 64 * m + tax.map_or(0, tax::bits)).div_ceil(64);
    let dp = 64 * m;
    let mut blk = vec_try(2 + 2 * g + bits - e)?;
    blk.push((0, K));
    blk.push((K, K));
    for g in 0..g {
        blk.push((2 * K + 2 * K * g, K));
        blk.push((3 * K + 2 * K * g, K));
    }
    for k in e..bits {
        blk.push((k, 1));
    }
    Ok(Shape {
        legs: m,
        groups: g,
        lpg: lpg(a),
        aud: a,
        burn: r.op == crate::OP_BURN,
        txm: r.op == crate::OP_TRANSFER_MULTI || r.op == crate::OP_TRANSFER_AUD2 && !split,
        split,
        aud2: r.aud2,
        copies,
        own,
        tax,
        tb: dp + BITS_BURN,
        e,
        e2f,
        bits,
        nbin,
        m1: bits + nbin,
        dp,
        m: dp + BITS_M,
        c: dp + BITS_C,
        et: dp + BITS_E,
        blk,
    })
}

/// the evaluation equations: 16 per leg, copy, v_f, row 6, row 7; R_TX_TAX's bound rows
fn evals(h: &Shape) -> usize {
    16 * (h.legs + 1 + h.aud * h.legs + h.copies + 2)
        + h.tax.map_or(0, |f| 16 + tax::POS * (2 + usize::from(f)))
}

/// a debit's sizes `[legs, groups, R_q-linear rows, evaluation equations, products, binary polys, exact l2 blocks]` against
/// the generated capacities (gen_set.py `capacities`: the largest of the set's forms), as `pqz_rel.c`'s `in_caps`
pub(crate) fn in_caps(x: &[usize; 7]) -> bool {
    const O: usize = cfg!(feature = "oversize") as usize;
    x.iter().zip(CAPS).all(|(v, c)| *v <= c[O])
}
pub(crate) const CAPS: [[usize; 2]; 7] = [
    set::CAP_LEGS,
    set::CAP_GROUPS,
    set::CAP_ROWS,
    set::CAP_EVALS,
    set::CAP_PRODUCTS,
    set::CAP_BIN,
    set::CAP_NORMS,
];

/// [`in_caps`]' sizes of a shape
fn sizes(h: &Shape) -> [usize; 7] {
    [
        h.legs,
        h.groups,
        K * (1 + h.groups),
        evals(h),
        h.legs + 2 + h.aud * h.legs + h.copies,
        h.nbin,
        h.blk.len(),
    ]
}

/// `shape_ok`: the shape agrees with the generated parameters and is inside the generated capacities
fn shape_ok(r: &Rel, h: &Shape) -> bool {
    let p = r.p;
    h.nbin == p.nbin as usize
        && h.blk.len() == p.z as usize
        && h.m1 + p.z as usize == p.tbox.m1 as usize
        && in_caps(&sizes(h))
        && h.blk.iter().zip(p.n).all(|(b, &n)| b.1 == n as usize)
}

/// the debit statement (`txst_t`)
struct Debit {
    pkf: PolyVec,
    pk: Vec<PolyVec>,
    pka: PolyVec,
    ut: PolyVec,
    vt: Poly,
    u: Vec<PolyVec>,
    v: Vec<Poly>,
    vf: Poly,
    va: Vec<Poly>,
    pkc: PolyVec,
    vc: Vec<Poly>,
    fee: u64,
    amount: u64,
    tax: Option<TaxTerms>,
}

/// `parse_debit`: header words (fee; amount for R_BURN; auditorOn = A for the transfers; M for R_TXM), then pk_f ||
/// pk_0 .. pk_{M-1} || [pk_a] || u_T || v_T || u_0 .. u_{G-1} || v_0 .. v_{M-1} || v_f || [v_{a,j}]; R_TXS / R_TXS0:
/// one u there (the leg's) and u_f (= u_1) after the last v. Ops 18 and 19: pk_c after [pk_a], C's copies after the state's, and
/// op 18's payId after the header. R_TX_TAX: the rule block after the header (every word in its
/// range, a fee leg exactly on the forms with one), then the same order with every group's u, the sender's own last
fn parse_debit(stmt: &[u8], h: &Shape) -> Result<(Debit, bool), Error> {
    let (fee, mut ok) = word64(&stmt[HDR_FEE..]);
    let mut amount = 0;
    if h.burn {
        let (x, o) = word64(&stmt[HDR_AMOUNT..]);
        amount = x;
        ok &= o;
    } else {
        let (on, o) = word64(&stmt[HDR_AUDITOR_ON..]);
        ok &= o & (on == h.aud as u64);
    }
    if h.txm {
        let (m, o) = word64(&stmt[HDR_LEGS..]);
        ok &= o & (m == h.legs as u64);
    }
    let mut at = HEADER_BYTES;
    let mut terms = None;
    if let Some(f) = h.tax {
        terms = TaxTerms::of_stmt(stmt);
        ok &= terms.is_some_and(|t| t.fee_leg == f);
        at += TAX_BLOCK;
    } else if h.aud2.is_some() {
        at += PAY_ID;
    }
    let mut vec_at = |ok: &mut bool| -> Result<PolyVec, Error> {
        let mut v = new_vec()?;
        *ok &= rd_polyvec(&mut v, &stmt[at..]);
        at += PV;
        Ok(v)
    };
    let pkf = vec_at(&mut ok)?;
    let mut pk = vec_try(h.legs)?;
    for _ in 0..h.legs {
        pk.push(vec_at(&mut ok)?);
    }
    let pka = if h.aud > 0 {
        vec_at(&mut ok)?
    } else {
        PolyVec::new(0)?
    };
    let pkc = if h.copies > 0 {
        vec_at(&mut ok)?
    } else {
        PolyVec::new(0)?
    };
    let ut = vec_at(&mut ok)?;
    let mut vt = Poly::ZERO;
    ok &= rd_poly(&mut vt, &stmt[at..], 16);
    at += V_BYTES;
    let mut vec_at = |ok: &mut bool| -> Result<PolyVec, Error> {
        let mut v = new_vec()?;
        *ok &= rd_polyvec(&mut v, &stmt[at..]);
        at += PV;
        Ok(v)
    };
    let mut u = vec_try(h.groups)?;
    for _ in 0..if h.split { 1 } else { h.groups } {
        u.push(vec_at(&mut ok)?);
    }
    let mut poly_at = |ok: &mut bool| -> Poly {
        let mut p = Poly::ZERO;
        *ok &= rd_poly(&mut p, &stmt[at..], 16);
        at += V_BYTES;
        p
    };
    let mut v = vec_try(h.legs)?;
    for _ in 0..h.legs {
        v.push(poly_at(&mut ok));
    }
    let vf = poly_at(&mut ok);
    let mut va = vec_try(h.aud * h.legs)?;
    for _ in 0..h.aud * h.legs {
        va.push(poly_at(&mut ok));
    }
    let mut vc = vec_try(h.copies)?;
    for _ in 0..h.copies {
        vc.push(poly_at(&mut ok));
    }
    if h.split {
        let mut uf = new_vec()?;
        ok &= rd_polyvec(&mut uf, &stmt[at..]);
        u.push(uf);
    }
    Ok((
        Debit {
            pkf,
            pk,
            pka,
            ut,
            vt,
            u,
            v,
            vf,
            va,
            pkc,
            vc,
            fee,
            amount,
            tax: terms,
        },
        ok,
    ))
}

/// `build_debit` (R_TX, R_TX0, R_TXS, R_TXS0, R_BURN, R_TXM): rows 1, 2 (R_q-linear), then per coefficient i rows 3-7
/// as evaluation equations (pq-zero-knowledge.md §7.4 with M legs; R_TXS: row 2 per group, u = A^T r + e1 and u_f =
/// A^T r_f + e1_f, and row 4's v_f under (r_f, e1_f), CTR-PQZ-0004's rows 2' / 4')
fn build_debit(a: &mut PolyMat, stmt: &[u8], r: &Rel) -> Result<Built, Error> {
    let h = shape_of(r)?;
    if !shape_ok(r, &h) {
        return Ok(None);
    }
    let (m, au, nbin, m1) = (h.legs, h.aud, h.nbin, h.m1);
    let (mut t, ok) = parse_debit(stmt, &h)?;
    if !ok {
        return Ok(None);
    }
    let mut s = Sys {
        p: r.p,
        a,
        quad: vec_try(K * (1 + h.groups))?,
        eval: vec_try(evals(&h))?,
        bits: h.bits,
        nbin,
    };
    let mut acc = vec_try(nbin)?;
    acc.resize(nbin, Poly::ZERO);
    for i in 0..K {
        s.lin_row(false, i, 0, K, &mut t.pkf[i])?;
    }
    for g in 0..h.groups {
        for i in 0..K {
            s.lin_row(
                true,
                i,
                2 * K + 2 * K * g,
                3 * K + 2 * K * g,
                &mut t.u[g][i],
            )?;
        }
    }
    for i in 0..16 {
        let dpub = if h.burn { digit(t.amount, i) } else { 0 };
        for j in 0..m {
            acc_zero(&mut acc);
            for b in 0..4 {
                add_bit(&mut acc, slot(64 * j, 4, i, b), DELTA << b);
            }
            let rhs = -cval(&mut t.v[j], i);
            s.evaleq(
                Some(&mut t.pk[j]),
                2 * K + 2 * K * h.leg(j).0,
                i,
                i,
                Some(h.e + j),
                &mut acc,
                rhs,
            )?;
        }
        acc_zero(&mut acc);
        for b in 0..4 {
            add_bit(&mut acc, slot(h.dp, 4, i, b), DELTA << b);
        }
        let rhs = -cval(&mut t.vf, i);
        s.evaleq(
            Some(&mut t.pkf),
            2 * K + 2 * K * h.own,
            i,
            i,
            Some(h.e2f),
            &mut acc,
            rhs,
        )?;
        for j in 0..au * m {
            acc_zero(&mut acc);
            for b in 0..4 {
                add_bit(&mut acc, slot(64 * j, 4, i, b), DELTA << b);
            }
            let rhs = -cval(&mut t.va[j], i);
            // R0-1: the copy of leg j at coefficients [16 (its window), ..) of pk_a^T r_g(j)
            let (g, w) = h.leg(j);
            s.evaleq(
                Some(&mut t.pka),
                2 * K + 2 * K * g,
                16 * w + i,
                i,
                Some(h.e2f + 1 + j),
                &mut acc,
                rhs,
            )?;
        }
        for j in 0..h.copies {
            acc_zero(&mut acc);
            for b in 0..4 {
                add_bit(&mut acc, slot(64 * j, 4, i, b), DELTA << b);
            }
            let rhs = -cval(&mut t.vc[j], i);
            // SAU-0022: the state's row on pk_c, at the leg's window of its group
            let (g, w) = h.leg(j);
            s.evaleq(
                Some(&mut t.pkc),
                2 * K + 2 * K * g,
                16 * w + i,
                i,
                Some(h.e2f + 1 + au * m + j),
                &mut acc,
                rhs,
            )?;
        }
        // row 6: (u_T^T s_f)_i + Delta M_i + (e_T,i + 2^24) - 2^24 - v_T,i = 0
        acc_zero(&mut acc);
        for b in 0..MB {
            add_bit(&mut acc, slot(h.m, MB, i, b), DELTA << b);
        }
        for b in 0..EB {
            add_bit(&mut acc, slot(h.et, EB, i, b), 1 << b);
        }
        let rhs = -cval(&mut t.vt, i) - EOFF;
        s.evaleq(Some(&mut t.ut), 0, i, i, None, &mut acc, rhs)?;
        // row 7 (over Z): M_i + c_{i-1} - d'_i - sum_j d_j,i - f_i - 16 c_i = 0, c = cbits - 64
        acc_zero(&mut acc);
        let mut rhs = -digit(t.fee, i) - dpub;
        for b in 0..MB {
            add_bit(&mut acc, slot(h.m, MB, i, b), 1 << b);
        }
        if i >= 1 {
            for b in 0..CB {
                add_bit(&mut acc, slot(h.c, CB, i - 1, b), 1 << b);
            }
            rhs -= 64;
        }
        for b in 0..4 {
            add_bit(&mut acc, slot(h.dp, 4, i, b), -(1 << b));
            for j in 0..m {
                add_bit(&mut acc, slot(64 * j, 4, i, b), -(1 << b));
            }
        }
        if i <= 14 {
            for b in 0..CB {
                add_bit(&mut acc, slot(h.c, CB, i, b), -(16 << b));
            }
            rhs += 16 * 64;
        }
        s.evaleq(None, 0, i, i, None, &mut acc, rhs)?;
    }
    if let Some(x) = &t.tax {
        tax_rows(&mut s, &h, x, &mut acc)?;
    }
    let mut es = vec_try(h.blk.len())?;
    for &(st, ln) in &h.blk {
        es.push(new_sel(ln, m1, st)?);
    }
    let ps = new_sel(nbin, m1, h.bits)?;
    let ds = new_sel(1, m1, h.e)?;
    let p = Pub {
        u: t.ut,
        v: t.vt,
        fee: t.fee,
        amount: t.amount,
        win: 0,
        tax: t.tax,
    };
    Ok(Some((statement(s, es, Some(ps), ds), p)))
}

/// R_TX_TAX's rows L, U, M and F (PTX-0023) as evaluation equations over the same digit slots 64 j + 4 i + b as rows 3, 5
/// and 7: a leg's digit above index 15 is the constant 0 and the end carries k[21], m[15] are 0 (neither is witness)
fn tax_rows(s: &mut Sys<'_>, h: &Shape, x: &TaxTerms, acc: &mut [Poly]) -> Result<(), Error> {
    for b in &tax::bounds(x)[..tax::rows(x)] {
        let (y, k) = (h.tb + b.base, h.tb + b.base + 4 * tax::POS);
        for i in 0..tax::POS {
            acc_zero(acc);
            let mut rhs = b.pubc[i];
            for bit in 0..4 {
                if i < 16 {
                    for (j, c) in b.legs {
                        add_bit(acc, slot(64 * j, 4, i, bit), c << bit);
                    }
                }
                add_bit(acc, slot(y, 4, i, bit), -(1 << bit));
            }
            if i > 0 {
                for bit in 0..tax::CARRY_BITS {
                    add_bit(acc, slot(k, tax::CARRY_BITS, i - 1, bit), 1 << bit);
                }
                rhs -= tax::CARRY_OFF;
            }
            if i < tax::POS - 1 {
                for bit in 0..tax::CARRY_BITS {
                    add_bit(acc, slot(k, tax::CARRY_BITS, i, bit), -(16 << bit));
                }
                rhs += 16 * tax::CARRY_OFF;
            }
            s.evaleq(None, 0, 0, 0, None, acc, rhs)?;
        }
    }
    // row M: w[i] + mu[i] + m[i-1] - d_N[i] - 16 m[i] = 0
    let (w, m) = (h.tb + tax::MIN_BASE, h.tb + tax::MIN_BASE + 64);
    for i in 0..16 {
        acc_zero(acc);
        for bit in 0..4 {
            add_bit(acc, slot(w, 4, i, bit), 1 << bit);
            add_bit(acc, slot(0, 4, i, bit), -(1 << bit));
        }
        if i > 0 {
            add_bit(acc, m + i - 1, 1);
        }
        if i < 15 {
            add_bit(acc, m + i, -16);
        }
        s.evaleq(None, 0, 0, 0, None, acc, digit(x.min_amt, i))?;
    }
    Ok(())
}

/// the bound rows' slack digits and carries for the legs' digits `d` into the bits of s1; true if an end carry is not 0 or
/// a carry is out of its range (the witness violates its row). No branch on a digit.
fn tax_bits(h: &Shape, x: &TaxTerms, d: &[[i64; 16]], s1: &mut PolyVec) -> bool {
    let mut put = |sl: usize, width: usize, v: i64| {
        for b in 0..width {
            let sl = h.bits * 64 + sl + b;
            set_c(&mut s1[sl / 64], sl % 64, (v >> b) & 1);
        }
    };
    let mut bad = false;
    // the running value, the carry, row M's carry: secret, wiped on return
    let mut st = Wiped([0i64; 3]);
    for b in &tax::bounds(x)[..tax::rows(x)] {
        st[1] = 0;
        for i in 0..tax::POS {
            st[0] = b.pubc[i] + st[1];
            if i < 16 {
                for &(j, c) in &b.legs {
                    st[0] += c * d[j][i];
                }
            }
            #[cfg(feature = "test-hooks")]
            if i == 16 && crate::cheat_high_digit() {
                for &(j, c) in &b.legs {
                    st[0] += if j == 1 { c } else { 0 };
                }
            }
            put(h.tb + b.base + 4 * i, 4, st[0] & 15);
            st[1] = st[0] >> 4;
            #[cfg(feature = "test-hooks")]
            if i == 0 && b.base == 0 && crate::cheat_wide_digit(false) {
                st[1] -= 1;
            }
            if i < tax::POS - 1 {
                bad |= (st[1] < -tax::CARRY_OFF) | (st[1] >= tax::CARRY_OFF);
                put(
                    h.tb + b.base + 4 * tax::POS + tax::CARRY_BITS * i,
                    tax::CARRY_BITS,
                    st[1] + tax::CARRY_OFF,
                );
            }
        }
        bad |= st[1] != 0;
    }
    for i in 0..16 {
        st[0] = d[0][i] - digit(x.min_amt, i) - st[2];
        put(h.tb + tax::MIN_BASE + 4 * i, 4, st[0] & 15);
        st[2] = -(st[0] >> 4);
        #[cfg(feature = "test-hooks")]
        if i == 0 && crate::cheat_wide_digit(true) {
            st[2] += 1;
        }
        if i < 15 {
            put(h.tb + tax::MIN_BASE + 64 + i, 1, st[2]);
        }
    }
    bad | (st[2] != 0)
}

/// `parse_disc`: amount (a word < 2^64), the kind word's window w (kind = OpeningKind + 256 w < 2^16, w < wmax;
/// R0-1), pk, u, v
fn parse_disc(stmt: &[u8], wmax: u64) -> Result<(u64, usize, PolyVec, PolyVec, Poly, bool), Error> {
    let (amount, mut ok) = word64(&stmt[DISC_AMOUNT..]);
    let (kind, o) = word64(&stmt[DISC_AMOUNT + 32..]);
    ok &= o & (kind >> 16 == 0) & ((kind >> 8) < wmax);
    let win = ((kind >> 8) & 3) as usize;
    let (mut pk, mut u, mut v) = (new_vec()?, new_vec()?, Poly::ZERO);
    ok &= rd_polyvec(&mut pk, &stmt[DISC_PK..]);
    ok &= rd_polyvec(&mut u, &stmt[DISC_PK + PV..]);
    ok &= rd_poly(&mut v, &stmt[DISC_PK + 2 * PV..], 16);
    Ok((amount, win, pk, u, v, ok))
}

/// R_DS: u = A^T r + e1; (pk^T r)_i + e2_i + Delta d_i - v_i = 0
fn build_ds(a: &mut PolyMat, stmt: &[u8]) -> Result<Built, Error> {
    let (amount, _, mut pk, mut u, mut v, ok) = parse_disc(stmt, 1)?; // R_DS: window 0 (the sender's v_t)
    if !ok {
        return Ok(None);
    }
    let mut s = Sys {
        p: RELS[4].p,
        a,
        quad: vec_try(K)?,
        eval: vec_try(16)?,
        bits: 2 * K + 1,
        nbin: 0,
    };
    for i in 0..K {
        s.lin_row(true, i, 0, K, &mut u[i])?;
    }
    for i in 0..16 {
        let rhs = DELTA * digit(amount, i) - cval(&mut v, i);
        s.evaleq(Some(&mut pk), 0, i, i, Some(2 * K), &mut [], rhs)?;
    }
    let mut es = vec_try(3)?;
    es.push(new_sel(K, 2 * K + 1, 0)?);
    es.push(new_sel(K, 2 * K + 1, K)?);
    es.push(new_sel(1, 2 * K + 1, 2 * K)?);
    Ok(Some((
        statement(s, es, None, new_sel(1, 2 * K + 1, 2 * K)?),
        Pub::none(),
    )))
}

/// R_DR: pk = A s + e; (u^T s)_{16 w + i} + (e'_i + E) - E + Delta d_i - v_i = 0 (w the kind word's window: R0-1)
fn build_dr(a: &mut PolyMat, stmt: &[u8]) -> Result<Built, Error> {
    let (amount, win, mut pk, mut u, mut v, ok) = parse_disc(stmt, set::S_AUD as u64)?;
    if !ok {
        return Ok(None);
    }
    let mut s = Sys {
        p: RELS[5].p,
        a,
        quad: vec_try(K)?,
        eval: vec_try(16)?,
        bits: 2 * K,
        nbin: DR_NBIN,
    };
    let mut acc = vec_try(DR_NBIN)?;
    acc.resize(DR_NBIN, Poly::ZERO);
    for i in 0..K {
        s.lin_row(false, i, 0, K, &mut pk[i])?;
    }
    for i in 0..16 {
        acc_zero(&mut acc);
        for b in 0..EB {
            add_bit(&mut acc, EB * i + b, 1 << b);
        }
        let rhs = DELTA * digit(amount, i) - cval(&mut v, i) - EOFF;
        s.evaleq(Some(&mut u), 0, 16 * win + i, i, None, &mut acc, rhs)?;
    }
    let mut es = vec_try(2)?;
    es.push(new_sel(K, 2 * K + DR_NBIN, 0)?);
    es.push(new_sel(K, 2 * K + DR_NBIN, K)?);
    let st = statement(
        s,
        es,
        Some(new_sel(DR_NBIN, 2 * K + DR_NBIN, 2 * K)?),
        new_sel(1, 2 * K + DR_NBIN, 0)?,
    );
    Ok(Some((
        st,
        Pub {
            u,
            v,
            fee: 0,
            amount,
            win,
            tax: None,
        },
    )))
}

/// `build`: the statement of relation r (its length checked) and what the witness parsers read of it; `None` if
/// malformed
fn build(a: &mut PolyMat, r: &Rel, stmt: &[u8]) -> Result<Built, Error> {
    if stmt.len() != stmt_bytes(r) {
        return Ok(None);
    }
    match r.code {
        3 => build_reg(a, stmt),
        4 => build_ds(a, stmt),
        5 => build_dr(a, stmt),
        _ => build_debit(a, stmt, r),
    }
}

// ---------------------------------------------------------------- witnesses (the prover)

const QI: i64 = crate::arith::ntt::Q as i64;

fn le16(p: &[u8]) -> i64 {
    i16::from_le_bytes([p[0], p[1]]) as i64
}

/// `wit_vec`: n coefficients (int8, or int16 LE if wide) into s1[off .. off + k); the rest of `w`
fn wit_vec<'a>(s1: &mut PolyVec, off: usize, w: &'a [u8], wide: bool) -> &'a [u8] {
    for j in 0..N {
        let v = if wide {
            le16(&w[2 * j..])
        } else {
            w[j] as i8 as i64
        };
        set_c(&mut s1[off + j / 64], j % 64, v);
    }
    &w[if wide { 2 * N } else { N }..]
}

/// `dec_w`: w_i = centre(v_i - (u^T s)_i), s = s1[0 .. k)
/// x / d and x % d as Rust's `/` and `%` (truncated, d > 0) by mpn's fixed-step restoring division (C `ct_sdiv`;
/// review E: the witness values are secret, and wasm32 keeps i64.div_s / i64.rem_s even for a constant d)
fn ct_sdiv(x: i64, d: u64) -> (i64, i64) {
    let s = (x >> 63) as u64;
    let mut n = [(x as u64 ^ s).wrapping_sub(s)];
    let q = crate::arith::mpn::div(None, &mut n, &[d]);
    (
        (q ^ s).wrapping_sub(s) as i64,
        (n[0] ^ s).wrapping_sub(s) as i64,
    )
}

fn dec_w(u: &mut PolyVec, v: &mut Poly, s1: &mut PolyVec, off: usize) -> [i64; 16] {
    // Q-B (review A-3): u^T s, wiped on return (C: the arena); the caller wipes the result
    let mut acc = Wiped(crate::arith::polyvec::dot(&mut **u, &mut s1.sub(0, K, 1)));
    acc.fromcrt();
    // review E: secret (u^T s); reduced and centred without a branch or a division
    core::array::from_fn(|i| {
        let mut w = ct_sdiv(cval(v, i) - cval(&mut acc, off + i), QI as u64).1;
        w -= QI & (((QI - 1) / 2 - w) >> 63);
        w += QI & ((w + (QI - 1) / 2) >> 63);
        w
    })
}

/// `debit_witness` (R_TX, R_TX0, R_TXS, R_TXS0, R_BURN, R_TXM; pqz.h's layout) into s1, with M_i, e_T (decrypting T with s_f), the
/// carries and the bits; false if inconsistent or out of range
fn debit_witness(t: &mut Pub, w: &[u8], s1: &mut PolyVec, r: &Rel) -> Result<bool, Error> {
    let h = shape_of(r)?;
    let (l, ne2) = (h.legs, h.bits - h.e);
    let mut p = wit_vec(s1, 0, w, false);
    p = wit_vec(s1, K, p, true);
    for g in 0..h.groups {
        p = wit_vec(s1, 2 * K + 2 * K * g, p, false);
        p = wit_vec(s1, 3 * K + 2 * K * g, p, true);
    }
    for i in 0..ne2 {
        for j in 0..16 {
            set_c(&mut s1[h.e + i], j, le16(&p[32 * i + 2 * j..]));
        }
    }
    p = &p[32 * ne2..];
    // the legs' digits (R_BURN: d = digits(amount), public), d'. Q-B (review A-3): the amounts, the decryption, the
    // carries and the noise are wiped on every exit (C `explicit_bzero` of d, dp, dsum, wv, M, eT, c)
    let mut d = Wiped(vec_try(l)?);
    d.resize(l, [0i64; 16]);
    crate::name_buf(&d.0);
    let (mut dsum, mut dp) = (Wiped([0i64; 16]), Wiped([0i64; 16]));
    for i in 0..16 {
        dsum[i] = if h.burn { digit(t.amount, i) } else { 0 };
        for (j, dj) in d.iter_mut().enumerate() {
            dj[i] = p[16 * j + i] as i64;
            dsum[i] += dj[i];
        }
        dp[i] = p[16 * l + i] as i64;
    }
    // decrypt T with s_f: M_i = round(w_i / Delta), e_T = w - Delta M
    let wv = Wiped(dec_w(&mut t.u, &mut t.v, s1, 0));
    // review E: round half away from zero without a branch
    let mm: Wiped<[i64; 16]> = Wiped(core::array::from_fn(|i| {
        ct_sdiv(
            wv[i] + (((DELTA / 2) ^ (wv[i] >> 63)) - (wv[i] >> 63)),
            DELTA as u64,
        )
        .0
    }));
    let et: Wiped<[i64; 16]> = Wiped(core::array::from_fn(|i| wv[i] - DELTA * mm[i]));
    // carries: c_i = (M_i + c_{i-1} - d'_i - sum_j d_j,i - f_i) / 16, exact, c_15 = 0
    // review E: the checks run on secret values: collected with '|' (no short-circuit branch), only the verdict
    // (witness consistent; public, the prove fails otherwise) is declassified; the same verdict as early returns
    if let Some(x) = &t.tax {
        // PTX-0012: a payment outside its rule is refused by name, before the balance equation is looked at; digits above 15
        // and an undecryptable T are malformed, not a refusal
        let mut mal = false;
        for i in 0..16 {
            mal |= (mm[i] < 0) | (mm[i] >= 1 << MB) | (et[i] < -EOFF) | (et[i] >= EOFF);
            for dj in d.iter() {
                mal |= dj[i] > 15;
            }
        }
        if !cheat_skips_checks() {
            if crate::ct::verdict(mal) {
                return Ok(false);
            }
            let val = |v: &[i64; 16]| (0..16).map(|i| (v[i] as u128) << (4 * i)).sum::<u128>();
            let f = if l > 2 { val(&d[2]) } else { 0 };
            let am = Wiped([val(&d[0]), val(&d[1]), f, t.fee as u128]);
            let balance = Wiped([val(&mm)]);
            if let Some(e) = crate::tax_refusal(x, &am, Some(&balance[0]))? {
                return Err(Error::Tax(e));
            }
        }
    }
    let mut c = Wiped([0i64; 16]);
    let mut cprev = 0;
    let mut bad = false;
    if let Some(x) = &t.tax {
        bad |= tax_bits(&h, x, &d, s1);
    }
    for i in 0..16 {
        let s = mm[i] + cprev - dp[i] - dsum[i] - digit(t.fee, i);
        bad |= (s & 15) != 0; // s % 16 != 0
        c[i] = (s + ((s >> 63) & 15)) >> 4; // s / 16 (truncated), no division (review E)
        cprev = c[i];
    }
    bad |= c[15] != 0;
    for i in 0..16 {
        bad |= (dp[i] > 15)
            | (mm[i] < 0)
            | (mm[i] >= 1 << MB)
            | (c[i] < -64)
            | (c[i] >= (1 << CB) - 64)
            | (et[i] < -EOFF)
            | (et[i] >= EOFF);
        for dj in d.iter() {
            bad |= dj[i] > 15;
        }
    }
    let bad = crate::ct::verdict(bad);
    if bad && !cheat_skips_checks() {
        return Ok(false);
    }
    for i in 0..16 {
        let base = [h.dp, h.m, h.c, h.et];
        let vals = Wiped([dp[i], mm[i], c[i] + 64, et[i] + EOFF]); // review A-3 Minor-2
        let (widths, n) = ([4, MB, CB, EB], [4, MB, if i < 15 { CB } else { 0 }, EB]);
        for b in 0..EB {
            for k in 0..4 {
                if b < n[k] {
                    let sl = slot(base[k], widths[k], i, b);
                    set_c(&mut s1[h.bits + sl / 64], sl % 64, (vals[k] >> b) & 1);
                }
            }
            for (j, dj) in d.iter().enumerate().take(if b < 4 { l } else { 0 }) {
                let sl = slot(64 * j, 4, i, b);
                set_c(&mut s1[h.bits + sl / 64], sl % 64, (dj[i] >> b) & 1);
            }
        }
    }
    Ok(true)
}

/// `dr_witness`: s, e and the bits of e'_i + E, e'_i = centre(v_i - (u^T s)_{16 w + i}) - Delta d_i
fn dr_witness(t: &mut Pub, w: &[u8], s1: &mut PolyVec) -> bool {
    let p = wit_vec(s1, 0, w, false);
    wit_vec(s1, K, p, true);
    let wv = Wiped(dec_w(&mut t.u, &mut t.v, s1, 16 * t.win)); // Q-B (review A-3, C `explicit_bzero (wv)`)
    let mut bad = false;
    for (i, &wi) in wv.iter().enumerate() {
        let e = wi - DELTA * digit(t.amount, i);
        bad |= (e + EOFF) as u64 >= 1 << EB; // e outside [-E, E); review E: no branch on the secret e
        for b in 0..EB {
            set_c(
                &mut s1[2 * K + (EB * i + b) / 64],
                (EB * i + b) % 64,
                ((e + EOFF) >> b) & 1,
            );
        }
    }
    let bad = crate::ct::verdict(bad); // review E: the verdict is public (prove fails)
    !bad || cheat_skips_checks() // bad: not an encryption of amount under this key
}

/// cheat mode 5 (test hook, `set_cheat`; M8, core L0 review 2026-12-02): besides the toolbox's own relation checks the
/// prover skips the witness's consistency with the statement (the carries of row 7, R_DR's `e'` range), so a statement
/// whose evaluation rows are false at the witness is proved anyway and reaches the verifiers. Always false without
/// `test-hooks`.
fn cheat_skips_checks() -> bool {
    #[cfg(feature = "test-hooks")]
    return crate::cheat() == 5;
    #[cfg(not(feature = "test-hooks"))]
    false
}

/// `set_upsilon`: the slack polys upsilon_z = binexp(B_z^2 - ||x_z||^2) of the exact-l2 blocks (s1 slots [st, st +
/// ln)); false if a block is above its bound
fn set_upsilon(p: &Tbox, s1: &mut PolyVec, blocks: &[(usize, usize)]) -> bool {
    let m1 = (p.tbox.m1 - p.z) as usize;
    for (z, &(st, ln)) in blocks.iter().enumerate() {
        let mut n2 = 0i64;
        for x in &mut s1[st..st + ln] {
            n2 += (0..D).map(|k| cval(x, k) * cval(x, k)).sum::<i64>();
        }
        let mut d = Int::new(2);
        d.set(&p.l2bsqr[z]);
        let mut n2i = Int::from_i64(2, n2);
        d.sub(&{ d }, &n2i);
        let above = d.sgn() < 0;
        let above = crate::ct::verdict(above); // review E: the witness-valid verdict is public (prove fails)
        if !above {
            Poly::binexp(Some(&mut s1[m1 + z]), None, &d);
        }
        // Q-B (review A-3): the block's squared norm and its slack (the slack polys sit in s1, the caller's)
        crate::wipe(&mut d.l);
        crate::wipe(&mut n2i.l);
        crate::wipe(core::slice::from_mut(&mut n2));
        // mode 5 (test hook): a block above its bound is proved anyway with upsilon_z = 0, so its exact-l2 equation
        // alone is false (early audit 2026-12-02, Fable PQL-1 (b), `tests/bound_cheat.rs`)
        if above && !cheat_skips_checks() {
            return false; // witness above its norm bound
        }
    }
    true
}

/// `s0_ok`: R_REG / R_DR's z4 filler s[0] within its Bprime (an honest prover's check, review R0-C2); the verdict is
/// public (prove fails)
fn s0_ok(s1: &mut PolyVec) -> bool {
    let n2: i64 = (0..D)
        .map(|k| cval(&mut s1[0], k) * cval(&mut s1[0], k))
        .sum();
    !crate::ct::verdict(n2 > BPRIME_S0 * BPRIME_S0)
}

/// `witness`: the witness of relation r into s1, then the l2 slack; false if malformed, inconsistent or above a bound
fn witness(t: &mut Pub, r: &Rel, wit: &[u8], s1: &mut PolyVec) -> Result<bool, Error> {
    const REG_WIT: usize = 3 * N;
    let (reg, ds) = ([(0, K), (K, K)], [(0, K), (K, K), (2 * K, 1)]);
    let h;
    let blocks: &[(usize, usize)] = match r.code {
        3 => {
            if wit.len() != REG_WIT {
                return Ok(false);
            }
            let p = wit_vec(s1, 0, wit, false);
            wit_vec(s1, K, p, true);
            if !s0_ok(s1) {
                return Ok(false);
            }
            &reg
        }
        4 => {
            if wit.len() != REG_WIT + 32 {
                return Ok(false);
            }
            let p = wit_vec(s1, 0, wit, false);
            let p = wit_vec(s1, K, p, true);
            for j in 0..16 {
                set_c(&mut s1[2 * K], j, le16(&p[2 * j..]));
            }
            &ds
        }
        5 => {
            if wit.len() != REG_WIT || !dr_witness(t, wit, s1) || !s0_ok(s1) {
                return Ok(false);
            }
            &reg
        }
        _ => {
            // the debit relations (R_TX, R_TX0, R_TXS, R_TXS0, R_BURN, R_TXM): one l2 slack per block
            h = shape_of(r)?;
            let want = (1 + h.groups) * 3 * N + 32 * (h.bits - h.e) + 16 * h.legs + 16;
            if wit.len() != want || !debit_witness(t, wit, s1, r)? {
                return Ok(false);
            }
            &h.blk
        }
    };
    Ok(set_upsilon(r.p, s1, blocks))
}

/// `pqz_prover_seeds` (CTR-PQZ-0019, P6e D6): ex[0..32) seeds s2, ex[32..64) every mask of the toolbox proof; each =
/// SHAKE128(tag || rnd32 || wh || hash0), tags "SCAAS-PQZ-PROVER-RND-V2" / "...-SUB-V2", wh = SHAKE128(
/// "SCAAS-PQZ-PROVER-WIT-V2" || wit)[0..32)
fn prover_seeds(
    rnd32: &[u8; 32],
    wit: &[u8],
    hash0: &[u8; 32],
) -> (Wiped<[u8; 32]>, Wiped<[u8; 32]>) {
    let mut wh = Wiped([0u8; 32]);
    shake128(&[b"SCAAS-PQZ-PROVER-WIT-V2", wit]).squeeze(&mut *wh);
    let (mut a, mut b) = (Wiped([0u8; 32]), Wiped([0u8; 32]));
    shake128(&[b"SCAAS-PQZ-PROVER-RND-V2", rnd32, &*wh, hash0]).squeeze(&mut *a);
    shake128(&[b"SCAAS-PQZ-PROVER-SUB-V2", rnd32, &*wh, hash0]).squeeze(&mut *b);
    (a, b)
}

impl Ctx {
    /// A and relation ri's keys, built at first use
    pub(crate) fn rel_state(
        &mut self,
        ri: usize,
    ) -> Result<(&mut [PolyMat; 3], &mut PolyMat), Error> {
        if self.keys[ri].is_none() {
            self.keys[ri] = Some(rel_keys(&RELS[ri])?);
        }
        let a = a_of(&mut self.a)?;
        match &mut self.keys[ri] {
            Some(k) => Ok((k, a)),
            None => Err(Error::Internal),
        }
    }

    /// `pqz_verify`: Ok(true) = 1, Ok(false) = 0; an allocation failure is `Err(Error::Memory)` (C: arena
    /// exhaustion, a node fault in pqz-ffi), which `Ctx::verify` folds into false and `Ctx::try_verify` keeps
    pub(crate) fn verify_rel(&mut self, op: u8, stmt: &[u8], proof: &[u8]) -> Result<bool, Error> {
        // the exact statement length (rel_of) and the proof cap before the caches and the hash (fix A)
        let Some(ri) = rel_of(op, stmt) else {
            return Ok(false);
        };
        let cap = max_proof(stmt);
        if proof.len() > cap {
            return Ok(false);
        }
        let r = &RELS[ri];
        let (keys, a) = self.rel_state(ri)?;
        let h = stmt_hash(op, stmt)?;
        let Some((mut s, _)) = build(a, r, stmt)? else {
            return Ok(false);
        };
        // a proof that does not decode is invalid; running out of memory while decoding is not (Error::Memory)
        let mut f = match decode_proof(r.p, proof, cap) {
            Err(Error::Memory) => return Err(Error::Memory),
            Err(_) => return Ok(false),
            Ok(f) => f,
        };
        let mut hash = h;
        abdlop::hashcomm(&mut hash, &mut f.t_a1, &mut f.t_b, r.p.tbox)?;
        #[cfg(feature = "test-hooks")]
        crate::fstrace::rec(6, &hash, 0); // the transcript after the commitment (tA1, tB_): review 3w Codex u1-2
        tbox::verify(&mut hash, &mut f, keys, &mut s)
    }

    /// `pqz_prove` + `do_prove`: `Error::Input` for an unknown relation, a malformed statement or witness (also one
    /// inconsistent with the statement, or above a norm bound), an encoding over `max_proof` bytes, and on wasm32 an
    /// op 7 or 18 statement with more than `WASM_MAX_LEGS` legs
    pub(crate) fn prove_rel(
        &mut self,
        op: u8,
        stmt: &[u8],
        wit: &[u8],
        rnd32: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        let ri = rel_of(op, stmt).ok_or(Error::Input)?;
        let r = &RELS[ri];
        if cfg!(target_arch = "wasm32") && r.legs > crate::WASM_MAX_LEGS {
            return Err(Error::Input);
        }
        let tb = r.p.tbox;
        let (keys, a) = self.rel_state(ri)?;
        let hash0 = stmt_hash(op, stmt)?;
        let mut f = ProofParts::new(r.p)?;
        // do_prove; the seeds, s1, m, s2 and t_a2 are cleared on every path out, `?` included (C: explicit_bzero of
        // ex; Wiped, fix B)
        let mut s1 = Wiped(PolyVec::new(tb.m1 as usize)?);
        let mut m = Wiped(PolyVec::new((tb.l + tb.lext) as usize)?);
        let Some((mut s, mut t)) = build(a, r, stmt)? else {
            return Err(Error::Input);
        };
        let mut s2 = Wiped(PolyVec::new(tb.m2 as usize)?);
        for v in [&s1, &m, &s2] {
            crate::name_buf(&v.0 .0); // the wipe test hook (3zh Fable F-10)
        }
        if !witness(&mut t, r, wit, &mut s1)? {
            return Err(Error::Input);
        }
        let (ex0, ex1) = prover_seeds(rnd32, wit, &hash0);
        polyvec_urandom_bnd(
            &mut **s2,
            &Int::from_i64(1, -tb.nu),
            &Int::from_i64(1, tb.nu),
            &ex0,
            0,
        )?;
        {
            // t_a2 freed before the encoding, as before (the memory peaks)
            let mut t_a2 = Wiped(PolyVec::new(tb.kmsis as usize)?);
            crate::name_buf(&t_a2.0 .0);
            let mut hash = hash0;
            abdlop::commit(&mut f.t_a1, &mut t_a2, &mut s1, &mut s2, keys, tb)?;
            crate::ct::public(&f.t_a1[..]); // review E: the commitment, hashed and sent (t_a2 stays secret)
            crate::ct::public(&f.t_b[..]);
            abdlop::hashcomm(&mut hash, &mut f.t_a1, &mut f.t_b, tb)?;
            tbox::prove(
                &mut hash, &mut f, &mut s1, &mut m, &mut s2, &mut t_a2, keys, &mut s, &ex1,
            )?;
        }
        // an over-length proof is Input before any encoder assert (C: encproof's cap, then len > max_proof (stmt))
        encode_proof(&f, max_proof(stmt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arith::ntt::Q;
    use alloc::string::String;
    use alloc::{format, vec};

    /// R1-C1 / R2-C2 (the R0 review fix): Power2Round of every relation's parameters near q (the n2048-kmax1024 wrap:
    /// q = 2^42 - 215) gives r1 < 2^(log2q - D) (the commitment field) and a low part tA2 = a' - r1 2^D with |tA2| <=
    /// 2^(D-1) and r1 2^D + tA2 = a mod q; a' = a except in the wrap case
    #[test]
    fn power2round_fits_the_commitment_field() {
        let q = Q as i64;
        let l = 64 - (Q - 1).leading_zeros();
        let mut wraps = 0;
        for r in RELS.iter() {
            let dc = r.p.tbox.dcompress;
            let d = dc.d;
            for a in (0..3 * (1i64 << d)).map(|x| q - 1 - x).chain([
                0,
                1,
                1 << (d - 1),
                (1 << (d - 1)) + 1,
            ]) {
                let (r1, na) = dc.power2round(&Int::from_i64(1, a));
                let (r1, na) = (r1.get_i64(), na.get_i64());
                let low = na - (r1 << d);
                assert!(
                    r1 >= 0 && r1 < 1 << (l - d),
                    "{} D {d}: a {a} r1 {r1}",
                    r.name
                );
                assert!(
                    low.abs() <= 1 << (d - 1),
                    "{} D {d}: a {a} low {low}",
                    r.name
                );
                assert_eq!(
                    ((r1 << d) + low - a).rem_euclid(q),
                    0,
                    "{} D {d}: a {a}",
                    r.name
                );
                wraps += (na != a) as usize;
            }
        }
        // the wrap exists where q is less than 2^(D-1) below 2^log2q: n2048-kmax1024 (2^42 - 215, D >= 9)
        assert!(wraps > 0 || crate::SET != "n2048-kmax1024", "{wraps} wraps");
    }

    /// an all-zero statement of relation ri with the header words its parser requires (auditorOn, M)
    fn zero_stmt(r: &Rel) -> Vec<u8> {
        let mut st = vec![0u8; stmt_bytes(r)];
        if [
            crate::OP_TRANSFER,
            crate::OP_TRANSFER_MULTI,
            crate::OP_TRANSFER_TAX,
        ]
        .contains(&r.op)
        {
            st[HDR_AUDITOR_ON + 31] = r.aud as u8;
        }
        let mut fee = matches!(tax_form(r), Some((_, true)));
        if let Some(f) = r.aud2 {
            let id = if f.split {
                crate::PROOF_SYSTEM_AUD2_SPLIT_ID
            } else {
                crate::PROOF_SYSTEM_AUD2_ID
            };
            st[32..64].copy_from_slice(&id);
            st[HDR_AUDITOR_ON + 31] = r.aud as u8;
            fee = f.fee;
        }
        if fee {
            st[HEADER_BYTES + 64] = 1; // feePayee
        }
        if r.op == crate::OP_TRANSFER_MULTI
            || r.aud2
                .is_some_and(|f| f.op == crate::OP_TRANSFER_AUD2 && !f.split)
        {
            st[HDR_LEGS + 31] = r.legs as u8;
        }
        st
    }

    /// the first transcript digest is SHAKE128("SCAAS-PQZ-TRANSCRIPT-V1" ‖ u8(16) ‖ be4(len) ‖ stmt)[0..32): the known answers
    /// for an all-zero statement of the form (0, 0, 0), computed outside this crate (Python hashlib)
    #[test]
    fn tax_transcript_digest_pinned() {
        let want = match crate::SET {
            "n2048-kmax1024" => "342f36e8941a6ab007fea42f495d857ed3cd39c7a0919cf189c9d9ba016a84e3",
            "n2304-kmax4096" => "195464aa782187511ef7410283500c11ddcec3741adb077b756b44d09cd24df3",
            "n2560-kmax16384" => "3999e0ca6cad741b918c688d8ddeeb580156a94da2898a50f223491737908645",
            "n2816-kmax65536" => "440d3204802b88aedfa9ebff3db4889436527db1dbb5beaf357c44df675679f2",
            s => panic!("set {s}: add its known answer"),
        };
        let h = stmt_hash(16, &vec![0; tax_stmt(false, false, 0)]).unwrap();
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, want);
    }

    /// the capacities are the largest of the set's forms, and one past each is refused, by this core and by the C core alike
    #[test]
    fn capacities_are_the_largest_forms() {
        const O: usize = cfg!(feature = "oversize") as usize;
        let mut top = [0; 7];
        for r in RELS.iter().filter(|r| r.legs > 0) {
            let h = shape_of(r).unwrap();
            assert!(shape_ok(r, &h), "{}", r.name);
            for (t, x) in top.iter_mut().zip(sizes(&h)) {
                *t = x.max(*t);
            }
        }
        assert_eq!(top, CAPS.map(|c| c[O]));
        for i in 0..=7 {
            let mut x = top;
            if i < 7 {
                x[i] += 1;
            }
            assert_eq!(in_caps(&x), i == 7, "size {i}");
            #[cfg(feature = "c-oracle")]
            assert_eq!(
                crate::c_oracle::c_in_caps(&x.map(|v| v as u32)),
                i == 7,
                "C, size {i}"
            );
        }
    }

    /// ops 18 and 19: a statement is served by its id's form alone. Under the other id, a built one or none, the words of a form
    /// never give a relation with other groups
    #[test]
    fn aud2_forms_come_from_the_id() {
        for (i, r) in RELS.iter().enumerate().skip(AUD20) {
            let st = zero_stmt(r);
            assert_eq!(rel_of(r.op, &st), Some(i), "{}", r.name);
            for id in [
                crate::PROOF_SYSTEM_AUD2_ID,
                crate::PROOF_SYSTEM_AUD2_SPLIT_ID,
                [0; 32],
            ] {
                let mut x = st.clone();
                x[32..64].copy_from_slice(&id);
                let got = rel_of(r.op, &x).map(|j| RELS[j].aud2.unwrap().split);
                let split = r.aud2.unwrap().split;
                assert!(got.is_none_or(|s| s == (id == crate::PROOF_SYSTEM_AUD2_SPLIT_ID)));
                assert_eq!(got == Some(split), x == st, "{}", r.name);
            }
        }
    }

    /// `evals`: a form's equations, the bound rows included (spec 4.4: 22 for L, U and F, 16 for M), as `build` makes them
    #[test]
    fn bound_rows_are_counted() {
        let mut a0 = None;
        let a = a_of(&mut a0).unwrap();
        for r in &RELS[TAX0..TXM0] {
            let (_, f) = tax_form(r).unwrap();
            let want = 16 * (r.legs + 3 + r.aud * r.legs) + 16 + 22 * (2 + usize::from(f));
            assert_eq!(evals(&shape_of(r).unwrap()), want, "{}", r.name);
            let (s, _) = build(a, r, &zero_stmt(r)).unwrap().unwrap();
            assert_eq!(s.eval.len(), want, "{}", r.name);
        }
    }

    /// every row of rule.json (PTX-0013) through the bound rows' own digits and carries: their verdict is the rule's
    /// ((L), (U), (M), (F); the sum (R) is row 7's), floors and caps of every mode included
    #[test]
    fn bound_rows_agree_with_rule_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../smartcontracts/vectors/tax/rule.json"
        ))
        .unwrap();
        let num = |v: &serde_json::Value| v.as_str().unwrap().parse::<u64>().unwrap();
        let mut seen = [0; 2];
        for r in j["rows"].as_array().unwrap() {
            let w = &r["words"];
            let x = TaxTerms::new(tax::TaxWords {
                fee_leg: w["feePayee"].as_str().unwrap()[2..]
                    .bytes()
                    .any(|b| b != b'0'),
                tax_rate_lo: num(&w["taxRateLo"]),
                tax_floor: num(&w["taxFloor"]),
                tax_rate_hi: num(&w["taxRateHi"]),
                tax_cap: num(&w["taxCap"]),
                min_amt: num(&w["minAmt"]),
                fee_rate_lo: num(&w["feeRateLo"]),
                fee_floor: num(&w["feeFloor"]),
            })
            .unwrap();
            let rel = RELS
                .iter()
                .find(|r| tax_form(r) == Some((false, x.fee_leg)))
                .unwrap();
            let h = shape_of(rel).unwrap();
            let d: Vec<[i64; 16]> = ["N", "T", "F"][..h.legs]
                .iter()
                .map(|k| core::array::from_fn(|i| digit(num(&r[*k]), i)))
                .collect();
            let mut s1 = PolyVec::new(h.m1).unwrap();
            let bad = tax_bits(&h, &x, &d, &mut s1);
            let a = r["answer"].as_str().unwrap();
            assert_eq!(bad, !["accept", "AMOUNT_RANGE"].contains(&a), "{}", r["id"]);
            seen[usize::from(bad)] += 1;
        }
        assert!(seen[0] >= 20 && seen[1] >= 15, "{seen:?} rows");
    }

    /// the proof limit by the statement's id word (owner 2026-12-29): 147,456 B under the two ids with the second auditor, 98,304 B
    /// under every built id and any other word; the C core's the same
    #[test]
    fn max_proof_by_id() {
        for (id, want) in [
            (crate::PROOF_SYSTEM_AUD2_ID, 147_456),
            (crate::PROOF_SYSTEM_AUD2_SPLIT_ID, 147_456),
            (crate::PROOF_SYSTEM_ID, 98_304),
            (crate::PROOF_SYSTEM_SPLIT_ID, 98_304),
            (crate::PROOF_SYSTEM_TAX_ID, 98_304),
            (crate::PROOF_SYSTEM_TAX_SPLIT_ID, 98_304),
            ([0; 32], 98_304),
        ] {
            let st = [[1; 32], id].concat();
            assert_eq!(max_proof(&st), want, "the limit under {:02x}..", id[0]);
            #[cfg(feature = "c-oracle")]
            assert_eq!(crate::c_oracle::c_max_proof(&st), want, "C's limit");
        }
    }

    /// fix A (review G-3 / H-4): a statement one byte longer or shorter than its relation's, and a proof over the
    /// cap, are refused before A, the relation keys or the specialised verifier's tables are built (so before the
    /// statement is hashed): every cache of the `Ctx` stays empty
    #[test]
    fn bad_length_refused_before_caches() {
        let mut ctx = Ctx::new();
        for r in RELS.iter() {
            let st = zero_stmt(r);
            let cap = max_proof(&st);
            assert_eq!(cap, max_proof_of(r.code), "{}", r.name);
            let big = vec![0u8; cap + 1];
            let mut long = st.clone();
            long.push(0);
            for bad in [&long[..], &st[..st.len() - 1]] {
                assert!(rel_of(r.op, bad).is_none(), "{} len {}", r.name, bad.len());
                assert_eq!(ctx.try_verify(r.op, bad, &[]), Ok(false), "{}", r.name);
                assert_eq!(
                    ctx.prove(r.op, bad, &[], &[0; 32]),
                    Err(Error::Input),
                    "{}",
                    r.name
                );
                #[cfg(feature = "sv")]
                assert_eq!(ctx.try_verify_fast(r.op, bad, &[]), Ok(false), "{}", r.name);
            }
            assert_eq!(
                ctx.try_verify(r.op, &st, &big),
                Ok(false),
                "{} proof cap",
                r.name
            );
            #[cfg(feature = "sv")]
            assert_eq!(
                ctx.try_verify_fast(r.op, &st, &big),
                Ok(false),
                "{} proof cap",
                r.name
            );
        }
        assert!(ctx.a.is_none() && ctx.keys.iter().all(Option::is_none));
        #[cfg(feature = "sv")]
        assert!(ctx.sv.is_none() && ctx.svrel.iter().all(Option::is_none));
    }

    /// `build` refuses one non-canonical coefficient (q, `rd_poly`) and one non-canonical header word (a high byte
    /// set, `rd_word64`) per parser, and `prove` gives `Error::Input` for them (tests/vectors.rs
    /// `prove_refuses_noncanonical_statement` shows it is the statement parser that refuses)
    #[test]
    fn build_refuses_noncanonical() {
        let mut a0 = None;
        let a = a_of(&mut a0).unwrap();
        let mut ctx = Ctx::new();
        let cases = [
            (0, PREFIX_BYTES + 32, None),
            (1, HEADER_BYTES, Some(HDR_FEE)),
            (2, HEADER_BYTES + PV, Some(HDR_AUDITOR_ON)),
            (3, HEADER_BYTES, Some(HDR_AMOUNT)),
            (4, DISC_PK, Some(DISC_AMOUNT)),
            (5, DISC_PK + PV, Some(DISC_AMOUNT)),
            // R_TXS / R_TXS0: a coefficient of u_f, the last vector (K3-0004)
            (6, TXS_STMT - PV, Some(HDR_AUDITOR_ON)),
            (7, TXS0_STMT - PV, Some(HDR_FEE)),
            (TXM0 + 1, HEADER_BYTES, Some(HDR_LEGS)),
            // R_TX_TAX: the last coefficient of v_aF / v_f, a rate word, auditorOn
            (
                TAX0,
                tax_stmt(false, false, 0) - 8,
                Some(HEADER_BYTES + 3 * 32),
            ),
            (TAX0 + 7, tax_stmt(true, true, 1) - 8, Some(HDR_AUDITOR_ON)),
            // the second auditor's: the first form's pk_f, and the last coefficient of the last taxed form
            (AUD20, HEADER_BYTES + PAY_ID, Some(HDR_LEGS)),
            (AUD20 + 8, HEADER_BYTES + PAY_ID, Some(HDR_AUDITOR_ON)),
            (
                AUD20 + 17,
                stmt_bytes(&RELS[AUD20 + 17]) - 8,
                Some(HEADER_BYTES + 3 * 32),
            ),
        ];
        for (ri, coef, word) in cases {
            let r = &RELS[ri];
            let st = zero_stmt(r);
            assert!(build(a, r, &st).unwrap().is_some(), "{}", r.name);
            let mut bad = st.clone();
            bad[coef..coef + 8].copy_from_slice(&Q.to_be_bytes());
            assert!(
                build(a, r, &bad).unwrap().is_none(),
                "{} coefficient",
                r.name
            );
            assert_eq!(
                ctx.prove(r.op, &bad, &[], &[0; 32]),
                Err(Error::Input),
                "{} coefficient",
                r.name
            );
            if let Some(w) = word {
                let mut bad = st;
                bad[w] = 1;
                assert!(build(a, r, &bad).unwrap().is_none(), "{} word", r.name);
                assert_eq!(
                    ctx.prove(r.op, &bad, &[], &[0; 32]),
                    Err(Error::Input),
                    "{} word",
                    r.name
                );
            }
        }
    }
}
