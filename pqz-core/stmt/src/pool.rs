// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The anonymity pool's statements (core section 7, PQP-0040, PQP-0041, PQP-0051). UNAUDITED.
//!
//! Ops 8-12 and 14 (op 15 is the pool self-test, pqz-ffi's; op 13 the Merkle hash; owner 2026-12-08), the four flag
//! letters `A<0|1>C<0|1>L<0|1>U<0|1>` (association proof, `CREATOR`, auditor link, auditor copy; a letter an op does
//! not vary on is 0, whatever the token's options), the 31 opTags `keccak256("SCAAS-PQZ-OP-POOL-<NAME>-<flags>-V1")`
//! (generated with the layouts by gen_set.py into the set's `rust/set.rs`, `POOL_OP_TAGS`), the statement lengths of
//! section 7.7 (header 192 bytes; `π` 48; a digest 64; `be8` 8; an `N`-vector `8N`; a `v` 128) and the rows
//! `(op, poolId, stmtLen)` the precompile's schedule is keyed by (PQP-0051).
//!
//! Op 17, the taxed payout (spec 2026-12-22-pqz-pool-taxed-payment, PPX-0010 to PPX-0014): three more names under the tax pool ids,
//! with their own generated table (`POOL_TAX`: a group over the set's hint bound has no variant). It is not among the 31 and,
//! until its vectors exist, not among [`rows`].
//!
//! Ops 20 to 22, the payouts with the second auditor C (spec 2026-12-27-second-auditor, SAU-0025 to SAU-0028), under two pairs of
//! ids of their own: the twin's statement with `pk_c` after `[pk_a]` and `v_c` after the payee's copies, generated lists
//! (`POOL_AUD2`, `POOL_TAX_AUD2`). Among [`variants`] and [`rows`]; alone: [`aud2_variants`].

use crate::tax::{TaxBlock, TAX_BLOCK_BYTES};
use crate::{set, Reject, Word};
use alloc::string::String;
use alloc::vec::Vec;

pub const OP_POOL_NOTE_IN: u8 = 8;
pub const OP_POOL_WITHDRAW: u8 = 9;
pub const OP_POOL_WITHDRAW_HIDDEN: u8 = 10;
pub const OP_POOL_NOTE_OUT: u8 = 11;
pub const OP_POOL_RAGEQUIT: u8 = 12;
pub const OP_POOL_SELFTEST: u8 = 15;
pub const OP_POOL_LINK: u8 = 14;
/// the taxed payout (`R_NOTE_OUT_TAX`), under the tax pool ids only (PPX-0011)
pub const OP_POOL_NOTE_OUT_TAX: u8 = 17;
/// the note-out with the second auditor (SAU-0026), under the pool ids of ops 20 and 21 only
pub const OP_POOL_NOTE_OUT_AUD2: u8 = 20;
/// the merged hidden withdraw with the second auditor (SAU-0026)
pub const OP_POOL_WITHDRAW_HIDDEN_AUD2: u8 = 21;
/// the taxed payout with the second auditor (`R_NOTE_OUT_TAX2`, SAU-0028), under its own pool ids only
pub const OP_POOL_NOTE_OUT_TAX_AUD2: u8 = 22;
/// the Merkle hash op (PQP-0054): no statement, no frame; byte 0 = 13 leaves `decode_input` (pqz-ffi's `merkle`)
pub const OP_POOL_MERKLE_HASH: u8 = 13;

/// whether `op` carries a pool statement (8-12, 14, 17, 20-22; op 15, the pool self-test, has none, nor op 13, the Merkle hash)
pub fn is_pool_op(op: u8) -> bool {
    matches!(op, 8..=12 | 14 | OP_POOL_NOTE_OUT_TAX | 20..=22)
}

/// whether this set has the anonymity pool (gen_set.py; `n2816-kmax65536` has none)
pub const HAS_POOL: bool = set::HAS_POOL;
/// the pool ids of this set per `hashMatrix` (PQP-0051; zero without a pool)
pub const PQZH_POOL_ID_MDS: Word = set::PQZH_POOL_ID_MDS;
pub const PQZH_POOL_ID_P2: Word = set::PQZH_POOL_ID_P2;
/// the labels the ids hash
pub const PQZH_POOL_LABEL_MDS: &str = set::PQZH_POOL_LABEL_MDS;
pub const PQZH_POOL_LABEL_P2: &str = set::PQZH_POOL_LABEL_P2;

/// the tax pool ids of this set per `hashMatrix` (PPX-0011; zero without a pool): op 17's, and no other op's
pub const PQZH_POOL_TAX_ID_MDS: Word = set::PQZH_POOL_TAX_ID_MDS;
pub const PQZH_POOL_TAX_ID_P2: Word = set::PQZH_POOL_TAX_ID_P2;
/// the labels the tax pool ids hash
pub const PQZH_POOL_TAX_LABEL_MDS: &str = set::PQZH_POOL_TAX_LABEL_MDS;
pub const PQZH_POOL_TAX_LABEL_P2: &str = set::PQZH_POOL_TAX_LABEL_P2;

/// the pool ids of ops 20 and 21, of op 22 (SAU-0025; zero without a pool), and the labels they hash
pub const PQZH_POOL_AUD2_ID_MDS: Word = set::PQZH_POOL_AUD2_ID_MDS;
pub const PQZH_POOL_AUD2_ID_P2: Word = set::PQZH_POOL_AUD2_ID_P2;
pub const PQZH_POOL_AUD2_LABEL_MDS: &str = set::PQZH_POOL_AUD2_LABEL_MDS;
pub const PQZH_POOL_AUD2_LABEL_P2: &str = set::PQZH_POOL_AUD2_LABEL_P2;
pub const PQZH_POOL_TAX_AUD2_ID_MDS: Word = set::PQZH_POOL_TAX_AUD2_ID_MDS;
pub const PQZH_POOL_TAX_AUD2_ID_P2: Word = set::PQZH_POOL_TAX_AUD2_ID_P2;
pub const PQZH_POOL_TAX_AUD2_LABEL_MDS: &str = set::PQZH_POOL_TAX_AUD2_LABEL_MDS;
pub const PQZH_POOL_TAX_AUD2_LABEL_P2: &str = set::PQZH_POOL_TAX_AUD2_LABEL_P2;

const HEADER: usize = 192;
const PI: usize = 48;
const DIGEST: usize = 64;
const BE8: usize = 8;
const V: usize = 128;

/// the four flag letters
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct Flags {
    pub a: bool,
    pub c: bool,
    pub l: bool,
    pub u: bool,
}

const fn flags(a: bool, c: bool, l: bool, u: bool) -> Flags {
    Flags { a, c, l, u }
}

/// the pool relations' `<NAME>`s (PQP-0041)
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PoolName {
    NoteIn,
    Withdraw,
    WithdrawCommit,
    WithdrawHidden,
    NoteOut,
    RagequitPub,
    RagequitHid,
    Link,
    /// op 17: the payee's and the tax account's legs, one group
    NoteOutTax,
    /// op 17 with the fee payee's leg in the same group
    NoteOutTaxFee,
    /// op 17 with the fee payee's leg in a group of its own
    NoteOutTaxFee2,
    /// op 20
    NoteOutAud2,
    /// op 21
    WithdrawHiddenAud2,
    /// op 22 in op 17's three shapes
    NoteOutTaxAud2,
    NoteOutTaxFeeAud2,
    NoteOutTaxFee2Aud2,
    /// op 22 with the payee's leg in a group of its own, the tax account's (and the fee payee's) in the other
    NoteOutTaxSplitAud2,
    NoteOutTaxFeeSplitAud2,
}

impl PoolName {
    /// the names of the 31 variants ([`OP_TAGS`]); op 17's are [`PoolName::TAX`]
    pub const ALL: [PoolName; 8] = [
        PoolName::NoteIn,
        PoolName::Withdraw,
        PoolName::WithdrawCommit,
        PoolName::WithdrawHidden,
        PoolName::NoteOut,
        PoolName::RagequitPub,
        PoolName::RagequitHid,
        PoolName::Link,
    ];
    pub const TAX: [PoolName; 3] = [
        PoolName::NoteOutTax,
        PoolName::NoteOutTaxFee,
        PoolName::NoteOutTaxFee2,
    ];

    /// ops 20 and 21's; their variants are [`aud2_variants`]
    pub const AUD2: [PoolName; 2] = [PoolName::NoteOutAud2, PoolName::WithdrawHiddenAud2];
    /// op 22's
    pub const TAX_AUD2: [PoolName; 5] = [
        PoolName::NoteOutTaxAud2,
        PoolName::NoteOutTaxFeeAud2,
        PoolName::NoteOutTaxFee2Aud2,
        PoolName::NoteOutTaxSplitAud2,
        PoolName::NoteOutTaxFeeSplitAud2,
    ];

    /// whether the payout has the second auditor's copy (ops 20 to 22)
    pub const fn aud2(self) -> bool {
        self.op() >= OP_POOL_NOTE_OUT_AUD2
    }

    /// the legs of each randomness group of a taxed payout, in leg order (op 22's: the generated table's); empty for
    /// another op
    pub const fn leg_groups(self) -> &'static [usize] {
        match self {
            PoolName::NoteOutTax | PoolName::NoteOutTaxAud2 => &[2],
            PoolName::NoteOutTaxFee | PoolName::NoteOutTaxFeeAud2 => &[3],
            PoolName::NoteOutTaxFee2 | PoolName::NoteOutTaxFee2Aud2 => &[2, 1],
            PoolName::NoteOutTaxSplitAud2 => &[1, 1],
            PoolName::NoteOutTaxFeeSplitAud2 => &[1, 2],
            _ => &[],
        }
    }

    /// `(F the fee leg, G the randomness groups)` of op 17's taxed payout
    pub const fn tax_form(self) -> Option<(bool, usize)> {
        match self {
            PoolName::NoteOutTax => Some((false, 1)),
            PoolName::NoteOutTaxFee => Some((true, 1)),
            PoolName::NoteOutTaxFee2 => Some((true, 2)),
            _ => None,
        }
    }

    pub const fn op(self) -> u8 {
        match self {
            PoolName::NoteIn => OP_POOL_NOTE_IN,
            PoolName::Withdraw | PoolName::WithdrawCommit => OP_POOL_WITHDRAW,
            PoolName::WithdrawHidden => OP_POOL_WITHDRAW_HIDDEN,
            PoolName::NoteOut => OP_POOL_NOTE_OUT,
            PoolName::RagequitPub | PoolName::RagequitHid => OP_POOL_RAGEQUIT,
            PoolName::Link => OP_POOL_LINK,
            PoolName::NoteOutTax | PoolName::NoteOutTaxFee | PoolName::NoteOutTaxFee2 => {
                OP_POOL_NOTE_OUT_TAX
            }
            PoolName::NoteOutAud2 => OP_POOL_NOTE_OUT_AUD2,
            PoolName::WithdrawHiddenAud2 => OP_POOL_WITHDRAW_HIDDEN_AUD2,
            PoolName::NoteOutTaxAud2
            | PoolName::NoteOutTaxFeeAud2
            | PoolName::NoteOutTaxFee2Aud2
            | PoolName::NoteOutTaxSplitAud2
            | PoolName::NoteOutTaxFeeSplitAud2 => OP_POOL_NOTE_OUT_TAX_AUD2,
        }
    }

    /// the `<NAME>` of the preimage
    pub const fn name(self) -> &'static str {
        match self {
            PoolName::NoteIn => "NOTE-IN",
            PoolName::Withdraw => "WITHDRAW",
            PoolName::WithdrawCommit => "WITHDRAW-COMMIT",
            PoolName::WithdrawHidden => "WITHDRAW-HIDDEN",
            PoolName::NoteOut => "NOTE-OUT",
            PoolName::RagequitPub => "RAGEQUIT-PUB",
            PoolName::RagequitHid => "RAGEQUIT-HID",
            PoolName::Link => "LINK",
            PoolName::NoteOutTax => "NOTE-OUT-TAX",
            PoolName::NoteOutTaxFee => "NOTE-OUT-TAX-FEE",
            PoolName::NoteOutTaxFee2 => "NOTE-OUT-TAX-FEE2",
            PoolName::NoteOutAud2 => "NOTE-OUT-AUD2",
            PoolName::WithdrawHiddenAud2 => "WITHDRAW-HIDDEN-AUD2",
            PoolName::NoteOutTaxAud2 => "NOTE-OUT-TAX-AUD2",
            PoolName::NoteOutTaxFeeAud2 => "NOTE-OUT-TAX-FEE-AUD2",
            PoolName::NoteOutTaxFee2Aud2 => "NOTE-OUT-TAX-FEE2-AUD2",
            PoolName::NoteOutTaxSplitAud2 => "NOTE-OUT-TAX-SPLIT-AUD2",
            PoolName::NoteOutTaxFeeSplitAud2 => "NOTE-OUT-TAX-FEE-SPLIT-AUD2",
        }
    }

    /// the letters the op varies on (PQP-0041)
    pub const fn varies(self) -> Flags {
        match self {
            PoolName::NoteIn | PoolName::RagequitPub => flags(false, true, false, false),
            PoolName::Withdraw | PoolName::WithdrawCommit => flags(true, true, true, false),
            PoolName::WithdrawHidden | PoolName::WithdrawHiddenAud2 | PoolName::RagequitHid => {
                flags(false, true, false, true)
            }
            PoolName::NoteOut
            | PoolName::NoteOutTax
            | PoolName::NoteOutTaxFee
            | PoolName::NoteOutTaxFee2
            | PoolName::NoteOutAud2
            | PoolName::NoteOutTaxAud2
            | PoolName::NoteOutTaxFeeAud2
            | PoolName::NoteOutTaxFee2Aud2
            | PoolName::NoteOutTaxSplitAud2
            | PoolName::NoteOutTaxFeeSplitAud2 => flags(false, false, false, true),
            PoolName::Link => flags(false, false, false, false),
        }
    }

    /// the op's variant for a token's options: every letter the op does not vary on set to 0
    pub const fn norm(self, f: Flags) -> Flags {
        let v = self.varies();
        flags(f.a && v.a, f.c && v.c, f.l && v.l, f.u && v.u)
    }
}

/// the 31 variants (PQP-0041's order: per `<NAME>`, the varying letters counted up in the order A, C, L, U)
pub const OP_TAGS: [(PoolName, Flags); 31] = {
    let mut out = [(PoolName::NoteIn, flags(false, false, false, false)); 31];
    let (mut i, mut k) = (0, 0);
    while k < PoolName::ALL.len() {
        let n = PoolName::ALL[k];
        let v = n.varies();
        let letters = [v.a, v.c, v.l, v.u];
        let bits = v.a as u32 + v.c as u32 + v.l as u32 + v.u as u32;
        let mut x = 0u32;
        while x < 1 << bits {
            // the first varying letter is the most significant bit
            let mut f = [false; 4];
            let (mut j, mut b) = (0, bits);
            while j < 4 {
                if letters[j] {
                    b -= 1;
                    f[j] = (x >> b) & 1 == 1;
                }
                j += 1;
            }
            out[i] = (n, flags(f[0], f[1], f[2], f[3]));
            i += 1;
            x += 1;
        }
        k += 1;
    }
    assert!(i == 31);
    out
};

/// `SCAAS-PQZ-OP-POOL-<NAME>-A<0|1>C<0|1>L<0|1>U<0|1>-V1` of the op's variant for `f`
pub fn preimage(n: PoolName, f: Flags) -> String {
    let f = n.norm(f);
    let d = |x: bool| if x { '1' } else { '0' };
    alloc::format!(
        "SCAAS-PQZ-OP-POOL-{}-A{}C{}L{}U{}-V1",
        n.name(),
        d(f.a),
        d(f.c),
        d(f.l),
        d(f.u)
    )
}

/// op 17's variants at this set (PPX-0011, PPX-0012), the generated table's order; empty without a pool
pub fn tax_variants() -> impl Iterator<Item = (PoolName, Flags)> {
    set::POOL_TAX.iter().filter_map(|&(_, _, (f, g, a), _)| {
        let n = PoolName::TAX.into_iter();
        let n = n.clone().find(|n| n.tax_form() == Some((f, g)))?;
        Some((n, flags(false, false, false, a)))
    })
}

/// ops 20, 21 and 22's variants at this set (SAU-0025, SAU-0028: closed lists), the generated tables' order; empty without a pool
pub fn aud2_variants() -> impl Iterator<Item = (PoolName, Flags)> {
    AUD2_VARIANTS.iter().copied()
}

/// [`aud2_variants`], read once, at compile time, from the preimages of the generated tables; a row of no variant stops the build
const AUD2_VARIANTS: [(PoolName, Flags); set::POOL_AUD2.len() + set::POOL_TAX_AUD2.len()] = {
    let mut out = [(PoolName::NoteOutAud2, flags(false, false, false, false));
        set::POOL_AUD2.len() + set::POOL_TAX_AUD2.len()];
    let mut i = 0;
    while i < out.len() {
        let k = set::POOL_AUD2.len();
        out[i] = aud2_variant(if i < k {
            set::POOL_AUD2[i].0
        } else {
            set::POOL_TAX_AUD2[i - k].0
        });
        i += 1;
    }
    out
};

/// the variant of ops 20 to 22 whose [`preimage`] `p` is
const fn aud2_variant(p: &str) -> (PoolName, Flags) {
    const HEAD: usize = "SCAAS-PQZ-OP-POOL-".len();
    const TAIL: usize = "-A0C0L0U0-V1".len();
    let b = p.as_bytes();
    let end = b.len() - TAIL;
    let f = flags(
        b[end + 2] == b'1',
        b[end + 4] == b'1',
        b[end + 6] == b'1',
        b[end + 8] == b'1',
    );
    let mut k = 0;
    while k < PoolName::AUD2.len() + PoolName::TAX_AUD2.len() {
        let n = if k < PoolName::AUD2.len() {
            PoolName::AUD2[k]
        } else {
            PoolName::TAX_AUD2[k - PoolName::AUD2.len()]
        };
        let name = n.name().as_bytes();
        let mut j = 0;
        while HEAD + name.len() == end && j < name.len() && name[j] == b[HEAD + j] {
            j += 1;
        }
        if j == name.len() {
            return (n, f);
        }
        k += 1;
    }
    panic!("a generated tag of no variant")
}

/// whether `tag` is one of op 22's opening-only tags (SAU-0021, SAU-0028): a group over the set's hint count, taken on an
/// opening token alone and never served by the precompile. By the tag: a split shape has the same length
pub fn opening_only(tag: &Word) -> bool {
    set::POOL_TAX_AUD2.iter().any(|r| r.4 && r.1 == *tag)
}

/// The shape of op 22 a payment takes (SAU-0028's table): `opening` the token's opening flag, `fee` the hidden fee leg, `aud` the
/// state's copy. The first the set generates for that token, one group before two and the payee's leg alone last; an
/// opening-only tag for an opening token alone. `None` at a set without a pool.
pub fn aud2_tax_shape(opening: bool, fee: bool, aud: bool) -> Option<PoolName> {
    let shapes: &[PoolName] = match (opening, fee) {
        (_, false) => &[PoolName::NoteOutTaxAud2, PoolName::NoteOutTaxSplitAud2],
        (true, true) => &[PoolName::NoteOutTaxFee2Aud2],
        (false, true) => &[
            PoolName::NoteOutTaxFeeAud2,
            PoolName::NoteOutTaxFee2Aud2,
            PoolName::NoteOutTaxFeeSplitAud2,
        ],
    };
    let f = flags(false, false, false, aud);
    let takes = |n: PoolName| {
        aud2_variants().any(|v| v == (n, f)) && (opening || !opening_only(&op_tag(n, f)))
    };
    shapes.iter().copied().find(|&n| takes(n))
}

/// every variant of this set: the 31, then op 17's, then those of ops 20 to 22
pub fn variants() -> impl Iterator<Item = (PoolName, Flags)> {
    OP_TAGS
        .iter()
        .copied()
        .chain(tax_variants())
        .chain(aud2_variants())
}

/// `keccak256(preimage(n, f))` (the generated tables; the 31 at every set). Panics for a taxed payout that is not among
/// [`tax_variants`] or [`aud2_variants`]: it has no tag
pub fn op_tag(n: PoolName, f: Flags) -> Word {
    let p = preimage(n, f);
    let tax = set::POOL_TAX.iter().map(|r| (r.0, r.1));
    let aud2 = set::POOL_AUD2.iter().map(|r| (r.0, r.1));
    let tax_aud2 = set::POOL_TAX_AUD2.iter().map(|r| (r.0, r.1));
    set::POOL_OP_TAGS
        .iter()
        .copied()
        .chain(tax)
        .chain(aud2)
        .chain(tax_aud2)
        .find(|r| r.0 == p)
        .expect("a variant of this set")
        .1
}

/// the `(NAME, flags)` whose opTag `tag` is, under op `op`; `None` for another op's tag or an unknown word
pub fn from_op_tag(op: u8, tag: &Word) -> Option<(PoolName, Flags)> {
    let mut all = variants();
    all.find(|&(n, f)| n.op() == op && op_tag(n, f) == *tag)
}

/// the statement's bytes (core section 7.7)
pub fn stmt_len(n: PoolName, f: Flags) -> usize {
    let f = n.norm(f);
    let nv = 8 * crate::N;
    // C1's vMemo and salt (2 + 2 words), A1's aspRoot, L1's linkCommit and feeL
    let memo = if f.c { 4 * BE8 } else { 0 };
    let asp = if f.a { DIGEST } else { 0 };
    let link = if f.l { DIGEST + BE8 } else { 0 };
    let ua = if f.u { nv + V } else { 0 };
    // pi, root, nf, changeLeaf
    let spend = PI + 3 * DIGEST + memo;
    HEADER
        + match n {
            PoolName::NoteIn => PI + 3 * DIGEST + 2 * nv + V,
            PoolName::Withdraw => spend + asp + 2 * BE8 + link,
            PoolName::WithdrawCommit => spend + asp + DIGEST + 2 * BE8 + link,
            PoolName::WithdrawHidden => spend + BE8 + 2 * nv + V + ua,
            PoolName::NoteOut => PI + DIGEST + 2 * nv + V + ua,
            PoolName::RagequitPub => 32 + PI + BE8 + 3 * DIGEST + BE8,
            PoolName::RagequitHid => 32 + PI + BE8 + 3 * DIGEST + 2 * nv + V + ua,
            PoolName::Link => PI + DIGEST + 2 * nv + V,
            PoolName::NoteOutAud2 => PI + DIGEST + 3 * nv + 2 * V + ua,
            PoolName::WithdrawHiddenAud2 => spend + BE8 + 3 * nv + 2 * V + ua,
            // legs 2 + F, groups G: a key and a `v` per leg, `pk_a` and a copy per leg with the auditor, a `u` per group; op 22:
            // `pk_c` and the payee's leg's `v_c`
            PoolName::NoteOutTax
            | PoolName::NoteOutTaxFee
            | PoolName::NoteOutTaxFee2
            | PoolName::NoteOutTaxAud2
            | PoolName::NoteOutTaxFeeAud2
            | PoolName::NoteOutTaxFee2Aud2
            | PoolName::NoteOutTaxSplitAud2
            | PoolName::NoteOutTaxFeeSplitAud2 => {
                let g = n.leg_groups();
                let (mut legs, mut i) = (0, 0);
                while i < g.len() {
                    legs += g[i];
                    i += 1;
                }
                let (a, c) = (f.u as usize, n.aud2() as usize);
                PI + DIGEST
                    + TAX_BLOCK_BYTES
                    + nv * (legs + a + c + g.len())
                    + V * (legs * (1 + a) + c)
            }
        }
}

/// every `(op, poolId, stmtLen)` of this set, both pool ids, sorted and deduplicated: the schedule's key (PQP-0051), so
/// without op 22's opening-only tags, which the precompile never serves (SAU-0028); empty without a pool
pub fn rows() -> Vec<(u8, Word, usize)> {
    let mut out = Vec::new();
    if HAS_POOL {
        for (n, f) in variants().filter(|&(n, f)| !opening_only(&op_tag(n, f))) {
            let ids = match n.op() {
                OP_POOL_NOTE_OUT_TAX => [PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2],
                OP_POOL_NOTE_OUT_AUD2 | OP_POOL_WITHDRAW_HIDDEN_AUD2 => {
                    [PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2]
                }
                OP_POOL_NOTE_OUT_TAX_AUD2 => [PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2],
                _ => [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2],
            };
            for id in ids {
                out.push((n.op(), id, stmt_len(n, f)));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// the generated layout of `(n, f)`'s statement (gen_set.py, `rust/set.rs`; empty without a pool): the ordered
/// `(field, bytes)` from offset 0, the header included
pub fn layout(n: PoolName, f: Flags) -> &'static [(&'static str, usize)] {
    let p = preimage(n, f);
    let tax = set::POOL_TAX.iter().map(|r| (r.0, r.3));
    let tax_aud2 = set::POOL_TAX_AUD2.iter().map(|r| (r.0, r.5));
    let aud2 = set::POOL_AUD2.iter().map(|r| (r.0, r.2)).chain(tax_aud2);
    let mut all = set::POOL_LAYOUT.iter().copied().chain(tax).chain(aud2);
    all.find(|r| r.0 == p).map_or(&[], |r| r.1)
}

/// a digest: eight field words
pub type Digest = [u64; 8];
/// the pool constant `π`: six field words
pub type Pi = [u64; 6];
/// a `v` vector: 16 coefficients
pub type Vv = [u64; 16];

/// the 192-byte header (PQP-0040); `token` is the address, its word's 12 leading bytes zero
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub op_tag: Word,
    pub psid: Word,
    pub chain_id: Word,
    pub token: [u8; 20],
    pub chain_uid: Word,
    pub ctx: Word,
}

/// op 8 (§7.2)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteIn {
    pub pi: Pi,
    pub label: Digest,
    pub c: Digest,
    pub cm: Digest,
    pub pk_pool: Vec<u64>,
    pub u: Vec<u64>,
    pub v_t: Vv,
}

/// op 9's payout: `amount` (`WITHDRAW`) or step A's `cw` and `feeB` (`WITHDRAW-COMMIT`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Amount {
    Public(u64),
    Commit { cw: Digest, fee_b: u64 },
}

/// op 9 (§7.3): `asp_root` is `A1`, `v_memo_salt` `C1` (`vMemo`, `salt`), `link` `L1` (`linkCommit`, `feeL`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdraw {
    pub pi: Pi,
    pub root: Digest,
    pub asp_root: Option<Digest>,
    pub nf: Digest,
    pub change_leaf: Digest,
    pub v_memo_salt: Option<([u64; 2], [u64; 2])>,
    pub amount: Amount,
    pub fee: u64,
    pub link: Option<(Digest, u64)>,
}

/// op 10 (§7.4): `pk_a`, `v_a` are `U1`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawHidden {
    pub pi: Pi,
    pub root: Digest,
    pub nf: Digest,
    pub change_leaf: Digest,
    pub v_memo_salt: Option<([u64; 2], [u64; 2])>,
    pub fee: u64,
    pub pk_r: Vec<u64>,
    pub pk_a: Option<Vec<u64>>,
    pub u: Vec<u64>,
    pub v_r: Vv,
    pub v_a: Option<Vv>,
}

/// op 11 (§7.5)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteOut {
    pub pi: Pi,
    pub cw: Digest,
    pub pk_r: Vec<u64>,
    pub pk_a: Option<Vec<u64>>,
    pub u: Vec<u64>,
    pub v_r: Vv,
    pub v_a: Option<Vv>,
}

/// op 12's payout: `amount` (`RAGEQUIT-PUB`) or the encryption to the depositor (`RAGEQUIT-HID`)
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payout {
    Public(u64),
    Hidden {
        pk_d: Vec<u64>,
        pk_a: Option<Vec<u64>>,
        u: Vec<u64>,
        v_d: Vv,
        v_a: Option<Vv>,
    },
}

/// op 12 (§7.6): `depositor` one 32-byte word taken as is
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ragequit {
    pub depositor: Word,
    pub pi: Pi,
    pub idx: u32,
    pub cm: Digest,
    pub label: Digest,
    pub nf: Digest,
    pub payout: Payout,
}

/// op 14 (§7.8)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub pi: Pi,
    pub link_commit: Digest,
    pub pk_a: Vec<u64>,
    pub u_l: Vec<u64>,
    pub v_l: Vv,
}

/// a leg of the taxed payout: the reader's key, its `v` and, with the auditor, the copy at the leg's window in its group
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxLeg {
    pub pk: Vec<u64>,
    pub v: Vv,
    pub v_a: Option<Vv>,
}

/// what a payout with the second auditor C has beyond its twin: C's key and its copy of the payee's amount, at window 0 of the
/// payee's group
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondCopy {
    pub pk_c: Vec<u64>,
    pub v_c: Vv,
}

/// op 17 (PPX-0014): the legs are the payee's, the tax account's and, with the fee leg, the fee payee's; `u` is the payment
/// group's and, with two groups, the fee group's (op 22's split shapes: the payee's group's, then the other's; the legs of
/// each group are the variant's, [`PoolName::leg_groups`])
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteOutTax {
    pub pi: Pi,
    pub cw: Digest,
    pub block: TaxBlock,
    pub legs: Vec<TaxLeg>,
    pub pk_a: Option<Vec<u64>>,
    pub u: Vec<Vec<u64>>,
}

/// the relation's body (a plain value: the withdraw's inline digests make it the largest variant)
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    NoteIn(NoteIn),
    Withdraw(Withdraw),
    WithdrawHidden(WithdrawHidden),
    NoteOut(NoteOut),
    Ragequit(Ragequit),
    Link(Link),
    NoteOutTax(NoteOutTax),
    /// ops 20 to 22: the twin's body and C's part
    NoteOutAud2(NoteOut, SecondCopy),
    WithdrawHiddenAud2(WithdrawHidden, SecondCopy),
    NoteOutTaxAud2(NoteOutTax, SecondCopy),
}

impl Body {
    /// C's part of ops 20 to 22
    pub fn second(&self) -> Option<&SecondCopy> {
        match self {
            Body::NoteOutAud2(_, c)
            | Body::WithdrawHiddenAud2(_, c)
            | Body::NoteOutTaxAud2(_, c) => Some(c),
            _ => None,
        }
    }
}

/// a pool statement: the header (its `op_tag` names the variant) and the relation's body
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolStmt {
    pub header: Header,
    pub body: Body,
}

/// whether `id` is one of this set's two pool ids (never at a set without a pool)
pub fn is_pool_id(id: &Word) -> bool {
    HAS_POOL && (*id == PQZH_POOL_ID_MDS || *id == PQZH_POOL_ID_P2)
}

/// whether `id` is one of this set's two tax pool ids (never at a set without a pool)
pub fn is_pool_tax_id(id: &Word) -> bool {
    HAS_POOL && (*id == PQZH_POOL_TAX_ID_MDS || *id == PQZH_POOL_TAX_ID_P2)
}

/// whether `id` is one of the two pool ids of ops 20 and 21 (never at a set without a pool)
pub fn is_pool_aud2_id(id: &Word) -> bool {
    HAS_POOL && (*id == PQZH_POOL_AUD2_ID_MDS || *id == PQZH_POOL_AUD2_ID_P2)
}

/// whether `id` is one of the two pool ids of op 22 (never at a set without a pool)
pub fn is_pool_tax_aud2_id(id: &Word) -> bool {
    HAS_POOL && (*id == PQZH_POOL_TAX_AUD2_ID_MDS || *id == PQZH_POOL_TAX_AUD2_ID_P2)
}

/// whether `id` serves `op`: a tax pool id op 17 alone (PPX-0011), the ids with the second auditor ops 20 and 21, and op 22
/// (SAU-0025), a pool id every other pool op
pub fn id_serves(op: u8, id: &Word) -> bool {
    match op {
        OP_POOL_NOTE_OUT_TAX => is_pool_tax_id(id),
        OP_POOL_NOTE_OUT_AUD2 | OP_POOL_WITHDRAW_HIDDEN_AUD2 => is_pool_aud2_id(id),
        OP_POOL_NOTE_OUT_TAX_AUD2 => is_pool_tax_aud2_id(id),
        _ => is_pool_id(id),
    }
}

/// the writer: every word checked as the decoder checks it
struct W(Vec<u8>);

impl W {
    fn word(&mut self, w: &Word) {
        self.0.extend_from_slice(w);
    }
    fn be8(&mut self, x: u64) {
        self.0.extend_from_slice(&x.to_be_bytes());
    }
    fn fw(&mut self, ws: &[u64]) -> Result<(), Reject> {
        for &x in ws {
            if x >= crate::Q {
                return Err(Reject::NonCanonical);
            }
            self.be8(x);
        }
        Ok(())
    }
    fn poly(&mut self, c: &[u64], len: usize) -> Result<(), Reject> {
        if c.len() != len {
            return Err(Reject::Length);
        }
        crate::write_coeffs(c, &mut self.0)
    }
    fn memo(&mut self, m: &Option<([u64; 2], [u64; 2])>) -> Result<(), Reject> {
        if let Some((v, s)) = m {
            self.fw(v)?;
            self.fw(s)?;
        }
        Ok(())
    }
    fn opt_poly(&mut self, c: &Option<Vec<u64>>) -> Result<(), Reject> {
        c.as_ref().map_or(Ok(()), |c| self.poly(c, crate::N))
    }
    fn opt_v(&mut self, c: &Option<Vv>) -> Result<(), Reject> {
        c.as_ref().map_or(Ok(()), |c| self.poly(c, 16))
    }
}

impl PoolStmt {
    /// the `(NAME, flags)` the body's shape gives (`C` read from the opTag for the shapes it leaves unchanged)
    fn variant(&self) -> Result<(PoolName, Flags), Reject> {
        let (tn, tf) = variants()
            .find(|&(n, f)| op_tag(n, f) == self.header.op_tag)
            .ok_or(Reject::OpTag)?;
        let (n, f) = match &self.body {
            Body::NoteIn(_) => (PoolName::NoteIn, flags(false, tf.c, false, false)),
            Body::Withdraw(w) => (
                match w.amount {
                    Amount::Public(_) => PoolName::Withdraw,
                    Amount::Commit { .. } => PoolName::WithdrawCommit,
                },
                flags(
                    w.asp_root.is_some(),
                    w.v_memo_salt.is_some(),
                    w.link.is_some(),
                    false,
                ),
            ),
            Body::WithdrawHidden(w) | Body::WithdrawHiddenAud2(w, _) => (
                match self.body.second() {
                    None => PoolName::WithdrawHidden,
                    Some(_) => PoolName::WithdrawHiddenAud2,
                },
                flags(false, w.v_memo_salt.is_some(), false, w.pk_a.is_some()),
            ),
            Body::NoteOut(o) | Body::NoteOutAud2(o, _) => (
                match self.body.second() {
                    None => PoolName::NoteOut,
                    Some(_) => PoolName::NoteOutAud2,
                },
                flags(false, false, false, o.pk_a.is_some()),
            ),
            Body::Ragequit(r) => match &r.payout {
                Payout::Public(_) => (PoolName::RagequitPub, flags(false, tf.c, false, false)),
                Payout::Hidden { pk_a, .. } => (
                    PoolName::RagequitHid,
                    flags(false, tf.c, false, pk_a.is_some()),
                ),
            },
            Body::Link(_) => (PoolName::Link, flags(false, false, false, false)),
            // the shape is the tag's: two of op 22's have the same legs and the same number of groups. A tag of another op has none
            Body::NoteOutTax(o) | Body::NoteOutTaxAud2(o, _) => {
                let g = tn.leg_groups();
                if g.is_empty()
                    || g.len() != o.u.len()
                    || g.iter().sum::<usize>() != o.legs.len()
                    || tn.aud2() != self.body.second().is_some()
                {
                    return Err(Reject::OpTag);
                }
                (tn, flags(false, false, false, o.pk_a.is_some()))
            }
        };
        if (n, f) != (tn, tf) {
            return Err(Reject::OpTag);
        }
        Ok((n, f))
    }

    /// the statement's bytes (PQP-0040), refused as the decoder would refuse them: an opTag that is not the body's
    /// variant, a non-pool id, a word or coefficient `≥ q`, a vector of another length, `U1`'s two parts not both
    pub fn encode(&self) -> Result<Vec<u8>, Reject> {
        let (n, f) = self.variant()?;
        if !id_serves(n.op(), &self.header.psid) {
            return Err(Reject::Id);
        }
        let h = &self.header;
        let mut w = W(Vec::with_capacity(stmt_len(n, f)));
        w.word(&h.op_tag);
        w.word(&h.psid);
        w.word(&h.chain_id);
        w.0.extend_from_slice(&[0; 12]);
        w.0.extend_from_slice(&h.token);
        w.word(&h.chain_uid);
        w.word(&h.ctx);
        let nv = crate::N;
        // C's key after `[pk_a]`, its copy after the payee's (SAU-0026, SAU-0028); none in the twins
        let c = self.body.second();
        let pk_c = |w: &mut W| c.map_or(Ok(()), |c| w.poly(&c.pk_c, nv));
        let v_c = |w: &mut W| c.map_or(Ok(()), |c| w.poly(&c.v_c, 16));
        match &self.body {
            Body::NoteIn(b) => {
                w.fw(&b.pi)?;
                w.fw(&b.label)?;
                w.fw(&b.c)?;
                w.fw(&b.cm)?;
                w.poly(&b.pk_pool, nv)?;
                w.poly(&b.u, nv)?;
                w.poly(&b.v_t, 16)?;
            }
            Body::Withdraw(b) => {
                w.fw(&b.pi)?;
                w.fw(&b.root)?;
                if let Some(a) = &b.asp_root {
                    w.fw(a)?;
                }
                w.fw(&b.nf)?;
                w.fw(&b.change_leaf)?;
                w.memo(&b.v_memo_salt)?;
                match &b.amount {
                    Amount::Public(x) => {
                        w.be8(*x);
                        w.be8(b.fee);
                    }
                    Amount::Commit { cw, fee_b } => {
                        w.fw(cw)?;
                        w.be8(b.fee);
                        w.be8(*fee_b);
                    }
                }
                if let Some((lc, fl)) = &b.link {
                    w.fw(lc)?;
                    w.be8(*fl);
                }
            }
            Body::WithdrawHidden(b) | Body::WithdrawHiddenAud2(b, _) => {
                if b.pk_a.is_some() != b.v_a.is_some() {
                    return Err(Reject::OpTag);
                }
                w.fw(&b.pi)?;
                w.fw(&b.root)?;
                w.fw(&b.nf)?;
                w.fw(&b.change_leaf)?;
                w.memo(&b.v_memo_salt)?;
                w.be8(b.fee);
                w.poly(&b.pk_r, nv)?;
                w.opt_poly(&b.pk_a)?;
                pk_c(&mut w)?;
                w.poly(&b.u, nv)?;
                w.poly(&b.v_r, 16)?;
                w.opt_v(&b.v_a)?;
                v_c(&mut w)?;
            }
            Body::NoteOut(b) | Body::NoteOutAud2(b, _) => {
                if b.pk_a.is_some() != b.v_a.is_some() {
                    return Err(Reject::OpTag);
                }
                w.fw(&b.pi)?;
                w.fw(&b.cw)?;
                w.poly(&b.pk_r, nv)?;
                w.opt_poly(&b.pk_a)?;
                pk_c(&mut w)?;
                w.poly(&b.u, nv)?;
                w.poly(&b.v_r, 16)?;
                w.opt_v(&b.v_a)?;
                v_c(&mut w)?;
            }
            Body::Ragequit(b) => {
                w.word(&b.depositor);
                w.fw(&b.pi)?;
                w.be8(b.idx as u64);
                w.fw(&b.cm)?;
                w.fw(&b.label)?;
                w.fw(&b.nf)?;
                match &b.payout {
                    Payout::Public(x) => w.be8(*x),
                    Payout::Hidden {
                        pk_d,
                        pk_a,
                        u,
                        v_d,
                        v_a,
                    } => {
                        if pk_a.is_some() != v_a.is_some() {
                            return Err(Reject::OpTag);
                        }
                        w.poly(pk_d, nv)?;
                        w.opt_poly(pk_a)?;
                        w.poly(u, nv)?;
                        w.poly(v_d, 16)?;
                        w.opt_v(v_a)?;
                    }
                }
            }
            Body::Link(b) => {
                w.fw(&b.pi)?;
                w.fw(&b.link_commit)?;
                w.poly(&b.pk_a, nv)?;
                w.poly(&b.u_l, nv)?;
                w.poly(&b.v_l, 16)?;
            }
            Body::NoteOutTax(b) | Body::NoteOutTaxAud2(b, _) => {
                if b.legs.iter().any(|l| l.v_a.is_some() != b.pk_a.is_some()) {
                    return Err(Reject::OpTag);
                }
                w.fw(&b.pi)?;
                w.fw(&b.cw)?;
                let words = b.block.words();
                tax_block(&words, b.legs.len() == 3)?;
                words.iter().for_each(|x| w.word(x));
                for l in &b.legs {
                    w.poly(&l.pk, nv)?;
                }
                w.opt_poly(&b.pk_a)?;
                pk_c(&mut w)?;
                for u in &b.u {
                    w.poly(u, nv)?;
                }
                for (j, l) in b.legs.iter().enumerate() {
                    w.poly(&l.v, 16)?;
                    w.opt_v(&l.v_a)?;
                    if j == 0 {
                        v_c(&mut w)?;
                    }
                }
            }
        }
        debug_assert_eq!(w.0.len(), stmt_len(n, f));
        Ok(w.0)
    }
}

/// the rule block of a taxed payout (PPX-0014): every word in its range (PTX-0001), and a fee payee exactly when the tag has
/// the fee leg; without one both fee words are 0
fn tax_block(w: &[Word; 12], fee_leg: bool) -> Result<TaxBlock, Reject> {
    let b = TaxBlock::from_words(w)?;
    if b.fee_leg() != fee_leg {
        return Err(Reject::TaxWord("feePayee"));
    }
    Ok(b)
}

/// the reader over a statement whose length is already the variant's (no bound check can fail after it)
struct R<'a>(&'a [u8]);

impl R<'_> {
    fn take(&mut self, k: usize) -> &[u8] {
        let (a, b) = self.0.split_at(k);
        self.0 = b;
        a
    }
    fn word(&mut self) -> Word {
        let mut w = [0u8; 32];
        w.copy_from_slice(self.take(32));
        w
    }
    fn be8(&mut self) -> u64 {
        let mut v = [0u8; 8];
        v.copy_from_slice(self.take(8));
        u64::from_be_bytes(v)
    }
    fn fw<const K: usize>(&mut self) -> Result<[u64; K], Reject> {
        let mut out = [0u64; K];
        for o in out.iter_mut() {
            *o = self.be8();
            if *o >= crate::Q {
                return Err(Reject::NonCanonical);
            }
        }
        Ok(out)
    }
    fn poly(&mut self, k: usize) -> Result<Vec<u64>, Reject> {
        let mut out = alloc::vec![0u64; k];
        crate::read_coeffs(self.take(8 * k), &mut out)?;
        Ok(out)
    }
    fn v(&mut self) -> Result<Vv, Reject> {
        let mut out = [0u64; 16];
        crate::read_coeffs(self.take(128), &mut out)?;
        Ok(out)
    }
    fn memo(&mut self, c: bool) -> Result<Option<([u64; 2], [u64; 2])>, Reject> {
        Ok(if c {
            Some((self.fw()?, self.fw()?))
        } else {
            None
        })
    }
}

/// The canonical decoder (PQP-0052; review P-6): bounded by length, no recursion; the header first, then the
/// `(op, opTag)` pair, the id, the exact length, then every word in order: a field word or coefficient `< q`, the
/// `token` word's 12 leading zero bytes, `idx < 2^32`; `amount`, `fee`, `feeB`, `feeL` are `be8` (below `2^64` by
/// width); the ragequit's `depositor` and the header's `chainId`, `chainUid`, `ctx` taken as is. It does not tie the
/// body's `π` to the header's `chainUid` and `token` (`π = pool_dom(chainUid, token)`, PQP-0005): that is the caller's duty,
/// the contract's reading its own pool, and any off-chain verifier's that takes `π` from elsewhere (L0 review Fable C-3).
pub fn decode_pool(op: u8, b: &[u8]) -> Result<PoolStmt, Reject> {
    if b.len() < HEADER {
        return Err(Reject::Length);
    }
    let mut r = R(b);
    let op_tag = r.word();
    let (n, f) = from_op_tag(op, &op_tag).ok_or(Reject::OpTag)?;
    let psid = r.word();
    if !id_serves(op, &psid) {
        return Err(Reject::Id);
    }
    if b.len() != stmt_len(n, f) {
        return Err(Reject::Length);
    }
    let chain_id = r.word();
    let tw = r.word();
    if tw[..12] != [0; 12] {
        return Err(Reject::Token);
    }
    let mut token = [0u8; 20];
    token.copy_from_slice(&tw[12..]);
    let header = Header {
        op_tag,
        psid,
        chain_id,
        token,
        chain_uid: r.word(),
        ctx: r.word(),
    };
    let nv = crate::N;
    let c = n.aud2();
    let body = match n {
        PoolName::NoteIn => Body::NoteIn(NoteIn {
            pi: r.fw()?,
            label: r.fw()?,
            c: r.fw()?,
            cm: r.fw()?,
            pk_pool: r.poly(nv)?,
            u: r.poly(nv)?,
            v_t: r.v()?,
        }),
        PoolName::Withdraw | PoolName::WithdrawCommit => {
            let pi = r.fw()?;
            let root = r.fw()?;
            let asp_root = if f.a { Some(r.fw()?) } else { None };
            let nf = r.fw()?;
            let change_leaf = r.fw()?;
            let v_memo_salt = r.memo(f.c)?;
            let (amount, fee) = if n == PoolName::Withdraw {
                let a = r.be8();
                (Amount::Public(a), r.be8())
            } else {
                let cw = r.fw()?;
                let fee = r.be8();
                (Amount::Commit { cw, fee_b: r.be8() }, fee)
            };
            let link = if f.l { Some((r.fw()?, r.be8())) } else { None };
            Body::Withdraw(Withdraw {
                pi,
                root,
                asp_root,
                nf,
                change_leaf,
                v_memo_salt,
                amount,
                fee,
                link,
            })
        }
        PoolName::WithdrawHidden | PoolName::WithdrawHiddenAud2 => {
            let (pi, root, nf, change_leaf) = (r.fw()?, r.fw()?, r.fw()?, r.fw()?);
            let v_memo_salt = r.memo(f.c)?;
            let fee = r.be8();
            let pk_r = r.poly(nv)?;
            let pk_a = if f.u { Some(r.poly(nv)?) } else { None };
            let pk_c = if c { Some(r.poly(nv)?) } else { None };
            let u = r.poly(nv)?;
            let v_r = r.v()?;
            let v_a = if f.u { Some(r.v()?) } else { None };
            let b = WithdrawHidden {
                pi,
                root,
                nf,
                change_leaf,
                v_memo_salt,
                fee,
                pk_r,
                pk_a,
                u,
                v_r,
                v_a,
            };
            match pk_c {
                None => Body::WithdrawHidden(b),
                Some(pk_c) => Body::WithdrawHiddenAud2(b, SecondCopy { pk_c, v_c: r.v()? }),
            }
        }
        PoolName::NoteOut | PoolName::NoteOutAud2 => {
            let (pi, cw) = (r.fw()?, r.fw()?);
            let pk_r = r.poly(nv)?;
            let pk_a = if f.u { Some(r.poly(nv)?) } else { None };
            let pk_c = if c { Some(r.poly(nv)?) } else { None };
            let u = r.poly(nv)?;
            let v_r = r.v()?;
            let v_a = if f.u { Some(r.v()?) } else { None };
            let b = NoteOut {
                pi,
                cw,
                pk_r,
                pk_a,
                u,
                v_r,
                v_a,
            };
            match pk_c {
                None => Body::NoteOut(b),
                Some(pk_c) => Body::NoteOutAud2(b, SecondCopy { pk_c, v_c: r.v()? }),
            }
        }
        PoolName::RagequitPub | PoolName::RagequitHid => {
            let depositor = r.word();
            let pi = r.fw()?;
            let idx = u32::try_from(r.be8()).map_err(|_| Reject::Index)?;
            let (cm, label, nf) = (r.fw()?, r.fw()?, r.fw()?);
            let payout = if n == PoolName::RagequitPub {
                Payout::Public(r.be8())
            } else {
                let pk_d = r.poly(nv)?;
                let pk_a = if f.u { Some(r.poly(nv)?) } else { None };
                let u = r.poly(nv)?;
                let v_d = r.v()?;
                let v_a = if f.u { Some(r.v()?) } else { None };
                Payout::Hidden {
                    pk_d,
                    pk_a,
                    u,
                    v_d,
                    v_a,
                }
            };
            Body::Ragequit(Ragequit {
                depositor,
                pi,
                idx,
                cm,
                label,
                nf,
                payout,
            })
        }
        PoolName::Link => Body::Link(Link {
            pi: r.fw()?,
            link_commit: r.fw()?,
            pk_a: r.poly(nv)?,
            u_l: r.poly(nv)?,
            v_l: r.v()?,
        }),
        // ops 17 and 22
        PoolName::NoteOutTax
        | PoolName::NoteOutTaxFee
        | PoolName::NoteOutTaxFee2
        | PoolName::NoteOutTaxAud2
        | PoolName::NoteOutTaxFeeAud2
        | PoolName::NoteOutTaxFee2Aud2
        | PoolName::NoteOutTaxSplitAud2
        | PoolName::NoteOutTaxFeeSplitAud2 => {
            let g = n.leg_groups();
            let legs = g.iter().sum::<usize>();
            let (pi, cw) = (r.fw()?, r.fw()?);
            let words: [Word; 12] = core::array::from_fn(|_| r.word());
            let block = tax_block(&words, legs == 3)?;
            let polys =
                |r: &mut R, k: usize| (0..k).map(|_| r.poly(nv)).collect::<Result<Vec<_>, _>>();
            let pks = polys(&mut r, legs)?;
            let pk_a = if f.u { Some(r.poly(nv)?) } else { None };
            let mut pk_c = if c { Some(r.poly(nv)?) } else { None };
            let u = polys(&mut r, g.len())?;
            let mut out = Vec::with_capacity(legs);
            let mut second = None;
            for pk in pks {
                let v = r.v()?;
                let v_a = if f.u { Some(r.v()?) } else { None };
                // the payee's leg is the first: C's copy follows its own
                if let Some(pk_c) = pk_c.take() {
                    second = Some(SecondCopy { pk_c, v_c: r.v()? });
                }
                out.push(TaxLeg { pk, v, v_a });
            }
            let b = NoteOutTax {
                pi,
                cw,
                block,
                legs: out,
                pk_a,
                u,
            };
            match second {
                None => Body::NoteOutTax(b),
                Some(s) => Body::NoteOutTaxAud2(b, s),
            }
        }
    };
    debug_assert!(r.0.is_empty());
    Ok(PoolStmt { header, body })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// ops 20 to 22 (SAU-0025, SAU-0026, SAU-0028; test 26 of SAU-0080): the generated lists, name by name; each length is the
    /// generated layout's, and the twin's plus one key and one `v`; the groups are the table's
    #[test]
    fn second_auditor_lists() {
        let got: Vec<_> = aud2_variants().collect();
        assert_eq!(got.len(), set::POOL_AUD2.len() + set::POOL_TAX_AUD2.len());
        let taxed: &[(&str, bool, bool)] = match crate::SET {
            "n2048-kmax1024" => &[
                ("NOTE-OUT-TAX-AUD2", false, false),
                ("NOTE-OUT-TAX-FEE-AUD2", false, false),
                ("NOTE-OUT-TAX-FEE2-AUD2", false, false),
                ("NOTE-OUT-TAX-AUD2", true, true),
                ("NOTE-OUT-TAX-FEE2-AUD2", true, true),
                ("NOTE-OUT-TAX-SPLIT-AUD2", true, false),
                ("NOTE-OUT-TAX-FEE-SPLIT-AUD2", true, false),
            ],
            "n2304-kmax4096" => &[
                ("NOTE-OUT-TAX-AUD2", false, false),
                ("NOTE-OUT-TAX-FEE-AUD2", false, false),
                ("NOTE-OUT-TAX-FEE2-AUD2", false, false),
                ("NOTE-OUT-TAX-AUD2", true, false),
                ("NOTE-OUT-TAX-FEE2-AUD2", true, false),
            ],
            "n2560-kmax16384" => &[
                ("NOTE-OUT-TAX-AUD2", false, false),
                ("NOTE-OUT-TAX-FEE-AUD2", false, false),
                ("NOTE-OUT-TAX-FEE2-AUD2", false, false),
                ("NOTE-OUT-TAX-AUD2", true, false),
                ("NOTE-OUT-TAX-FEE-AUD2", true, false),
                ("NOTE-OUT-TAX-FEE2-AUD2", true, false),
            ],
            _ => &[],
        };
        let op22 = got
            .iter()
            .filter(|(n, _)| n.op() == OP_POOL_NOTE_OUT_TAX_AUD2);
        let op22: Vec<_> = op22
            .map(|&(n, f)| (n.name(), f.u, opening_only(&op_tag(n, f))))
            .collect();
        let mut want = taxed.to_vec();
        want.sort();
        let mut sorted = op22.clone();
        sorted.sort();
        assert_eq!(sorted, want, "the closed list of the set (SAU-0028)");
        let six = got.len() - op22.len();
        assert_eq!(six, if HAS_POOL { 6 } else { 0 }, "ops 20 and 21");
        let rows = set::POOL_AUD2.iter().map(|r| r.0);
        let rows = rows.chain(set::POOL_TAX_AUD2.iter().map(|r| r.0));
        for (&(n, f), row) in got.iter().zip(rows) {
            let p = preimage(n, f);
            assert_eq!(p, row, "a variant is the row's, letters and all");
            assert_eq!(n.norm(f), f, "{p}");
            let len = layout(n, f).iter().map(|x| x.1).sum::<usize>();
            assert_eq!(stmt_len(n, f), len, "{p}");
            assert_eq!(from_op_tag(n.op(), &op_tag(n, f)), Some((n, f)), "{p}");
            assert_eq!(
                from_op_tag(n.op() ^ 1, &op_tag(n, f)),
                None,
                "{p}: another op's tag"
            );
            let twin = match n {
                PoolName::NoteOutAud2 => PoolName::NoteOut,
                PoolName::WithdrawHiddenAud2 => PoolName::WithdrawHidden,
                PoolName::NoteOutTaxAud2 => PoolName::NoteOutTax,
                PoolName::NoteOutTaxFeeAud2 => PoolName::NoteOutTaxFee,
                PoolName::NoteOutTaxSplitAud2 => {
                    // one leg group more than op 17's
                    assert_eq!(
                        len,
                        stmt_len(PoolName::NoteOutTax, f) + 16 * crate::N + V,
                        "{p}"
                    );
                    continue;
                }
                _ => PoolName::NoteOutTaxFee2,
            };
            assert_eq!(len, stmt_len(twin, f) + 8 * crate::N + V, "{p}");
        }
        for r in set::POOL_TAX_AUD2 {
            let (n, f) = from_op_tag(OP_POOL_NOTE_OUT_TAX_AUD2, &r.1).expect("a variant");
            assert_eq!((n.leg_groups(), f.u), (r.2, r.3), "{}", r.0);
        }
    }

    /// a taxed body with no leg and no group is no variant's: refused under every tag, as the decoder refuses its bytes
    #[test]
    fn a_taxed_body_without_legs_has_no_tag() {
        let w = [1u8; 32];
        let mut words = [[0u8; 32]; 12];
        (words[0], words[1]) = (w, w);
        for (n, f) in variants() {
            for second in [false, true] {
                let b = NoteOutTax {
                    pi: [0; 6],
                    cw: [0; 8],
                    block: tax_block(&words, false).expect("a block"),
                    legs: Vec::new(),
                    pk_a: None,
                    u: Vec::new(),
                };
                let body = match second {
                    false => Body::NoteOutTax(b),
                    true => {
                        let (pk_c, v_c) = (alloc::vec![0; 8 * crate::N], [0; 16].into());
                        Body::NoteOutTaxAud2(b, SecondCopy { pk_c, v_c })
                    }
                };
                let header = Header {
                    op_tag: op_tag(n, f),
                    psid: PQZH_POOL_ID_MDS,
                    chain_id: w,
                    token: [1; 20],
                    chain_uid: w,
                    ctx: w,
                };
                let got = PoolStmt { header, body }.variant();
                assert_eq!(got, Err(Reject::OpTag), "{n:?} {f:?} {second}: encoded");
            }
        }
    }

    /// SAU-0028's table of lengths, at each set
    #[test]
    fn second_auditor_tax_lengths() {
        use PoolName::*;
        let rows: &[(PoolName, bool, usize)] = match crate::SET {
            "n2048-kmax1024" => &[
                (NoteOutTaxAud2, false, 66_608),
                (NoteOutTaxAud2, true, 83_248),
                (NoteOutTaxFeeAud2, false, 83_120),
                (NoteOutTaxFee2Aud2, false, 99_504),
                (NoteOutTaxFee2Aud2, true, 116_272),
                (NoteOutTaxSplitAud2, true, 99_632),
                (NoteOutTaxFeeSplitAud2, true, 116_272),
            ],
            "n2304-kmax4096" => &[
                (NoteOutTaxAud2, false, 74_800),
                (NoteOutTaxAud2, true, 93_488),
                (NoteOutTaxFeeAud2, false, 93_360),
                (NoteOutTaxFee2Aud2, false, 111_792),
                (NoteOutTaxFee2Aud2, true, 130_608),
            ],
            "n2560-kmax16384" => &[
                (NoteOutTaxAud2, false, 82_992),
                (NoteOutTaxAud2, true, 103_728),
                (NoteOutTaxFeeAud2, false, 103_600),
                (NoteOutTaxFeeAud2, true, 124_464),
                (NoteOutTaxFee2Aud2, false, 124_080),
                (NoteOutTaxFee2Aud2, true, 144_944),
            ],
            _ => &[],
        };
        assert_eq!(rows.len(), set::POOL_TAX_AUD2.len());
        for &(n, u, len) in rows {
            assert_eq!(
                stmt_len(n, flags(false, false, false, u)),
                len,
                "{n:?} U{}",
                u as u8
            );
        }
    }

    const ALL: Flags = Flags {
        a: true,
        c: true,
        l: true,
        u: true,
    };

    fn fl(s: &str) -> Flags {
        let b = s.as_bytes();
        Flags {
            a: b[1] == b'1',
            c: b[3] == b'1',
            l: b[5] == b'1',
            u: b[7] == b'1',
        }
    }

    #[test]
    fn thirty_one_tags() {
        assert_eq!(OP_TAGS.len(), 31);
        let tags: Vec<Word> = OP_TAGS.iter().map(|&(n, f)| op_tag(n, f)).collect();
        for (i, t) in tags.iter().enumerate() {
            assert!(!tags[..i].contains(t), "opTag {i} repeated");
        }
        for &(n, f) in OP_TAGS.iter() {
            let v = n.varies();
            assert!(
                (f.a <= v.a) && (f.c <= v.c) && (f.l <= v.l) && (f.u <= v.u),
                "{n:?} {f:?}"
            );
            // a letter the op does not vary on is 0, whatever the token's options (PQP-0041)
            let p = preimage(n, ALL);
            let w = |x: bool| if x { '1' } else { '0' };
            let want = alloc::format!("A{}C{}L{}U{}", w(v.a), w(v.c), w(v.l), w(v.u));
            assert!(p.contains(&want), "{p}");
            assert_eq!(from_op_tag(n.op(), &op_tag(n, f)), Some((n, f)));
            assert_eq!(
                from_op_tag(if n.op() == 8 { 9 } else { 8 }, &op_tag(n, f)),
                None,
                "another op's tag"
            );
        }
    }

    #[test]
    fn preimage_examples() {
        for (n, f, p) in [
            (
                PoolName::NoteIn,
                "A0C1L0U0",
                "SCAAS-PQZ-OP-POOL-NOTE-IN-A0C1L0U0-V1",
            ),
            (
                PoolName::Withdraw,
                "A1C0L1U0",
                "SCAAS-PQZ-OP-POOL-WITHDRAW-A1C0L1U0-V1",
            ),
            (
                PoolName::WithdrawCommit,
                "A1C1L0U0",
                "SCAAS-PQZ-OP-POOL-WITHDRAW-COMMIT-A1C1L0U0-V1",
            ),
            (
                PoolName::WithdrawHidden,
                "A0C0L0U1",
                "SCAAS-PQZ-OP-POOL-WITHDRAW-HIDDEN-A0C0L0U1-V1",
            ),
            (
                PoolName::NoteOut,
                "A0C0L0U1",
                "SCAAS-PQZ-OP-POOL-NOTE-OUT-A0C0L0U1-V1",
            ),
            (
                PoolName::RagequitPub,
                "A0C1L0U0",
                "SCAAS-PQZ-OP-POOL-RAGEQUIT-PUB-A0C1L0U0-V1",
            ),
            (
                PoolName::RagequitHid,
                "A0C1L0U1",
                "SCAAS-PQZ-OP-POOL-RAGEQUIT-HID-A0C1L0U1-V1",
            ),
            (
                PoolName::Link,
                "A0C0L0U0",
                "SCAAS-PQZ-OP-POOL-LINK-A0C0L0U0-V1",
            ),
        ] {
            assert_eq!(preimage(n, fl(f)), p);
        }
        assert_eq!(
            [
                OP_POOL_NOTE_IN,
                OP_POOL_WITHDRAW,
                OP_POOL_WITHDRAW_HIDDEN,
                OP_POOL_NOTE_OUT,
                OP_POOL_RAGEQUIT
            ],
            [8, 9, 10, 11, 12]
        );
        assert_eq!((OP_POOL_SELFTEST, OP_POOL_LINK), (15, 14));
        assert_eq!(OP_POOL_MERKLE_HASH, 13);
        assert!(
            !is_pool_op(OP_POOL_MERKLE_HASH),
            "op 13 carries no pool statement"
        );
    }

    /// the Merkle hash plan, Task 2 (PQP-0054 "Dispatch"): byte 0 = 13 leaves the frame decoder, whatever its length
    /// field reads (here a frame that would hold an empty statement); op 23 the positive control of an unknown op (18 to 22
    /// are the second auditor's, SAU-0025)
    #[test]
    fn merkle_hash_op_leaves_the_frame_decoder() {
        for op in [OP_POOL_MERKLE_HASH, 23] {
            assert_eq!(
                crate::decode_input(&[op, 0, 0, 0, 0]).err(),
                Some(Reject::Op),
                "op {op}"
            );
            let mut b = [0u8; 2144];
            b[0] = op;
            assert_eq!(
                crate::decode_input(&b).err(),
                Some(Reject::Op),
                "op {op}, 2,144 bytes"
            );
        }
        // a length past the input's end: op 13 leaves before it is read, the unknown op does not (final review B-5)
        for (op, want) in [(OP_POOL_MERKLE_HASH, Reject::Op), (23, Reject::Input)] {
            let mut b = [0xffu8; 96];
            b[0] = op;
            assert_eq!(
                crate::decode_input(&b).err(),
                Some(want),
                "op {op}, no frame"
            );
        }
    }

    /// core section 7.7 at this build's N
    fn formula(n: PoolName, f: Flags) -> usize {
        let (nn, f) = (crate::N, n.norm(f));
        let (a, c, l, u) = (f.a as usize, f.c as usize, f.l as usize, f.u);
        match n {
            PoolName::NoteIn => 560 + 16 * nn,
            PoolName::Withdraw => 448 + 64 * a + 32 * c + 72 * l,
            PoolName::WithdrawCommit => 512 + 64 * a + 32 * c + 72 * l,
            PoolName::WithdrawHidden => 32 * c + if u { 696 + 24 * nn } else { 568 + 16 * nn },
            PoolName::NoteOut => {
                if u {
                    560 + 24 * nn
                } else {
                    432 + 16 * nn
                }
            }
            PoolName::RagequitPub => 480,
            PoolName::RagequitHid => {
                if u {
                    728 + 24 * nn
                } else {
                    600 + 16 * nn
                }
            }
            PoolName::Link => 432 + 16 * nn,
            // op 17: tests/pool_decode.rs `pool_tax_len`
            _ => unreachable!("not one of the 31"),
        }
    }

    #[cfg(feature = "set-n2304-kmax4096")]
    #[test]
    fn lengths_at_n2304() {
        use PoolName::*;
        for (n, f, len) in [
            (NoteIn, "A0C0L0U0", 37_424),
            (NoteIn, "A0C1L0U0", 37_424),
            (Withdraw, "A0C0L0U0", 448),
            (Withdraw, "A1C1L1U0", 616),
            (WithdrawCommit, "A0C0L0U0", 512),
            (WithdrawHidden, "A0C0L0U0", 37_432),
            (WithdrawHidden, "A0C0L0U1", 55_992),
            (WithdrawHidden, "A0C1L0U1", 56_024),
            (NoteOut, "A0C0L0U0", 37_296),
            (NoteOut, "A0C0L0U1", 55_856),
            (RagequitPub, "A0C0L0U0", 480),
            (RagequitPub, "A0C1L0U0", 480),
            (RagequitHid, "A0C0L0U0", 37_464),
            (RagequitHid, "A0C0L0U1", 56_024),
            (Link, "A0C0L0U0", 37_296),
        ] {
            assert_eq!(stmt_len(n, fl(f)), len, "{n:?} {f}");
        }
    }

    #[test]
    fn lengths_formula_every_set() {
        for &(n, f) in OP_TAGS.iter() {
            assert_eq!(stmt_len(n, f), formula(n, f), "{n:?} {f:?}");
        }
        // the generated layout (gen_set.py, covered by the pool ids' digest rows; Codex C-3) has the same lengths
        if HAS_POOL {
            assert_eq!(set::POOL_LAYOUT.len(), 31);
            for &(n, f) in OP_TAGS.iter() {
                let p = preimage(n, f);
                let row = set::POOL_LAYOUT
                    .iter()
                    .find(|r| r.0 == p)
                    .expect("a layout row");
                assert_eq!(
                    row.1.iter().map(|x| x.1).sum::<usize>(),
                    stmt_len(n, f),
                    "{p}"
                );
            }
        }
    }

    #[test]
    fn shared_lengths() {
        for c in [false, true] {
            for l in [false, true] {
                let f = |a| Flags { a, c, l, u: false };
                assert_eq!(
                    stmt_len(PoolName::Withdraw, f(true)),
                    stmt_len(PoolName::WithdrawCommit, f(false))
                );
            }
        }
        for u in [false, true] {
            let (c0, c1) = (
                Flags {
                    a: false,
                    c: false,
                    l: false,
                    u,
                },
                Flags {
                    a: false,
                    c: true,
                    l: false,
                    u,
                },
            );
            assert_eq!(
                stmt_len(PoolName::RagequitPub, c0),
                stmt_len(PoolName::RagequitPub, c1)
            );
            assert_eq!(
                stmt_len(PoolName::RagequitHid, c0),
                stmt_len(PoolName::RagequitHid, c1)
            );
            assert_eq!(
                stmt_len(PoolName::NoteIn, c0),
                stmt_len(PoolName::NoteIn, c1)
            );
        }
    }

    #[test]
    fn rows_have_no_pool_at_n2816() {
        #[cfg(feature = "set-n2816-kmax65536")]
        assert!(!HAS_POOL);
        if !HAS_POOL {
            assert!(rows().is_empty());
            assert_eq!((PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2), ([0; 32], [0; 32]));
            return;
        }
        let r = rows();
        for &(n, f) in OP_TAGS.iter() {
            for id in [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2] {
                assert!(r.contains(&(n.op(), id, stmt_len(n, f))));
            }
        }
        for (i, x) in r.iter().enumerate() {
            assert!(!r[..i].contains(x), "row {i} repeated");
            // op 17 under the tax pool ids only (PPX-0011), ops 20 to 22 under their own (SAU-0025), every other op under the
            // pool ids
            let ids = match x.0 {
                17 => [PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2],
                20 | 21 => [PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2],
                22 => [PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2],
                _ => [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2],
            };
            assert!(ids.contains(&x.1), "row {i}: its op's ids");
        }
        assert_ne!(PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2);
    }

    #[test]
    fn max_input_fits() {
        if HAS_POOL {
            assert!(aud2_variants().count() > 6, "ops 20 to 22 are in the bound");
            for (n, f) in variants() {
                assert!(
                    stmt_len(n, f) <= crate::MAX_INPUT - 5 - crate::MAX_PROOF_PQZH,
                    "{n:?} {f:?}"
                );
            }
        }
    }
}
