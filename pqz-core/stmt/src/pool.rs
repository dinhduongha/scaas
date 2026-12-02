// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The anonymity pool's statements (core section 7, PQP-40, PQP-41, PQP-51). UNAUDITED.
//!
//! Ops 8-14, the four flag letters `A<0|1>C<0|1>L<0|1>U<0|1>` (association proof, `CREATOR`, auditor link, auditor
//! copy; a letter an op does not vary on is 0, whatever the token's options), the 31 opTags
//! `keccak256("SCAAS-PQZ-OP-POOL-<NAME>-<flags>-V1")` (generated with the layouts by gen_set.py into the set's
//! `rust/set.rs`, `POOL_OP_TAGS`), the statement lengths of section 7.7 (header 192 bytes; `π` 48; a digest 64; `be8`
//! 8; an `N`-vector `8N`; a `v` 128) and the rows `(op, poolId, stmtLen)` the precompile's schedule is keyed by (PQP-51).

use crate::{set, Word};
use alloc::string::String;
use alloc::vec::Vec;

pub const OP_POOL_NOTE_IN: u8 = 8;
pub const OP_POOL_WITHDRAW: u8 = 9;
pub const OP_POOL_WITHDRAW_HIDDEN: u8 = 10;
pub const OP_POOL_NOTE_OUT: u8 = 11;
pub const OP_POOL_RAGEQUIT: u8 = 12;
pub const OP_POOL_SELFTEST: u8 = 13;
pub const OP_POOL_LINK: u8 = 14;

/// whether this set has the anonymity pool (gen_set.py; `n2816-kmax65536` has none)
pub const HAS_POOL: bool = set::HAS_POOL;
/// the pool ids of this set per `hashMatrix` (PQP-51; zero without a pool)
pub const PQZH_POOL_ID_MDS: Word = set::PQZH_POOL_ID_MDS;
pub const PQZH_POOL_ID_P2: Word = set::PQZH_POOL_ID_P2;
/// the labels the ids hash
pub const PQZH_POOL_LABEL_MDS: &str = set::PQZH_POOL_LABEL_MDS;
pub const PQZH_POOL_LABEL_P2: &str = set::PQZH_POOL_LABEL_P2;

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

/// the pool relations' `<NAME>`s (PQP-41)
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
}

impl PoolName {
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

    pub const fn op(self) -> u8 {
        match self {
            PoolName::NoteIn => OP_POOL_NOTE_IN,
            PoolName::Withdraw | PoolName::WithdrawCommit => OP_POOL_WITHDRAW,
            PoolName::WithdrawHidden => OP_POOL_WITHDRAW_HIDDEN,
            PoolName::NoteOut => OP_POOL_NOTE_OUT,
            PoolName::RagequitPub | PoolName::RagequitHid => OP_POOL_RAGEQUIT,
            PoolName::Link => OP_POOL_LINK,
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
        }
    }

    /// the letters the op varies on (PQP-41)
    pub const fn varies(self) -> Flags {
        match self {
            PoolName::NoteIn | PoolName::RagequitPub => flags(false, true, false, false),
            PoolName::Withdraw | PoolName::WithdrawCommit => flags(true, true, true, false),
            PoolName::WithdrawHidden | PoolName::RagequitHid => flags(false, true, false, true),
            PoolName::NoteOut => flags(false, false, false, true),
            PoolName::Link => flags(false, false, false, false),
        }
    }

    /// the op's variant for a token's options: every letter the op does not vary on set to 0
    pub const fn norm(self, f: Flags) -> Flags {
        let v = self.varies();
        flags(f.a && v.a, f.c && v.c, f.l && v.l, f.u && v.u)
    }
}

/// the 31 variants (PQP-41's order: per `<NAME>`, the varying letters counted up in the order A, C, L, U)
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

/// `keccak256(preimage(n, f))` (the generated table, every set)
pub fn op_tag(n: PoolName, f: Flags) -> Word {
    let p = preimage(n, f);
    set::POOL_OP_TAGS
        .iter()
        .find(|r| r.0 == p)
        .expect("one of the 31 preimages")
        .1
}

/// the `(NAME, flags)` whose opTag `tag` is, under op `op`; `None` for another op's tag or an unknown word
pub fn from_op_tag(op: u8, tag: &Word) -> Option<(PoolName, Flags)> {
    OP_TAGS
        .iter()
        .copied()
        .find(|&(n, f)| n.op() == op && op_tag(n, f) == *tag)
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
        }
}

/// every `(op, poolId, stmtLen)` of this set, both pool ids, sorted and deduplicated: the schedule's key (PQP-51);
/// empty without a pool
pub fn rows() -> Vec<(u8, Word, usize)> {
    let mut out = Vec::new();
    if HAS_POOL {
        for &(n, f) in OP_TAGS.iter() {
            for id in [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2] {
                out.push((n.op(), id, stmt_len(n, f)));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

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
            // a letter the op does not vary on is 0, whatever the token's options (PQP-41)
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
        assert_eq!((OP_POOL_SELFTEST, OP_POOL_LINK), (13, 14));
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
            assert!(x.1 == PQZH_POOL_ID_MDS || x.1 == PQZH_POOL_ID_P2);
        }
        assert_ne!(PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2);
    }

    #[test]
    fn max_input_fits() {
        if HAS_POOL {
            for &(n, f) in OP_TAGS.iter() {
                assert!(
                    stmt_len(n, f) <= crate::MAX_INPUT - 5 - crate::MAX_PROOF_PQZH,
                    "{n:?} {f:?}"
                );
            }
        }
    }
}
