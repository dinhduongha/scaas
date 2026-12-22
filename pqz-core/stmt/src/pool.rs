// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The anonymity pool's statements (core section 7, PQP-0040, PQP-0041, PQP-0051). UNAUDITED.
//!
//! Ops 8-12 and 14 (op 15 is the pool self-test, pqz-ffi's; op 13 the Merkle hash; owner 2026-12-08), the four flag
//! letters `A<0|1>C<0|1>L<0|1>U<0|1>` (association proof, `CREATOR`, auditor link, auditor copy; a letter an op does
//! not vary on is 0, whatever the token's options), the 31 opTags `keccak256("SCAAS-PQZ-OP-POOL-<NAME>-<flags>-V1")`
//! (generated with the layouts by gen_set.py into the set's `rust/set.rs`, `POOL_OP_TAGS`), the statement lengths of
//! section 7.7 (header 192 bytes; `π` 48; a digest 64; `be8` 8; an `N`-vector `8N`; a `v` 128) and the rows
//! `(op, poolId, stmtLen)` the precompile's schedule is keyed by (PQP-0051).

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
/// the Merkle hash op (PQP-0054): no statement, no frame; byte 0 = 13 leaves `decode_input` (pqz-ffi's `merkle`)
pub const OP_POOL_MERKLE_HASH: u8 = 13;

/// whether `op` carries a pool statement (8-12, 14; op 15, the pool self-test, has none, nor op 13, the Merkle hash)
pub fn is_pool_op(op: u8) -> bool {
    matches!(op, 8..=12 | 14)
}

/// whether this set has the anonymity pool (gen_set.py; `n2816-kmax65536` has none)
pub const HAS_POOL: bool = set::HAS_POOL;
/// the pool ids of this set per `hashMatrix` (PQP-0051; zero without a pool)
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

    /// the letters the op varies on (PQP-0041)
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

/// every `(op, poolId, stmtLen)` of this set, both pool ids, sorted and deduplicated: the schedule's key (PQP-0051);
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

/// the generated layout of `(n, f)`'s statement (gen_set.py, `rust/set.rs`; empty without a pool): the ordered
/// `(field, bytes)` from offset 0, the header included
pub fn layout(n: PoolName, f: Flags) -> &'static [(&'static str, usize)] {
    let p = preimage(n, f);
    set::POOL_LAYOUT
        .iter()
        .find(|r| r.0 == p)
        .map_or(&[], |r| r.1)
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
        let (tn, tf) = OP_TAGS
            .iter()
            .copied()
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
            Body::WithdrawHidden(w) => (
                PoolName::WithdrawHidden,
                flags(false, w.v_memo_salt.is_some(), false, w.pk_a.is_some()),
            ),
            Body::NoteOut(o) => (
                PoolName::NoteOut,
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
        if !is_pool_id(&self.header.psid) {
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
            Body::WithdrawHidden(b) => {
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
                w.poly(&b.u, nv)?;
                w.poly(&b.v_r, 16)?;
                w.opt_v(&b.v_a)?;
            }
            Body::NoteOut(b) => {
                if b.pk_a.is_some() != b.v_a.is_some() {
                    return Err(Reject::OpTag);
                }
                w.fw(&b.pi)?;
                w.fw(&b.cw)?;
                w.poly(&b.pk_r, nv)?;
                w.opt_poly(&b.pk_a)?;
                w.poly(&b.u, nv)?;
                w.poly(&b.v_r, 16)?;
                w.opt_v(&b.v_a)?;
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
        }
        debug_assert_eq!(w.0.len(), stmt_len(n, f));
        Ok(w.0)
    }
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
    if !is_pool_id(&psid) {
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
        PoolName::WithdrawHidden => {
            let (pi, root, nf, change_leaf) = (r.fw()?, r.fw()?, r.fw()?, r.fw()?);
            let v_memo_salt = r.memo(f.c)?;
            let fee = r.be8();
            let pk_r = r.poly(nv)?;
            let pk_a = if f.u { Some(r.poly(nv)?) } else { None };
            let u = r.poly(nv)?;
            let v_r = r.v()?;
            let v_a = if f.u { Some(r.v()?) } else { None };
            Body::WithdrawHidden(WithdrawHidden {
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
            })
        }
        PoolName::NoteOut => {
            let (pi, cw) = (r.fw()?, r.fw()?);
            let pk_r = r.poly(nv)?;
            let pk_a = if f.u { Some(r.poly(nv)?) } else { None };
            let u = r.poly(nv)?;
            let v_r = r.v()?;
            let v_a = if f.u { Some(r.v()?) } else { None };
            Body::NoteOut(NoteOut {
                pi,
                cw,
                pk_r,
                pk_a,
                u,
                v_r,
                v_a,
            })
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
    };
    debug_assert!(r.0.is_empty());
    Ok(PoolStmt { header, body })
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
    /// field reads (here a frame that would hold an empty statement); op 18 the positive control of an unknown op (16 is
    /// the taxed payment's, 17 the taxed pool payout's)
    #[test]
    fn merkle_hash_op_leaves_the_frame_decoder() {
        for op in [OP_POOL_MERKLE_HASH, 18] {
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
        for (op, want) in [(OP_POOL_MERKLE_HASH, Reject::Op), (18, Reject::Input)] {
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
