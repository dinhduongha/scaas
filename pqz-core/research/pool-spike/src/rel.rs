// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool relations of the spike (working design, not a spec; research code, UNAUDITED):
//!   withdraw   (a) public amount, depth 32, association mode ALL, change note, context word; (b) + the association
//!              tree (the label as a leaf of a second depth-32 tree under `aspRoot`); (a') the hidden withdraw's step A
//!              (the amount behind c_w = H_cw(w_lo, w_hi, rho_w)); (e) the merged hidden withdraw (step A and the
//!              encryption of w of step B in one circuit)
//!   note_in    (c) R_NOTE_IN: the step-1 credit (u, v_t) under pk_pool opens to digits d < 16, the new leaf commits
//!              to v = sum d_i 16^i (two 32-bit limbs) and the public label
//!   note_out   (d) R_NOTE_OUT: c_w opens to w, and (u, v_R, v_a) encrypt w to pk_R and its auditor copy to pk_a with
//!              one (r, e1)
//! Note `(v, label, a, rho)`, `a = H_addr(nk)`, leaf `H_leaf(v_lo, v_hi, label, a, rho)`, `nf = H_nf(nk, rho)`. The
//! encryption rows are PQZ's (the crate's `R_DS` / `R_TX` legs: norms 36 / 164 / 64 at n2048-kmax1024).

use crate::cs::{sum, B, V};
use crate::hash::DEPTH;
use crate::hash::{self, Dom, D8, NO_DOM, TAG_ADDR, TAG_CW, TAG_LEAF, TAG_NF};
use pqzh_ligero::fq::Fq;
use pqzh_ligero::ring::{a_matrix, digits, Poly, DELTA, K};
use pqzh_ligero::set::{BETA_2, BETA_E, BETA_S};

/// The pool's transcript label: the first bytes of every pool statement (F-4). The copy seeds the crate's transcript
/// (`Tr::new`, label `SCAAS-PQZH-LIGERO-V1`), so the pool's own label leads the statement bytes; a product defines its
/// own transcript seed and `proofSystemId`.
pub const POOL_LABEL: &[u8] = b"SCAAS-POOL-LIGERO-SPIKE-V0";

/// One relation (F-2, F-4): its op (one per circuit, a fixed statement layout per op), the statement bytes, the circuit
/// for a witness, and a witness of the statement's shape (any values) from which the verifier builds its circuit, so
/// that the circuit follows the statement only.
pub trait Rel {
    type W;
    fn op(&self) -> u8;
    fn bytes(&self, m: Option<Mutant>) -> Vec<u8>;
    fn build(&self, w: &Self::W, ell: usize, m: Option<Mutant>) -> B;
    fn dummy(&self) -> Self::W;
}

/// A deliberately broken builder (mutation testing): each drops one binding the negative tests rely on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mutant {
    DropRoot,
    DropAsp,
    DropNf,
    DropLo,
    DropCtx,
    DropVRow,
    /// the nullifier's index from a free witness slot, not the path bits
    DropIdx,
    /// ragequit: the opened leaf not bound to the stored leaf
    DropLeaf,
    /// `Lineage`: the change note's owner a free witness, not the spender's address
    DropOwner,
    /// the ranges of the encryption's r and e1 left out (L1 / L2: the big groups' beta form; L0: their sparse ranges)
    DropBig,
    /// L3: the big group's sparse remainder left out of its norm
    DropRest,
    /// the change note's limbs without their 32-bit range (F-3)
    DropRange,
    /// the carry k without its 2-bit range (F-3)
    DropCarry,
    /// the high-limb equation of the conservation dropped (F-3)
    DropHi,
    /// the path bits without booleanity (F-3)
    DropBit,
    /// the path selection's copy of each bit unbound from the bit (A-4: a path-select constraint dropped)
    DropSel,
    /// the association leaf the raw label, not H_asp(label) (E-1)
    DropAspLeaf,
}

/// The pool's ragequit mode, a token-creation option (E-3, owner 2026-11-30).
/// `Lineage` (the default): a withdraw's change note keeps the spender as owner (no transfer to another owner inside
/// the pool), so every note stays in its owner's lineage; the depositor ragequits with its signature and the opening
/// with nk, and the nullifier is H_nf(nk || rho).
/// `Creator` (the option): the change note's owner is free; the nullifier is H_nf(rho), from the note secret its
/// creator holds, so the creator (the depositor UA) ragequits a note it created for another owner without that
/// owner's nk, and a ragequit and a withdraw of one note publish one nullifier (whichever lands first wins). Spend
/// authority on a withdraw stays the proof of nk in both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Lineage,
    Creator,
}

impl Mode {
    /// the op's mode bit: the option's circuits are other circuits (F-4)
    fn bit(self) -> u8 {
        match self {
            Mode::Lineage => 0,
            Mode::Creator => 0x10,
        }
    }
}

/// cheating witness values the honest builder would not produce (negative tests and mutants only)
#[derive(Clone, Default, Debug)]
pub struct Raw {
    /// the index a `DropIdx` builder puts into the nullifier
    pub nf_idx: Option<u64>,
    /// the change note's limbs as field values (F-3), the carry k, the committed path bits, the selection's copies
    pub change: Option<[Fq; 2]>,
    pub carry: Option<Fq>,
    pub bits: Option<Vec<Fq>>,
    pub sel: Option<Vec<Fq>>,
}

#[derive(Clone, Debug)]
pub struct Note {
    pub v: u64,
    pub label: D8,
    pub nk: D8,
    pub rho: D8,
}

pub fn limbs(x: u64) -> [Fq; 2] {
    [Fq(x & 0xffff_ffff), Fq(x >> 32)]
}

impl Note {
    /// the owner's address H_addr(nk): no pool constant, so one static address serves every pool
    pub fn addr(&self) -> D8 {
        hash::sponge(TAG_ADDR, &NO_DOM, &self.nk)
    }
    pub fn leaf(&self, pool: &Dom) -> D8 {
        leaf_of(pool, self.v, &self.label, &self.addr(), &self.rho)
    }
    /// the nullifier of the note at leaf `idx` of the pool's tree in the default mode `Lineage`: H_nf(nk || rho) with
    /// the pool's constant and the index (F-1, E-4)
    pub fn nf(&self, pool: &Dom, idx: u64) -> D8 {
        hash::sponge(
            TAG_NF,
            &hash::nf_dom(pool, idx),
            &[self.nk, self.rho].concat(),
        )
    }
    /// the nullifier in the option `Creator`: H_nf(rho), rho the note secret its creator chooses and delivers to the
    /// owner, so the creator's ragequit publishes the nullifier a withdraw would
    pub fn nf_creator(&self, pool: &Dom, idx: u64) -> D8 {
        hash::sponge(TAG_NF, &hash::nf_dom(pool, idx), &self.rho)
    }
    pub fn nf_in(&self, mode: Mode, pool: &Dom, idx: u64) -> D8 {
        match mode {
            Mode::Lineage => self.nf(pool, idx),
            Mode::Creator => self.nf_creator(pool, idx),
        }
    }
}

pub fn leaf_of(pool: &Dom, v: u64, label: &D8, a: &D8, rho: &D8) -> D8 {
    leaf_limbs(pool, limbs(v), label, a, rho)
}

/// the leaf of the value's limbs as field values (a cheat's non-canonical limbs)
pub fn leaf_limbs(pool: &Dom, v: [Fq; 2], label: &D8, a: &D8, rho: &D8) -> D8 {
    hash::sponge(TAG_LEAF, pool, &[&v[..], label, a, rho].concat())
}

/// E-1: the label of the pool's deposit number `n`, derived by the contract (unique; a hash output, so never the
/// empty leaf 0^8 but with negligible probability)
pub fn label_of(pool: &Dom, n: u64) -> D8 {
    hash::sponge(hash::TAG_LABEL, pool, &[Fq(n)])
}

/// E-1: the association tree's leaf of a label: a tagged hash, so the empty and the excluded value 0^8 is no label's
/// leaf
pub fn asp_leaf(pool: &Dom, label: &D8) -> D8 {
    hash::sponge(hash::TAG_ASP, pool, label)
}

/// E-2, the contract's association-root window (a model of the state rule the relation relies on): the last `WINDOW`
/// roots are accepted, and an exclusion voids every root before it (in-flight proofs against them are retried)
#[derive(Default)]
pub struct AspRoots {
    roots: std::collections::VecDeque<D8>,
}

impl AspRoots {
    pub const WINDOW: usize = 30;
    /// an admission's new root
    pub fn push(&mut self, r: D8) {
        if self.roots.len() == Self::WINDOW {
            self.roots.pop_front();
        }
        self.roots.push_back(r);
    }
    /// an exclusion's new root: the window restarts from it (every older root void, an exclusion epoch)
    pub fn exclude(&mut self, r: D8) {
        self.roots.clear();
        self.roots.push_back(r);
    }
    pub fn accepts(&self, r: &D8) -> bool {
        self.roots.contains(r)
    }
}

pub fn cw_of(pool: &Dom, w: u64, rho_w: &D8) -> D8 {
    hash::sponge(TAG_CW, pool, &[&limbs(w)[..], rho_w].concat())
}

/// a ciphertext's public side: one u, one v per leg under its key
#[derive(Clone)]
pub struct Ct {
    pub pks: Vec<Vec<Poly>>,
    pub u: Vec<Poly>,
    pub vs: Vec<Poly>,
}

/// its randomness: r, e1 (N each), e2 per leg (16)
#[derive(Clone)]
pub struct CtWit {
    pub r: Vec<i64>,
    pub e1: Vec<i64>,
    pub e2: Vec<Vec<i64>>,
}

impl CtWit {
    /// zeros of the shape of `c` (the verifier's circuit)
    pub fn zero(c: &Ct) -> CtWit {
        let n = pqzh_ligero::ring::N;
        CtWit {
            r: vec![0; n],
            e1: vec![0; n],
            e2: vec![vec![0; 16]; c.pks.len()],
        }
    }
}

#[derive(Clone)]
pub enum Amount {
    Public(u64),
    /// step A: c_w in the statement
    Committed(D8),
    /// merged: the encryption of w in the statement
    Encrypted(Ct),
}

#[derive(Clone)]
pub struct Withdraw {
    /// the pool's constant (E-4) and ragequit mode (E-3), from the contract's state
    pub pool: Dom,
    pub mode: Mode,
    pub root: D8,
    pub asp_root: Option<D8>,
    pub nf: D8,
    pub change: D8,
    pub amount: Amount,
    pub fee: u64,
    pub ctx: [u32; 8],
}

#[derive(Clone)]
pub struct WithdrawWit {
    pub note: Note,
    pub idx: u64,
    pub path: Vec<D8>,
    pub asp_idx: u64,
    pub asp_path: Vec<D8>,
    pub w: u64,
    pub rho_w: D8,
    pub ct: Option<CtWit>,
    pub change_v: u64,
    pub change_a: D8,
    pub change_rho: D8,
    pub raw: Raw,
}

#[derive(Clone)]
pub struct NoteIn {
    pub pool: Dom,
    pub ct: Ct,
    pub cm: D8,
    pub label: D8,
    pub ctx: [u32; 8],
}

#[derive(Clone)]
pub struct NoteInWit {
    pub v: u64,
    pub a: D8,
    pub rho: D8,
    pub ct: CtWit,
}

#[derive(Clone)]
pub struct NoteOut {
    pub pool: Dom,
    pub cw: D8,
    pub ct: Ct,
    pub ctx: [u32; 8],
}

#[derive(Clone)]
pub struct NoteOutWit {
    pub w: u64,
    pub rho_w: D8,
    pub ct: CtWit,
}

// ---- statement bytes (the transcript's input; field elements and coefficients as 8-byte big-endian words) ----

fn put(out: &mut Vec<u8>, xs: &[Fq]) {
    for x in xs {
        out.extend_from_slice(&x.0.to_be_bytes());
    }
}
fn put_polys(out: &mut Vec<u8>, ps: &[Poly], n: usize) {
    for p in ps {
        for &c in &p[..n] {
            out.extend_from_slice(&(c.rem_euclid(pqzh_ligero::fq::Q as i64) as u64).to_be_bytes());
        }
    }
}
fn put_ct(out: &mut Vec<u8>, c: &Ct) {
    for pk in &c.pks {
        put_polys(out, pk, 64);
    }
    put_polys(out, &c.u, 64);
    put_polys(out, &c.vs, 16);
}
/// the context word (recipient, amount, relayer, fee, chain, token, pool: the contract's typed digest) is bound by the
/// transcript: it is in the statement bytes, and no circuit row needs it (F-4)
fn put_ctx(out: &mut Vec<u8>, ctx: &[u32; 8], m: Option<Mutant>) {
    if m != Some(Mutant::DropCtx) {
        ctx.iter()
            .for_each(|x| out.extend_from_slice(&x.to_be_bytes()));
    }
}

impl Rel for Withdraw {
    type W = WithdrawWit;
    fn op(&self) -> u8 {
        (match (&self.amount, self.asp_root.is_some()) {
            (Amount::Public(_), false) => 0xa1,
            (Amount::Public(_), true) => 0xa2,
            (Amount::Committed(_), false) => 0xa5,
            (Amount::Committed(_), true) => 0xa7,
            (Amount::Encrypted(_), false) => 0xa6,
            (Amount::Encrypted(_), true) => 0xa8,
        }) | self.mode.bit()
    }
    fn bytes(&self, m: Option<Mutant>) -> Vec<u8> {
        let mut o = POOL_LABEL.to_vec();
        put(&mut o, &self.pool);
        put(&mut o, &self.root);
        if let Some(a) = &self.asp_root {
            put(&mut o, a);
        }
        put(&mut o, &self.nf);
        put(&mut o, &self.change);
        match &self.amount {
            Amount::Public(w) => o.extend_from_slice(&w.to_be_bytes()),
            Amount::Committed(c) => put(&mut o, c),
            Amount::Encrypted(c) => put_ct(&mut o, c),
        }
        o.extend_from_slice(&self.fee.to_be_bytes());
        put_ctx(&mut o, &self.ctx, m);
        o
    }
    fn build(&self, w: &WithdrawWit, ell: usize, m: Option<Mutant>) -> B {
        withdraw(self, w, ell, m)
    }
    fn dummy(&self) -> WithdrawWit {
        let z = [Fq::ZERO; 8];
        WithdrawWit {
            note: Note {
                v: 0,
                label: z,
                nk: z,
                rho: z,
            },
            idx: 0,
            path: vec![z; DEPTH],
            asp_idx: 0,
            asp_path: vec![z; DEPTH],
            w: 0,
            rho_w: z,
            ct: match &self.amount {
                Amount::Encrypted(c) => Some(CtWit::zero(c)),
                _ => None,
            },
            change_v: 0,
            change_a: z,
            change_rho: z,
            raw: Raw::default(),
        }
    }
}

impl NoteIn {
    pub const OP: u8 = 0xa3;
}

impl Rel for NoteIn {
    type W = NoteInWit;
    fn op(&self) -> u8 {
        Self::OP
    }
    fn bytes(&self, m: Option<Mutant>) -> Vec<u8> {
        let mut o = POOL_LABEL.to_vec();
        put(&mut o, &self.pool);
        put_ct(&mut o, &self.ct);
        put(&mut o, &self.cm);
        put(&mut o, &self.label);
        put_ctx(&mut o, &self.ctx, m);
        o
    }
    fn build(&self, w: &NoteInWit, ell: usize, m: Option<Mutant>) -> B {
        note_in(self, w, ell, m)
    }
    fn dummy(&self) -> NoteInWit {
        let z = [Fq::ZERO; 8];
        NoteInWit {
            v: 0,
            a: z,
            rho: z,
            ct: CtWit::zero(&self.ct),
        }
    }
}

impl NoteOut {
    pub const OP: u8 = 0xa4;
}

impl Rel for NoteOut {
    type W = NoteOutWit;
    fn op(&self) -> u8 {
        Self::OP
    }
    fn bytes(&self, m: Option<Mutant>) -> Vec<u8> {
        let mut o = POOL_LABEL.to_vec();
        put(&mut o, &self.pool);
        put(&mut o, &self.cw);
        put_ct(&mut o, &self.ct);
        put_ctx(&mut o, &self.ctx, m);
        o
    }
    fn build(&self, w: &NoteOutWit, ell: usize, m: Option<Mutant>) -> B {
        note_out(self, w, ell, m)
    }
    fn dummy(&self) -> NoteOutWit {
        NoteOutWit {
            w: 0,
            rho_w: [Fq::ZERO; 8],
            ct: CtWit::zero(&self.ct),
        }
    }
}

/// Ragequit (E-3, owner 2026-11-30): the depositor UA (its signature on top, checked by the contract, which also
/// pays to that UA's own account) opens a leaf it created, for itself or for another owner, without the owner's nk,
/// and publishes the note's nullifier, the one a withdraw would publish: whichever lands first pays the note.
/// Public: the pool's constant, the leaf index and the stored leaf (state), the label of the depositor's deposit
/// (state: label -> depositor UA), the nullifier, the payout (public amount, or its encryption to the depositor UA's
/// PQZ key and the auditor key), the context word.
#[derive(Clone)]
pub struct Ragequit {
    pub pool: Dom,
    pub mode: Mode,
    /// the depositor UA (bytes32): the signer, a PQ signing UA (CTR-PQZ-0012, owner 2026-11-30), and the payout's
    /// account; the contract checks that the label is this UA's deposit and verifies its signature
    pub depositor: [u8; 32],
    pub idx: u64,
    pub cm: D8,
    pub label: D8,
    pub nf: D8,
    pub payout: Amount,
    pub ctx: [u32; 8],
}

/// the opening: the value, the note secret rho, the payout's randomness, and in `Lineage` the depositor's own nk, in
/// `Creator` the owner's address a (the creator holds it, not the owner's nk)
#[derive(Clone)]
pub struct RagequitWit {
    pub v: u64,
    pub nk: D8,
    pub a: D8,
    pub rho: D8,
    pub ct: Option<CtWit>,
}

impl Rel for Ragequit {
    type W = RagequitWit;
    fn op(&self) -> u8 {
        (match self.payout {
            Amount::Public(_) => 0xa9,
            Amount::Encrypted(_) => 0xaa,
            Amount::Committed(_) => panic!("a ragequit pays a public or an encrypted amount"),
        }) | self.mode.bit()
    }
    fn bytes(&self, m: Option<Mutant>) -> Vec<u8> {
        let mut o = POOL_LABEL.to_vec();
        put(&mut o, &self.pool);
        o.extend_from_slice(&self.depositor);
        o.extend_from_slice(&self.idx.to_be_bytes());
        put(&mut o, &self.cm);
        put(&mut o, &self.label);
        put(&mut o, &self.nf);
        match &self.payout {
            Amount::Public(v) => o.extend_from_slice(&v.to_be_bytes()),
            Amount::Encrypted(c) => put_ct(&mut o, c),
            Amount::Committed(_) => unreachable!(),
        }
        put_ctx(&mut o, &self.ctx, m);
        o
    }
    fn build(&self, w: &RagequitWit, ell: usize, m: Option<Mutant>) -> B {
        ragequit(self, w, ell, m)
    }
    fn dummy(&self) -> RagequitWit {
        let z = [Fq::ZERO; 8];
        RagequitWit {
            v: 0,
            nk: z,
            a: z,
            rho: z,
            ct: match &self.payout {
                Amount::Encrypted(c) => Some(CtWit::zero(c)),
                _ => None,
            },
        }
    }
}

/// E-5: the amount a ciphertext's leg carries, from the randomness its sender re-derives from its seed (the
/// CTR-PQZ-0023 path): v - pk^T r - e2 = Delta d exactly, so no decryption and no secret key (the sink's and the
/// recipient's keys are not needed); a wallet restored from its seed recovers a hidden withdraw's w, then its change
pub fn recover_amount(ct: &Ct, leg: usize, w: &CtWit) -> u64 {
    use pqzh_ligero::ring::{dot_int, modq, polys};
    let r = polys(&w.r);
    let y = dot_int(
        &ct.pks[leg].iter().collect::<Vec<_>>(),
        &r.iter().collect::<Vec<_>>(),
    );
    (0..16).fold(0u64, |acc, i| {
        let x = modq(ct.vs[leg][i] - modq(y[i]) - w.e2[leg][i]);
        assert_eq!(x % DELTA, 0, "not this ciphertext's randomness");
        acc | ((x / DELTA) as u64) << (4 * i)
    })
}

// ---- gadgets ----

/// a value < 2^32 in a free slot with its 32 range bits
fn limb(b: &mut B, x: u64) -> V {
    let v = b.free(Fq(x));
    b.range(&v, 32, 0);
    v
}

/// 16 digits < 16 (Free slot + 4 bits each) and the two limbs they form
fn digit_limbs(b: &mut B, x: u64) -> (Vec<V>, V, V) {
    let ds: Vec<V> = digits(x)
        .iter()
        .map(|&d| {
            let v = b.free(Fq(d as u64));
            b.range(&v, 4, 0);
            v
        })
        .collect();
    let lim = |s: &[V]| {
        sum(&s
            .iter()
            .enumerate()
            .map(|(i, d)| d.scale(Fq(1 << (4 * i))))
            .collect::<Vec<_>>())
    };
    let (lo, hi) = (lim(&ds[..8]), lim(&ds[8..]));
    (ds, lo, hi)
}

/// u = A^T r + e1, v_x = pk_x^T r + e2_x + Delta d (k < 16) for every leg x, with the norms of r, e1, e2_x
fn enc(b: &mut B, ct: &Ct, w: &CtWit, ds: &[V], m: Option<Mutant>) {
    use crate::cs::Ring;
    // r and e1 (N values each) in the builder's layout (L1: big groups, the crate's), e2 (16 per leg) as small values
    b.big_range = m != Some(Mutant::DropBig);
    b.rest_norm = m != Some(Mutant::DropRest);
    let r = b.long(&w.r, BETA_S);
    let e1 = b.long(&w.e1, BETA_E);
    let x = r;
    let a = a_matrix();
    let rhs = |ps: &[Poly], kk: usize| {
        ps.iter()
            .flat_map(|p| p[..kk].iter().map(|&c| Fq::from_i64(c)))
            .collect()
    };
    b.rings.push(Ring {
        mat: (0..K)
            .map(|i| (0..K).map(|j| a[j * K + i]).collect())
            .collect(),
        kk: 64,
        x: x.clone(),
        extra: e1,
        rhs: rhs(&ct.u, 64),
    });
    for (leg, pk) in ct.pks.iter().enumerate() {
        let e2 = b.short(&w.e2[leg], BETA_2);
        if m == Some(Mutant::DropVRow) {
            continue;
        }
        let extra = (0..16)
            .map(|k| e2[k].lin(Fq::ONE, &ds[k], Fq(DELTA as u64)))
            .collect();
        b.rings.push(Ring {
            mat: vec![pk.clone()],
            kk: 16,
            x: x.clone(),
            extra,
            rhs: rhs(&ct.vs[leg..leg + 1], 16),
        });
    }
}

pub fn konst8(x: &D8) -> Vec<V> {
    x.iter().map(|&c| V::konst(c)).collect()
}

fn konst6(x: &Dom) -> Vec<V> {
    x.iter().map(|&c| V::konst(c)).collect()
}

// ---- relations ----

pub fn withdraw(s: &Withdraw, w: &WithdrawWit, ell: usize, m: Option<Mutant>) -> B {
    let mut b = B::new(ell);
    let n = &w.note;
    let nk = b.frees(&n.nk);
    let rho = b.frees(&n.rho);
    let label = b.frees(&n.label);
    let v = [limb(&mut b, n.v & 0xffff_ffff), limb(&mut b, n.v >> 32)];
    let pool = konst6(&s.pool);
    let a = b.sponge(TAG_ADDR, &konst6(&NO_DOM), &nk);
    let cm = b.sponge(TAG_LEAF, &pool, &[&v[..], &label, &a, &rho].concat());
    let (root, at) = {
        let bits: Vec<Fq> = w
            .raw
            .bits
            .clone()
            .unwrap_or_else(|| (0..DEPTH).map(|i| Fq((w.idx >> i) & 1)).collect());
        let sel = w.raw.sel.clone().unwrap_or_else(|| bits.clone());
        b.path_with(
            &cm,
            &bits,
            &sel,
            &w.path,
            m == Some(Mutant::DropBit),
            m == Some(Mutant::DropSel),
        )
    };
    if m != Some(Mutant::DropRoot) {
        b.eq_pub8(&root, &s.root);
    }
    // the nullifier's domain: the pool's constant, the leaf index (the committed path bits' form) added to word 0
    let at = if m == Some(Mutant::DropIdx) {
        b.free(Fq(w.raw.nf_idx.unwrap_or(w.idx)))
    } else {
        at
    };
    let mut nfd = pool.clone();
    nfd[0] = nfd[0].add(&at);
    let nf_in: Vec<V> = match s.mode {
        Mode::Lineage => [&nk[..], &rho].concat(),
        Mode::Creator => rho.clone(),
    };
    let nf = b.sponge(TAG_NF, &nfd, &nf_in);
    if m != Some(Mutant::DropNf) {
        b.eq_pub8(&nf, &s.nf);
    }
    if let Some(ar) = &s.asp_root {
        let (r, _) = {
            // E-1: the association leaf is H_asp(label), never the raw label
            let leaf = if m == Some(Mutant::DropAspLeaf) {
                label.clone()
            } else {
                b.sponge(hash::TAG_ASP, &pool, &label)
            };
            b.path(&leaf, w.asp_idx, &w.asp_path)
        };
        if m != Some(Mutant::DropAsp) {
            b.eq_pub8(&r, ar);
        }
    }
    let wl: [V; 2] = match &s.amount {
        Amount::Public(x) => limbs(*x).map(V::konst),
        Amount::Committed(c) => {
            let l = [limb(&mut b, w.w & 0xffff_ffff), limb(&mut b, w.w >> 32)];
            let rw = b.frees(&w.rho_w);
            let h = b.sponge(TAG_CW, &pool, &[&l[..], &rw].concat());
            b.eq_pub8(&h, c);
            l
        }
        Amount::Encrypted(ct) => {
            let (ds, lo, hi) = digit_limbs(&mut b, w.w);
            enc(
                &mut b,
                ct,
                w.ct.as_ref().expect("ciphertext witness"),
                &ds,
                m,
            );
            [lo, hi]
        }
    };
    let c = w.raw.change.unwrap_or(limbs(w.change_v)).map(|x| {
        let v = b.free(x);
        if m != Some(Mutant::DropRange) {
            b.range(&v, 32, 0);
        }
        v
    });
    // v_lo + 2^32 k = w_lo + fee_lo + c_lo; v_hi = w_hi + fee_hi + c_hi + k; k in {0, 1, 2, 3} (all sums < 2^35 < q)
    let fl = limbs(s.fee);
    let lo = (w.w & 0xffff_ffff) + (s.fee & 0xffff_ffff) + (w.change_v & 0xffff_ffff);
    let k = b.free(w.raw.carry.unwrap_or(Fq(lo >> 32)));
    if m != Some(Mutant::DropCarry) {
        b.range(&k, 2, 0);
    }
    if m != Some(Mutant::DropLo) {
        b.eq(
            &v[0].add(&k.scale(Fq(1 << 32))),
            &wl[0].add(&c[0]).addc(fl[0]),
        );
    }
    if m != Some(Mutant::DropHi) {
        b.eq(&v[1], &wl[1].add(&c[1]).add(&k).addc(fl[1]));
    }
    // Lineage (the default, E-3): the change note's owner is the spender's address, so a note never moves to another
    // owner inside the pool; Creator: any owner
    let a2 = if s.mode == Mode::Lineage && m != Some(Mutant::DropOwner) {
        a.clone()
    } else {
        b.frees(&w.change_a)
    };
    let rho2 = b.frees(&w.change_rho);
    let cm2 = b.sponge(TAG_LEAF, &pool, &[&c[..], &label, &a2, &rho2].concat());
    b.eq_pub8(&cm2, &s.change);
    b
}

pub fn note_in(s: &NoteIn, w: &NoteInWit, ell: usize, m: Option<Mutant>) -> B {
    let mut b = B::new(ell);
    let (ds, lo, hi) = digit_limbs(&mut b, w.v);
    enc(&mut b, &s.ct, &w.ct, &ds, m);
    let a = b.frees(&w.a);
    let rho = b.frees(&w.rho);
    let cm = b.sponge(
        TAG_LEAF,
        &konst6(&s.pool),
        &[&[lo, hi][..], &konst8(&s.label), &a, &rho].concat(),
    );
    b.eq_pub8(&cm, &s.cm);
    b
}

pub fn note_out(s: &NoteOut, w: &NoteOutWit, ell: usize, m: Option<Mutant>) -> B {
    let mut b = B::new(ell);
    let (ds, lo, hi) = digit_limbs(&mut b, w.w);
    enc(&mut b, &s.ct, &w.ct, &ds, m);
    let rw = b.frees(&w.rho_w);
    let h = b.sponge(TAG_CW, &konst6(&s.pool), &[&[lo, hi][..], &rw].concat());
    b.eq_pub8(&h, &s.cw);
    b
}

pub fn ragequit(s: &Ragequit, w: &RagequitWit, ell: usize, m: Option<Mutant>) -> B {
    let mut b = B::new(ell);
    let pool = konst6(&s.pool);
    let nk = b.frees(&w.nk);
    let a = match s.mode {
        Mode::Lineage => b.sponge(TAG_ADDR, &konst6(&NO_DOM), &nk),
        Mode::Creator => b.frees(&w.a),
    };
    let rho = b.frees(&w.rho);
    let v: [V; 2] = match &s.payout {
        Amount::Public(x) => limbs(*x).map(V::konst),
        Amount::Encrypted(ct) => {
            let (ds, lo, hi) = digit_limbs(&mut b, w.v);
            enc(
                &mut b,
                ct,
                w.ct.as_ref().expect("ciphertext witness"),
                &ds,
                m,
            );
            [lo, hi]
        }
        Amount::Committed(_) => unreachable!(),
    };
    let cm = b.sponge(
        TAG_LEAF,
        &pool,
        &[&v[..], &konst8(&s.label), &a, &rho].concat(),
    );
    if m != Some(Mutant::DropLeaf) {
        b.eq_pub8(&cm, &s.cm);
    }
    let mut nfd = pool;
    nfd[0] = nfd[0].addc(Fq(s.idx));
    let nf_in: Vec<V> = match s.mode {
        Mode::Lineage => [&nk[..], &rho].concat(),
        Mode::Creator => rho.clone(),
    };
    let nf = b.sponge(TAG_NF, &nfd, &nf_in);
    if m != Some(Mutant::DropNf) {
        b.eq_pub8(&nf, &s.nf);
    }
    b
}

// ---- fixtures (deterministic) ----

pub mod fixture {
    use super::*;
    use crate::hash::{expand, Tree};
    use pqzh_ligero::client::{keygen, Rng};
    use pqzh_ligero::ring::{encrypt, polys, N};

    pub fn d8(tag: &str, i: u64) -> D8 {
        expand(&[tag.as_bytes(), &i.to_be_bytes()].concat(), 8)
            .try_into()
            .unwrap()
    }

    /// the fixtures' pool (E-4: its constant from the chain and the token) and a second pool
    pub fn pool_dom() -> Dom {
        hash::pool_dom(&[0x76; 32], &[0x22; 20])
    }
    pub fn other_pool_dom() -> Dom {
        hash::pool_dom(&[0x76; 32], &[0x23; 20])
    }

    pub fn note(i: u64, v: u64) -> Note {
        Note {
            v,
            label: label_of(&pool_dom(), i),
            nk: d8("nk", i),
            rho: d8("rho", i),
        }
    }

    /// the pool tree with 6 deposits; the spent note at index 5 (bits 101); the association tree of their labels
    pub struct Pool {
        pub tree: Tree,
        pub asp: Tree,
        pub notes: Vec<Note>,
    }

    pub fn pool() -> Pool {
        let notes: Vec<Note> = (0..6)
            .map(|i| note(i, 1_000_000_007 * (i + 1) + (1 << 40)))
            .collect();
        let mut tree = Tree::new();
        let mut asp = Tree::new();
        for n in &notes {
            tree.insert(n.leaf(&pool_dom()));
            asp.insert(asp_leaf(&pool_dom(), &n.label));
        }
        Pool { tree, asp, notes }
    }

    /// a uniform key (the pool sink's pk_pool: expanded from a seed, no known secret)
    pub fn uniform_pk(rng: &mut Rng) -> Vec<Poly> {
        let q = pqzh_ligero::fq::Q;
        (0..K)
            .map(|_| std::array::from_fn(|_| pqzh_ligero::ring::centre(rng.next() % q)))
            .collect()
    }

    /// the encryption of x to the keys with the given randomness
    pub fn encrypt_with(pks: Vec<Vec<Poly>>, x: u64, w: &CtWit) -> Ct {
        let refs: Vec<&Vec<Poly>> = pks.iter().collect();
        let msgs = vec![digits(x); pks.len()];
        let (u, vs) = encrypt(&refs, &msgs, &polys(&w.r), &polys(&w.e1), &w.e2);
        Ct { pks, u, vs }
    }

    /// an honest encryption of x to the keys (one shared r, e1)
    pub fn encrypt_to(rng: &mut Rng, pks: Vec<Vec<Poly>>, x: u64) -> (Ct, CtWit) {
        let r = rng.short(N, 1, BETA_S as i64);
        let e1 = rng.short(N, 20, BETA_E as i64);
        let e2: Vec<Vec<i64>> = pks
            .iter()
            .map(|_| rng.short(16, 20, BETA_2 as i64))
            .collect();
        let refs: Vec<&Vec<Poly>> = pks.iter().collect();
        let msgs = vec![digits(x); pks.len()];
        let (u, vs) = encrypt(&refs, &msgs, &polys(&r), &polys(&e1), &e2);
        (Ct { pks, u, vs }, CtWit { r, e1, e2 })
    }

    pub const CTX: [u32; 8] = [0x0102_0304, 5, 6, 7, 8, 9, 10, 0xdead_beef];

    /// (a), (b), (a'), (e): spend note 5 of `pool()`, withdraw w with fee 7 and the rest as change
    pub fn withdraw(asp: bool, mode: u8) -> (Withdraw, WithdrawWit) {
        let p = pool();
        let n = p.notes[5].clone();
        let (w, fee) = (123_456_789_012u64, 7u64);
        let change_v = n.v - w - fee;
        // Lineage: the change note keeps the spender as owner
        let (change_a, change_rho, rho_w) = (n.addr(), d8("rho2", 0), d8("rhow", 0));
        let mut rng = Rng::new();
        let (amount, ct) = match mode {
            0 => (Amount::Public(w), None),
            1 => (Amount::Committed(cw_of(&pool_dom(), w, &rho_w)), None),
            _ => {
                let pks = vec![keygen(&mut rng).pk, keygen(&mut rng).pk];
                let (ct, cw) = encrypt_to(&mut rng, pks, w);
                (Amount::Encrypted(ct), Some(cw))
            }
        };
        let s = Withdraw {
            pool: pool_dom(),
            mode: Mode::Lineage,
            root: p.tree.root,
            asp_root: asp.then_some(p.asp.root),
            nf: n.nf(&pool_dom(), 5),
            change: leaf_of(&pool_dom(), change_v, &n.label, &change_a, &change_rho),
            amount,
            fee,
            ctx: CTX,
        };
        let wit = WithdrawWit {
            idx: 5,
            path: p.tree.path(5),
            asp_idx: 5,
            asp_path: p.asp.path(5),
            w,
            rho_w,
            ct,
            change_v,
            change_a,
            change_rho,
            note: n,
            raw: Raw::default(),
        };
        (s, wit)
    }

    /// the withdraw `(s, w)` in the option `Creator` (its nullifier H_nf(rho))
    pub fn as_creator(mut s: Withdraw, w: &WithdrawWit) -> Withdraw {
        s.mode = Mode::Creator;
        s.nf = w.note.nf_creator(&s.pool, w.idx);
        s
    }

    /// the depositor of note `i` of `pool()` ragequits it in `mode`: a public payout (`hidden` false) or the payout
    /// encrypted to its own key and the auditor's (`Lineage`: the pool's notes are self-deposits, the depositor holds
    /// nk; `Creator`: the witness has the owner's address and rho, no nk)
    pub fn ragequit(i: usize, hidden: bool, mode: Mode) -> (Ragequit, RagequitWit) {
        let p = pool();
        let n = &p.notes[i];
        let mut rng = Rng::new();
        let (payout, ct) = if hidden {
            let pks = vec![keygen(&mut rng).pk, keygen(&mut rng).pk];
            let (ct, cw) = encrypt_to(&mut rng, pks, n.v);
            (Amount::Encrypted(ct), Some(cw))
        } else {
            (Amount::Public(n.v), None)
        };
        (
            Ragequit {
                pool: pool_dom(),
                mode,
                depositor: [0x44; 32],
                idx: i as u64,
                cm: p.tree.leaves[i],
                label: n.label,
                nf: n.nf_in(mode, &pool_dom(), i as u64),
                payout,
                ctx: CTX,
            },
            RagequitWit {
                v: n.v,
                nk: match mode {
                    Mode::Lineage => n.nk,
                    Mode::Creator => [Fq::ZERO; 8],
                },
                a: n.addr(),
                rho: n.rho,
                ct,
            },
        )
    }

    /// (c): a step-1 credit of v to the uniform pk_pool, and the new leaf
    pub fn note_in() -> (NoteIn, NoteInWit) {
        let mut rng = Rng::new();
        let v = 987_654_321_987u64;
        let pk = uniform_pk(&mut rng);
        let (ct, cw) = encrypt_to(&mut rng, vec![pk], v);
        let (label, a, rho) = (label_of(&pool_dom(), 6), d8("a-in", 0), d8("rho-in", 0));
        let s = NoteIn {
            pool: pool_dom(),
            ct,
            cm: leaf_of(&pool_dom(), v, &label, &a, &rho),
            label,
            ctx: CTX,
        };
        (s, NoteInWit { v, a, rho, ct: cw })
    }

    /// (d): c_w of w, and its encryption to pk_R with the auditor copy under pk_a
    pub fn note_out() -> (NoteOut, NoteOutWit) {
        let mut rng = Rng::new();
        let w = 123_456_789_012u64;
        let rho_w = d8("rhow", 0);
        let pks = vec![keygen(&mut rng).pk, keygen(&mut rng).pk];
        let (ct, cw) = encrypt_to(&mut rng, pks, w);
        (
            NoteOut {
                pool: pool_dom(),
                cw: cw_of(&pool_dom(), w, &rho_w),
                ct,
                ctx: CTX,
            },
            NoteOutWit { w, rho_w, ct: cw },
        )
    }

    /// F-3: the inflation bindings' cheats, in field values (`Raw`)
    pub mod cheat {
        use super::*;
        use crate::hash::Tree;

        /// withdraw v + 1 from a note of v, the change q - 1 - fee (in range as two limbs): conservation holds mod q
        /// only, with a carry k that is a field element, not 0..3
        pub fn carry_cheat() -> (Withdraw, WithdrawWit) {
            let (mut s, mut w) = withdraw(false, 0);
            let q = pqzh_ligero::fq::Q;
            let v = w.note.v;
            w.w = v + 1;
            s.amount = Amount::Public(w.w);
            w.change_v = q - 1 - s.fee;
            let lim = |x: u64| [x & 0xffff_ffff, x >> 32];
            let (vl, wl, fl, cl) = (lim(v), lim(w.w), lim(s.fee), lim(w.change_v));
            let k = (Fq(wl[0]) + Fq(fl[0]) + Fq(cl[0]) - Fq(vl[0])) * Fq(1 << 32).inv();
            w.raw.carry = Some(k);
            s.change = leaf_of(
                &s.pool,
                w.change_v,
                &w.note.label,
                &w.change_a,
                &w.change_rho,
            );
            (s, w)
        }

        /// the change with its low limb at 2^32 + c_lo and its high limb c_hi - 1 (the same integer; a limb out of range)
        pub fn limb_cheat() -> (Withdraw, WithdrawWit) {
            let (mut s, mut w) = withdraw(false, 0);
            let c = limbs(w.change_v);
            let lo = (w.w & 0xffff_ffff) + (s.fee & 0xffff_ffff) + (w.change_v & 0xffff_ffff);
            let ch = [c[0] + Fq(1 << 32), c[1] - Fq::ONE];
            w.raw = Raw {
                change: Some(ch),
                carry: Some(Fq((lo >> 32) + 1)),
                ..Raw::default()
            };
            s.change = leaf_limbs(&s.pool, ch, &w.note.label, &w.change_a, &w.change_rho);
            (s, w)
        }

        /// the change's high limb + 1: 2^32 units more than conservation allows
        pub fn hi_cheat() -> (Withdraw, WithdrawWit) {
            let (mut s, mut w) = withdraw(false, 0);
            let c = limbs(w.change_v);
            let ch = [c[0], c[1] + Fq::ONE];
            w.raw.change = Some(ch);
            s.change = leaf_limbs(&s.pool, ch, &w.note.label, &w.change_a, &w.change_rho);
            (s, w)
        }

        /// a tree whose leaves 4 and 5 are one note (so the sibling at level 0 equals the current node), and the spend
        /// of leaf 5 with path bit b_0 = 2: the root still holds, the index form is 6, a third nullifier for two leaves
        pub fn bit_cheat() -> (Withdraw, WithdrawWit) {
            let (mut s, mut w) = withdraw(false, 0);
            let p = pool();
            let mut t = Tree::new();
            for n in &p.notes[..4] {
                t.insert(n.leaf(&s.pool));
            }
            t.insert(w.note.leaf(&s.pool));
            t.insert(w.note.leaf(&s.pool));
            s.root = t.root;
            w.path = t.path(5);
            let mut bits: Vec<Fq> = (0..32).map(|i| Fq((5 >> i) & 1)).collect();
            bits[0] = Fq(2);
            w.raw.bits = Some(bits);
            s.nf = w.note.nf(&s.pool, 6);
            (s, w)
        }

        /// the honest spend of leaf 5 in `bit_cheat`'s tree (its positive control)
        pub fn bit_control() -> (Withdraw, WithdrawWit) {
            let (mut s, mut w) = bit_cheat();
            w.raw.bits = None;
            s.nf = w.note.nf(&s.pool, 5);
            (s, w)
        }

        /// the path selected by the bits of 5 (the true position) while the committed index bits say 4: a second
        /// nullifier for the leaf
        pub fn sel_cheat() -> (Withdraw, WithdrawWit) {
            let (mut s, mut w) = withdraw(false, 0);
            w.raw.sel = Some((0..32).map(|i| Fq((5 >> i) & 1)).collect());
            w.raw.bits = Some((0..32).map(|i| Fq((4 >> i) & 1)).collect());
            s.nf = w.note.nf(&s.pool, 4);
            (s, w)
        }

        /// R_NOTE_OUT with e1 zero but its last k coefficients at the bound, the ciphertext recomputed: each value in
        /// range, the l2 norm k B^2 (k = 1: the positive control; k = 2: over the bound, refused by the norm only; at
        /// L3 those values are the group's sparse remainder)
        pub fn e1_tail(k: usize) -> (NoteOut, NoteOutWit) {
            let (mut s, mut w) = note_out();
            w.ct.e1 = vec![0; N];
            for x in &mut w.ct.e1[N - k..] {
                *x = BETA_E as i64;
            }
            s.ct = encrypt_with(s.ct.pks.clone(), w.w, &w.ct);
            (s, w)
        }
    }
}
