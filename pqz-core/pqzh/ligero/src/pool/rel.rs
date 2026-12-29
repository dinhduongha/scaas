// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool relations (core §7; PQP-0040, PQP-0052). Each circuit is built from its statement: the verifier's with a zero
//! witness of the statement's shape, the prover's with its witness, the same rows and constraints either way (a
//! witness value never changes the circuit's shape). Q1's prover ([`prove`]), Q2's verifier ([`verify`]) and Q3's
//! deterministic test-hooks prover ([`prove_cheat`]) with its cheat hooks (`hooks.rs`). Op 9 (`WITHDRAW`,
//! `WITHDRAW-COMMIT`) under `LINEAGE` (`C0`) and `CREATOR` (`C1`, PQP-0033) with association (`A1`) and link (`L1`);
//! op 8 (`NOTE-IN`, `R_NOTE_IN`) under `C0` and `C1`; op 10 (`WITHDRAW-HIDDEN`, §7.4: op 9's circuit with the payout
//! hidden) at `C0/C1 × U0/U1`; op 11 (`NOTE-OUT`, `R_NOTE_OUT`, step B) at `U0/U1`; op 12 (`RAGEQUIT-PUB`,
//! `RAGEQUIT-HID`) at `C0/C1` (`HID` at `U0/U1`); op 14 (`LINK`); op 17 (`NOTE-OUT-TAX*`, `tax.rs`). Ops 20, 21 and
//! 22 are ops 11, 10 and 17 with the second auditor's copy (SAU-0026, SAU-0028). UNAUDITED.

use pqz_stmt::pool::{
    decode_pool, from_op_tag, op_tag, variants, Amount, Body, Flags, Header, Link, NoteIn, NoteOut,
    NoteOutTax, Payout, PoolName, PoolStmt, Ragequit, SecondCopy, TaxLeg, Withdraw, WithdrawHidden,
    OP_POOL_NOTE_OUT_TAX, OP_POOL_NOTE_OUT_TAX_AUD2, OP_TAGS, PQZH_POOL_AUD2_ID_MDS,
    PQZH_POOL_AUD2_ID_P2, PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2, PQZH_POOL_TAX_AUD2_ID_MDS,
    PQZH_POOL_TAX_AUD2_ID_P2, PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2,
};
use pqz_stmt::tax::TaxBlock;
use pqz_stmt::Word;

use super::circuit_cache::{self, CircuitCacheError};
use super::cs::{CachedCircuit, Layout, NoVal, Pass, Val, B, V};
use super::gadgets::{addr, ivk, nf_creator, spend_image};
use super::gadgets::{
    conserve, eq8, eq_pub8, frees8, idx_bits, konst6, leaf, limb, nf_lineage, path32, precommit,
    sponge, tcompress,
};
use super::gadgets::{digits16, enc_leg, enc_u, enc_v};
use super::hash::{self as h, Dom, PoolMatrix, D8, DEPTH};
use super::hash::{TAG_ADDR, TAG_ASP, TAG_CW, TAG_IVK, TAG_LABEL, TAG_LINK, TAG_PRE, TAG_SPEND};
use super::hash::{TAG_COMMIT, TAG_PAD, TAG_RHO_NEXT};
use super::tax::{note_out_tax, refusal, NoteOutTaxWit, TaxGroupWit, TaxLegWit};
use crate::fq::Fq;
use crate::ligero::{prove_rows, verify_circuit, Params};
use crate::ring::{centre, Poly, D, N};
use crate::set::{BETA_2, BETA_E, BETA_S};
use crate::transcript::Seed;
use crate::Oom;
use crate::Wipe;
use std::sync::atomic::{AtomicU64, Ordering};

const M32: u64 = 0xffff_ffff;
/// op 8, `NOTE-IN`
const OP_NOTE_IN: u8 = 8;
/// op 12, `RAGEQUIT`
const OP_RAGEQUIT: u8 = 12;

/// the token's matrix from the statement's pool id (PQP-0051) or tax pool id (PPX-0011), with the second auditor or
/// without (SAU-0025); which op an id serves is the decoder's
pub fn matrix(psid: &Word) -> Option<PoolMatrix> {
    let mds = [
        PQZH_POOL_ID_MDS,
        PQZH_POOL_TAX_ID_MDS,
        PQZH_POOL_AUD2_ID_MDS,
        PQZH_POOL_TAX_AUD2_ID_MDS,
    ];
    let p2 = [
        PQZH_POOL_ID_P2,
        PQZH_POOL_TAX_ID_P2,
        PQZH_POOL_AUD2_ID_P2,
        PQZH_POOL_TAX_AUD2_ID_P2,
    ];
    if mds.contains(psid) {
        Some(PoolMatrix::Mds)
    } else if p2.contains(psid) {
        Some(PoolMatrix::P2)
    } else {
        None
    }
}

/// a statement digest as field words (the decoder checked each `< q`)
pub fn d8(x: &[u64; 8]) -> D8 {
    x.map(Fq)
}

/// the pool constant `π` as field words
pub fn dom(x: &[u64; 6]) -> Dom {
    x.map(Fq)
}

/// a public integer's two 32-bit limbs as constants
fn pub_limbs<X: Val>(x: u64) -> [V<X>; 2] {
    [V::konst(Fq(x & M32)), V::konst(Fq(x >> 32))]
}

/// an integer's two limbs, each in its ranged slot
fn limbs<X: Val>(b: &mut B<X>, x: u64) -> [V<X>; 2] {
    [limb(b, Fq(x & M32)), limb(b, Fq(x >> 32))]
}

/// word 0 plus one: a cheat's other value (never in a production build: every use is behind `cheat!`)
#[allow(dead_code)]
fn bump<X: Val>(x: &[X; 8]) -> [X; 8] {
    let mut y = *x;
    y[0] = y[0].add_const(Fq::ONE);
    y
}

/// PQP-0011's spend keys: the spend secret `ask`, the nullifier key `nk` and the address's diversifier `d_k`
#[derive(Clone)]
pub struct Keys {
    pub ask: D8,
    pub nk: D8,
    pub d_k: D8,
}

impl Keys {
    /// `ak = H_13(ask)`
    pub fn ak(&self, m: PoolMatrix) -> D8 {
        h::sponge(m, TAG_SPEND, &[Fq::ZERO; 6], &self.ask)
    }
    /// `o = C_14(ak, nk)`
    pub fn o(&self, m: PoolMatrix) -> D8 {
        h::tcompress(m, TAG_IVK, &[Fq::ZERO; 6], &self.ak(m), &self.nk)
    }
    /// the address `a = C_3(o, d_k)`
    pub fn addr(&self, m: PoolMatrix) -> D8 {
        h::tcompress(m, TAG_ADDR, &[Fq::ZERO; 6], &self.o(m), &self.d_k)
    }
}

/// a change (PQP-0033): kept (owner `a`; `ρ′` free from a `β = 0` note, `H_8(ρ)` from a `β = 1` note: `rho2` is read
/// only when free), or passed under `CREATOR` (`a′` free, `ρ′ = H_8(ρ)` under `π + salt`); a `LINEAGE` change is kept
#[derive(Clone)]
pub enum ChangeWit {
    Kept { rho2: D8 },
    Passed { a2: D8 },
}

/// op 9's witness (PQP-0040): the spent note `(v, β, label, a, ρ)` at leaf `idx` with its path and the key chain's
/// `(ask, nk, d_k)` (`β` 0 under `C0`); `asp` the association leaf's index and path (`A1`); the change `(v′, ...)`;
/// `link` the label's deposit number `n` and `ρ_l` (`L1`); `cw` step A's `(w, ρ_w)`; `out` op 10's hidden payout
#[derive(Clone)]
pub struct WithdrawWit {
    pub keys: Keys,
    pub rho: D8,
    pub v: u64,
    pub beta: u64,
    pub label: D8,
    pub idx: u32,
    pub path: [D8; DEPTH],
    pub asp: Option<(u32, [D8; DEPTH])>,
    pub change_v: u64,
    pub change: ChangeWit,
    pub link: Option<(u32, D8)>,
    pub cw: Option<(u64, D8)>,
    pub out: Option<OutWit>,
}

const Z8: D8 = [Fq::ZERO; 8];

impl WithdrawWit {
    /// zeros of the statement's shape (the verifier's circuit)
    fn zero(s: &Spend) -> WithdrawWit {
        WithdrawWit {
            keys: Keys {
                ask: Z8,
                nk: Z8,
                d_k: Z8,
            },
            rho: Z8,
            v: 0,
            beta: 0,
            label: Z8,
            idx: 0,
            path: [Z8; DEPTH],
            asp: s.asp_root.map(|_| (0, [Z8; DEPTH])),
            change_v: 0,
            change: ChangeWit::Kept { rho2: Z8 },
            link: s.link.map(|_| (0, Z8)),
            cw: match s.amount {
                Pay::Open(Amount::Commit { .. }) => Some((0, Z8)),
                _ => None,
            },
            out: match s.amount {
                Pay::Hidden(x, c) => Some(OutWit::zero(x.pk_a.is_some(), c.is_some())),
                Pay::Open(_) => None,
            },
        }
    }
}

/// op 8's witness (core §7.2): the short `(r, e1, e2)`, the digits `d_i` of the deposit's value, `β` (0 under `C0`)
/// and the precommitment `p`
#[derive(Clone)]
pub struct NoteInWit {
    pub r: Vec<i64>,
    pub e1: Vec<i64>,
    pub e2: Vec<i64>,
    pub digits: [u64; 16],
    pub beta: u64,
    pub p: D8,
}

impl NoteInWit {
    /// zeros of the statement's shape (the verifier's circuit)
    pub fn zero() -> NoteInWit {
        NoteInWit {
            r: vec![0; N],
            e1: vec![0; N],
            e2: vec![0; 16],
            digits: [0; 16],
            beta: 0,
            p: Z8,
        }
    }
}

/// an encryption of the payout digits `δ` (`δ_i < 16`) to the recipient, under `U1` the auditor and, on ops 20 and 21, the
/// second auditor with one short `(r, e1)` (CTR-PQZ-0004's shared randomness; core §7.4, §7.5; SAU-0026)
#[derive(Clone)]
pub struct OutWit {
    pub digits: [u64; 16],
    pub r: Vec<i64>,
    pub e1: Vec<i64>,
    pub e2_r: Vec<i64>,
    pub e2_a: Option<Vec<i64>>,
    pub e2_c: Option<Vec<i64>>,
}

impl OutWit {
    /// zeros of the statement's shape (`aud`: `U1`; `second`: with the second auditor)
    pub fn zero(aud: bool, second: bool) -> OutWit {
        OutWit {
            digits: [0; 16],
            r: vec![0; N],
            e1: vec![0; N],
            e2_r: vec![0; 16],
            e2_a: aud.then(|| vec![0; 16]),
            e2_c: second.then(|| vec![0; 16]),
        }
    }
}

/// op 11's witness (core §7.5): `ρ_w` and the encryption of `w`'s digits
#[derive(Clone)]
pub struct NoteOutWit {
    pub rho_w: D8,
    pub out: OutWit,
}

/// op 9's and op 10's statement (op 10: no association, no link, the payout hidden; core §7.4)
struct Spend<'a> {
    pi: &'a [u64; 6],
    root: &'a [u64; 8],
    asp_root: Option<&'a [u64; 8]>,
    nf: &'a [u64; 8],
    change_leaf: &'a [u64; 8],
    v_memo_salt: Option<&'a ([u64; 2], [u64; 2])>,
    fee: u64,
    link: Option<&'a ([u64; 8], u64)>,
    amount: Pay<'a>,
}

/// op 9's payout (public, or step A's commitment) or op 10's encryption (op 21's: with the second auditor's copy)
enum Pay<'a> {
    Open(&'a Amount),
    Hidden(&'a WithdrawHidden, Option<&'a SecondCopy>),
}

impl<'a> From<&'a Withdraw> for Spend<'a> {
    fn from(s: &'a Withdraw) -> Spend<'a> {
        Spend {
            pi: &s.pi,
            root: &s.root,
            asp_root: s.asp_root.as_ref(),
            nf: &s.nf,
            change_leaf: &s.change_leaf,
            v_memo_salt: s.v_memo_salt.as_ref(),
            fee: s.fee,
            link: s.link.as_ref(),
            amount: Pay::Open(&s.amount),
        }
    }
}

impl<'a> Spend<'a> {
    fn hidden(s: &'a WithdrawHidden, c: Option<&'a SecondCopy>) -> Spend<'a> {
        Spend {
            pi: &s.pi,
            root: &s.root,
            asp_root: None,
            nf: &s.nf,
            change_leaf: &s.change_leaf,
            v_memo_salt: s.v_memo_salt.as_ref(),
            fee: s.fee,
            link: None,
            amount: Pay::Hidden(s, c),
        }
    }
}

/// the ragequit's owner: under `C0` the key chain's `(ask, nk, d_k)`, under `C1` the address `a` (no key; §7.6)
#[derive(Clone)]
pub enum Owner {
    Keys(Keys),
    Addr(D8),
}

/// op 12's witness (core §7.6): the opening `(v, β, ρ)` and the owner; `out` the hidden payout's digits and encryption
/// (`HID`). Under `HID` the value is `out.digits`, bound to the opened leaf `cm`; `v` is not read there (L0+L1 review
/// cx R-8 = C-2: no tie between `v` and the digits is checked, and none is needed)
#[derive(Clone)]
pub struct RagequitWit {
    pub v: u64,
    pub beta: u64,
    pub rho: D8,
    pub owner: Owner,
    pub out: Option<OutWit>,
}

impl RagequitWit {
    /// zeros of the statement's shape (the verifier's circuit)
    pub fn zero(c1: bool, s: &Ragequit) -> RagequitWit {
        RagequitWit {
            v: 0,
            beta: 0,
            rho: Z8,
            owner: if c1 {
                Owner::Addr(Z8)
            } else {
                Owner::Keys(Keys {
                    ask: Z8,
                    nk: Z8,
                    d_k: Z8,
                })
            },
            out: match &s.payout {
                Payout::Public(_) => None,
                Payout::Hidden { pk_a, .. } => Some(OutWit::zero(pk_a.is_some(), false)),
            },
        }
    }
}

/// op 14's witness (core §7.8): the digits of `n` (`d_8 … d_15 = 0`), `ρ_l` and the link ciphertext's `(r, e1, e2)`
#[derive(Clone)]
pub struct LinkWit {
    pub digits: [u64; 16],
    pub rho_l: D8,
    pub r: Vec<i64>,
    pub e1: Vec<i64>,
    pub e2: Vec<i64>,
}

impl LinkWit {
    /// zeros of the statement's shape (the verifier's circuit)
    pub fn zero() -> LinkWit {
        LinkWit {
            digits: [0; 16],
            rho_l: Z8,
            r: vec![0; N],
            e1: vec![0; N],
            e2: vec![0; 16],
        }
    }
}

/// a pool relation's witness (a plain value: the paths make the withdraw's the largest)
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum Wit {
    Withdraw(WithdrawWit),
    NoteIn(NoteInWit),
    NoteOut(NoteOutWit),
    Ragequit(RagequitWit),
    Link(LinkWit),
    NoteOutTax(NoteOutTaxWit),
}

// ---- review P-C on the pool witness (L0 review group 1) ----

impl Wipe for Keys {
    fn wipe(&mut self) {
        let Keys { ask, nk, d_k } = self;
        ask.wipe();
        nk.wipe();
        d_k.wipe();
    }
}

impl Wipe for ChangeWit {
    fn wipe(&mut self) {
        match self {
            ChangeWit::Kept { rho2 } => rho2.wipe(),
            ChangeWit::Passed { a2 } => a2.wipe(),
        }
    }
}

impl Wipe for WithdrawWit {
    fn wipe(&mut self) {
        let WithdrawWit {
            keys,
            rho,
            v,
            beta,
            label,
            idx,
            path,
            asp,
            change_v,
            change,
            link,
            cw,
            out,
        } = self;
        keys.wipe();
        rho.wipe();
        v.wipe();
        beta.wipe();
        label.wipe();
        idx.wipe();
        path.wipe();
        asp.wipe();
        change_v.wipe();
        change.wipe();
        link.wipe();
        cw.wipe();
        out.wipe();
    }
}

impl Wipe for NoteInWit {
    fn wipe(&mut self) {
        let NoteInWit {
            r,
            e1,
            e2,
            digits,
            beta,
            p,
        } = self;
        r.wipe();
        e1.wipe();
        e2.wipe();
        digits.wipe();
        beta.wipe();
        p.wipe();
    }
}

impl Wipe for OutWit {
    fn wipe(&mut self) {
        let OutWit {
            digits,
            r,
            e1,
            e2_r,
            e2_a,
            e2_c,
        } = self;
        digits.wipe();
        r.wipe();
        e1.wipe();
        e2_r.wipe();
        e2_a.wipe();
        e2_c.wipe();
    }
}

impl Wipe for NoteOutWit {
    fn wipe(&mut self) {
        let NoteOutWit { rho_w, out } = self;
        rho_w.wipe();
        out.wipe();
    }
}

impl Wipe for Owner {
    fn wipe(&mut self) {
        match self {
            Owner::Keys(k) => k.wipe(),
            Owner::Addr(a) => a.wipe(),
        }
    }
}

impl Wipe for RagequitWit {
    fn wipe(&mut self) {
        let RagequitWit {
            v,
            beta,
            rho,
            owner,
            out,
        } = self;
        v.wipe();
        beta.wipe();
        rho.wipe();
        owner.wipe();
        out.wipe();
    }
}

impl Wipe for LinkWit {
    fn wipe(&mut self) {
        let LinkWit {
            digits,
            rho_l,
            r,
            e1,
            e2,
        } = self;
        digits.wipe();
        rho_l.wipe();
        r.wipe();
        e1.wipe();
        e2.wipe();
    }
}

impl Wipe for Wit {
    fn wipe(&mut self) {
        match self {
            Wit::Withdraw(w) => w.wipe(),
            Wit::NoteIn(w) => w.wipe(),
            Wit::NoteOut(w) => w.wipe(),
            Wit::Ragequit(w) => w.wipe(),
            Wit::Link(w) => w.wipe(),
            Wit::NoteOutTax(w) => w.wipe(),
        }
    }
}

/// every witness type wipes itself when dropped and prints only its type's name (review P-C, PQP-0011: `ask`, `nk`, the
/// openings and the encryption's randomness never leave through `Drop` or `Debug`)
macro_rules! secret {
    ($($t:ident),*) => {$(
        impl Drop for $t {
            fn drop(&mut self) {
                self.wipe();
            }
        }
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($t), "(..)"))
            }
        }
    )*};
}
secret!(
    Keys,
    ChangeWit,
    WithdrawWit,
    NoteInWit,
    OutWit,
    NoteOutWit,
    Owner,
    RagequitWit,
    LinkWit,
    TaxLegWit,
    TaxGroupWit,
    NoteOutTaxWit,
    Wit
);

/// a statement's polynomial vector (canonical words, `D` per polynomial, the last padded with zeros) as centred
/// coefficients
pub(super) fn polys_of(x: &[u64]) -> Vec<Poly> {
    x.chunks(D)
        .map(|c| {
            let mut p = [0i64; D];
            for (i, &w) in c.iter().enumerate() {
                p[i] = centre(w);
            }
            p
        })
        .collect()
}

/// op 8 (core §7.2): `(r, e1)` at op 1's bounds `BETA_S`, `BETA_E` (layout L3) with `u = Aᵀr + e1`, the digits `d_i <
/// 16` of `v = Σ d_i 16^i` (two limbs) in the sink credit `v_t = pk_poolᵀ r + e2 + Δ·d` (`e2` at `BETA_2`), `β` the
/// constant 0 under `C0`, a boolean under `C1`, `c = C_11(p, (β, 0^7); π)` and `cm = H_1(v_lo, v_hi, β, label, p; π)`
fn note_in<X: Val>(b: &mut B<X>, m: PoolMatrix, c1: bool, s: &NoteIn, n: &NoteInWit) {
    let pi = konst6(&dom(&s.pi));
    let pk = polys_of(&s.pk_pool);
    let vt = polys_of(&s.v_t)[0];
    let rv = b.long(&n.r, BETA_S);
    let e1v = b.long(&n.e1, BETA_E);
    enc_u(b, &polys_of(&s.u), &rv, e1v);
    let dg: [V<X>; 16] = std::array::from_fn(|i| b.free(Fq(n.digits[i])));
    let l = digits16(b, &dg);
    enc_leg(b, &pk, &vt, &rv, &n.e2, &dg);
    let beta = if c1 {
        b.bit(Fq(n.beta))
    } else {
        V::konst(Fq::ZERO)
    };
    let pv = frees8(b, &n.p);
    let bw: [V<X>; 8] = std::array::from_fn(|i| {
        if i == 0 {
            beta.clone()
        } else {
            V::konst(Fq::ZERO)
        }
    });
    let c = tcompress(b, m, TAG_COMMIT, &pi, &pv, &bw);
    eq_pub8(b, &c, &d8(&s.c));
    let label = d8(&s.label).map(V::konst);
    let cm = leaf(b, m, &pi, &l, &beta, &label, &pv);
    eq_pub8(b, &cm, &d8(&s.cm));
}

/// the values of `x`'s eight slots
fn vals<X: Val>(x: &[V<X>; 8]) -> [X; 8] {
    std::array::from_fn(|i| x[i].v)
}

/// PQP-0011's key chain `a = C_3(C_14(H_13(ask), nk), d_k)`: each value its own slot, bound to the hash of the one
/// before (each edge one constraint); `a`'s value, its slots and `nk`'s
fn key_chain<X: Val>(b: &mut B<X>, m: PoolMatrix, k: &Keys) -> (D8, [V<X>; 8], [V<X>; 8]) {
    let zero = [Fq::ZERO; 6];
    let ak = k.ak(m);
    let mut o = h::tcompress(m, TAG_IVK, &zero, &ak, &k.nk);
    if cheat!(Ivk) {
        o = bump(&o);
    }
    let mut a = h::tcompress(m, TAG_ADDR, &zero, &o, &k.d_k);
    if cheat!(Addr) {
        a = bump(&a);
    }
    let askv = frees8(b, &if cheat!(Ak) { bump(&k.ask) } else { k.ask });
    let akv = frees8(b, &ak);
    let x = spend_image(b, m, &askv);
    eq8(b, &akv, &x);
    let nkv = frees8(b, &k.nk);
    let ov = frees8(b, &o);
    let x = ivk(b, m, &akv, &nkv);
    eq8(b, &ov, &x);
    let dkv = frees8(b, &k.d_k);
    let av = frees8(b, &a);
    let x = addr(b, m, &ov, &dkv);
    eq8(b, &av, &x);
    (a, av, nkv)
}

/// op 9 (core §7.3): the key chain `a = C_3(C_14(H_13(ask), nk), d_k)`, `p = C_7(a, ρ; π)`, the leaf under
/// `root` at the committed path bits, the nullifier at that index (`C0`: `C_10(ρ, nk; π + idx)` with the chain's `nk`;
/// `C1`: `H_2(ρ; π + idx)`), `A1`'s `H_5(label)` under `aspRoot`, the conservation `amount (or w) + fee [+ feeB] [+
/// feeL] + v′ = v`, step A's `cw = H_4(w, ρ_w)`, `L1`'s `label = H_6(π; n)` and `linkCommit = C_12(ρ_l, (n, 0^7);
/// π)`, and the change leaf (`C0`: owner `a`, `β′ = 0`, PQP-0032; `C1`: PQP-0033's rule, [`creator_change`])
fn withdraw<X: Val>(b: &mut B<X>, m: PoolMatrix, s: &Spend, w: &WithdrawWit) {
    let c1 = s.v_memo_salt.is_some();
    let pid = dom(s.pi);
    let pi = konst6(&pid);
    let (a, av, nkv) = key_chain(b, m, &w.keys);
    // the spent note: p = C_7(a, ρ; π), cm = H_1(v, β = 0, label, p; π) under root
    let rhov = frees8(b, &w.rho);
    let labelv = frees8(b, &w.label);
    let vv = limbs(b, w.v);
    let mut p = h::tcompress(m, TAG_PRE, &pid, &a, &w.rho);
    if cheat!(SpentP) {
        p = bump(&p);
    }
    let pv = frees8(b, &p);
    let x = precommit(b, m, &pi, &av, &rhov);
    eq8(b, &pv, &x);
    // β: a constant 0 under C0, a boolean under C1
    let beta = if c1 {
        b.bit(Fq(w.beta))
    } else {
        V::konst(Fq::ZERO)
    };
    let cm = leaf(b, m, &pi, &vv, &beta, &labelv, &pv);
    let bits = idx_bits(b, w.idx);
    let root = path32(b, m, &cm, &bits, &w.path);
    eq_pub8(b, &root, &d8(s.root));
    // the nullifier at the index of the path bits: C0 C_10(ρ, nk; π + idx), the chain's nk; C1 H_2(ρ; π + idx)
    let nf = if c1 {
        nf_creator(b, m, &pi, &bits, &rhov)
    } else {
        let nk_nf = frees8(
            b,
            &if cheat!(NfNk) {
                bump(&w.keys.nk)
            } else {
                w.keys.nk
            },
        );
        eq8(b, &nk_nf, &nkv);
        nf_lineage(b, m, &pi, &bits, &rhov, &nk_nf)
    };
    eq_pub8(b, &nf, &d8(s.nf));
    // A1: H_5(label) under aspRoot, its own committed bits
    if let Some(ar) = &s.asp_root {
        let (ai, ap) = w.asp.as_ref().expect("A1: the association path");
        let al = sponge(b, m, TAG_ASP, &pi, &labelv);
        let ab: [V<X>; DEPTH] = std::array::from_fn(|i| {
            let x = if i == 0 && cheat!(AspBit) {
                2
            } else {
                u64::from((ai >> i) & 1)
            };
            b.bit(Fq(x))
        });
        let r = path32(b, m, &al, &ab, ap);
        eq_pub8(b, &r, &d8(ar));
    }
    // the payout: the public amount, step A's w under cw = H_4(w_lo, w_hi, ρ_w; π) with feeB, or op 10's digits
    let mut lhs = vec![];
    match &s.amount {
        Pay::Open(Amount::Public(x)) => {
            lhs.push(pub_limbs(*x));
            lhs.push(pub_limbs(s.fee));
        }
        Pay::Open(Amount::Commit { cw, fee_b }) => {
            let (wv, rw) = w.cw.as_ref().expect("step A: (w, ρ_w)");
            let mut wl = [Fq(*wv & M32), Fq(*wv >> 32)];
            if cheat!(WLimb) {
                wl = [Fq(*wv), Fq::ZERO];
            }
            let wl = wl.map(|x| limb(b, x));
            let rwv = frees8(b, rw);
            let msg: Vec<V<X>> = wl.iter().chain(&rwv).cloned().collect();
            let c = sponge(b, m, TAG_CW, &pi, &msg);
            eq_pub8(b, &c, &d8(cw));
            lhs.push(wl);
            lhs.push(pub_limbs(s.fee));
            lhs.push(pub_limbs(*fee_b));
        }
        Pay::Hidden(hw, c) => {
            let o = w.out.as_ref().expect("op 10: the payout's encryption");
            // one short (r, e1) at op 1's bounds; the recipient's leg and U1's auditor leg over the same r
            let rv = b.long(&o.r, BETA_S);
            let e1v = b.long(&o.e1, BETA_E);
            enc_u(b, &polys_of(&hw.u), &rv, e1v);
            let dg: [V<X>; 16] = std::array::from_fn(|i| b.free(Fq(o.digits[i])));
            let dl = digits16(b, &dg);
            let (pkh, vh) = (polys_of(&hw.pk_r), polys_of(&hw.v_r)[0]);
            enc_leg(b, &pkh, &vh, &rv, &o.e2_r, &dg);
            if let (Some(pa), Some(va)) = (&hw.pk_a, &hw.v_a) {
                let e2a = o.e2_a.as_ref().expect("U1: the auditor leg's e2");
                let (e2v, sq) = b.sparse(e2a, BETA_2);
                b.norm(&sq, e2a, BETA_2);
                enc_v(b, &polys_of(pa), &polys_of(va)[0], &rv, &e2v, &dg);
            }
            enc_second(b, *c, &rv, o, &dg);
            lhs.push(dl);
            lhs.push(pub_limbs(s.fee));
        }
    }
    // L1: label = H_6(π; n), n < 2^32, and linkCommit = C_12(ρ_l, (n, 0^7); π)
    if let Some((lc, fee_l)) = &s.link {
        let (n, rl) = w.link.as_ref().expect("L1: (n, ρ_l)");
        let nv = limb(b, Fq(u64::from(*n) + u64::from(cheat!(LinkLabel))));
        let x = sponge(b, m, TAG_LABEL, &pi, std::slice::from_ref(&nv));
        eq8(b, &labelv, &x);
        let rlv = frees8(b, rl);
        let nw: [V<X>; 8] = std::array::from_fn(|i| {
            if i == 0 {
                nv.clone()
            } else {
                V::konst(Fq::ZERO)
            }
        });
        let c = tcompress(b, m, TAG_LINK, &pi, &rlv, &nw);
        eq_pub8(b, &c, &d8(lc));
        lhs.push(pub_limbs(*fee_l));
    }
    // the change: C0 (PQP-0032) owner a, β′ = 0, ρ′ free; C1 PQP-0033's rule; p′ = C_7(a′, ρ′; π)
    // the change's ranges stop an overdraw (L0 review group 13: cheat ChangeLimb); the spent v's range (limbs above)
    // is implied while every leaf writer ranges its value, and stays
    let mut c2 = [Fq(w.change_v & M32), Fq(w.change_v >> 32)];
    if cheat!(ChangeLimb) {
        c2 = [Fq(w.change_v), Fq::ZERO];
    }
    let c2 = c2.map(|x| limb(b, x));
    lhs.push(c2.clone());
    conserve(b, &lhs, &vv);
    let (a2, beta2, rho2v) = if let Some((memo, salt)) = &s.v_memo_salt {
        let ctx = Spent {
            pi: &pi,
            a: &av,
            beta: &beta,
            rho: &rhov,
            nf: &nf,
        };
        creator_change(b, m, &pid, &ctx, w, &c2, memo, salt)
    } else {
        let a2 = av.clone();
        let beta2 = V::konst(Fq::ZERO);
        let rho2 = match &w.change {
            ChangeWit::Kept { rho2 } => *rho2,
            ChangeWit::Passed { .. } => Z8,
        };
        let rho2v = frees8(b, &rho2);
        (a2, beta2, rho2v)
    };
    // the 16 hash inputs a′‖ρ′ assembled in stack arrays, as before the port (review A-3 / B-1 / C-1: a separate heap
    // copy was freed unwiped; the builder's rows still hold the words, wiped on drop; code review round 2 G-6)
    #[cfg(feature = "test-hooks")]
    super::hooks::a2r_window(true);
    let (a2x, r2x) = (vals(&a2), vals(&rho2v));
    #[cfg(feature = "test-hooks")]
    super::hooks::a2r_window(false);
    let mut p2 = X::tcompress(m, TAG_PRE, &pid, &a2x, &r2x);
    if cheat!(ChangeP) {
        p2 = bump(&p2);
    }
    let p2v = frees8(b, &p2);
    let x = precommit(b, m, &pi, &a2, &rho2v);
    eq8(b, &p2v, &x);
    let cl = leaf(b, m, &pi, &c2, &beta2, &labelv, &p2v);
    eq_pub8(b, &cl, &d8(s.change_leaf));
}

/// SAU-0020, SAU-0026: the second auditor's copy `v_c = pk_cᵀ r + e2_c + Δ·δ`, at window 0 of the payout's `(r, e1)`, over the
/// payout's own digit wires; no row without the auditor
fn enc_second<X: Val>(
    b: &mut B<X>,
    c: Option<&SecondCopy>,
    r: &[V<X>],
    o: &OutWit,
    dg: &[V<X>; 16],
) {
    if let Some(c) = c {
        let e2c = o.e2_c.as_ref().expect("the second auditor's e2");
        enc_leg(b, &polys_of(&c.pk_c), &polys_of(&c.v_c)[0], r, e2c, dg);
    }
}

/// op 11 (core §7.5, step B): `cw = H_4(w_lo, w_hi, ρ_w; π)` with `w`'s limbs from the digits, and §7.4's
/// encryption of the digits (one short `(r, e1)`, the recipient's leg, `U1`'s auditor leg); op 20 the same with the second
/// auditor's copy (SAU-0026)
fn note_out<X: Val>(
    b: &mut B<X>,
    m: PoolMatrix,
    s: &NoteOut,
    c: Option<&SecondCopy>,
    x: &NoteOutWit,
) {
    let pi = konst6(&dom(&s.pi));
    let o = &x.out;
    let rv = b.long(&o.r, BETA_S);
    let e1v = b.long(&o.e1, BETA_E);
    enc_u(b, &polys_of(&s.u), &rv, e1v);
    let dg: [V<X>; 16] = std::array::from_fn(|i| b.free(Fq(o.digits[i])));
    let wl = digits16(b, &dg);
    let (pko, vo) = (polys_of(&s.pk_r), polys_of(&s.v_r)[0]);
    enc_leg(b, &pko, &vo, &rv, &o.e2_r, &dg);
    if let (Some(pa), Some(va)) = (&s.pk_a, &s.v_a) {
        let e2a = o.e2_a.as_ref().expect("U1: the auditor leg's e2");
        enc_leg(b, &polys_of(pa), &polys_of(va)[0], &rv, e2a, &dg);
    }
    enc_second(b, c, &rv, o, &dg);
    let rwv = frees8(b, &x.rho_w);
    let msg: Vec<V<X>> = wl.iter().chain(&rwv).cloned().collect();
    let c = sponge(b, m, TAG_CW, &pi, &msg);
    eq_pub8(b, &c, &d8(&s.cw));
}

/// op 12 (core §7.6): the opening `(v, β, a, ρ)` of the statement's `cm = H_1(v_lo, v_hi, β, label, C_7(a, ρ; π); π)`
/// and its nullifier at the public `idx`: under `C0` `a` from PQP-0011's key chain and `nf = C_10(ρ, nk; π + idx)` with
/// the chain's `nk`, `β` the constant 0; under `C1` `a` itself (no key), `nf = H_2(ρ; π + idx)`, `β` a boolean; the
/// payout `v` in public, or `v`'s digits encrypted to the depositor and, `U1`, the auditor as §7.4
fn ragequit<X: Val>(b: &mut B<X>, m: PoolMatrix, c1: bool, rq: &Ragequit, q: &RagequitWit) {
    let pi = konst6(&dom(&rq.pi));
    let (av, keys) = match &q.owner {
        Owner::Keys(k) if !c1 => {
            let (_, av, nkv) = key_chain(b, m, k);
            (av, Some((k, nkv)))
        }
        Owner::Addr(a) if c1 => (frees8(b, a), None),
        _ => panic!("the ragequit's owner follows the statement's C flag"),
    };
    let rhov = frees8(b, &q.rho);
    let pv = precommit(b, m, &pi, &av, &rhov);
    let beta = if c1 {
        b.bit(Fq(q.beta))
    } else {
        V::konst(Fq::ZERO)
    };
    // the payout: the opened v equal to the public amount, or v's digits encrypted (one short (r, e1), two legs)
    let vq = match &rq.payout {
        Payout::Public(x) => {
            let vq = limbs(b, q.v);
            b.eq_pub(&vq[0], Fq(x & M32));
            b.eq_pub(&vq[1], Fq(x >> 32));
            vq
        }
        Payout::Hidden {
            pk_d,
            pk_a,
            u,
            v_d,
            v_a,
        } => {
            let o = q.out.as_ref().expect("HID: the payout's encryption");
            let rv = b.long(&o.r, BETA_S);
            let e1v = b.long(&o.e1, BETA_E);
            enc_u(b, &polys_of(u), &rv, e1v);
            let dg: [V<X>; 16] = std::array::from_fn(|i| b.free(Fq(o.digits[i])));
            let vd = digits16(b, &dg);
            let (pkq, vdq) = (polys_of(pk_d), polys_of(v_d)[0]);
            enc_leg(b, &pkq, &vdq, &rv, &o.e2_r, &dg);
            if let (Some(qa), Some(qv)) = (pk_a, v_a) {
                let e2q = o.e2_a.as_ref().expect("U1: the auditor leg's e2");
                enc_leg(b, &polys_of(qa), &polys_of(qv)[0], &rv, e2q, &dg);
            }
            vd
        }
    };
    let label = d8(&rq.label).map(V::konst);
    let cm = leaf(b, m, &pi, &vq, &beta, &label, &pv);
    eq_pub8(b, &cm, &d8(&rq.cm));
    // the nullifier at the public idx (its bits constants)
    let bits: [V<X>; DEPTH] = std::array::from_fn(|i| V::konst(Fq(u64::from((rq.idx >> i) & 1))));
    let nf = match keys {
        Some((k, nkv)) => {
            let nkr = frees8(b, &if cheat!(NfNk) { bump(&k.nk) } else { k.nk });
            eq8(b, &nkr, &nkv);
            nf_lineage(b, m, &pi, &bits, &rhov, &nkr)
        }
        None => nf_creator(b, m, &pi, &bits, &rhov),
    };
    eq_pub8(b, &nf, &d8(&rq.nf));
}

/// op 14 (core §7.8): the digits `d_i < 16` of `n` with `d_8 … d_15 = 0`, `linkCommit = C_12(ρ_l, (n, 0^7); π)`, and
/// the link ciphertext `u_l = Aᵀr_l + e1_l`, `v_l = pk_aᵀ r_l + e2_l + Δ·d` at op 1's bounds (one leg; layout L3)
fn link_open<X: Val>(b: &mut B<X>, m: PoolMatrix, s: &Link, x: &LinkWit) {
    let pi = konst6(&dom(&s.pi));
    let rv = b.long(&x.r, BETA_S);
    let e1v = b.long(&x.e1, BETA_E);
    enc_u(b, &polys_of(&s.u_l), &rv, e1v);
    let dg: [V<X>; 16] = std::array::from_fn(|i| b.free(Fq(x.digits[i])));
    let nl = digits16(b, &dg);
    for d in &dg[8..] {
        b.eq_pub(d, Fq::ZERO);
    }
    let (pkl, vl) = (polys_of(&s.pk_a), polys_of(&s.v_l)[0]);
    enc_leg(b, &pkl, &vl, &rv, &x.e2, &dg);
    let rlv = frees8(b, &x.rho_l);
    let nw: [V<X>; 8] = std::array::from_fn(|i| {
        if i == 0 {
            nl[0].clone()
        } else {
            V::konst(Fq::ZERO)
        }
    });
    let c = tcompress(b, m, TAG_LINK, &pi, &rlv, &nw);
    eq_pub8(b, &c, &d8(&s.link_commit));
}

/// the spent note's wires a `CREATOR` change reads
struct Spent<'a, X: Val> {
    pi: &'a [V<X>; 6],
    a: &'a [V<X>; 8],
    beta: &'a V<X>,
    rho: &'a [V<X>; 8],
    nf: &'a [V<X>; 8],
}

/// PQP-0033's change under `C1`, exactly four flag constraints (controller call 231): `β` boolean (where `β` is placed),
/// the witness bit `x` boolean, `x β = 0`, `β′ = β + x`; the owner `a′ = a` when `x = 0`; `ρ′ = H_8(ρ; π + x salt)`
/// when `β′ = 1` (a first pass keyed by the salt, a `β = 1` note's successor under bare `π`), free when `β′ = 0`; and
/// the memo `vMemo_j = v′_j + pad_j` with `pad` the first two words of `C_9(ρ′, nf; π + salt)`
#[allow(clippy::too_many_arguments)]
fn creator_change<X: Val>(
    b: &mut B<X>,
    m: PoolMatrix,
    pid: &Dom,
    sp: &Spent<X>,
    w: &WithdrawWit,
    c2: &[V<X>; 2],
    memo: &[u64; 2],
    salt: &[u64; 2],
) -> ([V<X>; 8], V<X>, [V<X>; 8]) {
    let salt = [Fq(salt[0]), Fq(salt[1])];
    // kept or passed is the secret bit x (L0 review group 2: Codex C-1, Fable C-4; CTR-PQZ-0009): both arms read the
    // variant's eight words at the same place, and the owner and ρ′ are selected by masks (`ct::mask`), every candidate
    // read whatever x and β′ are, the same values as a branch for every witness, a cheat's included
    let (xw, d) = match &w.change {
        ChangeWit::Kept { rho2 } => (0u64, rho2),
        ChangeWit::Passed { a2 } => (1u64, a2),
    };
    let a2w: [X; 8] = std::array::from_fn(|j| sp.a[j].v.select(xw, d[j]));
    let xw = if cheat!(X2) { 2 } else { xw };
    let x = b.bit(Fq(xw));
    let xb = b.mul(&x, sp.beta);
    b.eq_pub(&xb, Fq::ZERO);
    let beta2 = b.free(
        sp.beta
            .v
            .lin(Fq::ONE, x.v, Fq::ONE)
            .add_const(Fq(u64::from(cheat!(BetaPrimeFlag)))),
    );
    b.eq(&beta2, &sp.beta.add(&x));
    // the owner: a′ = a when x = 0
    let a2 = frees8(b, &if cheat!(KeptOwner) { bump(&a2w) } else { a2w });
    let nx = x.scale(-Fq::ONE).addc(Fq::ONE);
    for j in 0..8 {
        let d = b.mul(&a2[j].sub(&sp.a[j]), &nx);
        b.eq_pub(&d, Fq::ZERO);
    }
    // ρ′ = H_8(ρ; π + x salt) when β′ ≠ 0
    let mut hd = sp.pi.clone();
    hd[0] = hd[0].add(&x.scale(salt[0]));
    hd[1] = hd[1].add(&x.scale(salt[1]));
    let h8 = sponge(b, m, TAG_RHO_NEXT, &hd, sp.rho);
    // the kept ρ′ when x = 0 and β′ = 0, else H_8's wires
    let mut rho2w: [X; 8] = std::array::from_fn(|j| h8[j].v.select_kept(beta2.v, xw, d[j]));
    if cheat!(RhoNext) {
        rho2w = bump(&rho2w);
    }
    if cheat!(H8BarePi) {
        rho2w = X::sponge(m, TAG_RHO_NEXT, pid, &vals(sp.rho));
    }
    let rho2 = frees8(b, &rho2w);
    for j in 0..8 {
        let d = b.mul(&rho2[j].sub(&h8[j]), &beta2);
        b.eq_pub(&d, Fq::ZERO);
    }
    // the memo: vMemo_j = v′_j + pad_j, pad from C_9(ρ′, nf; π + salt)
    let mut pd = sp.pi.clone();
    pd[0] = pd[0].addc(salt[0]);
    pd[1] = pd[1].addc(salt[1]);
    let pad = tcompress(b, m, TAG_PAD, &pd, &rho2, sp.nf);
    for j in 0..2 {
        b.eq_pub(&c2[j].add(&pad[j]), Fq(memo[j]));
    }
    (a2, beta2, rho2)
}

/// the circuit of `s` with the witness `w` (the prover's), or with a zero witness of `s`'s shape (the verifier's, its
/// ranges never panicking); `None` for a relation this build has no circuit for
pub fn build(s: &PoolStmt, w: Option<&Wit>, ell: usize) -> Option<B> {
    build_with(s, w, ell, w.is_some())
}

#[cfg(feature = "test-hooks")]
thread_local! {
    /// test-hooks: the circuits this thread built (L0 review group 4: a length refusal builds none, a verify one)
    pub static BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// the C flag of a shape that does not carry it in its body (ops 8 and 12: the opTag alone)
fn c_flag(s: &PoolStmt) -> bool {
    match &s.body {
        Body::NoteIn(_) => from_op_tag(OP_NOTE_IN, &s.header.op_tag),
        Body::Ragequit(_) => from_op_tag(OP_RAGEQUIT, &s.header.op_tag),
        _ => None,
    }
    .is_some_and(|(_, f)| f.c)
}

/// the zero witness of `s`'s shape (the verifier's circuit; the shape a prover's witness must have)
fn zero_wit(s: &PoolStmt) -> Wit {
    let c = s.body.second();
    match &s.body {
        Body::Withdraw(x) => Wit::Withdraw(WithdrawWit::zero(&x.into())),
        Body::WithdrawHidden(x) | Body::WithdrawHiddenAud2(x, _) => {
            Wit::Withdraw(WithdrawWit::zero(&Spend::hidden(x, c)))
        }
        Body::Ragequit(x) => Wit::Ragequit(RagequitWit::zero(c_flag(s), x)),
        Body::Link(_) => Wit::Link(LinkWit::zero()),
        Body::NoteOut(x) | Body::NoteOutAud2(x, _) => Wit::NoteOut(NoteOutWit {
            rho_w: Z8,
            out: OutWit::zero(x.pk_a.is_some(), c.is_some()),
        }),
        Body::NoteIn(_) => Wit::NoteIn(NoteInWit::zero()),
        Body::NoteOutTax(x) | Body::NoteOutTaxAud2(x, _) => {
            Wit::NoteOutTax(NoteOutTaxWit::zero(x, c.is_some()))
        }
    }
}

/// PQP-0052 Q1 (L0 review group 8: Codex R-7, E-7; Fable R-2, R-3): `w` has the shape of `z` (the statement's zero
/// witness): the same variant, the optional parts the statement's flags ask for, every vector of its exact length, the
/// ragequit's owner of the C flag, and a passed change only under `CREATOR` (`creator`: the statement carries
/// `vMemo, salt`)
fn fits(w: &Wit, z: &Wit, creator: bool) -> bool {
    let len = |a: &Vec<i64>, b: &Vec<i64>| a.len() == b.len();
    let opt = |a: &Option<Vec<i64>>, b: &Option<Vec<i64>>| {
        a.as_ref().map(Vec::len) == b.as_ref().map(Vec::len)
    };
    let out = |a: &OutWit, b: &OutWit| {
        len(&a.r, &b.r)
            && len(&a.e1, &b.e1)
            && len(&a.e2_r, &b.e2_r)
            && opt(&a.e2_a, &b.e2_a)
            && opt(&a.e2_c, &b.e2_c)
    };
    let opt_out = |a: &Option<OutWit>, b: &Option<OutWit>| match (a, b) {
        (Some(a), Some(b)) => out(a, b),
        (None, None) => true,
        _ => false,
    };
    match (w, z) {
        (Wit::Withdraw(w), Wit::Withdraw(z)) => {
            w.asp.is_some() == z.asp.is_some()
                && w.link.is_some() == z.link.is_some()
                && w.cw.is_some() == z.cw.is_some()
                && opt_out(&w.out, &z.out)
                && (creator || matches!(w.change, ChangeWit::Kept { .. }))
        }
        (Wit::NoteIn(w), Wit::NoteIn(z)) => {
            len(&w.r, &z.r) && len(&w.e1, &z.e1) && len(&w.e2, &z.e2)
        }
        (Wit::NoteOut(w), Wit::NoteOut(z)) => out(&w.out, &z.out),
        (Wit::Ragequit(w), Wit::Ragequit(z)) => {
            matches!(
                (&w.owner, &z.owner),
                (Owner::Keys(_), Owner::Keys(_)) | (Owner::Addr(_), Owner::Addr(_))
            ) && opt_out(&w.out, &z.out)
        }
        (Wit::NoteOutTax(w), Wit::NoteOutTax(z)) => w.fits(z),
        (Wit::Link(w), Wit::Link(z)) => len(&w.r, &z.r) && len(&w.e1, &z.e1) && len(&w.e2, &z.e2),
        _ => false,
    }
}

/// [`build`]; `honest` false: no panic on an out-of-range value ([`B::honest`]; the verifier's zeros, a cheat,
/// [`prove`]); `None` also for a witness not of the statement's shape ([`fits`])
fn build_with(s: &PoolStmt, w: Option<&Wit>, ell: usize, honest: bool) -> Option<B> {
    build_mode(s, w, ell, honest, false)
}

/// the zero witness's build of `s` with its large path forms on virtual slots ([`B::factor`]): the pool circuit
/// cache's input (`circuit_cache::build_shape`), never proved and never checked
pub(crate) fn build_factored(s: &PoolStmt, ell: usize) -> Option<B> {
    build_mode(s, None, ell, false, true)
}

/// [`build_with`] over values `X`: `B` the builds that carry the witness, [`Pass`] the verifier's constants-only pass
/// over a cached circuit (no value at all, [`Val`])
fn build_mode<X: Val>(
    s: &PoolStmt,
    w: Option<&Wit>,
    ell: usize,
    honest: bool,
    factor: bool,
) -> Option<B<X>> {
    #[cfg(feature = "test-hooks")]
    BUILDS.with(|c| c.set(c.get() + 1));
    let m = matrix(&s.header.psid)?;
    let z = zero_wit(s);
    let creator = match &s.body {
        Body::Withdraw(x) => x.v_memo_salt.is_some(),
        Body::WithdrawHidden(x) | Body::WithdrawHiddenAud2(x, _) => x.v_memo_salt.is_some(),
        _ => false,
    };
    let w = match w {
        None => &z,
        Some(w) if fits(w, &z, creator) => w,
        Some(_) => return None,
    };
    let mut b = B::new(ell, Layout::L3);
    b.honest = honest;
    b.factor = factor;
    let c1 = c_flag(s);
    let c = s.body.second();
    match (&s.body, w) {
        (Body::Withdraw(x), Wit::Withdraw(w)) => withdraw(&mut b, m, &x.into(), w),
        (Body::WithdrawHidden(x) | Body::WithdrawHiddenAud2(x, _), Wit::Withdraw(w)) => {
            withdraw(&mut b, m, &Spend::hidden(x, c), w)
        }
        (Body::Ragequit(x), Wit::Ragequit(w)) => ragequit(&mut b, m, c1, x, w),
        (Body::Link(x), Wit::Link(w)) => link_open(&mut b, m, x, w),
        (Body::NoteOut(x) | Body::NoteOutAud2(x, _), Wit::NoteOut(w)) => {
            note_out(&mut b, m, x, c, w)
        }
        (Body::NoteIn(x), Wit::NoteIn(w)) => note_in(&mut b, m, c1, x, w),
        (Body::NoteOutTax(x) | Body::NoteOutTaxAud2(x, _), Wit::NoteOutTax(w)) => {
            let op = if c.is_some() {
                OP_POOL_NOTE_OUT_TAX_AUD2
            } else {
                OP_POOL_NOTE_OUT_TAX
            };
            let (n, _) = from_op_tag(op, &s.header.op_tag)?;
            note_out_tax(&mut b, m, n.leg_groups(), x, c, w)
        }
        _ => return None,
    }
    Some(b)
}

/// nonzero iff a typed field word of the witness (`u64` or `Fq`) is `>= q`, without a branch on any word (Fable R-1 /
/// C-5). An amount (`v`, `change_v`, step A's `w`) is a `u64`, not a field word: it enters `Fq` as two 32-bit limbs
/// ([`limbs`]) and is never compared with q (final review F-1). The variants are the statement's (public), but kept or
/// passed (`ChangeWit`) is the secret bit x: both arms read the eight words at the same place, as `change_owner`'s match
fn not_below_q(w: &Wit) -> u64 {
    // 1 iff x >= q: no borrow out of x - q
    let ge = |x: u64| 1 ^ ((x as u128).wrapping_sub(crate::fq::Q as u128) >> 127) as u64;
    let d8 = |d: &D8| d.iter().fold(0, |a, x| a | ge(x.0));
    let us = |v: &[u64]| v.iter().fold(0, |a, &x| a | ge(x));
    let keys = |k: &Keys| d8(&k.ask) | d8(&k.nk) | d8(&k.d_k);
    let out = |o: &Option<OutWit>| o.as_ref().map_or(0, |o| us(&o.digits));
    match w {
        Wit::Withdraw(w) => {
            let WithdrawWit {
                keys: k,
                rho,
                v: _,
                beta,
                label,
                idx: _,
                path,
                asp,
                change_v: _,
                change,
                link,
                cw,
                out: o,
            } = w;
            let ch = match change {
                ChangeWit::Kept { rho2 } => rho2,
                ChangeWit::Passed { a2 } => a2,
            };
            keys(k)
                | d8(rho)
                | ge(*beta)
                | d8(label)
                | path.iter().fold(0, |a, d| a | d8(d))
                | asp
                    .as_ref()
                    .map_or(0, |(_, p)| p.iter().fold(0, |a, d| a | d8(d)))
                | d8(ch)
                | link.as_ref().map_or(0, |(_, d)| d8(d))
                | cw.as_ref().map_or(0, |(_, d)| d8(d))
                | out(o)
        }
        Wit::NoteIn(NoteInWit {
            r: _,
            e1: _,
            e2: _,
            digits,
            beta,
            p,
        }) => us(digits) | ge(*beta) | d8(p),
        Wit::NoteOut(NoteOutWit { rho_w, out: o }) => d8(rho_w) | us(&o.digits),
        Wit::Ragequit(RagequitWit {
            v: _,
            beta,
            rho,
            owner,
            out: o,
        }) => {
            let ow = match owner {
                Owner::Keys(k) => keys(k),
                Owner::Addr(a) => d8(a),
            };
            ge(*beta) | d8(rho) | ow | out(o)
        }
        Wit::Link(LinkWit {
            digits,
            rho_l,
            r: _,
            e1: _,
            e2: _,
        }) => us(digits) | d8(rho_l),
        Wit::NoteOutTax(NoteOutTaxWit {
            w: _,
            rho_w,
            legs,
            groups: _,
        }) => legs.iter().fold(d8(rho_w), |a, l| a | us(&l.digits)),
    }
}

/// Q1: a proof of the pool statement `stmt` (op `op`) with the witness, `rnd` hedged with the rows as PQZH's
pub fn prove(
    op: u8,
    stmt: &[u8],
    w: &Wit,
    rnd: [u8; 32],
    p: &Params,
) -> Result<Vec<u8>, &'static str> {
    let s = decode_pool(op, stmt).map_err(|_| "statement")?;
    matrix(&s.header.psid).ok_or("relation")?;
    // every typed field word (`u64`, `Fq`; amounts excepted) below q, one branch-free word and one verdict (L0+L1
    // review Fable R-1 / C-5: a word near 2^64 overflows `Fq`'s arithmetic): the words are secret, so no branch on any
    if crate::ct::verdict(not_below_q(w) != 0) {
        return Err("witness");
    }
    // ops 17 and 22: the amounts against the block's terms and `w`, by name, before anything is built (PPX-0046)
    if let (Body::NoteOutTax(x) | Body::NoteOutTaxAud2(x, _), Wit::NoteOutTax(y)) = (&s.body, w) {
        if !fits(w, &zero_wit(&s), false) {
            return Err("witness");
        }
        if let Some(name) = refusal(&x.block, y) {
            return Err(name);
        }
    }
    // a witness of another shape, or a value outside its range (the builder not honest: no panic), is "witness"
    let b = build_with(&s, Some(w), p.ell, false).ok_or("witness")?;
    b.check().map_err(|_| "witness")?;
    let c = b.circuit();
    let pf = prove_rows(&c, Seed::Pool, op, stmt, b.rows(), rnd, p, true);
    pf
}

/// the id of `n`'s statements over `m`: the tax pool id for op 17, the ids with the second auditor for ops 20 and 21 and for
/// op 22 (SAU-0025), the pool id for every other
pub fn pool_id(n: PoolName, m: PoolMatrix) -> Word {
    let (mds, p2) = match (n.aud2(), !n.leg_groups().is_empty()) {
        (false, false) => (PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2),
        (false, true) => (PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2),
        (true, false) => (PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2),
        (true, true) => (PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2),
    };
    match m {
        PoolMatrix::Mds => mds,
        PoolMatrix::P2 => p2,
    }
}

/// a statement of relation `n`, flags `f` and matrix `m` with every word zero (its shape: the circuit's rows)
pub fn zero_stmt(n: PoolName, f: Flags, m: PoolMatrix) -> PoolStmt {
    let (z6, z8, zn, z16) = ([0u64; 6], [0u64; 8], vec![0u64; N], [0u64; 16]);
    let aud = || f.u.then(|| zn.clone());
    let aud16 = f.u.then_some(z16);
    let c = || SecondCopy {
        pk_c: zn.clone(),
        v_c: z16,
    };
    let body = match n {
        PoolName::NoteIn => Body::NoteIn(NoteIn {
            pi: z6,
            label: z8,
            c: z8,
            cm: z8,
            pk_pool: zn.clone(),
            u: zn.clone(),
            v_t: z16,
        }),
        PoolName::Withdraw | PoolName::WithdrawCommit => Body::Withdraw(Withdraw {
            pi: z6,
            root: z8,
            asp_root: f.a.then_some(z8),
            nf: z8,
            change_leaf: z8,
            v_memo_salt: f.c.then_some(([0; 2], [0; 2])),
            amount: if n == PoolName::Withdraw {
                Amount::Public(0)
            } else {
                Amount::Commit { cw: z8, fee_b: 0 }
            },
            fee: 0,
            link: f.l.then_some((z8, 0)),
        }),
        PoolName::WithdrawHidden | PoolName::WithdrawHiddenAud2 => {
            let x = WithdrawHidden {
                pi: z6,
                root: z8,
                nf: z8,
                change_leaf: z8,
                v_memo_salt: f.c.then_some(([0; 2], [0; 2])),
                fee: 0,
                pk_r: zn.clone(),
                pk_a: aud(),
                u: zn.clone(),
                v_r: z16,
                v_a: aud16,
            };
            if n.aud2() {
                Body::WithdrawHiddenAud2(x, c())
            } else {
                Body::WithdrawHidden(x)
            }
        }
        PoolName::NoteOut | PoolName::NoteOutAud2 => {
            let x = NoteOut {
                pi: z6,
                cw: z8,
                pk_r: zn.clone(),
                pk_a: aud(),
                u: zn.clone(),
                v_r: z16,
                v_a: aud16,
            };
            if n.aud2() {
                Body::NoteOutAud2(x, c())
            } else {
                Body::NoteOut(x)
            }
        }
        PoolName::RagequitPub | PoolName::RagequitHid => Body::Ragequit(Ragequit {
            depositor: [0; 32],
            pi: z6,
            idx: 0,
            cm: z8,
            label: z8,
            nf: z8,
            payout: if n == PoolName::RagequitPub {
                Payout::Public(0)
            } else {
                Payout::Hidden {
                    pk_d: zn.clone(),
                    pk_a: aud(),
                    u: zn.clone(),
                    v_d: z16,
                    v_a: aud16,
                }
            },
        }),
        PoolName::Link => Body::Link(Link {
            pi: z6,
            link_commit: z8,
            pk_a: zn.clone(),
            u_l: zn.clone(),
            v_l: z16,
        }),
        // op 17 and op 22 (every name left is a taxed payout)
        _ => {
            let groups = n.leg_groups();
            let legs: usize = groups.iter().sum();
            let mut block = TaxBlock::default();
            block.fee_payee[31] = (legs == 3) as u8;
            let leg = || TaxLeg {
                pk: zn.clone(),
                v: z16,
                v_a: aud16,
            };
            let x = NoteOutTax {
                pi: z6,
                cw: z8,
                block,
                legs: (0..legs).map(|_| leg()).collect(),
                pk_a: aud(),
                u: groups.iter().map(|_| zn.clone()).collect(),
            };
            if n.aud2() {
                Body::NoteOutTaxAud2(x, c())
            } else {
                Body::NoteOutTax(x)
            }
        }
    };
    PoolStmt {
        header: Header {
            op_tag: op_tag(n, f),
            psid: pool_id(n, m),
            chain_id: [0; 32],
            token: [0; 20],
            chain_uid: [0; 32],
            ctx: [0; 32],
        },
        body,
    }
}

/// Q2 for tests (test-hooks): [`try_verify`]'s verdict; a verifier buffer not reserved panics, never `false` (review
/// Fable R-5: a node fault is never an invalid proof), nor does a cache fault
#[cfg(any(feature = "test-hooks", feature = "ctgrind"))]
pub fn verify(op: u8, stmt: &[u8], proof: &[u8], p: &Params) -> bool {
    try_verify(op, stmt, proof, p).expect("a pool verify without a verdict")
}

/// the verifier's precheck before a circuit build (L0 review group 3): a buffer of this many bytes is reserved
/// fallibly and freed first, at least the bytes one pool circuit's build holds live at its peak (L0+L1 review cx E-1:
/// the sum, not the largest single request; pqz-ffi's tests/pool_oom.rs measures every variant at the set with a
/// counting allocator: the largest is WITHDRAW-COMMIT A1C1L1U0 over P2, 17,874,288 B at n2304-kmax4096, 17,607,744 B at
/// n2048-kmax1024, 18,167,496 B at n2560-kmax16384; was 4 MiB, which covered only the largest request), so an allocator
/// that cannot give the build that much answers `Err(Oom)` here instead of aborting inside the infallible builder. What
/// it does not guarantee: the reservation is freed before the build, so memory taken by other load in between, or
/// fragmentation, can still make a later allocation fail; the builder's own buffers stay infallible, and such a failure
/// aborts the process (the combination's buffers after the build are fallible)
pub const BUILD_RESERVE: usize = 24 << 20;

/// the variants of a set, at most: the 31, then op 17's three names with and without the auditor, op 20's two, op 21's four and
/// op 22's five names with and without the auditor
pub(crate) const VARIANTS: usize =
    OP_TAGS.len() + 2 * PoolName::TAX.len() + 2 + 4 + 2 * PoolName::TAX_AUD2.len();

/// each pool variant's row count at a column count (`variants()`' order, then the matrix): `ell << 32 | rows`, 0 until a
/// circuit of the variant is built (L0 review group 4: the length bound before any build; fixed per set and preset)
static ROWS: [[AtomicU64; 2]; VARIANTS] = [const { [const { AtomicU64::new(0) }; 2] }; VARIANTS];

fn rows_slot(n: PoolName, f: Flags, m: PoolMatrix) -> Option<&'static AtomicU64> {
    let i = variants().position(|x| x == (n, f))?;
    Some(&ROWS[i][(m == PoolMatrix::P2) as usize])
}

/// the most words of one statement that scale a form
pub(crate) const SCALES: usize = 3;

/// the statement's words that scale a form, every other one entering constants only ([`CachedCircuit`]): the two salt words
/// (`C1` of ops 9 and 10); op 17's rates `taxRateLo`, `taxRateHi` and, with the fee leg, `feeRateLo`
pub(crate) fn scales_mut(s: &mut PoolStmt) -> Vec<&mut u64> {
    match &mut s.body {
        Body::Withdraw(x) => x.v_memo_salt.iter_mut().flat_map(|v| &mut v.1).collect(),
        Body::WithdrawHidden(x) | Body::WithdrawHiddenAud2(x, _) => {
            x.v_memo_salt.iter_mut().flat_map(|v| &mut v.1).collect()
        }
        Body::NoteOutTax(x) | Body::NoteOutTaxAud2(x, _) => {
            let fee = x.block.fee_leg();
            let b = &mut x.block;
            let mut v = vec![&mut b.tax_rate_lo, &mut b.tax_rate_hi];
            if fee {
                v.push(&mut b.fee_rate_lo);
            }
            v
        }
        _ => vec![],
    }
}

/// [`scales_mut`]'s values, 0 where the variant has fewer; no allocation (a verify calls it)
pub(crate) fn scales_of(s: &PoolStmt) -> [Fq; SCALES] {
    let [a, b, c] = match &s.body {
        Body::Withdraw(x) => x.v_memo_salt.map_or([0; 3], |v| [v.1[0], v.1[1], 0]),
        Body::WithdrawHidden(x) | Body::WithdrawHiddenAud2(x, _) => {
            x.v_memo_salt.map_or([0; 3], |v| [v.1[0], v.1[1], 0])
        }
        Body::NoteOutTax(x) | Body::NoteOutTaxAud2(x, _) => [
            x.block.tax_rate_lo,
            x.block.tax_rate_hi,
            x.block.fee_rate_lo,
        ],
        _ => [0; 3],
    };
    [Fq(a), Fq(b), Fq(c)]
}

/// A pool verify without a verdict, a fault of this node and never an invalid proof (final review B-1, A-2)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// a verifier buffer could not be reserved ([`Oom`])
    Memory,
    /// the provider failed to give the variant's cached circuit, or gave one that is not the statement's
    Cache,
}

impl From<Oom> for Fault {
    fn from(_: Oom) -> Fault {
        Fault::Memory
    }
}

/// the variant's row count at `ell` if a circuit of it was built
fn rows_known(slot: &AtomicU64, ell: usize) -> Option<usize> {
    let v = slot.load(Ordering::Relaxed);
    (v != 0 && v >> 32 == ell as u64).then_some((v & 0xffff_ffff) as usize)
}

fn rows_record(slot: &AtomicU64, ell: usize, rows: usize) {
    slot.store((ell as u64) << 32 | rows as u64, Ordering::Relaxed);
}

/// preload (re-review X-2): the row counts of every shape [`circuit_cache::build_all`] built, `all`'s order (`variants()`, then
/// MDS and P2), so the length bound holds before the first verify of each variant; the verifier's own builds, nothing
/// read from a file
pub(crate) fn rows_record_all(all: &[[Option<CachedCircuit>; 2]], ell: usize) {
    for (row, pair) in ROWS.iter().zip(all) {
        for (slot, k) in row.iter().zip(pair) {
            if let Some(k) = k {
                rows_record(slot, ell, k.m);
            }
        }
    }
}

/// the row count of the variant `(n, f)` over `m` at `ell` (Q4): the recorded one, else its zero statement's circuit
/// built once and recorded. The flags are normalised first (letters `n` does not vary on ignored, as `op_tag` and
/// `stmt_len`; L0+L1 review cx R-10)
pub fn rows(n: PoolName, f: Flags, m: PoolMatrix, ell: usize) -> Option<usize> {
    let f = n.norm(f);
    let slot = rows_slot(n, f, m)?;
    if let Some(r) = rows_known(slot, ell) {
        return Some(r);
    }
    let r = build(&zero_stmt(n, f, m), None, ell)?.m();
    rows_record(slot, ell, r);
    Some(r)
}

/// Q2 (PQP-0052): `Ok(true)` iff `proof` proves the pool statement `stmt` of op `op` under the circuit built from it
/// alone and the transcript of its bytes. The pool circuit cache (owner 2026-12-07): the circuit is its variant's cached circuit ([`circuit_cache::shape`], one
/// provider per build) under the statement's constants-only pass, the same combination as a build of the statement. One input (L0 review group 5: Codex C-7, R-6, E-6): the statement is decoded
/// here, once, never taken from the caller beside its bytes. The length first (group 4: Codex C-8, R-5, E-3; Fable
/// R-4, X-3): an empty proof, or one above `max_len_rows` of the variant's row count once a circuit of it was built,
/// is refused before any build or cache lookup; a verify builds its circuit once. `Err` is a [`Fault`], never an
/// invalid proof: a verifier buffer not reserved (group 3: the combination's buffers fallible, the build behind
/// [`BUILD_RESERVE`]'s precheck), or a cached circuit the provider could not give or not the statement's. Only a
/// provider not initialised, or whose init / load failed ([`CircuitCacheError::NotBuilt`]), and `circuit-cache-off`
/// take the per-call build: the reference verifier, the same verdict at another cost. The guarantee of no verdict
/// before the cached circuits is `pqz_ffi::pool::verify`'s, which refuses while its provider is not ready (re-review
/// X-1); a direct caller of this function has none.
pub fn try_verify(op: u8, stmt: &[u8], proof: &[u8], p: &Params) -> Result<bool, Fault> {
    try_verify_with(op, stmt, proof, p, true)
}

/// test-hooks: [`try_verify`] on the path before the pool circuit cache (a circuit built from the zero witness per call), the
/// differential test's reference (`ffi/tests/pool_circuit_cache.rs`)
#[cfg(feature = "test-hooks")]
pub fn try_verify_rebuild(op: u8, stmt: &[u8], proof: &[u8], p: &Params) -> Result<bool, Fault> {
    try_verify_with(op, stmt, proof, p, false)
}

/// test-hooks: the combinations at `rho` of `stmt`'s full build and of its constants-only pass over its variant's cached
/// circuit (`None`: no pool statement, or the provider has no shape at `ell`: off, or preload / file before init / load)
#[cfg(feature = "test-hooks")]
pub fn comb_pair(
    op: u8,
    stmt: &[u8],
    ell: usize,
    rho: crate::fq::F4,
) -> Option<(crate::cs::Comb, crate::cs::Comb)> {
    let s = decode_pool(op, stmt).ok()?;
    let ((n, f), m) = from_op_tag(op, &s.header.op_tag).zip(matrix(&s.header.psid))?;
    let k = circuit_cache::shape(n, f, m, ell).ok()??;
    let full = build(&s, None, ell)?.comb_reference(rho).ok()?;
    let b = build_mode::<NoVal>(&s, None, ell, false, false)?;
    assert!(
        same_shape(&b, k),
        "pool: the statement's pass is not its variant's cached circuit"
    );
    Some((full, b.comb_with((k, scales_of(&s)), rho).ok()?))
}

fn try_verify_with(
    op: u8,
    stmt: &[u8],
    proof: &[u8],
    p: &Params,
    cached: bool,
) -> Result<bool, Fault> {
    // the PQZH verifier's test hook, here too: pqz-ffi's op 15 under a panic (L0+L1 review cx R-3)
    #[cfg(feature = "test-hooks")]
    if crate::ligero::TEST_PANIC.load(std::sync::atomic::Ordering::Relaxed) {
        panic!("pqzh-ligero test hook TEST_PANIC (pool)");
    }
    if proof.is_empty() {
        return Ok(false);
    }
    let Ok(s) = decode_pool(op, stmt) else {
        return Ok(false);
    };
    let Some(((n, f), m)) = from_op_tag(op, &s.header.op_tag).zip(matrix(&s.header.psid)) else {
        return Ok(false);
    };
    let Some(slot) = rows_slot(n, f, m) else {
        return Ok(false);
    };
    if rows_known(slot, p.ell).is_some_and(|r| proof.len() > p.max_len_rows(r)) {
        return Ok(false);
    }
    // the variant's cached circuit (`circuit_cache.rs`), else the per-call build (`circuit-cache-off`, the reference;
    // pqz-ffi refuses a pool verify while its provider has no shape: preload / file before init / load). A provider's
    // failure is a fault, never a rebuild at another cost
    #[cfg(feature = "stage-clock")]
    let t0 = std::time::Instant::now();
    #[cfg(feature = "test-hooks")]
    let m = match m {
        PoolMatrix::Mds
            if crate::ligero::TEST_OTHER_SHAPE.load(std::sync::atomic::Ordering::Relaxed) =>
        {
            PoolMatrix::P2
        }
        m => m,
    };
    let k = if cached {
        match circuit_cache::shape(n, f, m, p.ell) {
            Ok(k) => k,
            Err(CircuitCacheError::NotBuilt) => None,
            Err(_) => return Err(Fault::Cache),
        }
    } else {
        None
    };
    #[cfg(feature = "stage-clock")]
    super::clock::add(0, t0);
    if let Some(k) = k {
        return verify_cached(op, stmt, proof, p, &s, k, slot);
    }
    drop(crate::try_vec::<u8>(BUILD_RESERVE)?);
    let Some(b) = build(&s, None, p.ell) else {
        return Ok(false);
    };
    rows_record(slot, p.ell, b.m());
    let c = b.circuit();
    let ok = verify_circuit(&c, Seed::Pool, op, stmt, proof, p)?.is_none();
    Ok(ok)
}

/// [`try_verify`] over the variant's cached circuits: the statement's constants-only pass, which must give the cached
/// circuit (a mismatch is [`Fault::Cache`], never a verdict: no value of `k` is used before this check), the length
/// against its rows, recorded for the next call, and the combination over the cached circuits
fn verify_cached(
    op: u8,
    stmt: &[u8],
    proof: &[u8],
    p: &Params,
    s: &PoolStmt,
    k: &CachedCircuit,
    slot: &AtomicU64,
) -> Result<bool, Fault> {
    drop(crate::try_vec::<u8>(BUILD_RESERVE)?);
    #[cfg(feature = "stage-clock")]
    let t0 = std::time::Instant::now();
    let Some(b) = build_mode::<NoVal>(s, None, p.ell, false, false) else {
        return Ok(false);
    };
    #[cfg(feature = "stage-clock")]
    super::clock::add(1, t0);
    if !same_shape(&b, k) {
        return Err(Fault::Cache);
    }
    rows_record(slot, p.ell, k.m);
    if proof.len() > p.max_len_rows(k.m) {
        return Ok(false);
    }
    let scales = scales_of(s);
    let c = crate::ligero::Circuit {
        m: k.m,
        triples: &k.triples,
        comb: Box::new(|rho| {
            #[cfg(feature = "stage-clock")]
            let t0 = std::time::Instant::now();
            let r = b.comb_with((k, scales), rho);
            #[cfg(feature = "stage-clock")]
            super::clock::add(2, t0);
            r
        }),
    };
    #[cfg(feature = "stage-clock")]
    let t0 = std::time::Instant::now();
    let ok = verify_circuit(&c, Seed::Pool, op, stmt, proof, p)?.is_none();
    #[cfg(feature = "stage-clock")]
    super::clock::add(4, t0);
    Ok(ok)
}

/// the constants-only pass of a statement has its variant's cached circuit
fn same_shape(b: &Pass, k: &CachedCircuit) -> bool {
    b.m() == k.m
        && b.triples == k.triples
        && b.lin.len() == k.lin.len()
        && b.rings.len() == k.rings.len()
        && b.rings
            .iter()
            .zip(&k.rings)
            .all(|(r, (x, e))| r.x.len() == x.len() && r.extra.len() == e.len())
}

/// the circuit's row count for `stmt`'s variant (Q4, recorded per variant)
pub fn rows_of(op: u8, stmt: &[u8], p: &Params) -> Option<usize> {
    let s = decode_pool(op, stmt).ok()?;
    build(&s, None, p.ell).map(|b| b.m())
}

/// Q3 (test-hooks, never in a production build): a proof deterministic in `rnd` without the prover's checks, `cheat`
/// (if any) in force while the rows are built; the circuit stays the verifier's
#[cfg(feature = "test-hooks")]
pub fn prove_cheat(
    op: u8,
    stmt: &[u8],
    w: &Wit,
    rnd: [u8; 32],
    p: &Params,
    cheat: Option<super::hooks::Cheat>,
) -> Result<Vec<u8>, &'static str> {
    prove_hooked(op, stmt, stmt, w, rnd, p, cheat)
}

/// Q3's forced hook (test-hooks; review R3-4, not zero knowledge): the circuit of `circuit_stmt` with the witness over
/// the transcript of `stmt` (another opTag at the equal length); the verifier stays the real one, which builds its
/// circuit from `stmt`
#[cfg(feature = "test-hooks")]
pub fn prove_forced(
    op: u8,
    stmt: &[u8],
    circuit_stmt: &[u8],
    w: &Wit,
    rnd: [u8; 32],
    p: &Params,
) -> Result<Vec<u8>, &'static str> {
    prove_hooked(op, stmt, circuit_stmt, w, rnd, p, None)
}

/// Q3's one deterministic prover: `circuit_stmt`'s circuit, `stmt`'s transcript, `cheat` in force while the rows are
/// built, no prover check
#[cfg(feature = "test-hooks")]
fn prove_hooked(
    op: u8,
    stmt: &[u8],
    circuit_stmt: &[u8],
    w: &Wit,
    rnd: [u8; 32],
    p: &Params,
    cheat: Option<super::hooks::Cheat>,
) -> Result<Vec<u8>, &'static str> {
    let s = decode_pool(op, circuit_stmt).map_err(|_| "statement")?;
    let b = match cheat {
        Some(c) => super::hooks::with(c, || build_with(&s, Some(w), p.ell, false)),
        None => build_with(&s, Some(w), p.ell, false),
    }
    .ok_or("relation")?;
    let c = b.circuit();
    let pf = prove_rows(&c, Seed::Pool, op, stmt, b.rows(), rnd, p, false);
    pf
}

/// review P-C on the pool (L0 review group 1: Codex C-2, C-3, R-1, R-2, E-4; Fable R-1): a witness never prints its
/// secrets and clears every word when wiped (its `Drop`)
/// The verifier's values-free constants pass (owner 2026-12-09, research P1b): per pool statement of the set's
/// vectors (`stmts.json`, `cheat.json`, `forced.json`: every relation, both matrices) and fuzzed statements, the pass
/// ([`Pass`], its permutation on plain constants) has exactly the state of the generic builder's pass (the generic
/// permutation over linear forms) with every form's terms, and, terms left out, the state of the full build that
/// carries the zero witness: rows, open columns, triples, every linear constraint's right-hand side, the ring data,
/// the big groups
#[cfg(test)]
mod pass_tests {
    use super::*;
    use crate::pool::cs::GENERIC_PERM;

    /// no entry at `path`, not even a dangling link (code review round 2 D-4: `Path::exists` follows links)
    fn absent(path: &str) -> bool {
        std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    }

    /// D-4: a dangling link is not absent; a missing path is
    #[test]
    fn a_dangling_link_is_not_absent() {
        let d = std::env::temp_dir().join(format!("pqzh-absent-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (link, none) = (d.join("cheat.json"), d.join("none"));
        let _ = std::fs::remove_file(&link);
        #[cfg(unix)]
        std::os::unix::fs::symlink(d.join("no-target"), &link).unwrap();
        let (l, n) = (
            absent(link.to_str().unwrap()),
            absent(none.to_str().unwrap()),
        );
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir(&d);
        assert!(n, "a missing path is absent");
        #[cfg(unix)]
        assert!(!l, "a dangling link read as absent");
    }

    fn field<'a>(l: &'a str, k: &str) -> Option<&'a str> {
        let at = l.find(&format!("\"{k}\":"))? + k.len() + 3;
        let r = l[at..].trim_start();
        Some(match r.strip_prefix('"') {
            Some(q) => &q[..q.find('"')?],
            None => &r[..r.find([',', '}'])?],
        })
    }

    /// the set's pool vector statements `(op, stmt)`
    fn statements() -> Vec<(u8, Vec<u8>)> {
        let dir = format!(
            "{}/../../../smartcontracts/vectors/pqz-pool/{}",
            env!("CARGO_MANIFEST_DIR"),
            pqz_stmt::SET
        );
        let mut out = vec![];
        // cheat.json: at n2304-kmax4096 only, and required there (review A-5 / B-3 / D-2 / G-3; as pqz-ffi's
        // `cheats_refused`); every file read contributes rows
        for f in ["stmts.json", "cheat.json", "forced.json"] {
            let path = format!("{dir}/{f}");
            if f == "cheat.json" && pqz_stmt::SET != "n2304-kmax4096" {
                assert!(absent(&path), "{f} only at n2304-kmax4096");
                continue;
            }
            let text =
                std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("the set's {f}: {e}"));
            let before = out.len();
            for l in text.lines() {
                if let (Some(op), Some(st)) = (field(l, "op"), field(l, "stmt")) {
                    let h = st.trim_start_matches("0x");
                    let b = (0..h.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                        .collect();
                    out.push((op.trim_matches('"').parse().unwrap(), b));
                }
            }
            assert!(out.len() > before, "the set's {f}: no statement");
        }
        out
    }

    /// the pass with the generic permutation (the reference)
    fn generic_pass(s: &PoolStmt, ell: usize) -> Option<Pass> {
        GENERIC_PERM.with(|g| g.set(true));
        let b = build_mode::<NoVal>(s, None, ell, false, false);
        GENERIC_PERM.with(|g| g.set(false));
        b
    }

    #[test]
    fn values_free_pass_equals_the_generic_builder() {
        let ell = Params::proven().ell;
        let (mut n, mut full, mut fuzzed, mut undecoded, mut refused) = (0, 0, 0, 0, 0);
        let mut matrices = std::collections::HashSet::new();
        let mut seen = std::collections::HashSet::new();
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for (op, st) in statements() {
            if !seen.insert(st.clone()) {
                continue;
            }
            for f in 0..1 + FUZZ {
                let mut b = st.clone();
                if f > 0 {
                    // random words below q after the 192-byte header, at a random third of the positions
                    for w in (192..b.len().saturating_sub(7)).step_by(8) {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        if x.is_multiple_of(3) {
                            b[w..w + 8].copy_from_slice(&((x >> 3) % crate::fq::Q).to_be_bytes());
                        }
                    }
                }
                let Ok(s) = decode_pool(op, &b) else {
                    undecoded += 1;
                    continue;
                };
                let pass = build_mode::<NoVal>(&s, None, ell, false, false);
                let generic = generic_pass(&s, ell);
                assert_eq!(
                    pass.is_some(),
                    generic.is_some(),
                    "op {op} fuzz {f}: a pass on one side only"
                );
                // a refusal of both values-free builds is the full build's too (review A-4 / C-3 / D-1 / G-2: the
                // two share `build_mode::<NoVal>`)
                let Some(pass) = pass else {
                    assert!(
                        build_mode::<Fq>(&s, None, ell, false, false).is_none(),
                        "op {op} fuzz {f}: the values-free builds refuse a statement the full build builds"
                    );
                    refused += 1;
                    continue;
                };
                matrices.insert(format!("{:?}", matrix(&s.header.psid)));
                assert!(
                    pass.shape(true) == generic.unwrap().shape(true),
                    "op {op} fuzz {f}: the values-free pass differs from the generic builder's"
                );
                n += 1;
                fuzzed += usize::from(f > 0);
                // the full build that carries the zero witness (every fuzzed statement's first variant too)
                if f <= 1 {
                    let w = build_mode::<Fq>(&s, None, ell, false, false).expect("the full build");
                    assert!(
                        pass.shape(false) == w.shape(false),
                        "op {op} fuzz {f}: the values-free pass differs from the full build"
                    );
                    full += 1;
                }
            }
        }
        eprintln!(
            "pass differential at {}: {n} statements ({fuzzed} fuzzed, {full} also against the full \
             build), {undecoded} refused by the decoder, {refused} by every builder, matrices {matrices:?}",
            pqz_stmt::SET
        );
        assert!(
            n >= 100 && full >= 100 && fuzzed > 0 && matrices.len() == 2,
            "too few statements"
        );
    }

    /// fuzzed statements per distinct vector statement
    const FUZZ: usize = 6;
}

#[cfg(test)]
mod secret_tests {
    use super::*;

    /// a word no field of the shape prints by chance
    const W: u64 = 90_017_413;
    const F8: D8 = [Fq(W); 8];

    fn keys() -> Keys {
        Keys {
            ask: F8,
            nk: F8,
            d_k: F8,
        }
    }
    fn out() -> OutWit {
        OutWit {
            digits: [W; 16],
            r: vec![W as i64; 4],
            e1: vec![W as i64; 4],
            e2_r: vec![W as i64; 4],
            e2_a: Some(vec![W as i64; 4]),
            e2_c: Some(vec![W as i64; 4]),
        }
    }
    fn wits() -> Vec<Wit> {
        vec![
            Wit::Withdraw(WithdrawWit {
                keys: keys(),
                rho: F8,
                v: W,
                beta: W,
                label: F8,
                idx: W as u32,
                path: [F8; DEPTH],
                asp: Some((W as u32, [F8; DEPTH])),
                change_v: W,
                change: ChangeWit::Passed { a2: F8 },
                link: Some((W as u32, F8)),
                cw: Some((W, F8)),
                out: Some(out()),
            }),
            Wit::Withdraw(WithdrawWit {
                keys: keys(),
                rho: F8,
                v: W,
                beta: W,
                label: F8,
                idx: W as u32,
                path: [F8; DEPTH],
                asp: None,
                change_v: W,
                change: ChangeWit::Kept { rho2: F8 },
                link: None,
                cw: None,
                out: None,
            }),
            Wit::NoteIn(NoteInWit {
                r: vec![W as i64; 4],
                e1: vec![W as i64; 4],
                e2: vec![W as i64; 4],
                digits: [W; 16],
                beta: W,
                p: F8,
            }),
            Wit::NoteOut(NoteOutWit {
                rho_w: F8,
                out: out(),
            }),
            Wit::Ragequit(RagequitWit {
                v: W,
                beta: W,
                rho: F8,
                owner: Owner::Keys(keys()),
                out: Some(out()),
            }),
            Wit::Ragequit(RagequitWit {
                v: W,
                beta: W,
                rho: F8,
                owner: Owner::Addr(F8),
                out: None,
            }),
            Wit::Link(LinkWit {
                digits: [W; 16],
                rho_l: F8,
                r: vec![W as i64; 4],
                e1: vec![W as i64; 4],
                e2: vec![W as i64; 4],
            }),
            Wit::NoteOutTax(NoteOutTaxWit {
                w: W,
                rho_w: F8,
                legs: (0..2)
                    .map(|j| TaxLegWit {
                        digits: [W; 16],
                        e2: vec![W as i64; 4],
                        e2_a: (j == 0).then(|| vec![W as i64; 4]),
                        e2_c: (j == 1).then(|| vec![W as i64; 4]),
                    })
                    .collect(),
                groups: vec![TaxGroupWit {
                    r: vec![W as i64; 4],
                    e1: vec![W as i64; 4],
                }],
            }),
        ]
    }

    /// every word of a witness (the test's own walk: the count is the positive control)
    fn words(w: &Wit) -> Vec<u64> {
        let d = |x: &D8| x.iter().map(|f| f.0).collect::<Vec<_>>();
        let i = |x: &[i64]| x.iter().map(|&y| y as u64).collect::<Vec<_>>();
        let k = |x: &Keys| [d(&x.ask), d(&x.nk), d(&x.d_k)].concat();
        let o = |x: &OutWit| {
            let a = x.e2_a.as_deref().map(i).unwrap_or_default();
            let c = x.e2_c.as_deref().map(i).unwrap_or_default();
            [x.digits.to_vec(), i(&x.r), i(&x.e1), i(&x.e2_r), a, c].concat()
        };
        match w {
            Wit::Withdraw(x) => [
                k(&x.keys),
                d(&x.rho),
                vec![x.v, x.beta, x.idx as u64, x.change_v],
                d(&x.label),
                x.path.iter().flat_map(d).collect(),
                x.asp
                    .iter()
                    .flat_map(|(n, p)| [vec![*n as u64], p.iter().flat_map(d).collect()].concat())
                    .collect(),
                match &x.change {
                    ChangeWit::Kept { rho2 } => d(rho2),
                    ChangeWit::Passed { a2 } => d(a2),
                },
                x.link
                    .iter()
                    .flat_map(|(n, r)| [vec![*n as u64], d(r)].concat())
                    .collect(),
                x.cw.iter()
                    .flat_map(|(n, r)| [vec![*n], d(r)].concat())
                    .collect(),
                x.out.iter().flat_map(o).collect(),
            ]
            .concat(),
            Wit::NoteIn(x) => [
                i(&x.r),
                i(&x.e1),
                i(&x.e2),
                x.digits.to_vec(),
                vec![x.beta],
                d(&x.p),
            ]
            .concat(),
            Wit::NoteOut(x) => [d(&x.rho_w), o(&x.out)].concat(),
            Wit::Ragequit(x) => [
                vec![x.v, x.beta],
                d(&x.rho),
                match &x.owner {
                    Owner::Keys(y) => k(y),
                    Owner::Addr(a) => d(a),
                },
                x.out.iter().flat_map(o).collect(),
            ]
            .concat(),
            Wit::Link(x) => [x.digits.to_vec(), d(&x.rho_l), i(&x.r), i(&x.e1), i(&x.e2)].concat(),
            Wit::NoteOutTax(x) => [
                vec![x.w],
                d(&x.rho_w),
                x.legs
                    .iter()
                    .flat_map(|l| {
                        let a = l.e2_a.as_deref().map(i).unwrap_or_default();
                        let c = l.e2_c.as_deref().map(i).unwrap_or_default();
                        [l.digits.to_vec(), i(&l.e2), a, c].concat()
                    })
                    .collect(),
                x.groups
                    .iter()
                    .flat_map(|g| [i(&g.r), i(&g.e1)].concat())
                    .collect(),
            ]
            .concat(),
        }
    }

    #[test]
    fn witness_debug_prints_no_secret() {
        let s = format!("{:?}", keys());
        assert!(!s.contains(&W.to_string()), "Keys printed a secret: {s}");
        for w in wits() {
            let s = format!("{w:?}");
            assert!(
                !s.contains(&W.to_string()),
                "a witness printed a secret: {s}"
            );
        }
    }

    #[test]
    fn witness_wipe_clears_every_word() {
        for mut w in wits() {
            let n = words(&w).len();
            assert!(
                words(&w).iter().all(|&x| x == W),
                "the fixture's words are W"
            );
            w.wipe();
            assert_eq!(words(&w).len(), n, "the shape kept");
            assert!(
                words(&w).iter().all(|&x| x == 0),
                "a word survived the wipe"
            );
        }
    }
}
