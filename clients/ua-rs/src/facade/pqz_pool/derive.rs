// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's seed derivations and key chain (pqz-pool L3 Task 1; ua-rs spec PQP-0090, PQP-0126's "Per hash
//! instance"; clientkeys `src/pqz-pool.js`, rows `smartcontracts/vectors/pqz-pool/<set>/seeds.json`):
//!
//! ```text
//! poolSeed = HKDF-SHA256(BIP-39 seed, "scaas.ua.pq.v1", "scaas.pqz-pool.v1" ‖ ua, 32)
//! W_s(info): for c = 0, 1, …: HKDF-SHA256(s, ∅, info ‖ u32be(c), 64) as 8 u64be words, each masked to LOG2Q low bits and
//!            kept when < q; the first 8 kept words, in order
//! a line of the table: W_s(info) for an element, else HKDF-SHA256(s, ∅, info, L)
//! a_k = C_3(C_14(H_13(ask), nk), d_k)   (PQP-0011's key chain, no domain, per set and hashMatrix)
//! ```
//!
//! [`Line`] is the table: each line names its branch ([`Line::branch`]), its `info` from named inputs at their stated
//! widths ([`Line::info`]) and its output ([`Line::out_len`]); [`derive`] computes one from `poolSeed`. The set is an input
//! (any of the three pool sets, every build: PQP-0126), its `q` the pool hash's (`pqz_ffi::pool::hash`). Pure functions
//! over the bytes handed in: the custody (the key worker, the handle) is Task 2's; no secret has a public accessor outside
//! feature `vectors`. Zether ≠ PQZ: nothing here calls the Zether pool's code. The sampler's rejection branches on a
//! derived word (the count of draws is not hidden); the pool hash is branch-free and clears its state (best effort).
//! UNAUDITED.
#![cfg_attr(not(feature = "vectors"), allow(dead_code))]

use crate::wallet::{hkdf_sha256, Error, Result};
use pqz_ffi::pool::hash::{self as h, PoolMatrix, PoolSet};
use zeroize::Zeroizing;

/// A field element: 8 words below the set's q.
pub type Elem = [u64; 8];

const SEED_SALT: &[u8] = b"scaas.ua.pq.v1";
const SEED_INFO: &[u8] = b"scaas.pqz-pool.v1";
/// PQP-0011's key chain takes no domain
const NO_DOM: [u64; 6] = [0; 6];

/// The branch a line derives from: `poolSeed` (the spend key's), `fvkSeed` (the full view), `ivkSeed` (the incoming
/// view) or `ivkSeed_v` (the incoming branch of payment KEM version `v`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Branch {
    Pool,
    Fvk,
    Ivk,
    IvkV(u64),
}

/// A spent note's inputs: `chainUid` (32 B), `token` (20 B), `nf` (8 words as 8 × `u64be`, 64 B), the fresh `salt` (16 B).
#[derive(Clone, PartialEq, Eq)]
pub struct Spent {
    pub chain_uid: [u8; 32],
    pub token: [u8; 20],
    pub nf: Elem,
    pub salt: [u8; 16],
}

name_alone!(Spent);

impl Spent {
    fn bytes(&self) -> Vec<u8> {
        let nf: Vec<u8> = self.nf.iter().flat_map(|w| w.to_be_bytes()).collect();
        [&self.chain_uid[..], &self.token, &nf, &self.salt].concat()
    }
}

/// The creator memo key's `id`: a deposit's salt, or a passed change's spent `nf ‖ salt` (the withdraw's fresh salt).
#[derive(Clone, PartialEq, Eq)]
pub enum MemoId {
    Deposit([u8; 16]),
    Passed { nf: Elem, salt: [u8; 16] },
}

name_alone!(MemoId);

impl MemoId {
    /// `id` at its stated width: the salt (16 B), or `nf` (8 × `u64be`) ‖ salt (80 B). The creator memo key's `info`
    /// and the memo's associated data take it (PQP-0081).
    pub(crate) fn bytes(&self) -> Vec<u8> {
        match self {
            MemoId::Deposit(salt) => salt.to_vec(),
            MemoId::Passed { nf, salt } => {
                let mut b: Vec<u8> = nf.iter().flat_map(|w| w.to_be_bytes()).collect();
                b.extend(salt);
                b
            }
        }
    }
}

/// One line of PQP-0090's table with its inputs.
#[derive(Clone, PartialEq, Eq)]
pub enum Line {
    /// `ask`, the spend secret
    Ask,
    /// `fvkSeed`, the full view branch
    FvkSeed,
    /// `ivkSeed`, the incoming view branch
    IvkSeed,
    /// `nk`, the nullifier key
    Nk,
    /// `ivkSeed_v`, the incoming branch of payment KEM version `v`
    IvkSeedV { version: u64 },
    /// `d_0` (self-deposits)
    D0,
    /// `d_k`, `k ≥ 1`, a receiving address issued under version `v`
    Dk { version: u64, k: u32 },
    /// a deposit's `ρ`
    Rho {
        chain_uid: [u8; 32],
        token: [u8; 20],
        salt: [u8; 16],
    },
    /// an own change's `ρ′`
    RhoChange(Spent),
    /// a withdraw's `ρ_w`
    RhoW(Spent),
    /// the link's `ρ_l` (PQP-0036)
    RhoL(Spent),
    /// the payout parent seed `seed_out` (PQP-0064): the withdraw's label, or the ragequit's
    SeedOut {
        ragequit: bool,
        spent: Spent,
        recipient: [u8; 32],
        pk_r_hash: [u8; 32],
        kv_r: u64,
        pk_a_hash: [u8; 32],
        kv_a: u64,
        /// a step B's three more inputs (PQP-0064's Change of 2026-12-23); `None` for a merged withdraw and a ragequit
        step_b: Option<StepBKeys>,
    },
    /// a taxed step B's `seed_pay` (PPX-0013): each leg's `(UA, keccak256 of its key, version)` in leg order; without the
    /// auditor copy the hash of no bytes and version 0. `spent.salt` is the taxed build's own, never step A's.
    SeedPay {
        spent: Spent,
        legs: Vec<([u8; 32], [u8; 32], u64)>,
        pk_a_hash: [u8; 32],
        kv_a: u64,
    },
    /// the link group's seed (PQP-0036)
    LinkSeed { spent: Spent, pk_a_hash: [u8; 32] },
    /// `wMemo`'s pad (PQP-0028)
    WMemoPad(Spent),
    /// the kept-entries box key, on the handle's own branch
    BoxKey { branch: Branch, ua: [u8; 32] },
    /// the creator memo key (PQP-0081)
    CreatorMemoKey {
        chain_uid: [u8; 32],
        token: [u8; 20],
        id: MemoId,
    },
}

name_alone!(Line);

/// A step B's `seed_out` inputs after `be64(kv_a)` (PQP-0064's Change of 2026-12-23, the key-refresh note's PKR-0004):
/// the epoch auditor's UA (zero without the auditor copy), then the `keccak256` of the recipient's and of the auditor's
/// opening KEM key it seals to (of the empty string where there is none). A rebuild to another opening key, or to another
/// auditor with equal keys, so takes another seed and is not `SeedReused`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepBKeys {
    pub auditor: [u8; 32],
    pub open_r_hash: [u8; 32],
    pub open_a_hash: [u8; 32],
}

impl Line {
    /// `seed_out`'s line (PQP-0064) over the keys and versions the payout encrypts to, `(key, version)` each: a key enters
    /// as its `keccak256`; without the auditor copy `pk_a` is empty (the hash of no bytes) and `kv_a` 0; `step_b`, a step
    /// B's three more inputs ([`StepBKeys`]), `None` for a merged withdraw and a ragequit.
    pub(super) fn seed_out(
        ragequit: bool,
        spent: Spent,
        recipient: [u8; 32],
        to: (&[u8], u64),
        auditor: Option<(&[u8], u64)>,
        step_b: Option<StepBKeys>,
    ) -> Line {
        let (pk_a, kv_a) = auditor.unwrap_or((&[], 0));
        Line::SeedOut {
            ragequit,
            spent,
            recipient,
            pk_r_hash: crate::keccak256(to.0),
            kv_r: to.1,
            pk_a_hash: crate::keccak256(pk_a),
            kv_a,
            step_b,
        }
    }

    /// The table's branch `s` of this line.
    pub fn branch(&self) -> Branch {
        match self {
            Line::Ask => Branch::Pool,
            Line::FvkSeed => Branch::Pool,
            Line::IvkSeed => Branch::Fvk,
            Line::Nk => Branch::Fvk,
            Line::IvkSeedV { .. } => Branch::Ivk,
            Line::D0 => Branch::Ivk,
            Line::Dk { version, .. } => Branch::IvkV(*version),
            Line::Rho { .. } => Branch::Fvk,
            Line::RhoChange(_) => Branch::Fvk,
            Line::RhoW(_) => Branch::Pool,
            Line::RhoL(_) => Branch::Pool,
            Line::SeedOut { .. } => Branch::Fvk,
            Line::SeedPay { .. } => Branch::Fvk,
            Line::LinkSeed { .. } => Branch::Pool,
            Line::WMemoPad(_) => Branch::Fvk,
            Line::BoxKey { branch, .. } => *branch,
            Line::CreatorMemoKey { .. } => Branch::Fvk,
        }
    }

    /// The line's `info`, its inputs at their stated widths; `Argument` for `d_k` with `k = 0`.
    pub fn info(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Line::Ask => b"SCAAS-PQZ-POOL-ASK-V1".to_vec(),
            Line::FvkSeed => b"SCAAS-PQZ-POOL-FVK-V1".to_vec(),
            Line::IvkSeed => b"SCAAS-PQZ-POOL-IVK-V1".to_vec(),
            Line::Nk => b"SCAAS-PQZ-POOL-NK-V1".to_vec(),
            Line::IvkSeedV { version } => {
                [&b"SCAAS-PQZ-POOL-IVK-VER-V1"[..], &version.to_be_bytes()].concat()
            }
            Line::D0 => [&b"SCAAS-PQZ-POOL-ADDR-V1"[..], &0u32.to_be_bytes()].concat(),
            Line::Dk { k: 0, .. } => return Err(Error::Argument),
            Line::Dk { k, .. } => [&b"SCAAS-PQZ-POOL-ADDR-V1"[..], &k.to_be_bytes()].concat(),
            Line::Rho {
                chain_uid,
                token,
                salt,
            } => [&b"SCAAS-PQZ-POOL-RHO-V1"[..], chain_uid, token, salt].concat(),
            Line::RhoChange(s) => [&b"SCAAS-PQZ-POOL-CHANGE-V1"[..], &s.bytes()].concat(),
            Line::RhoW(s) => [&b"SCAAS-PQZ-POOL-RHOW-V1"[..], &s.bytes()].concat(),
            Line::RhoL(s) => [&b"SCAAS-PQZ-POOL-LINK-V1"[..], &s.bytes()].concat(),
            Line::SeedOut {
                ragequit,
                spent,
                recipient,
                pk_r_hash,
                kv_r,
                pk_a_hash,
                kv_a,
                step_b,
            } => {
                let label: &[u8] = if *ragequit {
                    b"SCAAS-PQZ-POOL-RQ-OUT-V1"
                } else {
                    b"SCAAS-PQZ-POOL-OUT-V1"
                };
                [
                    label,
                    &spent.bytes(),
                    recipient,
                    pk_r_hash,
                    &kv_r.to_be_bytes(),
                    pk_a_hash,
                    &kv_a.to_be_bytes(),
                    step_b.as_ref().map_or(&[][..], |s| &s.auditor),
                    step_b.as_ref().map_or(&[][..], |s| &s.open_r_hash),
                    step_b.as_ref().map_or(&[][..], |s| &s.open_a_hash),
                ]
                .concat()
            }
            Line::SeedPay {
                spent,
                legs,
                pk_a_hash,
                kv_a,
            } => {
                let mut b = [&b"SCAAS-PQZ-POOL-TAX-OUT-V1"[..], &spent.bytes()].concat();
                for (ua, pk, kv) in legs {
                    b.extend([&ua[..], pk, &kv.to_be_bytes()].concat());
                }
                b.extend([&pk_a_hash[..], &kv_a.to_be_bytes()].concat());
                b
            }
            Line::LinkSeed { spent, pk_a_hash } => [
                &b"SCAAS-PQZ-POOL-LINK-ENC-V1"[..],
                &spent.bytes(),
                pk_a_hash,
            ]
            .concat(),
            Line::WMemoPad(s) => [&b"SCAAS-PQZ-POOL-WMEMO-V1"[..], &s.bytes()].concat(),
            Line::BoxKey { ua, .. } => [&b"SCAAS-PQZ-POOL-BOX-V1"[..], ua].concat(),
            Line::CreatorMemoKey {
                chain_uid,
                token,
                id,
            } => [
                &b"SCAAS-PQZ-POOL-CREATOR-MEMO-V1"[..],
                chain_uid,
                token,
                &id.bytes(),
            ]
            .concat(),
        })
    }

    /// The output length in bytes, `None` for a field element `W`.
    pub fn out_len(&self) -> Option<usize> {
        match self {
            Line::Ask
            | Line::Nk
            | Line::D0
            | Line::Dk { .. }
            | Line::Rho { .. }
            | Line::RhoChange(_)
            | Line::RhoW(_)
            | Line::RhoL(_) => None,
            Line::WMemoPad(_) => Some(8),
            _ => Some(32),
        }
    }
}

/// A line's value: a field element or bytes (secret: cleared on drop).
pub(crate) enum Derived {
    W(Zeroizing<Elem>),
    Bytes(Zeroizing<Vec<u8>>),
}

/// `poolSeed` of `ua` from the BIP-39 seed.
pub(crate) fn pool_seed(bip39: &[u8; 64], ua: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    hkdf_sha256(bip39, SEED_SALT, &[SEED_INFO, ua].concat(), 32)
}

/// The bytes of branch `b` from `poolSeed`: the table's 32-byte lines, chained.
pub(crate) fn branch(pool_seed: &[u8], b: Branch) -> Result<Zeroizing<Vec<u8>>> {
    let hk = |s: &[u8], l: Line| hkdf_sha256(s, &[], &l.info()?, 32);
    let fvk = || hk(pool_seed, Line::FvkSeed);
    match b {
        Branch::Pool => Ok(Zeroizing::new(pool_seed.to_vec())),
        Branch::Fvk => fvk(),
        Branch::Ivk => hk(&fvk()?, Line::IvkSeed),
        Branch::IvkV(version) => hk(&hk(&fvk()?, Line::IvkSeed)?, Line::IvkSeedV { version }),
    }
}

/// `W_s` at modulus `q` with the 64-byte block of counter `c` from `draw` (the rows inject theirs).
pub(crate) fn w_with(
    q: u64,
    mut draw: impl FnMut(u32) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<Zeroizing<Elem>> {
    // LOG2Q low bits: q's bit length
    let mask = u64::MAX >> q.leading_zeros();
    let mut out = Zeroizing::new([0u64; 8]);
    let mut n = 0;
    let mut c = 0u32;
    while n < 8 {
        let b = draw(c)?;
        let b: &[u8; 64] = b[..].try_into().map_err(|_| Error::Argument)?;
        for x in b.as_chunks::<8>().0 {
            let w = u64::from_be_bytes(*x) & mask;
            if n < 8 && w < q {
                out[n] = w;
                n += 1;
            }
        }
        c = c.checked_add(1).ok_or(Error::Argument)?;
    }
    Ok(out)
}

/// The set's q (one field per set: both matrices share it).
pub(crate) fn q_of(set: PoolSet) -> u64 {
    h::constants(set, PoolMatrix::Mds).q
}

thread_local! {
    static DERIVES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// A line's output over raw `info` on branch bytes `s`: `W_s(info)` (`len` none) or `HKDF(s, ∅, info, len)`.
pub(crate) fn raw(set: PoolSet, s: &[u8], info: &[u8], len: Option<usize>) -> Result<Derived> {
    DERIVES.with(|n| n.set(n.get() + 1));
    Ok(match len {
        None => Derived::W(w_with(q_of(set), |c| {
            hkdf_sha256(s, &[], &[info, &c.to_be_bytes()].concat(), 64)
        })?),
        Some(l) => Derived::Bytes(hkdf_sha256(s, &[], info, l)?),
    })
}

/// A line over branch bytes `s` (the caller's branch: [`derive`] takes the line's own).
pub(crate) fn at(set: PoolSet, s: &[u8], line: &Line) -> Result<Derived> {
    raw(set, s, &line.info()?, line.out_len())
}

/// A line from `poolSeed`, on its own branch.
pub(crate) fn derive(set: PoolSet, pool_seed: &[u8], line: &Line) -> Result<Derived> {
    at(set, &branch(pool_seed, line.branch())?, line)
}

fn hash_err(_: h::HashError) -> Error {
    Error::Argument
}

/// `ak = H_13(ask)` at one hash instance.
pub(crate) fn ak(set: PoolSet, m: PoolMatrix, ask: &Elem) -> Result<Zeroizing<Elem>> {
    let mut o = Zeroizing::new([0u64; 8]);
    h::sponge(set, m, h::TAG_SPEND, &NO_DOM, ask, &mut o).map_err(hash_err)?;
    Ok(o)
}

/// The incoming viewing key `o = C_14(ak, nk)`.
pub(crate) fn ivk(set: PoolSet, m: PoolMatrix, ak: &Elem, nk: &Elem) -> Result<Zeroizing<Elem>> {
    let mut o = Zeroizing::new([0u64; 8]);
    h::tcompress(set, m, h::TAG_IVK, &NO_DOM, ak, nk, &mut o).map_err(hash_err)?;
    Ok(o)
}

/// The address `a = C_3(o, d)` (public).
pub(crate) fn address(set: PoolSet, m: PoolMatrix, o: &Elem, d: &Elem) -> Result<Elem> {
    let mut a = [0u64; 8];
    h::tcompress(set, m, h::TAG_ADDR, &NO_DOM, o, d, &mut a).map_err(hash_err)?;
    Ok(a)
}

/// PQP-0011's tags of a note's leaf and of a deposit's two commitments.
const TAG_LEAF: u64 = 1;
const TAG_PRE: u64 = 7;
const TAG_COMMIT: u64 = 11;

/// The precommitment `p = C_7(a, ρ; π)` of a note of owner `a` (a public deposit's struct carries it, PQP-0024), `dom` the
/// pool's `π`.
pub(crate) fn precommitment(
    set: PoolSet,
    m: PoolMatrix,
    dom: &[u64; 6],
    a: &Elem,
    rho: &Elem,
) -> Result<Elem> {
    let mut p = [0u64; 8];
    h::tcompress(set, m, TAG_PRE, dom, a, rho, &mut p).map_err(hash_err)?;
    Ok(p)
}

/// Step 1's commitment `c = C_11(p, (β, 0^7); π)` of a hidden deposit (PQP-0020), `beta` 1 for a note passed to another
/// owner under `CREATOR`.
pub(crate) fn step1_commitment(
    set: PoolSet,
    m: PoolMatrix,
    dom: &[u64; 6],
    p: &Elem,
    beta: bool,
) -> Result<Elem> {
    let mut c = [0u64; 8];
    let b = [u64::from(beta), 0, 0, 0, 0, 0, 0, 0];
    h::tcompress(set, m, TAG_COMMIT, dom, p, &b, &mut c).map_err(hash_err)?;
    Ok(c)
}

/// A note's leaf `cm = H_1(v_lo, v_hi, β, label, p; π)` (PQP-0011), `v`'s halves of 32 bits.
pub(crate) fn note_leaf(
    set: PoolSet,
    m: PoolMatrix,
    dom: &[u64; 6],
    v: u64,
    beta: bool,
    label: &Elem,
    p: &Elem,
) -> Result<Elem> {
    let mut msg = Zeroizing::new([0u64; 19]);
    msg[..3].copy_from_slice(&[v & 0xFFFF_FFFF, v >> 32, u64::from(beta)]);
    msg[3..11].copy_from_slice(label);
    msg[11..].copy_from_slice(p);
    let mut cm = [0u64; 8];
    h::sponge(set, m, TAG_LEAF, dom, &msg[..], &mut cm).map_err(hash_err)?;
    Ok(cm)
}

const TAG_NF_CREATOR: u64 = 2;
const TAG_CW: u64 = 4;
const TAG_RHO_NEXT: u64 = 8;
const TAG_PAD: u64 = 9;
const TAG_NF_LINEAGE: u64 = 10;
const TAG_LINK: u64 = 12;

/// `π` with `add` added to its first words, mod q: a nullifier's leaf index, a build's salt.
fn shifted(set: PoolSet, dom: &[u64; 6], add: &[u64]) -> [u64; 6] {
    let q = q_of(set);
    let mut d = *dom;
    d.iter_mut()
        .zip(add)
        .for_each(|(w, a)| *w = (*w + a % q) % q);
    d
}

/// A build's salt as a statement holds it (PQP-0008): its two `be64` halves mod q.
pub(crate) fn salt_words(set: PoolSet, salt: &[u8; 16]) -> [u64; 2] {
    let x = u128::from_be_bytes(*salt);
    [(x >> 64) as u64, x as u64].map(|w| w % q_of(set))
}

/// A note's nullifier at leaf `idx` (PQP-0011): `C_10(ρ, nk)` under `LINEAGE` (`nk` given), `H_2(ρ)` under `CREATOR`.
pub(crate) fn nullifier(
    set: PoolSet,
    m: PoolMatrix,
    dom: &[u64; 6],
    idx: u32,
    rho: &Elem,
    nk: Option<&Elem>,
) -> Result<Elem> {
    let (d, mut nf) = (shifted(set, dom, &[idx.into()]), [0u64; 8]);
    match nk {
        Some(nk) => h::tcompress(set, m, TAG_NF_LINEAGE, &d, rho, nk, &mut nf),
        None => h::sponge(set, m, TAG_NF_CREATOR, &d, rho, &mut nf),
    }
    .map_err(hash_err)?;
    Ok(nf)
}

/// A `CREATOR` line's next secret `H_8(ρ)` (PQP-0033): on a first pass under `π` with the build's `salt` words added.
pub(crate) fn rho_next(
    set: PoolSet,
    m: PoolMatrix,
    dom: &[u64; 6],
    rho: &Elem,
    salt: Option<[u64; 2]>,
) -> Result<Zeroizing<Elem>> {
    let d = salt.map_or(*dom, |s| shifted(set, dom, &s));
    let mut o = Zeroizing::new([0u64; 8]);
    h::sponge(set, m, TAG_RHO_NEXT, &d, rho, &mut o).map_err(hash_err)?;
    Ok(o)
}

/// `CREATOR`'s `vMemo` of the change value `v` (PQP-0033): its two 32-bit halves, each with a word of `C_9(ρ′, nf)` added.
pub(crate) fn value_memo(
    set: PoolSet,
    m: PoolMatrix,
    dom: &[u64; 6],
    salt: [u64; 2],
    rho2: &Elem,
    nf: &Elem,
    v: u64,
) -> Result<[u64; 2]> {
    let mut pad = Zeroizing::new([0u64; 8]);
    h::tcompress(
        set,
        m,
        TAG_PAD,
        &shifted(set, dom, &salt),
        rho2,
        nf,
        &mut pad,
    )
    .map_err(hash_err)?;
    let q = q_of(set);
    Ok([(pad[0] + (v & 0xFFFF_FFFF)) % q, (pad[1] + (v >> 32)) % q])
}

/// Step A's commitment `cw = H_4(w_lo, w_hi, ρ_w)` (PQP-0011).
pub(crate) fn amount_commitment(
    set: PoolSet,
    m: PoolMatrix,
    dom: &[u64; 6],
    w: u64,
    rho_w: &Elem,
) -> Result<Elem> {
    let mut msg = Zeroizing::new([0u64; 10]);
    msg[..2].copy_from_slice(&[w & 0xFFFF_FFFF, w >> 32]);
    msg[2..].copy_from_slice(rho_w);
    let mut cw = [0u64; 8];
    h::sponge(set, m, TAG_CW, dom, &msg[..], &mut cw).map_err(hash_err)?;
    Ok(cw)
}

/// The auditor link's commitment `C_12(ρ_l, (n, 0^7))` to the label's deposit number `n` (PQP-0036).
pub(crate) fn link_commitment(
    set: PoolSet,
    m: PoolMatrix,
    dom: &[u64; 6],
    rho_l: &Elem,
    n: u32,
) -> Result<Elem> {
    let mut c = [0u64; 8];
    let n = [n.into(), 0, 0, 0, 0, 0, 0, 0];
    h::tcompress(set, m, TAG_LINK, dom, rho_l, &n, &mut c).map_err(hash_err)?;
    Ok(c)
}

/// Test-only entry points (feature `vectors`, never in a release build): they take a BIP-39 seed and hand out secrets.
#[cfg(feature = "vectors")]
pub(crate) mod vectors {
    use super::*;

    /// A line's value as the rows hold it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Out {
        W(Elem),
        Bytes(Vec<u8>),
    }

    fn out(d: Derived) -> Out {
        match d {
            Derived::W(w) => Out::W(*w),
            Derived::Bytes(b) => Out::Bytes(b.to_vec()),
        }
    }

    /// How many table lines this thread derived (a refusal before any derivation leaves it unchanged).
    pub fn vectors_pqz_pool_derivations() -> usize {
        DERIVES.with(|n| n.get())
    }

    /// `poolSeed` of `ua`.
    pub fn vectors_pqz_pool_seed(bip39: &[u8; 64], ua: &[u8; 32]) -> Result<[u8; 32]> {
        pool_seed(bip39, ua)?[..]
            .try_into()
            .map_err(|_| Error::Argument)
    }

    /// The bytes of branch `b` of `ua`.
    pub fn vectors_pqz_pool_branch(bip39: &[u8; 64], ua: &[u8; 32], b: Branch) -> Result<Vec<u8>> {
        Ok(branch(&pool_seed(bip39, ua)?, b)?.to_vec())
    }

    /// One line of `ua` at `set`, on its own branch.
    pub fn vectors_pqz_pool_derive(
        set: PoolSet,
        bip39: &[u8; 64],
        ua: &[u8; 32],
        line: &Line,
    ) -> Result<Out> {
        Ok(out(derive(set, &pool_seed(bip39, ua)?, line)?))
    }

    /// One line over the branch bytes `s` given.
    pub fn vectors_pqz_pool_at(set: PoolSet, s: &[u8], line: &Line) -> Result<Out> {
        Ok(out(at(set, s, line)?))
    }

    /// `W_s(info)` (`len` none) or `HKDF(s, ∅, info, len)` over a raw `info`.
    pub fn vectors_pqz_pool_raw(
        set: PoolSet,
        s: &[u8],
        info: &[u8],
        len: Option<usize>,
    ) -> Result<Out> {
        Ok(out(raw(set, s, info, len)?))
    }

    /// `W` at `set` over the 64-byte blocks given, block `c` for counter `c`; `Argument` when they run out.
    pub fn vectors_pqz_pool_w_blocks(set: PoolSet, blocks: &[[u8; 64]]) -> Result<Elem> {
        let w = w_with(q_of(set), |c| {
            blocks
                .get(c as usize)
                .map(|b| Zeroizing::new(b.to_vec()))
                .ok_or(Error::Argument)
        })?;
        Ok(*w)
    }

    /// A deposit's `(p, c)` of owner `a` and `rho` under the pool's `π` `dom` ([`precommitment`], [`step1_commitment`]).
    pub fn vectors_pqz_pool_commitments(
        set: PoolSet,
        m: PoolMatrix,
        dom: &[u64; 6],
        a: &Elem,
        rho: &Elem,
        beta: bool,
    ) -> Result<(Elem, Elem)> {
        let p = precommitment(set, m, dom, a, rho)?;
        Ok((p, step1_commitment(set, m, dom, &p, beta)?))
    }

    /// The key chain at one hash instance: `(ak, o, a)` of `ask`, `nk` and the diversifier `d`.
    pub fn vectors_pqz_pool_chain(
        set: PoolSet,
        m: PoolMatrix,
        ask: &Elem,
        nk: &Elem,
        d: &Elem,
    ) -> Result<(Elem, Elem, Elem)> {
        let ak = ak(set, m, ask)?;
        let o = ivk(set, m, &ak, nk)?;
        let a = address(set, m, &o, d)?;
        Ok((*ak, *o, a))
    }
}
