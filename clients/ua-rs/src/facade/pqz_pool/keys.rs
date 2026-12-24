// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's three key tiers in the key worker (pqz-pool L3 Task 2; ua-rs spec PQP-0126's tier table, the handle
//! side; PQP-0090's three branches; PQP-0112 "inside the key worker"). Each tier is a handle: this wallet's store, the
//! generation and one slot of its arena, no secret bytes of its own; `lock()` revokes every one (`KeyRevoked`).
//!
//! ```text
//! spend     [`PqzPoolSpend`]    slot: poolSeed ‖ kemRoot                         derives every line of PQP-0090
//! full      [`PqzPoolFull`]     slot: fvkSeed ‖ ak per hash instance ‖ kemRoot   the fvkSeed, ivkSeed and ivkSeed_v lines
//! incoming  [`PqzPoolIncoming`] slot: ivkSeed ‖ o per hash instance ‖ kemRoot (shared), or
//!                                     ivkSeed_v ‖ o per hash instance ‖ kemSeed_v (one version)
//!                                                                                its branch's lines (one version: its own)
//! ```
//!
//! The hash instances are PQP-0010's six, in its order (each pool set of `PoolSet::ALL`, Cauchy then Poseidon2), each
//! element 8 × `u64be`: every build computes all six (PQP-0126). A view slot is derived from the BIP-39 seed and the UA
//! (`poolSeed` recomputed, never read from the spend slot) and holds nothing of a branch above its own. `poolSeed` is its
//! own branch of the key worker (its salt and `info`, [`super::derive`]): never a signing, PQZ, KEM or Zether key. For an
//! `msig` or group-key UA the seed is the building member's wallet seed with the group's `ua` in the `info` (PQP-0090):
//! `ua` is any UA. `kemRoot` is ZAP-0054's family-2 payment KEM root of the UA (a sibling of `poolSeed` from the BIP-39
//! seed, `wallet/kem.rs`'s one implementation) and `kemSeed_v` its version-`v` seed (Task 4): every tier rebuilds the
//! version-`v` key of the spend tier, a one-version handle its own version's only. A handle's type has
//! only its tier's calls: no proving and no signing call on a view handle, no `poolRecover` on an incoming one (the
//! `compile_fail` tests on [`PqzPoolSpend`]).
//!
//! **The store's lease** (CLI-UAL-0009; Codex P1-01). `lock()` waits for the leases in flight, wipes the arena, then returns.
//! A slot's secret, and every value derived from one, is reached through [`Leased`] alone, which [`Slot::leased`] makes for the
//! length of one closure: the lease is taken before the first copy and dropped after the closure's last use, a proof
//! included. The store handle is private to [`super::slot`], so the compiler refuses any other read of it, here too. A function
//! that needs a secret takes `&Leased`; none inside can take a second lease (a nested one panics under feature `vectors`). No
//! code of the caller (a `dyn Signer`, an `MsigAt`) runs inside: it may call `lock()`, which would wait for this very thread.
//! UNAUDITED.
#![cfg_attr(not(feature = "vectors"), allow(dead_code))]

use super::derive::{address, ak, at, branch, derive, ivk, pool_seed, Branch, Derived, Elem, Line};
use super::slot::{Leased, PqzPoolUse, Slot};
use crate::wallet::{
    hkdf_sha256, kem_pk_of, payment_kem_root, payment_kem_seed, Error, KemKeyPair, KeyId,
    PaymentKemKey, Result, SecretStore,
};
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use std::sync::Arc;
use zeroize::Zeroizing;

thread_local! {
    static PROVES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many proving calls this thread entered (a refusal before proving leaves it).
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_proves() -> usize {
    PROVES.with(|n| n.get())
}

/// One proving call entered.
pub(super) fn count_prove() {
    PROVES.with(|n| n.set(n.get() + 1));
}

/// A seed's length; a view slot's elements follow it.
const SEED: usize = 32;
/// The hash instances a view slot holds an element of (PQP-0010's six).
pub(super) const INSTANCES: usize = PoolSet::ALL.len() * PoolMatrix::BOTH.len();
/// The PQZ pool's payment KEM family (PQP-0080).
const FAMILY: u8 = 2;

/// The index of a hash instance in PQP-0010's order.
fn instance(set: PoolSet, m: PoolMatrix) -> Result<usize> {
    let s = PoolSet::ALL.iter().position(|x| *x == set);
    let m = PoolMatrix::BOTH.iter().position(|x| *x == m);
    Ok(s.ok_or(Error::Argument)? * PoolMatrix::BOTH.len() + m.ok_or(Error::Argument)?)
}

/// An element of a line (`Argument` for bytes).
pub(super) fn elem(d: Derived) -> Result<Zeroizing<Elem>> {
    match d {
        Derived::W(w) => Ok(w),
        Derived::Bytes(_) => Err(Error::Argument),
    }
}

/// `s` in a buffer with room for the largest slot, so that extending it never regrows it and leaves an uncleared copy of
/// the secret on the heap.
pub(super) fn slot_buf(s: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(Vec::with_capacity(SEED + INSTANCES * 64 + 96));
    b.extend_from_slice(s);
    b
}

/// `f` per hash instance, in PQP-0010's order, appended to `out` as 8 × `u64be` each.
fn per_instance(
    out: &mut Zeroizing<Vec<u8>>,
    mut f: impl FnMut(PoolSet, PoolMatrix) -> Result<Zeroizing<Elem>>,
) -> Result<()> {
    for set in PoolSet::ALL {
        for m in PoolMatrix::BOTH {
            out.extend(f(set, m)?.iter().flat_map(|w| w.to_be_bytes()));
        }
    }
    Ok(())
}

/// The bytes of branch `want` from those of `held`: itself or one below it, else `Argument` (a branch above, another
/// version's `ivkSeed_v`).
fn branch_from(held: Branch, s: &[u8], want: Branch) -> Result<Zeroizing<Vec<u8>>> {
    let hk = |s: &[u8], l: Line| hkdf_sha256(s, &[], &l.info()?, SEED);
    match (held, want) {
        (Branch::Pool, w) => branch(s, w),
        (Branch::Fvk, Branch::Fvk) | (Branch::Ivk, Branch::Ivk) => Ok(Zeroizing::new(s.to_vec())),
        (Branch::IvkV(h), Branch::IvkV(v)) if h == v => Ok(Zeroizing::new(s.to_vec())),
        (Branch::Fvk, w @ (Branch::Ivk | Branch::IvkV(_))) => {
            branch_from(Branch::Ivk, &hk(s, Line::IvkSeed)?, w)
        }
        (Branch::Ivk, Branch::IvkV(version)) => hk(s, Line::IvkSeedV { version }),
        _ => Err(Error::Argument),
    }
}

/// A tier's rank: spend 3, full 2, shared incoming 1, one version 0. A handle exports only a form below its own rank
/// (PQP-0126's calls: the spend handle any form, a full handle either incoming key, a shared incoming handle a
/// per-version one).
fn rank(b: Branch) -> u8 {
    match b {
        Branch::Pool => 3,
        Branch::Fvk => 2,
        Branch::Ivk => 1,
        Branch::IvkV(_) => 0,
    }
}

/// `Argument` unless a handle holding `held` may export the form `want` (PQP-0126: no handle exports its own tier or
/// scope or one above).
pub(super) fn export_allowed(held: Branch, want: Branch) -> Result<()> {
    (rank(want) < rank(held))
        .then_some(())
        .ok_or(Error::Argument)
}

impl Leased<'_> {
    /// A line of PQP-0090 from this slot's branch: a branch line (`fvkSeed`, `ivkSeed`, `ivkSeed_v`) is that branch's
    /// bytes, any other is computed on its own branch; `Argument` for a line above this tier.
    pub(super) fn derive(&self, set: PoolSet, line: &Line) -> Result<Derived> {
        self.with(|s| {
            let seed = s.get(..SEED).ok_or(Error::Argument)?;
            let root = match line {
                Line::FvkSeed => Some(Branch::Fvk),
                Line::IvkSeed => Some(Branch::Ivk),
                Line::IvkSeedV { version } => Some(Branch::IvkV(*version)),
                _ => None,
            };
            match root {
                Some(b) => Ok(Derived::Bytes(branch_from(self.held(), seed, b)?)),
                None => at(set, &branch_from(self.held(), seed, line.branch())?, line),
            }
        })
    }

    /// The slot of the view form `want` from this view slot (a full slot: either incoming form; a shared incoming slot: a
    /// per-version one), for an export: `seed ‖ elements ‖ KEM part` as the tier's own slot holds it. The spend slot's
    /// forms are its view tiers' slots ([`Leased::view_bytes`]). The export checks
    /// the form against this slot's tier first ([`export_allowed`]).
    pub(super) fn view_form(&self, want: Branch) -> Result<Zeroizing<Vec<u8>>> {
        self.with(|s| {
            let seed = s.get(..SEED).ok_or(Error::Argument)?;
            let mut out = slot_buf(&branch_from(self.held(), seed, want)?);
            per_instance(&mut out, |set, m| {
                let held = Self::held_elem(s, set, m)?;
                match (self.held(), want) {
                    (Branch::Fvk, Branch::Ivk | Branch::IvkV(_)) => {
                        ivk(set, m, &held, &*elem(at(set, seed, &Line::Nk)?)?)
                    }
                    // the element kind the slot holds: `ak` of a full slot, `o` of an incoming one
                    _ => Ok(held),
                }
            })?;
            let kem = s.get(self.kem_at()..).ok_or(Error::Argument)?;
            match (self.held(), want) {
                (Branch::IvkV(h), Branch::IvkV(v)) if h == v => out.extend(kem),
                (Branch::IvkV(_), _) => return Err(Error::Argument),
                (_, Branch::IvkV(v)) => out.extend(payment_kem_seed(kem, v)?.iter()),
                _ => out.extend(kem),
            }
            Ok(out)
        })
    }

    /// Where the slot's KEM part starts: after `poolSeed` (spend) or after the elements (a view).
    fn kem_at(&self) -> usize {
        match self.held() {
            Branch::Pool => SEED,
            _ => SEED + INSTANCES * 64,
        }
    }

    /// The key of `version` for one open, kept nowhere unless the store holds it already.
    pub(super) fn payment_kem_open(&self, version: u64) -> Result<KemKeyPair> {
        let seed = self.kem_seed(version)?;
        self.open_kem(FAMILY, version, seed)
    }

    /// The public key of `version` alone, nothing kept: a record's check, whose version a proposer names.
    pub(super) fn payment_kem_pk(&self, version: u64) -> Result<Vec<u8>> {
        kem_pk_of(&self.kem_seed(version)?)
    }

    /// The 96-byte seed of `version` from this slot's KEM part ([`Leased::payment_kem`]).
    fn kem_seed(&self, version: u64) -> Result<Zeroizing<Vec<u8>>> {
        self.with(|s| {
            let kem = s.get(self.kem_at()..).ok_or(Error::Argument)?;
            match self.held() {
                Branch::IvkV(v) if v == version => Ok(Zeroizing::new(kem.to_vec())),
                Branch::IvkV(_) => Err(Error::Argument),
                _ => payment_kem_seed(kem, version),
            }
        })
    }

    /// The family-2 payment KEM key of `version` (ZAP-0054) from this slot's KEM part: the root's version seed, or a
    /// one-version slot's own seed (its version only, else `Argument`).
    /// Kept in the store until `lock()`: for the holder's own version, never for one another party names
    /// ([`Leased::payment_kem_open`], [`Leased::payment_kem_pk`]).
    pub(super) fn payment_kem(&self, version: u64) -> Result<PaymentKemKey> {
        let seed = self.kem_seed(version)?;
        self.keep_kem(FAMILY, version, seed)
    }

    /// The element of hash instance `(set, m)` this slot holds (`ak` on a full slot, `o` on an incoming one).
    fn held_elem(s: &[u8], set: PoolSet, m: PoolMatrix) -> Result<Zeroizing<Elem>> {
        let at = SEED + instance(set, m)? * 64;
        let b = s.get(at..at + 64).ok_or(Error::Argument)?;
        let mut e = Zeroizing::new([0u64; 8]);
        for (w, x) in e.iter_mut().zip(b.as_chunks::<8>().0) {
            *w = u64::from_be_bytes(*x);
        }
        Ok(e)
    }

    /// `a_0` (`k = 0`) or `a_k` of payment KEM version `version` at hash instance `(set, m)`, within this tier's reach.
    pub(super) fn address(
        &self,
        set: PoolSet,
        m: PoolMatrix,
        version: u64,
        k: u32,
    ) -> Result<Elem> {
        let d_line = if k == 0 {
            Line::D0
        } else {
            Line::Dk { version, k }
        };
        let d = elem(self.derive(set, &d_line)?)?;
        let o = self.with(|s| {
            let seed = s.get(..SEED).ok_or(Error::Argument)?;
            match self.held() {
                Branch::Pool => {
                    let ak = ak(set, m, &*elem(derive(set, seed, &Line::Ask)?)?)?;
                    ivk(set, m, &ak, &*elem(derive(set, seed, &Line::Nk)?)?)
                }
                Branch::Fvk => ivk(
                    set,
                    m,
                    &*Self::held_elem(s, set, m)?,
                    &*elem(at(set, seed, &Line::Nk)?)?,
                ),
                _ => Self::held_elem(s, set, m),
            }
        })?;
        self.at(PqzPoolUse::Derive);
        address(set, m, &o, &d)
    }

    /// A view slot of the spend slot's UA in this same store, from its seed (`KeyRevoked` once the wallet was locked).
    fn view(&self, id: KeyId, held: Branch, elements: ElemOf) -> Result<Slot> {
        let ua = self.ua();
        self.sibling(id, held, |seed| {
            let ps = pool_seed(seed, &ua)?;
            let mut out = slot_buf(&branch(&ps, held)?);
            per_instance(&mut out, |set, m| {
                let ak = ak(set, m, &*elem(derive(set, &ps, &Line::Ask)?)?)?;
                match elements {
                    ElemOf::Ak => Ok(ak),
                    ElemOf::O => ivk(set, m, &ak, &*elem(derive(set, &ps, &Line::Nk)?)?),
                }
            })?;
            let root = payment_kem_root(seed, FAMILY, &ua)?;
            match held {
                Branch::IvkV(v) => out.extend(payment_kem_seed(&root, v)?.iter()),
                _ => out.extend(root.iter()),
            }
            Ok(out)
        })
    }

    /// The view slot of the form `held` ([`Leased::view`]).
    fn view_of(&self, held: Branch) -> Result<Slot> {
        let ua = self.ua();
        match held {
            Branch::Fvk => self.view(KeyId::PqzPoolFull(ua), held, ElemOf::Ak),
            Branch::Ivk => self.view(KeyId::PqzPoolIncoming(ua, None), held, ElemOf::O),
            Branch::IvkV(v) => self.view(KeyId::PqzPoolIncoming(ua, Some(v)), held, ElemOf::O),
            Branch::Pool => Err(Error::Argument),
        }
    }

    /// The bytes of the view slot of the form `held`, for the spend handle's export: that slot is of this same store.
    pub(super) fn view_bytes(&self, held: Branch) -> Result<Zeroizing<Vec<u8>>> {
        let v = self.view_of(held)?;
        self.copy_of(&v)
    }
}

/// [`crate::wallet::Wallet::pqz_pool_spend`].
pub(crate) fn spend(store: &Arc<SecretStore>, ua: [u8; 32]) -> Result<PqzPoolSpend> {
    crate::facade::release_or_unlocked()?;
    let slot = Slot::of_seed(store, KeyId::PqzPoolSpend(ua), ua, Branch::Pool, |seed| {
        let mut out = slot_buf(&pool_seed(seed, &ua)?);
        out.extend(payment_kem_root(seed, FAMILY, &ua)?.iter());
        Ok(out)
    })?;
    Ok(PqzPoolSpend(slot))
}

/// The spend handle of one UA's pool keys (PQP-0126's spend tier): its slot holds `poolSeed`, every value of PQP-0090
/// is derived from it per call. Neither `Clone` nor `Debug`:
/// ```compile_fail,E0277
/// fn need<T: Clone>() {}
/// need::<scaas_ua::facade::pqz_pool::PqzPoolSpend>();
/// ```
/// A full view handle has no proving call and no signing call; an incoming one no `poolRecover`:
/// ```compile_fail,E0599
/// fn f(v: &scaas_ua::facade::pqz_pool::PqzPoolFull) {
///     let _ = v.prove();
/// }
/// ```
/// ```compile_fail,E0599
/// fn f(v: &scaas_ua::facade::pqz_pool::PqzPoolFull) {
///     let _ = v.seal_and_sign_public_deposit();
/// }
/// ```
/// ```compile_fail,E0599
/// fn f(v: &scaas_ua::facade::pqz_pool::PqzPoolIncoming) {
///     let _ = v.pool_recover();
/// }
/// ```
/// A delivery's open is no public call of any tier (PQP-0115: its answer is what a payer sealed, no note rebuilt):
/// ```compile_fail,E0599
/// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::open_delivery;
/// ```
/// ```compile_fail,E0599
/// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::open_delivery;
/// ```
/// ```compile_fail,E0599
/// let _ = scaas_ua::facade::pqz_pool::PqzPoolIncoming::open_delivery;
/// ```
/// The spend handle has all three, and the full handle `poolRecover` (the positive control):
/// ```no_run
/// fn f(h: &scaas_ua::facade::pqz_pool::PqzPoolSpend, v: &scaas_ua::facade::pqz_pool::PqzPoolFull) {
///     let _ = h.prove();
///     let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::seal_and_sign_public_deposit;
///     let _ = h.pool_recover();
///     let _ = v.pool_recover();
/// }
/// ```
#[cfg_attr(
    not(feature = "vectors"),
    doc = "A release build (no feature `vectors`) reads no slot and no line of a tier:",
    doc = "```compile_fail,E0599",
    doc = "fn f(h: &scaas_ua::facade::pqz_pool::PqzPoolSpend) {",
    doc = "    let _ = h.vectors_slot();",
    doc = "}",
    doc = "```"
)]
pub struct PqzPoolSpend(pub(super) Slot);

/// The full view handle (PQP-0126's tier 2): `fvkSeed` and `ak` per hash instance. No proving, no signing.
pub struct PqzPoolFull(pub(super) Slot);

/// The incoming view handle (PQP-0126's tier 1): shared (`ivkSeed`) or one payment KEM version (`ivkSeed_v`), with `o`
/// per hash instance. No nullifier, no `ρ`, no `poolRecover`, no proving, no signing.
pub struct PqzPoolIncoming(pub(super) Slot);

impl PqzPoolSpend {
    pub fn ua(&self) -> [u8; 32] {
        self.0.ua
    }

    /// The UA's address `a_0` (`k = 0`) or `a_k` of payment KEM version `version` at hash instance `(set, m)` (public).
    /// `KeyRevoked` once the wallet was locked.
    pub fn address(&self, set: PoolSet, m: PoolMatrix, version: u64, k: u32) -> Result<Elem> {
        self.0.leased(|l| l.address(set, m, version, k))
    }

    /// The UA's family-2 payment KEM key of `version` (ZAP-0054), from the root this slot holds: its public key, hash and
    /// record digest; its decapsulation stays inside the key worker, no public call:
    /// ```compile_fail,E0624
    /// fn f(h: &scaas_ua::facade::pqz_pool::PqzPoolSpend) {
    ///     let _ = h.payment_kem_key(1).unwrap().decaps(&[], &[0; 32]);
    /// }
    /// ```
    /// `KeyRevoked` once the wallet was locked.
    pub fn payment_kem_key(&self, version: u64) -> Result<PaymentKemKey> {
        self.0.leased(|l| l.payment_kem(version))
    }

    /// The full view handle of this UA: `fvkSeed` and `ak` per hash instance in this wallet's arena.
    pub fn full_view(&self) -> Result<PqzPoolFull> {
        Ok(PqzPoolFull(self.0.leased(|l| l.view_of(Branch::Fvk))?))
    }

    /// The incoming view handle of this UA: shared (`version` none: `ivkSeed`) or of one payment KEM version
    /// (`ivkSeed_v`), with `o` per hash instance, in this wallet's arena.
    pub fn incoming_view(&self, version: Option<u64>) -> Result<PqzPoolIncoming> {
        let held = version.map_or(Branch::Ivk, Branch::IvkV);
        Ok(PqzPoolIncoming(self.0.leased(|l| l.view_of(held))?))
    }

    /// A proving call (a withdraw, a step B, a link): a placeholder that refuses with `KindUnavailable` until the
    /// proving commands exist (Tasks 13 to 15; their randomness is `prove`'s, Task 12). Each call is counted ([`vectors_pqz_pool_proves`]).
    pub fn prove(&self) -> Result<()> {
        count_prove();
        Err(Error::KindUnavailable)
    }

    /// `poolRecover`: a placeholder that refuses with `KindUnavailable` until Task 17 builds it.
    pub fn pool_recover(&self) -> Result<()> {
        Err(Error::KindUnavailable)
    }
}

/// The elements a view slot holds per hash instance.
#[derive(Clone, Copy)]
enum ElemOf {
    Ak,
    O,
}

impl PqzPoolFull {
    pub fn ua(&self) -> [u8; 32] {
        self.0.ua
    }

    /// [`PqzPoolSpend::payment_kem_key`] from the root this slot holds.
    pub fn payment_kem_key(&self, version: u64) -> Result<PaymentKemKey> {
        self.0.leased(|l| l.payment_kem(version))
    }

    /// [`PqzPoolSpend::address`] from `fvkSeed` and `ak`.
    pub fn address(&self, set: PoolSet, m: PoolMatrix, version: u64, k: u32) -> Result<Elem> {
        self.0.leased(|l| l.address(set, m, version, k))
    }

    /// `poolRecover`: a placeholder that refuses with `KindUnavailable` until Task 17 builds it.
    pub fn pool_recover(&self) -> Result<()> {
        Err(Error::KindUnavailable)
    }
}

impl PqzPoolIncoming {
    pub fn ua(&self) -> [u8; 32] {
        self.0.ua
    }

    /// The payment KEM version of a per-version handle; none for a shared one.
    pub fn version(&self) -> Option<u64> {
        match self.0.held {
            Branch::IvkV(v) => Some(v),
            _ => None,
        }
    }

    /// [`PqzPoolSpend::payment_kem_key`] from this slot: a shared handle's root, or a per-version handle's own seed (its
    /// version only, else `Argument`).
    pub fn payment_kem_key(&self, version: u64) -> Result<PaymentKemKey> {
        self.0.leased(|l| l.payment_kem(version))
    }

    /// [`PqzPoolSpend::address`] from `o` and this handle's branch: a per-version handle gives its own version's `a_k`
    /// (`k ≥ 1`) only, else `Argument`.
    pub fn address(&self, set: PoolSet, m: PoolMatrix, version: u64, k: u32) -> Result<Elem> {
        self.0.leased(|l| l.address(set, m, version, k))
    }
}

/// Test-only reads (feature `vectors`, never in a release build): a tier's slot and its lines.
#[cfg(feature = "vectors")]
mod vectors {
    use super::super::derive::vectors::Out;
    use super::*;

    fn out(d: Derived) -> Out {
        match d {
            Derived::W(w) => Out::W(*w),
            Derived::Bytes(b) => Out::Bytes(b.to_vec()),
        }
    }

    impl Slot {
        fn vectors_slot(&self) -> Result<Vec<u8>> {
            self.leased(|l| l.with(|s| Ok(s.to_vec())))
        }
        fn vectors_derive(&self, set: PoolSet, line: &Line) -> Result<Out> {
            self.leased(|l| Ok(out(l.derive(set, line)?)))
        }
    }

    macro_rules! reads {
        ($($t:ty),*) => {$(
            impl $t {
                /// The slot's bytes, read from the arena.
                pub fn vectors_slot(&self) -> Result<Vec<u8>> {
                    self.0.vectors_slot()
                }
                /// One line of PQP-0090 through this handle (`Argument` above its tier).
                pub fn vectors_derive(&self, set: PoolSet, line: &Line) -> Result<Out> {
                    self.0.vectors_derive(set, line)
                }
            }
        )*};
    }
    reads!(PqzPoolSpend, PqzPoolFull, PqzPoolIncoming);
}
