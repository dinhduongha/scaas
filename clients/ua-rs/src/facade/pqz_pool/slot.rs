// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A tier's slot and the lease of its store (CLI-UAL-0009; Codex P1-01): the one place that holds a slot's store handle. The
//! handle is a private field of this module, so the compiler refuses a read of a secret anywhere else, `super::keys` included:
//! the rest of the pool reads one through [`Leased`], which [`Slot::leased`] makes for one closure. What the compiler cannot see,
//! a secret given back by that closure, is `tests/pqz_pool_lease.rs`'s table of its calls. UNAUDITED.
use super::derive::Branch;
use crate::wallet::{
    below, one_store, payment_kem_key_in, payment_kem_open_key_in, Error, Handle, KemKeyPair,
    KeyId, Lease, PaymentKemKey, Result, SecretStore, StoreId,
};
use std::sync::Arc;
use zeroize::Zeroizing;

/// One tier's slot: the UA, the branch its seed is, and the handle of `seed ‖ elements`, read through [`Leased`] only.
///
/// How long the secret stays. An imported view key's is this slot's alone (no `KeyId`, no second handle) and is wiped as the slot
/// is dropped: this wallet could not derive it again, and holds it only for this handle. A slot of this wallet's own seed stays in
/// the store until `lock()`, as every key of the seed: the seed it comes from is in the same store, so a wipe would take nothing
/// from a reader of the arena.
pub(super) struct Slot {
    pub(super) ua: [u8; 32],
    pub(super) held: Branch,
    /// The chain an imported view key was checked on (PQP-0126: "for the pools of that chain", another chain another import of
    /// the same bytes); `None` on a handle of this wallet's own seed, which takes its token per call.
    chain: Option<[u8; 32]>,
    secret: Handle,
}

/// Where a leased operation stands: the test-only pause of [`Leased::at`] (feature `vectors`), else nothing.
// a build without a pool proves nothing: its `Prove` is never made
#[cfg_attr(not(feature = "vectors"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqzPoolUse {
    /// a copy of the slot's secret was just made
    Copy,
    /// an address about to be computed from `o` and `d`
    Derive,
    /// an opened delivery's note about to be read
    Open,
    /// a delivery sealed, its creator memo about to be
    Seal,
    /// a rebuilt deposit about to be compared
    Rebuild,
    /// a payout encrypted, its openings about to be sealed
    Payout,
    /// a witness about to be proved
    Prove,
    /// a view key's bytes about to be built
    Export,
}

#[cfg(feature = "vectors")]
thread_local! {
    static PAUSE_AT: core::cell::Cell<PqzPoolUse> = const { core::cell::Cell::new(PqzPoolUse::Copy) };
    static HELD: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Test-only (feature `vectors`): the point at which this thread's `vectors_pause_after_copy` hook runs in a pool call.
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_pause_at(point: PqzPoolUse) {
    PAUSE_AT.with(|p| p.set(point));
}

/// A lease of the pool's: a slot's ([`Slot::leased`]), an import's of the store it fills, step 1's of the PQZ key's. One a
/// thread at a time, as `lock()` between two would wait for its own thread: a second panics under feature `vectors`.
pub(crate) struct Held<'a> {
    _own: Lease<'a>,
}

impl<'a> Held<'a> {
    pub(crate) fn new(own: Lease<'a>) -> Self {
        #[cfg(feature = "vectors")]
        assert!(!HELD.with(|h| h.replace(true)), "a lease inside a lease");
        Held { _own: own }
    }
}

#[cfg(feature = "vectors")]
impl Drop for Held<'_> {
    fn drop(&mut self) {
        HELD.with(|h| h.set(false));
    }
}

/// A slot under the lease of its store (module doc): the only way to its secret. Made by [`Slot::leased`] alone, for one
/// closure.
pub(crate) struct Leased<'a> {
    slot: &'a Slot,
    _own: Held<'a>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if self.chain.is_some() {
            self.secret.forget();
        }
    }
}

impl Slot {
    /// The slot of `ua` holding the branch `held`: `secret(seed)` under key `id` of `store`.
    pub(super) fn of_seed(
        store: &Arc<SecretStore>,
        id: KeyId,
        ua: [u8; 32],
        held: Branch,
        secret: impl FnOnce(&[u8; 64]) -> Result<Zeroizing<Vec<u8>>>,
    ) -> Result<Slot> {
        let (secret, _) = store.key(id, |seed| Ok((secret(seed)?, Vec::new())))?;
        let chain = None;
        Ok(Slot {
            ua,
            held,
            chain,
            secret,
        })
    }

    /// The slot of `ua` holding the branch `held` from its bytes, kept in `store`: an imported view key, for the pools of
    /// `chain` alone.
    pub(super) fn of_bytes(
        store: &Arc<SecretStore>,
        ua: [u8; 32],
        held: Branch,
        chain: [u8; 32],
        secret: &[u8],
    ) -> Result<Slot> {
        let secret = store.put(secret)?;
        let chain = Some(chain);
        Ok(Slot {
            ua,
            held,
            chain,
            secret,
        })
    }

    /// `Argument`, before any key use, for a pool of another chain than an imported handle's.
    pub(super) fn of_chain(&self, chain_uid: &[u8; 32]) -> Result<()> {
        match &self.chain {
            Some(c) if c != chain_uid => Err(Error::Argument),
            _ => Ok(()),
        }
    }

    /// A key used beside this slot, or another handle, is of its wallet store: [`one_store`], before any key use. In this module
    /// a deposit signed with one wallet's key over another's handle pays into a note only the other's seed can spend.
    pub(super) fn one_wallet(&self, other: Option<StoreId>) -> Result<()> {
        one_store(self.secret.store_id(), other)
    }

    /// `f` over this slot under its store's lease, held until `f` returned (module doc); its end clears the stack.
    pub(super) fn leased<R>(&self, f: impl FnOnce(&Leased<'_>) -> Result<R>) -> Result<R> {
        let l = Leased {
            slot: self,
            _own: Held::new(self.secret.lease()),
        };
        below(|| f(&l))
    }
}

impl Leased<'_> {
    pub(super) fn ua(&self) -> [u8; 32] {
        self.slot.ua
    }

    /// [`Slot::of_chain`].
    pub(super) fn of_chain(&self, chain_uid: &[u8; 32]) -> Result<()> {
        self.slot.of_chain(chain_uid)
    }

    pub(super) fn held(&self) -> Branch {
        self.slot.held
    }

    /// Whether the store `s` is leased here.
    pub(crate) fn covers(&self, s: StoreId) -> bool {
        s == self.slot.secret.store_id()
    }

    /// The point `point` of a leased use: the test-only pause there, else nothing.
    pub(super) fn at(&self, point: PqzPoolUse) {
        #[cfg(feature = "vectors")]
        if PAUSE_AT.with(core::cell::Cell::get) == point {
            crate::wallet::copied();
        }
        let _ = point;
    }

    /// `f` over the slot's bytes under the store's guard: `KeyRevoked` once the wallet was locked.
    pub(super) fn with<R>(&self, f: impl FnOnce(&[u8]) -> Result<R>) -> Result<R> {
        let r = self.slot.secret.with(f)??;
        self.at(PqzPoolUse::Copy);
        Ok(r)
    }

    /// A slot of this UA in this same store, holding `held`: `secret(seed)` under key `id`. `KeyRevoked` once the wallet was
    /// locked.
    pub(super) fn sibling(
        &self,
        id: KeyId,
        held: Branch,
        secret: impl FnOnce(&[u8; 64]) -> Result<Zeroizing<Vec<u8>>>,
    ) -> Result<Slot> {
        self.own_seed()?;
        let from = |seed: &[u8; 64]| Ok((secret(seed)?, Vec::new()));
        let (secret, _) = self.slot.secret.derive(id, from)?;
        self.at(PqzPoolUse::Copy);
        Ok(Slot {
            ua: self.slot.ua,
            held,
            chain: None,
            secret,
        })
    }

    /// `f` over the seed this slot comes from, nothing kept in the store. `KeyRevoked` once the wallet was locked.
    pub(super) fn with_wallet_seed<R>(&self, f: impl FnOnce(&[u8; 64]) -> Result<R>) -> Result<R> {
        self.own_seed()?;
        let r = self.slot.secret.with_store_seed(f)?;
        self.at(PqzPoolUse::Copy);
        Ok(r)
    }

    /// `Argument` for an imported view key, which the seed of the store it lies in does not derive.
    fn own_seed(&self) -> Result<()> {
        let own = self.slot.chain.is_none();
        own.then_some(()).ok_or(Error::Argument)
    }

    /// The payment KEM key of `seed` for one open: this store's when it holds the version, else kept nowhere.
    pub(super) fn open_kem(
        &self,
        family: u8,
        version: u64,
        seed: Zeroizing<Vec<u8>>,
    ) -> Result<KemKeyPair> {
        payment_kem_open_key_in(&self.slot.secret, self.slot.ua, family, version, seed)
    }

    /// The payment KEM key of `seed`, kept in this store under this UA, `family` and `version`.
    pub(super) fn keep_kem(
        &self,
        family: u8,
        version: u64,
        seed: Zeroizing<Vec<u8>>,
    ) -> Result<PaymentKemKey> {
        payment_kem_key_in(&self.slot.secret, self.slot.ua, family, version, seed)
    }
}
