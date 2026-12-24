// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ key an operator holds for an `msig`'s record with the opening (MOK-0001, MOK-0003; spec
//! docs/superpowers/specs/2026-12-23-pqz-msig-opening-keys.md): `seed32` drawn in the wallet's store, the opening KEM seed derived
//! from it (MOK-0002). [`HeldOpeningKey`] is the key in its registration state, a type of its own: it has the public keys and the
//! `R_REG` proof and no entry that reads or spends. The group's record, on an agreed read, turns it into a [`PqzKeyHandle`].
//! UNAUDITED.
use super::sign::MSIG;
use super::{publics, KeyClass, PqzKeyHandle, Reads, Refused, Registration, Scope};
use crate::keccak;
use crate::pqz3k::held_open_kem_seed;
use crate::wallet::{self, Error, PqzHeldEntry, PqzHeldOpening, SecretStore};
use pqz_ffi::stmt::PK_BYTES;
use std::sync::Arc;
use zeroize::Zeroizing;

/// A held key of an opening record before that record admits it. Nothing of it returns a secret, checks a credit or proves a
/// debit:
/// ```
/// let _ = |k: &scaas_ua::pqz3k::HeldOpeningKey| (k.pk(), k.open_kem_pk(), k.pqz_key_hash(), k.version());
/// ```
/// ```compile_fail,E0599
/// let _ = |k: &scaas_ua::pqz3k::HeldOpeningKey, c: &scaas_ua::pqz3k::Credit| k.check(c);
/// ```
/// ```compile_fail,E0599
/// let _ = |k: &scaas_ua::pqz3k::HeldOpeningKey, d: &scaas_ua::pqz3k::Debit| k.open_debit(d);
/// ```
/// ```compile_fail,E0616
/// let _ = |k: scaas_ua::pqz3k::HeldOpeningKey| k.key;
/// ```
/// ```compile_fail,E0599
/// let _ = |k: &scaas_ua::pqz3k::HeldOpeningKey| k.seed32();
/// ```
pub struct HeldOpeningKey {
    key: PqzKeyHandle,
    pqz_key_hash: [u8; 32],
}

/// A group's scoped key record at one version, with the versions around it, as the wallet read it from the registry at one block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupRecord {
    pub ua: [u8; 32],
    /// The UA's kind.
    pub kind: u16,
    /// 1 the registry's own key, 2 `offchain-shared`, 3 `offchain-token`.
    pub key_class: u8,
    pub chain_uid: [u8; 32],
    /// The scope: the token, 0 for classes 1 and 2.
    pub token: [u8; 20],
    /// Whether the token of a class 3 scope has the opening.
    pub opening: bool,
    pub version: u64,
    pub pqz_key_hash: [u8; 32],
    pub open_kem_hash: [u8; 32],
    /// Whether that version's registration proof is stored.
    pub proof_stored: bool,
    /// The version credits land under now, and the last one registered.
    pub current: u64,
    pub latest: u64,
    pub reads: Reads,
}

/// A write that puts a group's own value under one of its key versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupWrite {
    /// Its signed words name no version: it lands under the one current then.
    Shield,
    /// The old version's balance, sent to the group's own current one.
    Migration,
}

/// `(seed32 ‖ openKemSeed, pk ‖ kemPk, pqzKeyHash)`.
type Slot = (Zeroizing<Vec<u8>>, Vec<u8>, [u8; 32]);

/// The slot of a held seed.
fn slot(
    seed32: &[u8; 32],
    ua: &[u8; 32],
    version: u64,
    o: &PqzHeldOpening,
) -> wallet::Result<Slot> {
    let open = held_open_kem_seed(seed32, ua, &o.chain_uid, o.token.as_ref(), version);
    let secret = Zeroizing::new([&seed32[..], &open[..]].concat());
    let public = publics(&secret)?;
    let pk = public.get(..PK_BYTES).ok_or(Error::Argument)?;
    let hash = crate::key_hash_of(crate::PQZ_SCHEME, pk)?.ok_or(Error::Argument)?;
    Ok((secret, public, hash))
}

/// [`crate::wallet::Wallet::draw_pqz_opening_key`]: held and listed under one write of the store, or neither.
pub(crate) fn draw(
    store: &Arc<SecretStore>,
    ua: &[u8; 32],
    version: u64,
    o: &PqzHeldOpening,
    rng: impl FnOnce(&mut [u8]) -> wallet::Result<()>,
) -> wallet::Result<HeldOpeningKey> {
    crate::facade::release_or_unlocked()?;
    if o.token == Some([0; 20]) {
        return Err(Error::Argument);
    }
    let hash = store.with_all(|arena, m| {
        let mine = |e: &PqzHeldEntry| {
            (e.ua, e.version, e.opening) == (*ua, version, Some(*o))
                && arena.secret(e.key_id()).is_some()
        };
        if m.pqz_held.iter().any(mine) {
            return Err(Error::Argument);
        }
        let mut seed32 = Zeroizing::new([0u8; 32]);
        rng(&mut seed32[..])?;
        if *seed32 == [0; 32] {
            return Err(Error::Rng);
        }
        let (secret, public, pqz_key_hash) = slot(&seed32, ua, version, o)?;
        let e = PqzHeldEntry {
            ua: *ua,
            version,
            pqz_key_hash,
            opening: Some(*o),
        };
        arena.insert(e.key_id(), &secret, public)?;
        m.add_pqz_held(e);
        m.pqz_drawn.push(pqz_key_hash);
        Ok(pqz_key_hash)
    })?;
    held(store, &hash)
}

/// `seed32` of a vault, a backup or a link as held key `e` of an opening record: `Argument`, nothing held, unless its key hashes
/// to `e.pqz_key_hash` and, at a rebuild, its opening KEM key to the record's `open_kem_hash`.
pub(crate) fn install(
    store: &Arc<SecretStore>,
    seed32: &[u8; 32],
    e: &PqzHeldEntry,
    open_kem_hash: Option<&[u8; 32]>,
) -> wallet::Result<()> {
    let o = e.opening.ok_or(Error::Argument)?;
    let (secret, public, hash) = slot(seed32, &e.ua, e.version, &o)?;
    let kem = public.get(PK_BYTES..).ok_or(Error::Argument)?;
    if hash != e.pqz_key_hash || open_kem_hash.is_some_and(|h| *h != keccak(&[kem])) {
        return Err(Error::Argument);
    }
    store.key(e.key_id(), |_| Ok((secret, public))).map(|_| ())
}

/// [`crate::wallet::Wallet::pqz_opening_key`].
pub(crate) fn held(
    store: &Arc<SecretStore>,
    pqz_key_hash: &[u8; 32],
) -> wallet::Result<HeldOpeningKey> {
    crate::facade::release_or_unlocked()?;
    let m = store.manifest();
    let (e, o) = m
        .pqz_held
        .iter()
        .filter(|e| e.pqz_key_hash == *pqz_key_hash)
        .find_map(|e| Some((e, e.opening?)))
        .ok_or(Error::Argument)?;
    let (secret, public) = store.key(e.key_id(), |_| Err(Error::Argument))?;
    let scope = Scope {
        account: u32::MAX, // no derivation path
        index: u32::MAX,
        ua: e.ua,
        kind: MSIG,
        chain_uid: o.chain_uid,
        token: o.token,
        version: e.version,
    };
    Ok(HeldOpeningKey {
        key: PqzKeyHandle::of(secret, &public, &scope)?,
        pqz_key_hash: *pqz_key_hash,
    })
}

/// [`crate::wallet::Wallet::may_credit_group`].
pub(crate) fn may_credit(
    store: &Arc<SecretStore>,
    r: &GroupRecord,
    write: GroupWrite,
) -> Result<(), Refused> {
    held(store, &r.pqz_key_hash)
        .map_err(Refused::Wallet)?
        .admits(r)?;
    landing(r, write)
}

/// Whether the group's own value may land under `r`'s version: the current one, its proof stored; for a shield no later one
/// registered.
pub(super) fn landing(r: &GroupRecord, write: GroupWrite) -> Result<(), Refused> {
    if r.version != r.current {
        return Err(Refused::NotCurrent);
    }
    if !r.proof_stored {
        return Err(Refused::ProofNotStored);
    }
    if write == GroupWrite::Shield && r.latest != r.current {
        return Err(Refused::LaterRecord);
    }
    Ok(())
}

/// `f` over `seed32` of held key `e`, copied out under a lease of the store held for the whole of `f` (T21 L82): its backup only.
pub(crate) fn with_seed32<R>(
    store: &Arc<SecretStore>,
    e: &PqzHeldEntry,
    f: impl FnOnce(&[u8; 32]) -> wallet::Result<R>,
) -> wallet::Result<R> {
    crate::facade::release_or_unlocked()?;
    e.opening.ok_or(Error::Argument)?;
    let (secret, _) = store.key(e.key_id(), |_| Err(Error::Argument))?;
    let _lease = secret.lease();
    let copy = secret.with(|s| s.first_chunk::<32>().map(|b| Zeroizing::new(*b)))?;
    f(&*copy.ok_or(Error::Argument)?)
}

impl GroupRecord {
    /// `ReadNotAgreed` unless a strict majority gave this record.
    pub(crate) fn agreed(&self) -> wallet::Result<()> {
        let ok = self.reads.strict_majority;
        ok.then_some(()).ok_or(Error::ReadNotAgreed)
    }
    /// The scope of an `msig`'s record with the opening, from the record's own class; else `None`.
    pub(crate) fn opening_scope(&self) -> Option<PqzHeldOpening> {
        let token = match self.key_class {
            2 if self.token == [0; 20] => None,
            3 if self.opening && self.token != [0; 20] => Some(self.token),
            _ => return None,
        };
        (self.kind == MSIG).then_some(PqzHeldOpening {
            chain_uid: self.chain_uid,
            token,
        })
    }
}

impl HeldOpeningKey {
    pub fn ua(&self) -> [u8; 32] {
        self.key.ua
    }
    pub fn class(&self) -> KeyClass {
        self.key.class()
    }
    pub fn scope(&self) -> [u8; 20] {
        self.key.scope()
    }
    pub fn version(&self) -> u64 {
        self.key.version()
    }
    /// The PQZ public key of the record.
    pub fn pk(&self) -> Vec<u8> {
        self.key.pk()
    }
    pub fn pqz_key_hash(&self) -> [u8; 32] {
        self.pqz_key_hash
    }
    /// The opening KEM key of the record; its `openKemHash` is `keccak256` of it.
    pub fn open_kem_pk(&self) -> Vec<u8> {
        self.key.open_kem_pk()
    }
    /// [`PqzKeyHandle::prove_reg`]: the `R_REG` proof of this key's own record.
    pub fn prove_reg(&self, proof_system_id: &[u8; 32]) -> Result<Registration, Refused> {
        self.key.prove_reg(proof_system_id)
    }

    /// The handle of the record `r` (MOK-0003): `Unconfirmed` unless a strict majority of nodes agreed on `r`; `NotThisHandle` if
    /// `r` is not an `msig`'s, has no opening, or differs from this key in the UA, the class, the scope, the version,
    /// `pqzKeyHash` or `openKemHash`. The class is the record's own. No secret is used here. A refused key is taken again with
    /// [`crate::wallet::Wallet::pqz_opening_key`].
    pub fn admit(self, r: &GroupRecord) -> Result<PqzKeyHandle, Refused> {
        self.admits(r)?;
        Ok(self.key)
    }

    pub(super) fn handle(&self) -> &PqzKeyHandle {
        &self.key
    }

    fn admits(&self, r: &GroupRecord) -> Result<(), Refused> {
        let k = &self.key;
        k.live()?;
        if !r.reads.strict_majority {
            return Err(Refused::Unconfirmed);
        }
        // the scope with its class, as the record says it
        let scope = PqzHeldOpening {
            chain_uid: k.chain_uid,
            token: (k.class == KeyClass::OffchainToken).then_some(k.scope),
        };
        let own = r.opening_scope() == Some(scope)
            && r.ua == k.ua
            && r.version == k.version
            && r.pqz_key_hash == self.pqz_key_hash
            && r.open_kem_hash == keccak(&[&k.kem_pk]);
        own.then_some(()).ok_or(Refused::NotThisHandle)
    }
}

impl core::fmt::Debug for HeldOpeningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("HeldOpeningKey").field(&self.key).finish()
    }
}
