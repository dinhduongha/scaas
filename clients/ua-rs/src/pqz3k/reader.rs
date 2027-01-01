// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The keys of a leg's reader (its recipient, or the token's auditor) on a token with the opening, as a sender may use them
//! (CTR-PQZ-0040, CTR-UA-0043, ARCH-POS-0015): taken out of the reader's scoped key record once that record is verified for the
//! reader's UA; on the JSON call's path (`ReaderKeys::unsigned`), as the caller read them, which rests on the caller's reads alone. The token checks the lengths of an opening only: sealed to a wrong key or version, a
//! credit is unspendable for good, the sender's loss. UNAUDITED.
use super::handle::{Reads, Refused};
use crate::ua_portable::{
    check_pqz_scoped_key_record_current, Accepted as Slots, Members, MsigAt, ScopedKeyRecord,
};
use crate::wallet::kem_pk_check;
use pqz_ffi::opening::Party;
use pqz_ffi::stmt::{check_pk, PK_BYTES};

/// An `msig`'s kind.
const MSIG: u16 = 0x0120;

/// A scoped key record as the wallet read it from the registry, with what its signature is checked against
/// ([`check_pqz_scoped_key_record_current`]'s parameters): the reader's UA, kind and key data, the record at the UA's current
/// version in the token's scope, its stored signature, and an `msig`'s members, structures and accepted slots.
#[derive(Clone, Copy)]
pub struct ReaderRecord<'a> {
    pub ua: [u8; 32],
    pub kind: u16,
    pub key_data: &'a [u8],
    pub record: &'a ScopedKeyRecord<'a>,
    pub sig: &'a [u8],
    pub members: &'a Members<'a>,
    pub at: &'a MsigAt<'a>,
    pub accepted: Option<&'a Slots<'a>>,
    pub reads: Reads,
}

/// A reader's PQZ key, opening KEM key and key version: of a verified record ([`ReaderKeys::verified`]), or as the caller's own reads gave
/// them, which nothing here checks ([`ReaderKeys::unsigned`], ARCH-POS-0015).
#[derive(Clone, PartialEq, Eq)]
pub struct ReaderKeys {
    pub(crate) ua: [u8; 32],
    kind: u16,
    scope: [u8; 20],
    chain_uid: [u8; 32],
    version: u64,
    pub(crate) pk: Box<[u8; PK_BYTES]>,
    kem_pk: Vec<u8>,
    /// Whether a strict majority of nodes gave the record; of [`ReaderKeys::unsigned`] always set, and no word on the caller's reads.
    agreed: bool,
}

impl ReaderKeys {
    /// The keys of `r` once its signature is the UA's own over exactly them (`Wallet`: the record's refusal by its name). An
    /// `msig`'s structures and slots are only what the nodes said, so its reads must be strict-majority ones (`Unconfirmed`).
    /// A PQZ key with a coefficient of q or more, or a record without the opening KEM key, is `Input`; a malformed KEM key
    /// `Wallet(KemCheck)`: nothing is ever sealed to it.
    pub fn verified(r: &ReaderRecord) -> Result<Self, Refused> {
        if r.kind == MSIG && !r.reads.strict_majority {
            return Err(Refused::Unconfirmed);
        }
        let k = r.record;
        if !k.open_kem.is_empty() {
            kem_pk_check(k.open_kem).map_err(Refused::Wallet)?; // before the record's own check: one name for each fault
        }
        check_pqz_scoped_key_record_current(
            r.kind, r.key_data, &r.ua, k, r.sig, r.members, r.at, r.accepted,
        )
        .map_err(|e| Refused::Wallet(e.into()))?;
        check_pk(k.pqz_key).map_err(|_| Refused::Input("a reader's PQZ key"))?;
        if k.open_kem.is_empty() {
            return Err(Refused::Input("a reader's record has no opening KEM key"));
        }
        Ok(Self {
            ua: r.ua,
            kind: r.kind,
            scope: k.scope,
            chain_uid: k.chain_uid,
            version: k.version,
            pk: Box::new(
                k.pqz_key
                    .try_into()
                    .map_err(|_| Refused::Input("a reader's PQZ key"))?,
            ),
            kem_pk: k.open_kem.to_vec(),
            agreed: r.reads.strict_majority,
        })
    }

    /// The pool's sink as the recipient of a debit in `scope` on `chain_uid`, `pk` its key `pk_pool`: no kind, version 0, no
    /// opening key, for it reads nothing (PQP-0020).
    pub(crate) fn sink(
        chain_uid: &[u8; 32],
        scope: &[u8; 20],
        pk: &[u8],
    ) -> crate::wallet::Result<Self> {
        let (ua, kem_pk) = (crate::pqz_pool_sink(), vec![]);
        Self::unsigned(ua, chain_uid, scope, 0, pk, kem_pk)
    }

    /// A reader whose keys its caller held to their registry record by agreed reads (the pool's `key_on_record`), for `scope` on
    /// `chain_uid`.
    pub(crate) fn unsigned(
        ua: [u8; 32],
        chain_uid: &[u8; 32],
        scope: &[u8; 20],
        version: u64,
        pk: &[u8],
        kem_pk: Vec<u8>,
    ) -> crate::wallet::Result<Self> {
        let none = |_| crate::wallet::Error::Argument;
        check_pk(pk).map_err(|_| crate::wallet::Error::Argument)?;
        Ok(Self {
            ua,
            kind: 0,
            scope: *scope,
            chain_uid: *chain_uid,
            version,
            pk: Box::new(pk.try_into().map_err(none)?),
            kem_pk,
            agreed: true,
        })
    }

    pub fn ua(&self) -> [u8; 32] {
        self.ua
    }
    pub fn version(&self) -> u64 {
        self.version
    }
    pub(super) fn agreed(&self) -> bool {
        self.agreed
    }
    pub(super) fn open_kem_hash(&self) -> [u8; 32] {
        crate::keccak(&[&self.kem_pk])
    }
    /// Whether the record is of `scope` (zero: `offchain-shared`) on `chain_uid`.
    pub(super) fn is_in(&self, chain_uid: &[u8; 32], scope: &[u8; 20]) -> bool {
        self.chain_uid == *chain_uid && self.scope == *scope
    }
    /// The reader as pqz-ffi seals to it: its part `v` of the leg, no opening yet.
    pub(crate) fn party<'a>(&'a self, v: &'a [u8; 128]) -> Party<'a> {
        Party {
            ua: &self.ua,
            key_version: self.version,
            pk: &self.pk,
            kem_pk: &self.kem_pk,
            v,
            opening: &[],
        }
    }
}

/// Test-only (feature `vectors`): the keys of a vector row's reader, which has no record.
#[cfg(feature = "vectors")]
impl ReaderKeys {
    pub fn vectors_of(
        ua: [u8; 32],
        scope: [u8; 20],
        chain_uid: [u8; 32],
        version: u64,
        pk: Box<[u8; PK_BYTES]>,
        kem_pk: Vec<u8>,
    ) -> Self {
        Self {
            ua,
            kind: 0,
            scope,
            chain_uid,
            version,
            pk,
            kem_pk,
            agreed: true,
        }
    }
}

impl core::fmt::Debug for ReaderKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReaderKeys")
            .field("kind", &self.kind)
            .field("scope", &self.scope)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}
