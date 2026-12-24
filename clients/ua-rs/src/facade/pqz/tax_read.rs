// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The build read of a taxed payment (PTX-0033 step 3, PTX-0043): what the caller read of the token and the registry at one block,
//! as one value with how it was served, and every check of its bytes that comes before anything is encrypted. This library reads
//! nothing from a network. [`KeyCache`] replaces the fetch and the check of a key's bytes, which no transaction can change, and
//! never the read of what can. Every build with this facade holds the `R_REG` verifier, so the stored proof is checked here and
//! left to nobody. UNAUDITED.
use super::proven::verify_p;
use super::*;
use crate::pqz3k::Refused;
use crate::tax::{TaxClass, TaxRefusal};
use crate::ua_portable::{
    check_payment_kem_record_current, Accepted as Slots, Members, MsigAt, UASig,
};
use crate::wallet::kem_pk_check;

const MSIG: u16 = 0x0120;
/// The family of the PQZ routes' payment KEM keys (`pqz-pool`).
pub(super) const KEM_FAMILY: u8 = pqz_ffi::tax::FAMILY_PQZ;

/// Why a taxed payment is not built, or not signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaxError {
    /// A refusal of PTX-0012, by its name.
    Tax(TaxRefusal),
    /// The sender's own side: the debit's gates, the signature's, the wallet's.
    Sender(Refused),
}
impl From<TaxRefusal> for TaxError {
    fn from(e: TaxRefusal) -> Self {
        Self::Tax(e)
    }
}
impl From<Refused> for TaxError {
    fn from(e: Refused) -> Self {
        Self::Sender(e)
    }
}
impl From<Error> for TaxError {
    fn from(e: Error) -> Self {
        Self::Sender(Refused::Wallet(e))
    }
}
pub(super) type Checked<T> = core::result::Result<T, TaxError>;

/// Who served the read (ARCH-POS-0015), one answer for all of it at one block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Served {
    /// A node the user named, or the default one, alone.
    NamedOrDefault,
    /// One discovered node alone: never enough to encrypt to.
    Discovered,
    /// The same answer from `agreed` of the `asked` nodes.
    Agreed { asked: u32, agreed: u32 },
}
impl Served {
    /// A strict majority of at least three nodes.
    fn majority(self) -> bool {
        matches!(self, Self::Agreed { asked, agreed }
            if asked >= 3 && agreed <= asked && u64::from(agreed) * 2 > u64::from(asked))
    }
    fn enough(self) -> bool {
        self == Self::NamedOrDefault || self.majority()
    }
}

/// The token's key class (CTR-PQZ-0037), which says where a party's key is registered and whether credits carry an opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKeyClass {
    /// `PRECOMPILE`: the registry's PQZ key.
    Registry,
    OffchainShared,
    OffchainToken {
        opening: bool,
    },
}
impl TokenKeyClass {
    pub fn opening(self) -> bool {
        matches!(
            self,
            Self::OffchainShared | Self::OffchainToken { opening: true }
        )
    }
}

/// A party's registry record at its current version in the token's scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    /// The UA's kind.
    pub kind: u16,
    pub version: u64,
    /// Where the key's bytes are stored; 0: the UA holds no such key.
    pub ptr: [u8; 20],
    pub pop_hash: Word,
    /// Whether the registry itself verified the key's `R_REG`.
    pub proven: bool,
}

/// One account of the read. `None` is an item the answer lacks; an empty value is the answer "none".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartyRead {
    pub ua: Word,
    pub record: Option<KeyRecord>,
    /// The key bytes behind `record.ptr`. Not needed where [`KeyCache::holds`] the key.
    pub key: Option<Vec<u8>>,
    /// The stored proof's bytes. Not needed with `record.proven`, nor where [`KeyCache::holds`] the key.
    pub proof: Option<Vec<u8>>,
    /// The opening KEM key of that version, on a token with the opening.
    pub open_kem: Option<Vec<u8>>,
}

/// The token's auditor in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditorRead {
    Off,
    /// The payer chooses per payment.
    Optional {
        ua: Word,
        epoch: u64,
    },
    Required {
        ua: Word,
        epoch: u64,
    },
}

/// The token's tax terms in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermsRead {
    pub classes: Vec<TaxClass>,
    pub min_amt: u64,
    pub fee_rate_lo: u32,
    pub fee_floor: u64,
}

/// A recipient's payment KEM record at the version `paymentKemLatest` names, with what its signature is checked against
/// ([`check_payment_kem_record_current`]'s parameters).
#[derive(Clone, Copy)]
pub struct PaymentKemRecord<'a> {
    pub version: u64,
    pub kem_pk: &'a [u8],
    pub sig: &'a UASig,
    pub kind: u16,
    pub key_data: &'a [u8],
    pub members: &'a Members<'a>,
    pub at: &'a MsigAt<'a>,
    pub accepted: Option<&'a Slots<'a>>,
}

/// `paymentKemLatest`'s answer, with `paymentKemCount` telling version 0 from none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KemLatest {
    NonePublished,
    Version(u64),
}

/// A recipient's payment KEM of the `pqz-pool` family.
#[derive(Clone, Copy)]
pub struct PaymentKemRead<'a> {
    pub ua: Word,
    pub latest: Option<KemLatest>,
    pub record: Option<PaymentKemRecord<'a>>,
}

/// Everything a payment encrypts to, and what selects it, read at one block before anything is encrypted. It may hold other
/// accounts too: only the payment's parties are looked at.
#[derive(Clone)]
pub struct BuildRead<'a> {
    pub served: Served,
    pub chain_uid: Word,
    pub registry: [u8; 20],
    pub token: [u8; 20],
    pub class: TokenKeyClass,
    /// `taxAccountOf(payee)`, 0 for none.
    pub tax_account: Option<Word>,
    pub auditor: Option<AuditorRead>,
    pub terms: Option<TermsRead>,
    pub parties: Vec<PartyRead>,
    pub payment_kem: Vec<PaymentKemRead<'a>>,
}

/// A party whose key passed [`BuildRead::party`]: the only thing the builder encrypts to.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Party {
    pub(super) ua: Word,
    pub(super) version: u64,
    pub(super) pk: Box<[u8; PK_BYTES]>,
    /// Empty on a token without the opening.
    pub(super) open_kem: Vec<u8>,
}

/// A key that passed the software check of its stored proof, and the words it passed under. Public bytes only: a wallet may keep
/// it in a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub chain_uid: Word,
    pub registry: [u8; 20],
    pub ua: Word,
    /// 2 `offchain-shared`, 3 `offchain-token`, with the token of the scope (0 for the shared one).
    pub key_class: u8,
    pub scope: [u8; 20],
    pub version: u64,
    pub ptr: [u8; 20],
    pub pop_hash: Word,
    /// What the check ran over: the registration message, the proof system, the key's hash.
    pub message: Word,
    pub proof_system_id: Word,
    pub pqz_key_hash: Word,
    pub key: Vec<u8>,
}

/// The checked keys a wallet keeps between payments. A key the registry itself verified is not kept: no check of it ran here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyCache {
    entries: Vec<KeyEntry>,
}

/// The scope words of a party's record on `r`'s token: `(class, scope)`; `None` for the registry key.
fn scope(r: &BuildRead) -> Option<(u8, [u8; 20])> {
    match r.class {
        TokenKeyClass::Registry => None,
        TokenKeyClass::OffchainShared => Some((2, [0; 20])),
        TokenKeyClass::OffchainToken { .. } => Some((3, r.token)),
    }
}

/// `(the message a scoped key's proof is over, the key's hash)`, the hash computed from `key`'s own bytes.
fn registration(
    r: &BuildRead,
    ua: &Word,
    version: u64,
    (class, scope): (u8, [u8; 20]),
    key: &[u8],
) -> Option<(Word, Word)> {
    let hash = crate::key_hash_of(crate::PQZ_SCHEME, key).ok().flatten()?;
    let m = crate::pqz3k::scoped_reg_message(ua, class, &r.chain_uid, &scope, version, &hash);
    Some((m.ok()?, hash))
}

impl KeyCache {
    /// The kept entries, for the wallet's file.
    pub fn entries(&self) -> &[KeyEntry] {
        &self.entries
    }
    pub fn from_entries(entries: Vec<KeyEntry>) -> Self {
        Self { entries }
    }

    /// The entry written under exactly the words `r` gives for `ua`, its bytes hashed again.
    fn find(&self, r: &BuildRead, ua: &Word, k: &KeyRecord) -> Option<&KeyEntry> {
        let at = scope(r)?;
        self.entries.iter().find(|e| {
            (e.chain_uid, e.registry, e.ua) == (r.chain_uid, r.registry, *ua)
                && (e.key_class, e.scope) == at
                && (e.version, e.ptr, e.pop_hash) == (k.version, k.ptr, k.pop_hash)
                && e.proof_system_id == PQZL_ID
                && registration(r, ua, k.version, at, &e.key) == Some((e.message, e.pqz_key_hash))
        })
    }

    /// Whether the key of `ua` at the record `r` gives is kept: its key and proof bytes need not be fetched.
    pub fn holds(&self, r: &BuildRead, ua: &Word) -> bool {
        r.found(ua)
            .ok()
            .and_then(|p| p.record.as_ref())
            .is_some_and(|k| self.find(r, ua, k).is_some())
    }

    /// Drops the entries of `uas` on `r`'s chain and registry, after a refusal of the contract or the verifier service that
    /// names a key or its proof: the next build reads and checks them in full.
    pub fn forget(&mut self, r: &BuildRead, uas: &[Word]) {
        self.entries.retain(|e| {
            (e.chain_uid, e.registry) != (r.chain_uid, r.registry) || !uas.contains(&e.ua)
        });
    }

    fn keep(&mut self, e: KeyEntry) {
        self.entries.retain(|x| {
            (x.chain_uid, x.registry, x.ua, x.key_class, x.scope)
                != (e.chain_uid, e.registry, e.ua, e.key_class, e.scope)
        });
        self.entries.push(e);
    }
}

impl BuildRead<'_> {
    /// The read's one account `ua`.
    fn found(&self, ua: &Word) -> core::result::Result<&PartyRead, TaxRefusal> {
        let mut at = self.parties.iter().filter(|p| p.ua == *ua);
        match (at.next(), at.next()) {
            (Some(p), None) => Ok(p),
            _ => Err(TaxRefusal::ReadUnverified),
        }
    }

    /// `ReadUnverified` unless the rule served it.
    pub(super) fn served(&self) -> core::result::Result<(), TaxRefusal> {
        if self.served.enough() {
            Ok(())
        } else {
            Err(TaxRefusal::ReadUnverified)
        }
    }

    /// `ua`'s key, once its registration is proven: by the registry (`proven`), else on an `OFFCHAIN` token by the stored proof
    /// verified here over the message of this record path, or by an entry of `cache` that passed that check under the same words.
    /// `KeyRegistrationUnverified`: no evidence. `ReadUnverified`: an item the check needs is not in the read. The opening KEM
    /// key is always the read's own (`KemCheck`: malformed).
    pub(super) fn party(&self, ua: &Word, cache: &mut KeyCache) -> Checked<Party> {
        let p = self.found(ua)?;
        let missing = TaxRefusal::ReadUnverified;
        let unverified = TaxRefusal::KeyRegistrationUnverified;
        let k = p.record.as_ref().ok_or(missing)?;
        if k.ptr == [0; 20] {
            return Err(unverified.into());
        }
        let key = match cache.find(self, ua, k) {
            Some(e) => e.key.clone(),
            None => {
                let key = p.key.as_deref().ok_or(missing)?;
                check_pk(key).map_err(|_| unverified)?;
                if !k.proven {
                    let at = scope(self).ok_or(unverified)?;
                    let proof = p.proof.as_deref().ok_or(missing)?;
                    if proof.is_empty() || crate::keccak256(proof) != k.pop_hash {
                        return Err(unverified.into());
                    }
                    let (message, hash) =
                        registration(self, ua, k.version, at, key).ok_or(unverified)?;
                    let stmt = Stmt::Register(Register {
                        words: [Form::Register.op_tag(), PQZL_ID, message],
                        pk: key,
                    })
                    .encode()
                    .map_err(|_| unverified)?;
                    match verify_p(Form::Register.op(), &stmt, proof) {
                        Ok(()) => {}
                        Err(Error::InternalFault) => return Err(Error::InternalFault.into()),
                        Err(_) => return Err(unverified.into()),
                    }
                    cache.keep(KeyEntry {
                        chain_uid: self.chain_uid,
                        registry: self.registry,
                        ua: *ua,
                        key_class: at.0,
                        scope: at.1,
                        version: k.version,
                        ptr: k.ptr,
                        pop_hash: k.pop_hash,
                        message,
                        proof_system_id: PQZL_ID,
                        pqz_key_hash: hash,
                        key: key.to_vec(),
                    });
                }
                key.to_vec()
            }
        };
        let open_kem = if self.class.opening() {
            let kem = p.open_kem.as_deref().ok_or(missing)?;
            kem_pk_check(kem)?;
            kem.to_vec()
        } else {
            Vec::new()
        };
        Ok(Party {
            ua: *ua,
            version: k.version,
            pk: Box::new(*pk_ref(&key)?),
            open_kem,
        })
    }

    /// Whether `ua` is an `msig`, as the read says.
    pub(super) fn is_msig(&self, ua: &Word) -> Checked<bool> {
        let k = self.found(ua)?.record.ok_or(TaxRefusal::ReadUnverified)?;
        Ok(k.kind == MSIG)
    }

    /// The payment KEM key an envelope to `ua` is sealed to: the version published last, its stored record's signature verified
    /// here. `PayEnvelopeNoKey`: none published. `PayEnvelopeKeyUnverified`: a record of another version, one whose signature does
    /// not verify or cannot be decided, or an `msig`'s without the agreement of a majority of at least three nodes.
    pub(super) fn payment_kem(&self, ua: &Word) -> Checked<(u64, Vec<u8>)> {
        let mut at = self.payment_kem.iter().filter(|p| p.ua == *ua);
        let (Some(p), None) = (at.next(), at.next()) else {
            return Err(TaxRefusal::ReadUnverified.into());
        };
        let latest = match p.latest.ok_or(TaxRefusal::ReadUnverified)? {
            KemLatest::NonePublished => return Err(TaxRefusal::PayEnvelopeNoKey.into()),
            KemLatest::Version(v) => v,
        };
        let r = p.record.ok_or(TaxRefusal::ReadUnverified)?;
        let unverified = TaxRefusal::PayEnvelopeKeyUnverified;
        if r.version != latest || (r.kind == MSIG && !self.served.majority()) {
            return Err(unverified.into());
        }
        check_payment_kem_record_current(
            r.kind, r.key_data, ua, KEM_FAMILY, latest, r.kem_pk, r.sig, r.members, r.at,
            r.accepted,
        )
        .map_err(|_| unverified)?;
        kem_pk_check(r.kem_pk).map_err(|_| unverified)?;
        Ok((latest, r.kem_pk.to_vec()))
    }
}

/// Test-only (feature `vectors`): the check of one party alone, its key's bytes and its version.
#[cfg(feature = "vectors")]
impl BuildRead<'_> {
    pub fn vectors_party(
        &self,
        ua: &Word,
        cache: &mut KeyCache,
    ) -> core::result::Result<(u64, Vec<u8>), TaxError> {
        self.served()?;
        self.party(ua, cache).map(|p| (p.version, p.pk.to_vec()))
    }
}
