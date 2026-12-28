// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The custody attestation's rule, one for both pool families (pqz-pool L3 controller call 6, Task 9; ZAP-0053, PQP-0090,
//! PQP-0112): the statement `{msig, member, role, recordDigest}` a group's building member signs as itself, and a
//! cosigner's check of it. The family names the struct and the purpose ([`PoolFamily`]); the record each role attests, and
//! the check that this seed built it, is the family's own where the pools differ (role 1: `wallet::pool::custody`,
//! `facade::pqz_pool::custody`) and written here where they do not: [`kem_record`] (role 2) and [`request_record`]
//! (role 3).
//!
//! [`check`] is the cosigner's: the attestation is of this `msig` and role, carries the digest asked and verifies under the
//! key of the member it names (a UA member's key data hashed to its id, a native member's own address), a member of the
//! `msig`'s own structure. For role 3 the role-2 attestation the cosigner kept for the version decides who made that
//! version, and only while its digest is the record the registry holds: else "not verified", nothing approved. The signers of
//! an `msig`'s payment records run it themselves ([`RecordCustody`]). Compiled
//! under either pool feature as `wallet::custody_rule`. UNAUDITED.
use super::eip712::{eip712_digest, pool_custody, request, to_hex, TypedData};
use super::issue::Issuer;
use super::sign::{pool_request, PoolFamily};
use super::uasig::native_id;
use super::{Error, KeyRef, PaymentKemRecord, Result, Signer};
use crate::ua_portable::{
    slot_enabled, MsigAt, MsigStructure, PaymentRequestRecord, PAYMENT_KEM_RECORD_TYPE,
    PORTABLE_DOMAIN_SEPARATOR,
};
use serde_json::{json, Value};

type Word = [u8; 32];

const EVM_EOA: u16 = 0x0001;
const MSIG: u16 = 0x0120;

/// A member of the `msig` as the caller read it: its kind, id and key data (a native member's id is its address).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyMember {
    pub kind: u16,
    pub id: Word,
    pub key_data: Vec<u8>,
}

/// A custody statement (`ZetherPoolCustody`, `PqzPoolCustody`) and its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyAttestation {
    pub msig: Word,
    pub member: Word,
    pub role: u8,
    pub record_digest: Word,
    pub signature: Vec<u8>,
}

/// What the attesting member was shown besides the record's decoded fields (ZAP-0075's and PQP-0114's custody row): the
/// `msig`, the member and the role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustodyShown {
    pub msig: Word,
    pub member: Word,
    pub role: u8,
}

/// What an attesting call gives: the attestation and the record it covers, decoded for the display. Prints its name alone: a
/// role-1 record names the deposit beside its payee, a link a log line must not make (row 16's class, review MC-1 / ME-1).
#[derive(Clone, PartialEq, Eq)]
pub struct CustodyAttested {
    pub attestation: CustodyAttestation,
    /// `{role, msig, member, recordDigest, record}`, `record` the named fields attested.
    pub record: Value,
}

impl core::fmt::Debug for CustodyAttested {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CustodyAttested")
    }
}

/// A cosigner's answer: the attested member to show, or "the version's member is not verified" (nothing approved).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyVerdict {
    Verified { member: Word },
    NotVerified,
}

/// The digest of the `UAPaymentKemRecord{ua, family, version, scheme 1, kemPkHash}` the registry holds.
pub(crate) fn landed_kem_record(ua: &Word, family: u8, version: u64, kem_pk_hash: &Word) -> Word {
    let w = |n: u64| {
        let mut x = [0u8; 32];
        x[24..].copy_from_slice(&n.to_be_bytes());
        x
    };
    let h = crate::keccak256(
        &[
            &crate::keccak256(PAYMENT_KEM_RECORD_TYPE.as_bytes())[..],
            ua,
            &w(family.into()),
            &w(version),
            &w(1),
            kem_pk_hash,
        ]
        .concat(),
    );
    eip712_digest(&PORTABLE_DOMAIN_SEPARATOR, &h)
}

/// The custody statement's typed data.
fn statement(family: PoolFamily, a: &CustodyAttestation) -> Result<TypedData> {
    pool_custody(family, &a.msig, &a.member, a.role, &a.record_digest)
}

/// `a`'s signature verifies under member `m`'s key: a native `evm-eoa` member by its address over the typed digest, a UA
/// member by its key data (hashed to its id) over `uaMessage(kind, the family's pool purpose, digest)`; other native kinds no.
fn verifies(family: PoolFamily, m: &CustodyMember, a: &CustodyAttestation) -> Result<bool> {
    let digest = statement(family, a)?.digest()?;
    if m.kind == EVM_EOA {
        let Ok(addr) = <[u8; 20]>::try_from(&m.id[12..]) else {
            return Ok(false);
        };
        return Ok(crate::in_native_space(&m.id)
            && crate::verify::native_ecdsa(&addr, &digest, &a.signature));
    }
    if crate::is_native(m.kind) || crate::derive_ua(m.kind, &m.key_data, false).ok() != Some(m.id) {
        return Ok(false);
    }
    let vk = match crate::ua_portable::point_size(m.kind) {
        0 => &m.key_data[..],
        n => m.key_data.get(..n).ok_or(Error::Argument)?,
    };
    let msg =
        crate::ua_message(m.kind, &family.purpose()?, &digest).map_err(|_| Error::Argument)?;
    Ok(crate::verify::verify(
        m.kind,
        vk,
        &msg,
        &a.signature,
        false,
        true,
    ))
}

/// The member of `members` that `a` names, when `a` verifies under its key.
fn signer<'m>(
    family: PoolFamily,
    members: &'m [CustodyMember],
    a: &CustodyAttestation,
) -> Result<Option<&'m CustodyMember>> {
    match members.iter().find(|m| m.id == a.member) {
        Some(m) if verifies(family, m, a)? => Ok(Some(m)),
        _ => Ok(None),
    }
}

/// The member ids of the `msig` `msig` whose first structure is `first` (review E-5: ZAP-0053's "a member of that
/// `msig`" is read from the `msig`'s own structure, never from a caller's list): its current structure by `current`
/// (CTR-UA-0074: none, or version 0, is the first, every slot), enabled slots only. `Argument` when `first` is not
/// `msig`'s or a structure does not parse or has threshold 0.
fn msig_ids(msig: &Word, first: &[u8], current: &MsigAt<'_>) -> Result<Vec<Word>> {
    if crate::derive_ua(MSIG, first, false).ok() != Some(*msig) {
        return Err(Error::Argument);
    }
    let (s, enabled) = match current(*msig, None) {
        Some((s, en, v)) if v != 0 => (s, en),
        _ => (first.to_vec(), [0xff; 32]),
    };
    let st = MsigStructure::from_key_data(&s).map_err(|_| Error::Argument)?;
    if st.threshold == 0 {
        return Err(Error::Argument);
    }
    Ok(st
        .members
        .iter()
        .zip(0u16..)
        .filter(|(_, i)| slot_enabled(&enabled, *i))
        .map(|(m, _)| m.id)
        .collect())
}

/// The `msig` a cosigner is asked for, as it read it: its first structure and current one (CTR-UA-0074: none, or version 0,
/// is the first), and its members' key data.
pub(crate) struct Cosigned<'a> {
    pub msig: &'a Word,
    pub first: &'a [u8],
    pub current: &'a MsigAt<'a>,
    pub members: &'a [CustodyMember],
}

/// What a cosigner is asked: the role and the digest it rebuilt from the record.
pub(crate) struct Asked<'a> {
    pub role: Role<'a>,
    pub digest: Word,
}

/// The attestation's role; a published request always comes with its version as the cosigner knows it.
pub(crate) enum Role<'a> {
    /// 1
    Deposit,
    /// 2
    KemRecord,
    /// 3
    Request(KeptVersion<'a>),
}

/// The role-2 attestation the cosigner kept for a version (`None`: none kept) and the digest of the `UAPaymentKemRecord` the
/// registry holds for it ([`landed_kem_record`]).
pub(crate) struct KeptVersion<'a> {
    pub attestation: Option<&'a CustodyAttestation>,
    pub landed: Word,
}

/// A cosigner's check of `a` before it approves what it is `asked` for the `msig` `of` (module doc): `Argument` unless `a`
/// is of this `msig` and role, carries the digest asked, and verifies under the key of the member it names, a member of the
/// `msig`'s own structure ([`msig_ids`]; review E-5). Role 3 asks further that the kept attestation verifies, is the
/// registered record's and names the same member: none kept, or one not the landed record's, is
/// [`CustodyVerdict::NotVerified`]; another member, `Argument`. The member shown is the attestation's.
pub(crate) fn check(
    family: PoolFamily,
    of: &Cosigned<'_>,
    asked: &Asked<'_>,
    a: &CustodyAttestation,
) -> Result<CustodyVerdict> {
    let (msig, want) = (of.msig, asked.digest);
    let role = match asked.role {
        Role::Deposit => 1,
        Role::KemRecord => 2,
        Role::Request(_) => 3,
    };
    if a.msig != *msig || a.role != role || a.record_digest != want {
        return Err(Error::Argument);
    }
    let Some(m) = signer(family, of.members, a)? else {
        return Err(Error::Argument);
    };
    if !msig_ids(msig, of.first, of.current)?.contains(&m.id) {
        return Err(Error::Argument);
    }
    let Role::Request(KeptVersion {
        attestation,
        landed,
    }) = &asked.role
    else {
        return Ok(CustodyVerdict::Verified { member: m.id });
    };
    let Some(k) = attestation else {
        return Ok(CustodyVerdict::NotVerified);
    };
    if k.msig != *msig
        || k.role != 2
        || k.record_digest != *landed
        || signer(family, of.members, k)?.is_none()
    {
        return Ok(CustodyVerdict::NotVerified);
    }
    if k.member != m.id {
        return Err(Error::Argument);
    }
    Ok(CustodyVerdict::Verified { member: m.id })
}

/// The `msig` a member signs a payment record of (a KEM version, a published request), as this signer read it, and the
/// building member's attestation of that record: what the signer checks itself before it signs (ZAP-0053's and PQP-0090's
/// Change of 2026-12-27).
#[derive(Clone, Copy)]
pub struct RecordCustody<'a> {
    /// The `msig`'s first structure.
    pub first: &'a [u8],
    /// Its current one (CTR-UA-0074: none, or version 0, is the first).
    pub current: &'a MsigAt<'a>,
    /// The members as read: their key data only, who is a member is the structure's to say.
    pub members: &'a [CustodyMember],
    pub attestation: &'a CustodyAttestation,
    /// The attesting member shown.
    pub member: Word,
    /// For a published request: the role-2 attestation this signer kept when it approved the version (`None`: none kept,
    /// nothing signed), never one handed with the request.
    pub kept: Option<&'a CustodyAttestation>,
    /// For a published request of the PQZ pool, as its own custody check asks it: this signer's statement that its reads (the
    /// registered hash, the structure) met the decryption-read rule (ARCH-POS-0015; PQP-0117); without it nothing is signed. The
    /// Zether pool's check has no such statement, and it is not read there.
    pub reads_agreed: bool,
}

impl RecordCustody<'_> {
    /// [`check`] of the attestation for a record of `ua` and `family` whose digest is `digest`: `Argument` unless it is
    /// verified and its member the one shown.
    fn verified(&self, ua: &Word, family: u8, role: Role<'_>, digest: Word) -> Result<()> {
        let of = Cosigned {
            msig: ua,
            first: self.first,
            current: self.current,
            members: self.members,
        };
        let family = PoolFamily::of(family)?;
        match check(family, &of, &Asked { role, digest }, self.attestation)? {
            CustodyVerdict::Verified { member } if member == self.member => Ok(()),
            _ => Err(Error::Argument),
        }
    }

    /// The attestation is the KEM record `r`'s (role 2), whose digest is `digest`.
    pub(crate) fn of_kem_record(&self, r: &PaymentKemRecord, digest: Word) -> Result<()> {
        self.verified(&r.ua, r.family, Role::KemRecord, digest)
    }

    /// The attestation is the published request `r`'s (role 3), by the member that made its version, whose registered hash is
    /// `registered`.
    pub(crate) fn of_request(&self, r: &PaymentRequestRecord, registered: &Word) -> Result<()> {
        if r.family == 2 && !self.reads_agreed {
            return Err(Error::Argument);
        }
        let kept = KeptVersion {
            attestation: self.kept,
            landed: landed_kem_record(&r.ua, r.family, r.kem_version, registered),
        };
        let digest = r.digest().map_err(|_| Error::Argument)?;
        self.verified(&r.ua, r.family, Role::Request(kept), digest)
    }
}

/// Role 2's record digest and its fields shown, once `k` is `ua`'s and `family`'s record of the key whose hash is `own`:
/// the attesting seed's key of that version, asked for only once the record itself holds; `None` for a cosigner, which holds
/// no such seed. Otherwise `Argument`.
pub(crate) fn kem_record(
    ua: &Word,
    family: u8,
    own: Option<&dyn Fn() -> Result<Word>>,
    k: &PaymentKemRecord,
) -> Result<(Word, Value)> {
    if (k.ua, k.family) != (*ua, family) {
        return Err(Error::Argument);
    }
    if crate::keccak256(&k.kem_pk) != k.kem_pk_hash {
        return Err(Error::Argument);
    }
    if let Some(own) = own {
        if own()? != k.kem_pk_hash {
            return Err(Error::Argument);
        }
    }
    let d = crate::ua_portable::payment_kem_record_digest(&k.ua, family, k.version, &k.kem_pk)
        .map_err(|_| Error::Argument)?;
    let shown = json!({"ua": to_hex(&k.ua), "family": family, "version": k.version,
        "kemPkHash": to_hex(&k.kem_pk_hash)});
    Ok((d, shown))
}

/// Role 3's record digest and its fields shown, once `q` passes the same-seed check on the handle `i` (Task 12's; PQP-0090):
/// its pool, `a_k` and the version's key from this seed, the key's hash `registered`, its own word that hash or zero.
/// Otherwise `Argument`.
pub(crate) fn request_record(
    i: &impl Issuer,
    q: &PaymentRequestRecord,
    registered: &Word,
) -> Result<(Word, Value)> {
    let (ua, chain_uid, token) = i.pool();
    if (q.ua, q.family, q.chain_uid, q.token) != (ua, i.family(), chain_uid, token) {
        return Err(Error::Argument);
    }
    let (_, a_k) = i
        .checked(q.kem_version, q.k, registered)
        .map_err(|e| match e {
            Error::KemHashMismatch => Error::Argument,
            e => e,
        })?;
    if q.a_k != a_k || (q.kem_pk_hash != [0; 32] && q.kem_pk_hash != *registered) {
        return Err(Error::Argument);
    }
    let shown = json!({"ua": to_hex(&q.ua), "family": q.family, "chainUid": to_hex(&q.chain_uid),
        "token": to_hex(&q.token), "seq": q.seq, "kemVersion": q.kem_version,
        "kemPkHash": to_hex(&q.kem_pk_hash), "k": q.k, "aK": to_hex(&q.a_k)});
    Ok((q.digest().map_err(|_| Error::Argument)?, shown))
}

/// Who attests, for which `msig` and in which role, once the terms shown name them; made by [`attesting`] alone.
pub(crate) struct Attesting {
    msig: Word,
    member: Word,
    role: u8,
}

/// `key` as the attesting member of the `msig` `ua` in `role`: `Argument` unless `terms` names this `msig`, `key`'s own id
/// and the role; a key with no member id (a MuSig2 participant, a non-EVM native key) `Argument`. No secret is used.
pub(crate) fn attesting(
    key: &dyn Signer,
    ua: Word,
    terms: &CustodyShown,
    role: u8,
) -> Result<Attesting> {
    let r = key.key_ref();
    let member = match &r {
        KeyRef::Ua { kind, key_data } => {
            crate::derive_ua(*kind, key_data, false).map_err(|_| Error::Argument)?
        }
        KeyRef::Native { .. } => native_id(&r).ok_or(Error::Argument)?,
    };
    if terms.msig != ua {
        return Err(Error::Argument);
    }
    if terms.member != member {
        return Err(Error::Argument);
    }
    if terms.role != role {
        return Err(Error::Argument);
    }
    Ok(Attesting {
        msig: ua,
        member,
        role,
    })
}

/// `key`'s attestation, as itself, of the record whose digest is `record_digest`: the caller checked that its handle's seed
/// built the record and that `key` is of that wallet. `shown`: the record's decoded fields.
pub(crate) fn attest(
    family: PoolFamily,
    key: &dyn Signer,
    who: &Attesting,
    record_digest: Word,
    shown: Value,
) -> Result<CustodyAttested> {
    let mut a = CustodyAttestation {
        msig: who.msig,
        member: who.member,
        role: who.role,
        record_digest,
        signature: vec![],
    };
    let td = statement(family, &a)?;
    a.signature = match key.key_ref() {
        KeyRef::Native { .. } => key.sign_request(&request(&td)?)?,
        KeyRef::Ua { kind, .. } => key.sign_request(&pool_request(family, kind, &td.digest()?)?)?,
    };
    let record = json!({"role": a.role, "msig": to_hex(&a.msig), "member": to_hex(&a.member),
        "recordDigest": to_hex(&record_digest), "record": shown});
    Ok(CustodyAttested {
        attestation: a,
        record,
    })
}
