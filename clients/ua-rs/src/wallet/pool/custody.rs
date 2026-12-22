// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0053's custody attestation (zether-pool L3 Task 13; Codex R2-3, L3L4 A-11, E-2, E-3; "Role 1 binds the payee",
//! controller call 298; rows `smartcontracts/vectors/zether-pool/typed.json` `custody`).
//!
//! The building member of an `msig`'s deposit (role 1), payment KEM version (role 2) or published request (role 3) signs
//! `ZetherPoolCustody{msig, member, role, recordDigest}` under the portable domain as itself: a native member the typed
//! digest, a UA member `uaMessage(kind, PURPOSE_ZETHER_POOL, digest)`. [`ZetherPoolSpend::custody_attest`] takes the
//! record's named fields, never a digest, rebuilds `recordDigest` and signs only a record this seed built (`Argument`,
//! nothing signed, otherwise). [`custody_check`] is a cosigner's: the attestation verifies under the member's key (a UA
//! member's key data hashed to its id, a native member's own address), names a member of that `msig` and carries the
//! digest asked (role 1: rebuilt with the payee the cosigner shows); the member shown is the attestation's; for role 3 the
//! role-2 attestation the cosigner kept for the version counts only while its digest is the record the registry holds,
//! else "not verified" and nothing approved. Keeping role-2 attestations is the SDK's sealed store (ZAP-0078). UNAUDITED.
use super::delivery::{deposit_passed, right_tag};
use super::issue::Issuer;
use super::{h2, Word, ZetherPoolSpend};
use crate::facade::zether_pool::typed::{delivery_hash, PayeeTerms, PoolDomain};
use crate::ua_portable::{
    slot_enabled, MsigAt, MsigStructure, PaymentRequestRecord, PAYMENT_KEM_RECORD_TYPE,
    PORTABLE_DOMAIN_SEPARATOR,
};
use crate::wallet::eip712::{eip712_digest, pool_custody, request, to_hex, TypedData};
use crate::wallet::entries::{abi_encode, check_named};
use crate::wallet::kem::payment_kem_key_of;
use crate::wallet::sign::{pool_request, PoolFamily};
use crate::wallet::uasig::native_id;
use crate::wallet::{Error, KeyRef, PaymentKemRecord, Result, Signer};
use serde_json::{json, Value};

const EVM_EOA: u16 = 0x0001;
const MSIG: u16 = 0x0120;
pub(super) const DEPOSIT_FIELDS: &str = "bytes32 chainUid,bytes32 depositor,uint64 denomination,bytes32 rightPair,bytes16 salt,uint64 nonce,bytes32 deliveryHash,uint64 validUntilBlock";

/// A member of the `msig` as the caller read it: its kind, id and key data (a native member's id is its address).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyMember {
    pub kind: u16,
    pub id: Word,
    pub key_data: Vec<u8>,
}

/// A `ZetherPoolCustody` statement and its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyAttestation {
    pub msig: Word,
    pub member: Word,
    pub role: u8,
    pub record_digest: Word,
    pub signature: Vec<u8>,
}

/// What the attesting member was shown besides the record's decoded fields (ZAP-0075's custody row, zether-pool L3
/// Task 19): the `msig`, the member and the role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustodyShown {
    pub msig: Word,
    pub member: Word,
    pub role: u8,
}

/// What [`ZetherPoolSpend::custody_attest`] gives: the attestation and the record it covers, decoded for the display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyAttested {
    pub attestation: CustodyAttestation,
    /// `{role, msig, member, recordDigest, record}`, `record` the named fields attested.
    pub record: Value,
}

/// The record a member attests, by its named fields.
pub enum CustodyRecord<'a> {
    /// Role 1: the prepared public deposit (the signed `ZetherPoolDepositPublic`'s fields, `chainUid` and `deliveryHash`
    /// included), the payee's request terms it was built on (`None`: a self-deposit), its delivery, and whether the
    /// token's ragequit mode is `CREATOR` (a deposit for another owner then carries `passed = 1`, ZAP-0033).
    Deposit {
        domain: &'a PoolDomain,
        deposit: &'a Value,
        payee: Option<&'a PayeeTerms>,
        delivery: &'a Value,
        creator: bool,
    },
    /// Role 2: the `UAPaymentKemRecord` of a family-1 version.
    KemRecord(&'a PaymentKemRecord),
    /// Role 3: the published request, beside `registered`, the registry's `kemPkHash` of its version the caller read.
    Request {
        record: &'a PaymentRequestRecord,
        registered: &'a Word,
    },
}

/// What a cosigner is asked to approve.
pub enum CustodyAsked<'a> {
    /// Role 1: the deposit's signed digest and the payee the cosigner shows (`None`: self).
    Deposit {
        digest: Word,
        payee: Option<&'a PayeeTerms>,
    },
    /// Role 2: the `UAPaymentKemRecord` digest.
    KemRecord { digest: Word },
    /// Role 3: the published request; the role-2 attestation this cosigner kept for its version (`None`: none kept);
    /// `registered`, the registry's `kemPkHash` of that version.
    Request {
        record: &'a PaymentRequestRecord,
        kept: Option<&'a CustodyAttestation>,
        registered: Word,
    },
}

/// A cosigner's answer: the attested member to show, or "the version's member is not verified" (nothing approved).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyVerdict {
    Verified { member: Word },
    NotVerified,
}

/// The 32-byte ABI word of `v` as `ty`.
pub(super) fn word_of(ty: &str, v: &Value) -> Result<Word> {
    abi_encode(&[ty], &[v])?
        .try_into()
        .map_err(|_| Error::Argument)
}

fn get<'a>(v: &'a Value, k: &str) -> Result<&'a Value> {
    v.get(k).ok_or(Error::Argument)
}

/// Role 1's `recordDigest`: the struct hash of `ZetherPoolCustodyDeposit` over the deposit's signed digest and `payee`'s
/// five terms, all zero for a self-deposit.
fn deposit_record_of_digest(digest: &Word, payee: Option<&PayeeTerms>) -> Result<Word> {
    let p = payee.copied().unwrap_or(PayeeTerms {
        recipient: [0; 32],
        kem_version: 0,
        kem_pk_hash: [0; 32],
        k: 0,
        a_k: [0; 32],
    });
    crate::wallet::eip712::pool_custody_deposit(
        digest,
        &p.recipient,
        p.kem_version,
        &p.kem_pk_hash,
        p.k,
        &p.a_k,
    )?
    .struct_hash()
}

/// The digest of the `UAPaymentKemRecord{ua, family, version, scheme 1, kemPkHash}` the registry holds.
fn landed_kem_record(ua: &Word, family: u8, version: u64, kem_pk_hash: &Word) -> Word {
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
fn statement(a: &CustodyAttestation) -> Result<TypedData> {
    pool_custody(&a.msig, &a.member, a.role, &a.record_digest)
}

/// `a`'s signature verifies under member `m`'s key: a native `evm-eoa` member by its address over the typed digest, a UA
/// member by its key data (hashed to its id) over `uaMessage(kind, PURPOSE_ZETHER_POOL, digest)`; other native kinds no.
fn verifies(m: &CustodyMember, a: &CustodyAttestation) -> Result<bool> {
    let digest = statement(a)?.digest()?;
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
    let msg = crate::ua_message(m.kind, &purpose()?, &digest).map_err(|_| Error::Argument)?;
    Ok(crate::verify::verify(
        m.kind,
        vk,
        &msg,
        &a.signature,
        false,
        true,
    ))
}

fn purpose() -> Result<Word> {
    crate::purpose_tag("zether-pool").map_err(|_| Error::Argument)
}

/// The member of `members` that `a` names, when `a` verifies under its key.
fn signer<'m>(
    members: &'m [CustodyMember],
    a: &CustodyAttestation,
) -> Result<Option<&'m CustodyMember>> {
    match members.iter().find(|m| m.id == a.member) {
        Some(m) if verifies(m, a)? => Ok(Some(m)),
        _ => Ok(None),
    }
}

/// The member ids of the `msig` `msig` whose first structure is `first` (review E-5: ZAP-0053's "a member of that
/// `msig`" is read from the `msig`'s own structure, never from a caller's list): its current structure by `current`
/// (CTR-UA-0074: none, or version 0, is the first, every slot), enabled slots only. `Argument` when `first` is not
/// `msig`'s or a structure does not parse or has threshold 0.
pub(super) fn msig_ids(msig: &Word, first: &[u8], current: &MsigAt<'_>) -> Result<Vec<Word>> {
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

/// A cosigner's check of `a` before it approves what it is `asked` for the `msig` whose first structure is `first` and
/// current one `current` (CTR-UA-0074: none, or version 0, is the first): `Argument` unless `a` is of this `msig` and
/// role, carries the digest asked (role 1: the record rebuilt with the payee shown), and verifies under the key of the
/// member it names, a member of the `msig`'s own structure ([`msig_ids`]; review E-5, ZAP-0053 "names a member of that
/// `msig`"). `members` is the caller's read and gives the members' key data only. Role 3 asks further that `kept`, the role-2
/// attestation the cosigner kept for the request's version, verifies, is the registered record's (rebuilt from
/// `registered`) and names the same member: none kept, or one not the landed record's, is
/// [`CustodyVerdict::NotVerified`]; another member, `Argument`. The member shown is the attestation's.
pub fn custody_check(
    msig: &Word,
    first: &[u8],
    current: &MsigAt<'_>,
    members: &[CustodyMember],
    asked: &CustodyAsked<'_>,
    a: &CustodyAttestation,
) -> Result<CustodyVerdict> {
    let (role, want) = match asked {
        CustodyAsked::Deposit { digest, payee } => (1, deposit_record_of_digest(digest, *payee)?),
        CustodyAsked::KemRecord { digest } => (2, *digest),
        CustodyAsked::Request { record, .. } => (3, record.digest().map_err(|_| Error::Argument)?),
    };
    if a.msig != *msig || a.role != role || a.record_digest != want {
        return Err(Error::Argument);
    }
    let Some(m) = signer(members, a)? else {
        return Err(Error::Argument);
    };
    if !msig_ids(msig, first, current)?.contains(&m.id) {
        return Err(Error::Argument);
    }
    let CustodyAsked::Request {
        record,
        kept,
        registered,
    } = asked
    else {
        return Ok(CustodyVerdict::Verified { member: m.id });
    };
    let Some(k) = kept else {
        return Ok(CustodyVerdict::NotVerified);
    };
    let landed = landed_kem_record(msig, record.family, record.kem_version, registered);
    if k.msig != *msig || k.role != 2 || k.record_digest != landed || signer(members, k)?.is_none()
    {
        return Ok(CustodyVerdict::NotVerified);
    }
    if k.member != m.id {
        return Err(Error::Argument);
    }
    Ok(CustodyVerdict::Verified { member: m.id })
}

impl ZetherPoolSpend {
    /// The attestation of `record` by `key`, the building member of this handle's `msig` (`ua`), with the record decoded
    /// for the display. Signed only when this seed built the record: role 1, the deposit's `rightPair` is
    /// `hash2(T, owner, ρ)` with this seed's `ρ` for the owner (`a_0`, or the payee's `a_k`), `T` `PASSED` for a deposit for
    /// another owner under `CREATOR` and `PAIR` otherwise (ZAP-0033), and its `deliveryHash` the
    /// given delivery's, the deposit this handle's (`depositor`, `chainUid`); role 2, the record's key is this seed's key
    /// of `(ua, 1, version)`; role 3, Task 12's same-seed check (`a_k` and the version's key from this seed). Otherwise
    /// `Argument`, nothing signed; a key with no member id (a MuSig2 participant, a non-EVM native key) `Argument`.
    pub fn custody_attest(
        &self,
        key: &dyn Signer,
        record: CustodyRecord<'_>,
        terms: &CustodyShown,
    ) -> Result<CustodyAttested> {
        self.same_wallet(key)?;
        let r = key.key_ref();
        let member = match &r {
            KeyRef::Ua { kind, key_data } => {
                crate::derive_ua(*kind, key_data, false).map_err(|_| Error::Argument)?
            }
            KeyRef::Native { .. } => native_id(&r).ok_or(Error::Argument)?,
        };
        let (role, record_digest, shown) = match record {
            CustodyRecord::Deposit {
                domain,
                deposit,
                payee,
                delivery,
                creator,
            } => {
                let td = self.own_deposit(domain, deposit, payee, delivery, creator)?;
                let shown = json!({"deposit": deposit, "payee": payee.map(|p| json!({
                    "recipient": to_hex(&p.recipient), "kemVersion": p.kem_version,
                    "kemPkHash": to_hex(&p.kem_pk_hash), "k": p.k, "aK": to_hex(&p.a_k)}))});
                (1, deposit_record_of_digest(&td.digest()?, payee)?, shown)
            }
            CustodyRecord::KemRecord(k) => {
                let own = payment_kem_key_of(&self.secret, self.ua, 1, k.version)?.kem_pk_hash();
                if (k.ua, k.family) != (self.ua, 1)
                    || crate::keccak256(&k.kem_pk) != own
                    || k.kem_pk_hash != own
                {
                    return Err(Error::Argument);
                }
                let d =
                    crate::ua_portable::payment_kem_record_digest(&k.ua, 1, k.version, &k.kem_pk)
                        .map_err(|_| Error::Argument)?;
                let shown = json!({"ua": to_hex(&k.ua), "family": 1, "version": k.version,
                    "kemPkHash": to_hex(&k.kem_pk_hash)});
                (2, d, shown)
            }
            CustodyRecord::Request {
                record: q,
                registered,
            } => {
                let (ua, chain_uid, token) = self.pool();
                if (q.ua, q.family, q.chain_uid, q.token) != (ua, 1, chain_uid, token) {
                    return Err(Error::Argument);
                }
                let (_, a_k) =
                    self.checked(q.kem_version, q.k, registered)
                        .map_err(|e| match e {
                            Error::KemHashMismatch => Error::Argument,
                            e => e,
                        })?;
                if q.a_k != a_k || (q.kem_pk_hash != [0; 32] && q.kem_pk_hash != *registered) {
                    return Err(Error::Argument);
                }
                let shown = json!({"ua": to_hex(&q.ua), "family": 1, "chainUid": to_hex(&q.chain_uid),
                    "token": to_hex(&q.token), "seq": q.seq, "kemVersion": q.kem_version,
                    "kemPkHash": to_hex(&q.kem_pk_hash), "k": q.k, "aK": to_hex(&q.a_k)});
                (3, q.digest().map_err(|_| Error::Argument)?, shown)
            }
        };
        if terms.msig != self.ua {
            return Err(Error::Argument);
        }
        if terms.member != member {
            return Err(Error::Argument);
        }
        if terms.role != role {
            return Err(Error::Argument);
        }
        let mut a = CustodyAttestation {
            msig: self.ua,
            member,
            role,
            record_digest,
            signature: vec![],
        };
        let td = statement(&a)?;
        a.signature = match r {
            KeyRef::Native { .. } => key.sign_request(&request(&td)?)?,
            KeyRef::Ua { kind, .. } => {
                key.sign_request(&pool_request(PoolFamily::Zether, kind, &td.digest()?)?)?
            }
        };
        let record = json!({"role": role, "msig": to_hex(&a.msig), "member": to_hex(&member),
            "recordDigest": to_hex(&record_digest), "record": shown});
        Ok(CustodyAttested {
            attestation: a,
            record,
        })
    }

    /// The signed `ZetherPoolDepositPublic` of `deposit` once this seed built it (role 1's checks).
    fn own_deposit(
        &self,
        d: &PoolDomain,
        deposit: &Value,
        payee: Option<&PayeeTerms>,
        delivery: &Value,
        creator: bool,
    ) -> Result<TypedData> {
        check_named(DEPOSIT_FIELDS, deposit)?;
        let w = |k: &str| word_of("bytes32", get(deposit, k)?);
        // review cx-F-5 (ZAP-0053 role 1: this seed built what the record commits to): the deposit's domain is this
        // handle's token, as its chain word and depositor are the handle's
        if d.chain_uid != self.chain_uid
            || d.contract != self.token
            || w("chainUid")? != self.chain_uid
            || w("depositor")? != self.ua
        {
            return Err(Error::Argument);
        }
        if w("deliveryHash")? != word_of("bytes32", &delivery_hash(delivery)?)? {
            return Err(Error::Argument);
        }
        let salt: [u8; 16] = word_of("bytes16", get(deposit, "salt")?)?[..16]
            .try_into()
            .map_err(|_| Error::Argument)?;
        let nonce = u64::from_be_bytes(
            word_of("uint64", get(deposit, "nonce")?)?[24..]
                .try_into()
                .map_err(|_| Error::Argument)?,
        );
        let owner = match payee {
            Some(p) => p.a_k,
            None => self.address(0, 0)?,
        };
        // re-review FR1-1 (T21 L82): `ρ` is used under the guard, no copy leaves it
        let tag = right_tag(deposit_passed(creator, payee.is_some()));
        let right =
            self.with_seed(|ps| h2(tag, &owner, &*self.rho(ps, 2, nonce, &salt, &owner)?))?;
        if right != w("rightPair")? {
            return Err(Error::Argument);
        }
        crate::wallet::scaas_typed_data(
            "ZetherPoolDepositPublic",
            Some("SCaaS ZetherToken"),
            &d.contract,
            d.chain_id,
            &d.chain_uid,
            deposit,
        )
    }
}
