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
//! digest rebuilt from the record asked, never one handed (role 1: with the payee the cosigner shows); the member shown is the attestation's; for role 3 the
//! role-2 attestation the cosigner kept for the version counts only while its digest is the record the registry holds,
//! else "not verified" and nothing approved. Keeping role-2 attestations is the SDK's sealed store (ZAP-0078).
//! The statement, the check and roles 2 and 3 are `custody_rule`'s, one rule for both pool families (pqz-pool L3 Task 9);
//! this file is family 1's records. UNAUDITED.
use super::delivery::{deposit_passed, right_tag};
use super::{h2, Word, ZetherPoolSpend};
use crate::facade::zether_pool::typed::{delivery_hash, PayeeTerms, PoolDomain};
use crate::ua_portable::{MsigAt, PaymentRequestRecord};
use crate::wallet::custody_rule::{
    attest, attesting, check, kem_record, landed_kem_record, request_record, Asked, Cosigned,
    KeptVersion, Role,
};
pub use crate::wallet::custody_rule::{
    CustodyAttestation, CustodyAttested, CustodyMember, CustodyShown, CustodyVerdict,
};
use crate::wallet::eip712::{to_hex, TypedData};
use crate::wallet::entries::{abi_encode, check_named};
use crate::wallet::kem::payment_kem_key_of;
use crate::wallet::sign::PoolFamily;
use crate::wallet::{Error, PaymentKemRecord, Result, Signer};
use serde_json::{json, Value};

pub(super) const DEPOSIT_FIELDS: &str = "bytes32 chainUid,bytes32 depositor,uint64 denomination,bytes32 rightPair,bytes16 salt,uint64 nonce,bytes32 deliveryHash,uint64 validUntilBlock";

/// The record a member attests, by its named fields.
#[derive(Clone, Copy)]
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
    /// Role 1: the deposit's signed struct (`ZetherPoolDepositPublic`'s fields) in its domain, and the payee the cosigner
    /// shows (`None`: self).
    Deposit {
        domain: &'a PoolDomain,
        deposit: &'a Value,
        payee: Option<&'a PayeeTerms>,
    },
    /// Role 2: the `UAPaymentKemRecord`.
    KemRecord(&'a PaymentKemRecord),
    /// Role 3: the published request; the role-2 attestation this cosigner kept for its version (`None`: none kept);
    /// `registered`, the registry's `kemPkHash` of that version.
    Request {
        record: &'a PaymentRequestRecord,
        kept: Option<&'a CustodyAttestation>,
        registered: Word,
    },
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

/// The signed `ZetherPoolDepositPublic` of `deposit` in `d`, every field named and its chain word the domain's, else
/// `Argument`.
pub(super) fn deposit_typed(d: &PoolDomain, deposit: &Value) -> Result<TypedData> {
    check_named(DEPOSIT_FIELDS, deposit)?;
    if word_of("bytes32", get(deposit, "chainUid")?)? != d.chain_uid {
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
        PoolFamily::Zether,
        digest,
        &p.recipient,
        p.kem_version,
        &p.kem_pk_hash,
        p.k,
        &p.a_k,
    )?
    .struct_hash()
}

/// A cosigner's check of `a` before it approves what it is `asked` for the `msig` whose first structure is `first` and
/// current one `current` (CTR-UA-0074: none, or version 0, is the first): `Argument` unless the record asked is this
/// `msig`'s (a deposit's `depositor`; a family-1 KEM record whose `kemPkHash` is its key's), `a` is of this `msig` and
/// role, carries the digest rebuilt here from that record (role 1: with the payee shown), and verifies under the key of the
/// member it names, a member of the `msig`'s own structure (review E-5, ZAP-0053 "names a member of that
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
    let (role, digest) = match asked {
        CustodyAsked::Deposit {
            domain,
            deposit,
            payee,
        } => {
            let td = deposit_typed(domain, deposit)?;
            if word_of("bytes32", get(deposit, "depositor")?)? != *msig {
                return Err(Error::Argument);
            }
            let digest = deposit_record_of_digest(&td.digest()?, *payee)?;
            (Role::Deposit, digest)
        }
        CustodyAsked::KemRecord(k) => (Role::KemRecord, kem_record(msig, 1, None, k)?.0),
        CustodyAsked::Request {
            record,
            kept,
            registered,
        } => {
            let landed = landed_kem_record(msig, record.family, record.kem_version, registered);
            let kept = KeptVersion {
                attestation: *kept,
                landed,
            };
            (
                Role::Request(kept),
                record.digest().map_err(|_| Error::Argument)?,
            )
        }
    };
    let of = Cosigned {
        msig,
        first,
        current,
        members,
    };
    check(PoolFamily::Zether, &of, &Asked { role, digest }, a)
}

impl ZetherPoolSpend {
    /// The attestation of `record` by `key`, the building member of this handle's `msig` (`ua`), with the record decoded
    /// for the display. Signed only when this seed built the record: role 1, the deposit's `rightPair` is
    /// `hash2(T, owner, ρ)` with this seed's `ρ` for the owner (`a_0`, or the payee's `a_k`), `T` `PASSED` for a deposit for
    /// another owner under `CREATOR` and `PAIR` otherwise (ZAP-0033), and its `deliveryHash` the
    /// given delivery's, the deposit this handle's (`depositor`, `chainUid`); role 2, the record's key is this seed's key
    /// of `(ua, 1, version)`; role 3, Task 12's same-seed check (`a_k` and the version's key from this seed). Otherwise
    /// `Argument`, nothing signed; a key with no member id (a MuSig2 participant, a non-EVM native key) `Argument`.
    /// `confirmed`: the record's decoded fields as the member was shown them ([`ZetherPoolSpend::custody_decode`]), equal
    /// to the ones rebuilt here, else `Argument`, nothing signed (Codex P4-3).
    pub fn custody_attest(
        &self,
        key: &dyn Signer,
        record: CustodyRecord<'_>,
        terms: &CustodyShown,
        confirmed: &Value,
    ) -> Result<CustodyAttested> {
        self.same_wallet(key)?;
        let (role, record_digest, shown) = self.rebuild(record)?;
        let who = attesting(key, self.ua, terms, role)?;
        if shown != *confirmed {
            return Err(Error::Argument);
        }
        attest(PoolFamily::Zether, key, &who, record_digest, shown)
    }

    /// The decoded fields of `record` that [`ZetherPoolSpend::custody_attest`] rebuilds and compares with the ones it is
    /// handed: what the member is shown, and confirms, before it attests. Nothing signed; the same refusals.
    pub fn custody_decode(&self, record: CustodyRecord<'_>) -> Result<Value> {
        Ok(self.rebuild(record)?.2)
    }

    /// The record's role, its digest attested and its decoded fields, once this seed built it.
    fn rebuild(&self, record: CustodyRecord<'_>) -> Result<(u8, Word, Value)> {
        Ok(match record {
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
                let (d, shown) = kem_record(&self.ua, 1, Some(&|| Ok(own)), k)?;
                (2, d, shown)
            }
            CustodyRecord::Request { record, registered } => {
                let (d, shown) = request_record(self, record, registered)?;
                (3, d, shown)
            }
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
        let td = deposit_typed(d, deposit)?;
        let w = |k: &str| word_of("bytes32", get(deposit, k)?);
        // review cx-F-5 (ZAP-0053 role 1: this seed built what the record commits to): the deposit's domain is this
        // handle's token, as its chain word and depositor are the handle's
        if d.chain_uid != self.chain_uid || d.contract != self.token || w("depositor")? != self.ua {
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
        Ok(td)
    }
}
