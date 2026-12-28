// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A group UA's payment records, one rule for both pool families (zether-pool L3 Task 19; pqz-pool L3 Task 20, controller call
//! 6; ZAP-0075's and PQP-0114's group rows), compiled under either pool feature as `wallet::group_record`.
//!
//! [`sign_group_kem_record`]: a group UA's payment KEM version (an `msig` slot, a `bls12381-multi` participant): the custody
//! terms (ZAP-0053, PQP-0090) shown before any participant signs, the family, version and `kemPkHash` shown, the record of the
//! signer's group, an `msig` slot's custody attestation verified ([`RecordCustody`]), signed under `PURPOSE_PAYMENT_KEM` past the record check every other `msig` route keeps (Task 16, R4-1).
//! [`sign_group_request`]: a group UA's published request by the same signers, its `kemPkHash` zero or the version's registered
//! hash, the chain, token, version, `k` and `kemPkHash` shown, ZAP-0054's stated limit with a zero word. MuSig2 and FROST
//! partials stay in their sessions over a finished message (controller call 13's class (c)). UNAUDITED.
use crate::ua_portable::{purpose_payment_kem, Inner, MemberSig, PaymentRequestRecord, UASig};
use crate::wallet::custody_rule::RecordCustody;
use crate::wallet::eip712::{to_hex, TypedData};
use crate::wallet::issue::{request_shown, RequestShown};
use crate::wallet::kem::{kem_shown, KemVersionShown};
use crate::wallet::signer::SigRole;
use crate::wallet::uasig::{msig_slot_sig_record, Slot};
use crate::wallet::{Error, PaymentKemRecord, Result, SignRequest, Signer};
use serde_json::{json, Value};

type Word = [u8; 32];
const MSIG: u16 = 0x0120;
const BLS_MULTI: u16 = 0x0121;

/// A deposit's or a payment record's signature: a single key's `UASig`, a group participant's partial, an `msig` slot's
/// `MemberSig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepositSignature {
    Ua(UASig),
    Partial(Vec<u8>),
    Member(MemberSig),
}

/// Who signs a group UA's payment record: a member slot of the `msig` whose structures `custody` holds, over the building
/// member's attestation it holds; or a participant of the `bls12381-multi` group `key_data`, which has no member on chain and
/// so no attestation.
pub enum RecordSigner<'a> {
    Msig {
        custody: RecordCustody<'a>,
        inner: &'a Inner<'a>,
        slot: &'a Slot<'a>,
    },
    Group {
        key: &'a dyn Signer,
        key_data: &'a [u8],
    },
}

/// The group UA `by` signs for.
fn group_of(by: &RecordSigner<'_>) -> Option<Word> {
    match by {
        RecordSigner::Msig { custody, .. } => crate::derive_ua(MSIG, custody.first, false).ok(),
        RecordSigner::Group { key_data, .. } => crate::derive_ua(BLS_MULTI, key_data, false).ok(),
    }
}

/// The signature of the portable record `td` by `by` under `PURPOSE_PAYMENT_KEM`.
fn sign_record(by: &RecordSigner<'_>, td: &TypedData) -> Result<DepositSignature> {
    Ok(match by {
        RecordSigner::Msig {
            custody: c,
            inner,
            slot,
        } => DepositSignature::Member(msig_slot_sig_record(c.first, c.current, inner, td, slot)?),
        RecordSigner::Group { key, key_data } => {
            let message = crate::ua_message(BLS_MULTI, &purpose_payment_kem(), &td.digest()?)
                .map_err(|_| Error::Argument)?;
            DepositSignature::Partial(key.sign_request(&SignRequest::BlsMultiMember {
                key_data: key_data.to_vec(),
                message,
                role: SigRole::Authorization,
            })?)
        }
    })
}

/// A portable record's typed data, its digest checked against `digest` (the registry's form).
fn portable(
    primary: &str,
    fields: &[(&str, &str)],
    message: Value,
    digest: &Word,
) -> Result<TypedData> {
    let f: Vec<Value> = fields
        .iter()
        .map(|(n, t)| json!({"name": n, "type": t}))
        .collect();
    let td = TypedData::from_value(json!({
        "types": {primary: f},
        "primaryType": primary,
        "domain": {"name": crate::ua_portable::PORTABLE_DOMAIN_NAME, "version": crate::ua_portable::PORTABLE_DOMAIN_VERSION},
        "message": message,
    }))?;
    if td.digest()? != *digest {
        return Err(Error::Argument);
    }
    Ok(td)
}

/// A group UA's payment KEM `record` signed by `by` (its `msig` slot, or its `bls12381-multi` participant), once `shown`
/// carries ZAP-0053's custody terms and equals the record's family, version and `kemPkHash`, the record's `kemPkHash`
/// is its key's (the typed record's digest is the registry's, rebuilt from the key) and its UA the signer's group; an
/// `msig` slot only over the building member's verified attestation of this record (role 2, [`RecordCustody`]).
/// `Argument`, nothing signed, otherwise.
pub fn sign_group_kem_record(
    record: &PaymentKemRecord,
    shown: &KemVersionShown,
    by: &RecordSigner<'_>,
) -> Result<DepositSignature> {
    if !shown.custody_terms || group_of(by) != Some(record.ua) {
        return Err(Error::Argument);
    }
    kem_shown(shown, record.family, record.version, &record.kem_pk_hash)?;
    let digest = crate::ua_portable::payment_kem_record_digest(
        &record.ua,
        record.family,
        record.version,
        &record.kem_pk,
    )
    .map_err(|_| Error::Argument)?;
    if let RecordSigner::Msig { custody, .. } = by {
        custody.of_kem_record(record, digest)?;
    }
    let td = portable(
        "UAPaymentKemRecord",
        &[
            ("ua", "bytes32"),
            ("family", "uint8"),
            ("version", "uint64"),
            ("scheme", "uint8"),
            ("kemPkHash", "bytes32"),
        ],
        json!({"ua": to_hex(&record.ua), "family": record.family, "version": record.version,
            "scheme": record.kem_pk.first().copied().unwrap_or(0), "kemPkHash": to_hex(&record.kem_pk_hash)}),
        &digest,
    )?;
    sign_record(by, &td)
}

/// A group UA's published request `record` (`UAPaymentRequestRecord`) signed by `by` (its `msig` slot, or its
/// `bls12381-multi` participant), once its UA is the signer's group, its `kemPkHash` zero or `registered`, the version's
/// registered hash the caller read (`KemHashMismatch`), and `shown` equals it, ZAP-0054's stated limit shown with a zero
/// word (`Argument`). `count`: the token's current `paymentRequestCount` as this signer read it, the record's `seq`
/// (ZAP-0054, `Argument`). An `msig` slot only over the building member's verified attestation of this record (role 3,
/// [`RecordCustody`]). Nothing signed on a refusal.
pub fn sign_group_request(
    record: &PaymentRequestRecord,
    registered: &Word,
    shown: &RequestShown,
    count: u32,
    by: &RecordSigner<'_>,
) -> Result<DepositSignature> {
    if group_of(by) != Some(record.ua) || record.seq != count {
        return Err(Error::Argument);
    }
    // a zero `registered`: no version published, `UAPaymentRequestVersion` whatever the word (B-03)
    if *registered == [0; 32]
        || (record.kem_pk_hash != [0; 32] && record.kem_pk_hash != *registered)
    {
        return Err(Error::KemHashMismatch);
    }
    request_shown(shown, record)?;
    if let RecordSigner::Msig { custody, .. } = by {
        custody.of_request(record, registered)?;
    }
    let digest = record.digest().map_err(|_| Error::Argument)?;
    let td = portable(
        "UAPaymentRequestRecord",
        &[
            ("ua", "bytes32"),
            ("family", "uint8"),
            ("chainUid", "bytes32"),
            ("token", "address"),
            ("seq", "uint32"),
            ("kemVersion", "uint64"),
            ("kemPkHash", "bytes32"),
            ("k", "uint32"),
            ("aK", "bytes"),
        ],
        json!({"ua": to_hex(&record.ua), "family": record.family, "chainUid": to_hex(&record.chain_uid),
            "token": to_hex(&record.token), "seq": record.seq, "kemVersion": record.kem_version,
            "kemPkHash": to_hex(&record.kem_pk_hash), "k": record.k, "aK": to_hex(&record.a_k)}),
        &digest,
    )?;
    sign_record(by, &td)
}
