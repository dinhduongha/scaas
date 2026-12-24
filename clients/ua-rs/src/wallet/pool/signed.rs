// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The remaining signatures of ZAP-0074's table and their rows of ZAP-0075's (zether-pool L3 Task 19; plan review U-6;
//! CLI-SGN-0027): each signed only by its checked call, once every shown term equals the struct's decoded named field
//! (`Argument`, nothing signed, otherwise). The text shown is the caller's; the call checks the terms.
//!
//! [`sign_asp_root`]: `ZetherPoolAspRoot` (ZAP-0026), shown the root, `seq` and the token, signed under
//! `PURPOSE_ZETHER_POOL` by `aspUA`, a registered UA: a UA key or a `bls12381-multi` participant's partial.
//! [`sign_exclude`]: the router's `UAZetherPoolExclude` (ZAP-0025, CTR-GOV-0034), shown the label, `ref` and the chain
//! word, `ref` non-zero, fee mode `NONE` (no fee), signed under the router's domain and `PURPOSE_METATX` by a UA key or a
//! native id (its own key over the digest, as the router checks it). The generic route refuses both structs
//! (`policy.rs`).
//!
//! [`sign_group_kem_record`]: a group UA's payment KEM version (an `msig` slot, a `bls12381-multi` participant; ZAP-0075's
//! group row): ZAP-0053's custody terms shown before any participant signs, the family, version and `kemPkHash` shown,
//! the record of the signer's group, signed under `PURPOSE_PAYMENT_KEM` past the record check every other `msig` route
//! keeps (Task 16, R4-1). [`sign_group_request`]: a group UA's published request by the same signers, its `kemPkHash`
//! zero or the version's registered hash, the chain, token, version, `k` and `kemPkHash` shown, ZAP-0054's stated limit
//! with a zero word. MuSig2 and FROST partials stay in their sessions over a finished message (controller call 13's
//! class (c)). UNAUDITED.
use super::custody::word_of;
use super::deposit::{sign, DepositSignature, DepositSigner, BLS_MULTI};
use super::issue::{request_shown, RequestShown};
use super::Word;
use crate::facade::zether_pool::typed::{self, PoolDomain};
use crate::ua_portable::{purpose_payment_kem, Inner, MsigAt, PaymentRequestRecord, UASig};
use crate::wallet::eip712::{request, to_hex, TypedData};
use crate::wallet::kem::{kem_shown, KemVersionShown};
use crate::wallet::signer::SigRole;
use crate::wallet::uasig::{msig_slot_sig_record, ua_sig, Slot};
use crate::wallet::{Error, KeyRef, PaymentKemRecord, Result, SignRequest, Signer};
use serde_json::{json, Value};

const MSIG: u16 = 0x0120;

/// What the signer of an ASP root was shown (ZAP-0075's ASP root row).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AspRootShown {
    pub root: Word,
    pub seq: u64,
    pub token: [u8; 20],
}

/// What the signer of an exclusion was shown (ZAP-0075's exclusion row; "permanent, voids every association proof in
/// flight" is the caller's text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExcludeShown {
    pub label: Word,
    pub reference: Word,
    pub chain_uid: Word,
}

fn field<'a>(f: &'a Value, k: &str) -> Result<&'a Value> {
    f.get(k).ok_or(Error::Argument)
}

/// `aspUA`'s signature of the ASP root `fields` (`{root, seq, validUntilBlock}`) on `domain`, once `shown` equals them
/// and the domain's token. `by`: a UA key or a `bls12381-multi` participant (`aspUA` is a registered UA; a native id or
/// an `msig` slot `Argument`, nothing signed).
pub fn sign_asp_root(
    domain: &PoolDomain,
    fields: &Value,
    shown: &AspRootShown,
    by: &DepositSigner<'_>,
) -> Result<DepositSignature> {
    let td = typed::asp_root(domain, fields)?
        .signed
        .ok_or(Error::Argument)?;
    if word_of("bytes32", field(fields, "root")?)? != shown.root {
        return Err(Error::Argument);
    }
    if word_of("uint64", field(fields, "seq")?)? != word_of("uint64", &shown.seq.into())? {
        return Err(Error::Argument);
    }
    if domain.contract != shown.token {
        return Err(Error::Argument);
    }
    if !matches!(by, DepositSigner::Ua(_) | DepositSigner::Group { .. }) {
        return Err(Error::Argument);
    }
    sign(by, &td.digest()?)
}

/// The `UASig` of the router's `UAZetherPoolExclude` `message` (every field by name) in the router's domain
/// `(router, chain_id, chain_uid)`, once `shown` equals its label, `ref` and chain word, `ref` is non-zero and the fee 0
/// (fee mode `NONE`): a UA key over `uaMessage(kind, PURPOSE_METATX, digest)`, a native EVM key over the digest itself
/// (`{"", r ‖ s ‖ v, []}`). `Argument`, nothing signed, otherwise.
pub fn sign_exclude(
    key: &dyn Signer,
    router: &[u8; 20],
    chain_id: u64,
    chain_uid: &Word,
    message: &Value,
    shown: &ExcludeShown,
) -> Result<UASig> {
    let td = typed::exclude(router, chain_id, chain_uid, message)?
        .signed
        .ok_or(Error::Argument)?;
    let reference = word_of("bytes32", field(message, "ref")?)?;
    if reference == [0; 32] {
        return Err(Error::Argument);
    }
    if word_of("uint256", field(message, "fee")?)? != [0; 32] {
        return Err(Error::Argument);
    }
    if word_of("bytes32", field(message, "label")?)? != shown.label {
        return Err(Error::Argument);
    }
    if reference != shown.reference {
        return Err(Error::Argument);
    }
    if word_of("bytes32", field(message, "chainUid")?)? != shown.chain_uid {
        return Err(Error::Argument);
    }
    let digest = td.digest()?;
    match key.key_ref() {
        KeyRef::Native { .. } => Ok(UASig {
            key_data: vec![],
            signature: key.sign_request(&request(&td)?)?,
            members: vec![],
        }),
        KeyRef::Ua { .. } => ua_sig(key, None, &crate::purpose_tag("metatx")?, &digest),
    }
}

/// Who signs a group UA's payment record: a member slot of the `msig` whose first structure is `first`, or a participant
/// of the `bls12381-multi` group `key_data`.
pub enum RecordSigner<'a> {
    Msig {
        first: &'a [u8],
        current: &'a MsigAt<'a>,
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
        RecordSigner::Msig { first, .. } => crate::derive_ua(MSIG, first, false).ok(),
        RecordSigner::Group { key_data, .. } => crate::derive_ua(BLS_MULTI, key_data, false).ok(),
    }
}

/// The signature of the portable record `td` by `by` under `PURPOSE_PAYMENT_KEM`.
fn sign_record(by: &RecordSigner<'_>, td: &TypedData) -> Result<DepositSignature> {
    Ok(match by {
        RecordSigner::Msig {
            first,
            current,
            inner,
            slot,
        } => DepositSignature::Member(msig_slot_sig_record(first, current, inner, td, slot)?),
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
/// is its key's (the typed record's digest is the registry's, rebuilt from the key) and its UA the signer's group.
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
/// (ZAP-0054, `Argument`). Nothing signed on a refusal.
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
