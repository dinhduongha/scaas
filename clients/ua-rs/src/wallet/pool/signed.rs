// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The remaining signatures of ZAP-0074's table and their rows of ZAP-0075's (zether-pool L3 Task 19; plan review U-6;
//! CLI-SGN-0027): each signed only by its checked call, once every shown term equals the struct's decoded named field
//! (`Argument`, nothing signed, otherwise). The text shown is the caller's; the call checks the terms.
//!
//! [`sign_asp_root`]: `ZetherPoolAspRoot` (ZAP-0026), shown the root, `seq` and the token, signed under
//! `PURPOSE_ZETHER_POOL` by `aspUA`, a registered UA: a UA key or a `bls12381-multi` participant's partial.
//! [`sign_exclude`]: the router's `UAZetherPoolExclude` (ZAP-0025, CTR-GOV-0034), shown the label, `ref` and the chain
//! word, `ref` non-zero, fee mode `NONE` (no fee), signed under the router's domain and `PURPOSE_METATX` by a UA key or a
//! native id (its own key over the digest, as the router checks it). [`check_exclude`] is its checks alone, for the
//! members of an `msig` (`exclusion.rs`). The generic route refuses both structs (`policy.rs`).
//!
//! A group UA's payment records (`sign_group_kem_record`, `sign_group_request`) are `group_record.rs`'s, one rule for both pool
//! families. UNAUDITED.
use super::custody::word_of;
use super::deposit::{sign, DepositSigner};
use super::Word;
use crate::facade::zether_pool::typed::{self, PoolDomain};
use crate::ua_portable::UASig;
use crate::wallet::{CheckedExclusion, DepositSignature, Error, Result, Signer};
use serde_json::Value;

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

/// The `UASig` of the exclusion [`check_exclude`] takes: a UA key over `uaMessage(kind, PURPOSE_METATX, digest)`, a native
/// EVM key over the digest itself (`{"", r ‖ s ‖ v, []}`). `Argument`, nothing signed, otherwise, and for an exclusion
/// `from` another id than the key's.
pub fn sign_exclude(
    key: &dyn Signer,
    router: &[u8; 20],
    chain_id: u64,
    chain_uid: &Word,
    message: &Value,
    shown: &ExcludeShown,
) -> Result<UASig> {
    check_exclude(router, chain_id, chain_uid, message, shown)?.sign(key)
}

/// The router's `UAZetherPoolExclude` `message` (every field by name) in the router's domain `(router, chain_id, chain_uid)`,
/// once `shown` equals its label, `ref` and chain word, the chain word is the domain's, `ref` is non-zero and the fee 0 (fee
/// mode `NONE`): what its holder's key signs ([`sign_exclude`]), or each member of an `msig` holder
/// ([`CheckedExclusion::sign_slot`]). `Argument` otherwise.
pub fn check_exclude(
    router: &[u8; 20],
    chain_id: u64,
    chain_uid: &Word,
    message: &Value,
    shown: &ExcludeShown,
) -> Result<CheckedExclusion> {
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
    CheckedExclusion::new(td, digest)
}
