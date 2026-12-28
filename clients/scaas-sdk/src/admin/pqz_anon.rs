// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The issuer's exclusion and the ASP's root post on a PQZ pool (PQZ anonymity L4 Task 29; PQP-0037, PQP-0038, PQP-0114,
//! PQP-0116, CTR-GOV-0034). A deposit or an exclusion since the prepare makes an exclusion's path stale, at `submit` as at an `msig`
//! member's `Op::member_sign`: `PreparedStale`, nothing signed. PQZ != Zether. UNAUDITED.
use super::exclusion::{self, AnonExclusion, Exclusion};
use super::Admin;
use crate::confidential::pqz_pool::pages::abi::{poolExcludeCall, PqzPoolDigest};
use crate::confidential::pqz_pool::public::{exclusion_path, post_asp_root};
use crate::confidential::PqzAnonPostAspRoot;
use crate::op::{addr20, dec, evm, hex, KeyRef, Prepared};
use crate::wallet::ops::{id32, Envelope};
use crate::{Sdk, SdkError};
use alloy::sol_types::SolCall;
#[cfg(feature = "account")]
use scaas_ua::facade::pqz_pool::check_exclude;
use scaas_ua::facade::pqz_pool::sign_exclude;
#[cfg(feature = "account")]
use scaas_ua::wallet::CheckedExclusion;
use scaas_ua::wallet::Signer;
use serde_json::{json, Map, Value};
use std::sync::Arc;

pub(crate) const EXCLUDE: &str = "UAPqzPoolExclude";

/// `pqz_anon_exclude`: a deposit taken out of the association set, for good.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonExclude {
    /// the holder of `FREEZE` on the token: an `msig` UA by its slots or another UA's key, by the router; a native EVM key,
    /// which sends the call itself
    pub key: KeyRef,
    pub chain: String,
    pub token: String,
    pub deposit_no: u64,
    /// the issuer's own case reference, `0x` + 64 hex, not zero
    pub reference: String,
    /// the router's lane, decimal; of no use to a native holder, as is `envelope`
    pub batch: String,
    /// no fee: `fee` is 0
    pub envelope: Envelope,
}

/// The path as the prepared message holds it, its numbers in the canonical form (decimal): [`fresh`] compares the two.
fn digests(path: &[PqzPoolDigest]) -> Value {
    let one = |d: &PqzPoolDigest| json!({"w0": d.w0.to_string(), "w1": d.w1.to_string()});
    path.iter().map(one).collect()
}

impl Admin {
    /// Prepares the exclusion of a deposit (PQP-0037); the path is the SDK's, `reference` stays the caller's. `Argument`: a token
    /// whose pool is not `CHAIN_DERIVED`, a deposit it does not hold or already excluded, a zero reference, a fee, a key that is
    /// neither a native EVM one, a UA's nor an `msig`'s; `SubmitPathNone`: a UA's on a chain profile without a router.
    pub async fn pqz_anon_exclude(&self, req: PqzAnonExclude) -> Result<AnonExclusion, SdkError> {
        let reference = id32(&req.reference)?;
        let token = addr20(&req.token.to_ascii_lowercase())?;
        if reference == [0; 32] || !dec(&json!(req.envelope.fee))?.is_zero() {
            return Err(SdkError::Argument);
        }
        exclusion::holder(&self.sdk, &req.chain, &req.key)?;
        let (sdk, chain, no) = (self.sdk.clone(), req.chain.clone(), req.deposit_no);
        let path = self
            .sdk
            .spawn(async move { exclusion_path(&sdk, &chain, token, no).await })
            .await?;
        let mut fields = Map::new();
        // decimal text: what a review line shows, and the struct's number too
        fields.insert("depositNo".into(), json!(no.to_string()));
        fields.insert("ref".into(), json!(hex(&reference)));
        fields.insert("path".into(), digests(&path));
        let (chain_profile, _, _) = evm(&self.sdk, &req.chain)?;
        let call = poolExcludeCall {
            depositNo: no,
            r#ref: reference.into(),
            path,
            chainUid: id32(&chain_profile.chain_uid)?.into(),
        };
        let x = Exclusion {
            name: EXCLUDE,
            key: req.key,
            chain: req.chain,
            token,
            batch: req.batch,
            envelope: req.envelope,
            shown: &["depositNo", "ref"],
            fields,
            data: call.abi_encode(),
        };
        self.exclusion(x).await
    }

    /// Prepares the ASP's post of `root` on `token`'s pool, its review showing the token and the sequence the post takes, signed
    /// at `submit`. `Argument`: a pool that is not `NAMED_ASP`, a key that is not its `aspUA`'s, a root that is no pool element;
    /// at `submit`, `SubmitPathNone`: no gateway lists the entry and no payer is given.
    pub async fn pqz_anon_post_asp_root(
        &self,
        req: PqzAnonPostAspRoot,
    ) -> Result<Arc<Prepared>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { post_asp_root(&sdk, req).await })
            .await
    }
}

/// `submit`'s and `quote`'s check of an exclusion: its path is the deposit's now. `PreparedStale`: a deposit or an exclusion since.
pub(crate) async fn fresh(sdk: &Sdk, p: &Prepared) -> Result<(), SdkError> {
    let m = &p.t.message;
    let target = m.get("target").and_then(Value::as_str);
    let token = addr20(&target.ok_or(SdkError::Internal)?.to_ascii_lowercase())?;
    let no = dec(m.get("depositNo").ok_or(SdkError::Internal)?)?;
    let no = u64::try_from(no).map_err(|_| SdkError::Internal)?;
    match exclusion_path(sdk, &p.chain(), token, no).await {
        Ok(path) if m.get("path") == Some(&digests(&path)) => Ok(()),
        Ok(_) | Err(SdkError::Argument) => Err(SdkError::PreparedStale),
        Err(e) => Err(e),
    }
}

/// The router's chain id and chain word.
fn domain(sdk: &Sdk, p: &Prepared) -> Result<(u64, [u8; 32]), SdkError> {
    let (chain_profile, chain_id, _) = evm(sdk, &p.chain())?;
    Ok((chain_id, id32(&chain_profile.chain_uid)?))
}

/// The `UASig` of the exclusion `p`: `ua-rs` signs this struct by its own checked calls alone.
pub(crate) fn sign(
    sdk: &Sdk,
    p: &Prepared,
    key: &dyn Signer,
) -> Result<(Vec<u8>, Vec<u8>), SdkError> {
    let (id, uid) = domain(sdk, p)?;
    let s = sign_exclude(key, &p.t.contract, id, &uid, &p.t.message, &p.t.expect)?;
    Ok((s.key_data, s.signature))
}

/// The exclusion `p` once the same checks have passed.
#[cfg(feature = "account")]
pub(crate) fn checked(sdk: &Sdk, p: &Prepared) -> Result<CheckedExclusion, SdkError> {
    let (id, uid) = domain(sdk, p)?;
    let x = check_exclude(&p.t.contract, id, &uid, &p.t.message, &p.t.expect)?;
    Ok(x)
}
