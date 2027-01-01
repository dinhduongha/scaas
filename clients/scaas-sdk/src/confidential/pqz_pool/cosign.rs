// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! How an `msig` signs an entry of the pool (PQZ anonymity L6 Task 20; PQP-0024, PQP-0038, PQP-0090, PQP-0112): slot by slot, each by
//! the pool's own signing call of `scaas-ua`, over the `msig`'s structures as its registry holds them when the slot signs. A deposit's
//! slot signs by a cosigner's call alone, which checks the building member's attestation itself; it is checked here first, at a final
//! block, before a member's key is opened. PQZ != Zether. UNAUDITED.
#![cfg_attr(not(feature = "account"), allow(dead_code))]
use super::custody::members;
use super::door::{free, set, W};
use crate::confidential::receive::msig_read;
use crate::op::{evm, Key, KeyRef, MsigSlot, Prepared};
use crate::text::{hex, unhex};
use crate::{Sdk, SdkError};
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use scaas_ua::ua_portable::{InnerSig, MemberSig};
use scaas_ua::wallet::{scaas_typed_data, Signer, Slot, TypedData};
use serde_json::{json, Value};
use std::sync::Arc;

/// The cosigner's calls of a deposit.
pub(super) const PUBLIC: &str = "poolCosignPublicDeposit";
pub(super) const HIDDEN: &str = "poolCosignHiddenDeposit";
/// The step 1's own signature among the entry's arguments, and the name its `MemberSig` stands under in the envelope's.
pub(super) const AUTH: &str = "pqzAuth";
const ENVELOPE: &str = "poolSignEnvelope";

/// One signature an `msig` gives a pool entry: what is signed, by which call, over which attestation.
pub(crate) struct Cosign {
    td: TypedData,
    call: &'static str,
    /// the call's fields but for its signer and its custody
    body: Value,
    /// a deposit's: `{msig, asked, attestation, members}`, the members' keys those of a final block
    custody: Option<Value>,
    beside: Option<&'static str>,
    /// the hash of the `msig`'s PQZ key a step 1 debits
    held: Option<W>,
}

/// The custody `v` as `scaas-ua`'s `poolCustodyCheck` takes it, over these structures of the `msig`.
fn custody(mut v: Value, first: &Value, structures: &Value) -> Result<Value, SdkError> {
    set(&mut v, "first", first.clone())?;
    set(&mut v, "structures", structures.clone())?;
    Ok(v)
}

impl Cosign {
    /// Every signature an `msig` gives the prepared `p`, the entry's own first; `None`: `p` is no entry of the pool that a call signs at
    /// `submit`. `CustodyAttestationRefused`: a deposit whose attestation does not hold over the `msig` a final block holds now.
    pub(crate) async fn of(sdk: &Sdk, p: &Prepared) -> Result<Option<Vec<Cosign>>, SdkError> {
        let Some((call, body)) = p.t.signs.get().filter(|_| p.t.kind == "pqz") else {
            return Ok(None);
        };
        let mut body: Value = serde_json::from_slice(body).map_err(|_| SdkError::Internal)?;
        let take = |b: &mut Value, k: &str| {
            let v = b.as_object_mut().and_then(|o| o.remove(k));
            v.ok_or(SdkError::Internal)
        };
        let td = p.t.td.clone();
        let one = |body, custody| Cosign {
            td: td.clone(),
            call,
            body,
            custody,
            beside: None,
            held: None,
        };
        if !matches!(*call, PUBLIC | HIDDEN) {
            return Ok(Some(vec![one(body, None)]));
        }
        let attested = attested(sdk, p, take(&mut body, "custody")?).await?;
        if *call == PUBLIC {
            return Ok(Some(vec![one(body, Some(attested))]));
        }
        let (chain_profile, chain_id, _) = evm(sdk, &p.chain())?;
        let uid = super::scan::word32(&chain_profile.chain_uid)?;
        let name = crate::op::domain_name("pqz")?;
        let (auth, sign) = (take(&mut body, "auth")?, take(&mut body, "sign")?);
        let held = take(&mut body, "held")?;
        let step_one = Cosign {
            td: scaas_typed_data("PqzAuth", Some(name), &p.t.contract, chain_id, &uid, &auth)?,
            call: HIDDEN,
            body: sign,
            custody: Some(attested.clone()),
            beside: Some(AUTH),
            held: Some(super::scan::word32(
                held.as_str().ok_or(SdkError::Internal)?,
            )?),
        };
        let envelope = Cosign {
            call: ENVELOPE,
            ..one(take(&mut body, "envelope")?, Some(attested))
        };
        Ok(Some(vec![envelope, step_one]))
    }

    pub(crate) fn td(&self) -> &TypedData {
        &self.td
    }

    pub(crate) fn beside(&self) -> Option<&'static str> {
        self.beside
    }

    /// The `MemberSig` of `slot`, whose opened keys are `keys`, over the `msig` as `told` gives it: `{first, structures, inner, registry}`,
    /// its current ones. `CustodyAttestationRefused`: a deposit whose attestation no longer holds there.
    pub(crate) fn sign_slot(
        &self,
        told: &Value,
        slot: &Slot<'_>,
        keys: &[Key],
    ) -> Result<MemberSig, SdkError> {
        let of = |k: &str| told.get(k).ok_or(SdkError::Internal);
        let (mut by, mut body) = (told.clone(), self.body.clone());
        let mut signers: Vec<&dyn Signer> = vec![];
        let place = match slot {
            Slot::Member { index, key } => {
                signers.push(*key);
                json!({"index": index, "signer": 0})
            }
            Slot::Msig { index, members } => {
                signers.extend(members.iter().map(|(_, k)| *k));
                let leaf = |(n, (i, _)): (usize, &(u16, _))| json!({"index": i, "signer": n});
                let leaves: Vec<Value> = members.iter().enumerate().map(leaf).collect();
                json!({"index": index, "members": leaves})
            }
        };
        set(&mut by, "slot", place)?;
        set(&mut body, "by", json!({"msig": by}))?;
        if let Some(c) = &self.custody {
            let c = custody(c.clone(), of("first")?, of("structures")?)?;
            // asked apart, so that its refusal has its own name
            checked(&c)?;
            match self.call {
                ENVELOPE => set(&mut body, "step1", json!({"attested": c}))?,
                _ => set(&mut body, "custody", c)?,
            }
        }
        let pqz = self.held.and_then(|h| key_of(keys, &h));
        if pqz.is_some() {
            // the slot's own wallet checks the amount: its row says so
            let rows = body
                .pointer_mut("/shown/lines")
                .and_then(Value::as_array_mut);
            let mut rows = rows.into_iter().flatten();
            let row = rows.find_map(|l| l.pointer_mut("/amount/checked"));
            *row.ok_or(SdkError::Internal)? = true.into();
        }
        let handles = PqzPoolHandles {
            signers: &signers,
            pqz: pqz.as_ref().map(Into::into),
            ..PqzPoolHandles::default()
        };
        let out = free(self.call, &body, &handles)?;
        member(out.get("member").ok_or(SdkError::Internal)?)
    }
}

/// The `msig`'s PQZ key of the hash `h` in the one wallet the slot's `keys` are of; `None`: that wallet does not hold it, or they are of
/// several.
fn key_of(keys: &[Key], h: &W) -> Option<scaas_ua::facade::pqz::PqzKey> {
    let set = |k: &Key| match k {
        Key::Ua(s, _) | Key::Native(s, _) => Some(s.clone()),
        _ => None,
    };
    let all: Option<Vec<_>> = keys.iter().map(set).collect();
    let all = all?;
    let first = all.first()?;
    let one = all.iter().all(|s| Arc::ptr_eq(s, first));
    one.then(|| first.wallet.pqz_held_key(h).ok()).flatten()
}

/// `scaas-ua`'s check of the custody `c`: the cosigner's own, before its key is used.
fn checked(c: &Value) -> Result<(), SdkError> {
    let v = free("poolCustodyCheck", c, &PqzPoolHandles::default());
    let v = v.map_err(|e| match e.code() {
        "Argument" => SdkError::CustodyAttestationRefused,
        _ => e,
    })?;
    let named = v.pointer("/verified/member").is_some();
    named
        .then_some(())
        .ok_or(SdkError::CustodyAttestationRefused)
}

/// The custody `c` of the deposit `p` with its `msig`'s members, checked over the `msig` as a final block holds it now.
async fn attested(sdk: &Sdk, p: &Prepared, mut c: Value) -> Result<Value, SdkError> {
    let KeyRef::Msig { ua, .. } = p.signer() else {
        return Err(SdkError::Argument);
    };
    let ua = super::scan::word32(&ua)?;
    let r = msig_read(sdk, &p.chain(), ua, None).await?;
    set(&mut c, "members", members(&r))?;
    let now = json!([{"id": hex(&ua), "keyData": hex(&r.current), "enabled": hex(&r.enabled), "tag": r.version}]);
    checked(&custody(c.clone(), &json!(hex(&r.first)), &now)?)?;
    Ok(c)
}

/// A `MemberSig` as `scaas-ua`'s pool calls answer one.
fn member(v: &Value) -> Result<MemberSig, SdkError> {
    let index = |v: &Value| {
        let n = crate::op::dec(v.get("index").ok_or(SdkError::Internal)?)?;
        u16::try_from(n).map_err(|_| SdkError::Internal)
    };
    let sig = |v: &Value| {
        let s = v.get("sig").and_then(Value::as_str);
        unhex(s.ok_or(SdkError::Internal)?)
    };
    let inner = v.get("members").and_then(Value::as_array);
    let inner = inner.into_iter().flatten().map(|m| {
        Ok(InnerSig {
            index: index(m)?,
            sig: sig(m)?,
        })
    });
    Ok(MemberSig {
        index: index(v)?,
        members: inner.collect::<Result<_, SdkError>>()?,
        sig: sig(v)?,
    })
}

/// The `msig` `ua` as a signer of a pool entry, and its slots' kinds: `UAPqzHolder` for one that may hold no PQZ key as it stands.
#[cfg(feature = "account")]
pub(super) async fn holder(
    sdk: &Sdk,
    chain: &str,
    ua: &str,
    slots: &[MsigSlot],
) -> Result<(W, Vec<u16>), SdkError> {
    crate::account::msig::pool_holder(sdk, chain, ua, slots).await
}

/// The signatures of [`Cosign::of`], each a `UASig`'s JSON.
#[cfg(feature = "account")]
pub(super) async fn sigs(
    sdk: &Sdk,
    p: &Prepared,
    ua: &str,
    slots: &[MsigSlot],
) -> Result<Vec<Value>, SdkError> {
    crate::account::msig::pool_sigs(sdk, p, ua, slots).await
}

#[cfg(not(feature = "account"))]
pub(super) async fn holder(
    _: &Sdk,
    _: &str,
    _: &str,
    _: &[MsigSlot],
) -> Result<(W, Vec<u16>), SdkError> {
    Err(SdkError::FeatureMissing)
}

#[cfg(not(feature = "account"))]
pub(super) async fn sigs(
    _: &Sdk,
    _: &Prepared,
    _: &str,
    _: &[MsigSlot],
) -> Result<Vec<Value>, SdkError> {
    Err(SdkError::FeatureMissing)
}
