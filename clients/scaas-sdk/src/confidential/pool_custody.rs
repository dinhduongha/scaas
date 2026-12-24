// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Group custody (Zether anonymity L4 Task 15; ZAP-0053 "Custody attestation", ZAP-0077's group-custody row): the building
//! member of an `msig` attests the record it built, and a cosigner checks that before it approves the group's deposit (role
//! 1), payment KEM version (2) or published request (3). `ua-rs` rebuilds every digest, signs only what the seed built and
//! verifies the member; kept here, sealed, are the role-2 attestations this cosigner approved, the only evidence of who made
//! a version. UNAUDITED.
// the calls land with the published request (Task 14) and the operations (Tasks 20 to 24)
#![cfg_attr(not(test), allow(dead_code))]

use super::pool::{free, json_bytes, on_handle, Door};
use super::pool_store::{put, stored, Name, Shelf};
use super::words::W;
use crate::text::hex;
use crate::SdkError;
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::wallet::{Signer, ZetherPoolSpend};
use serde_json::{json, Value};

/// `ua-rs`'s record type of an approved role-2 attestation (ZAP-0074), under the UA's scope
const KIND: u8 = 6;

/// The `msig` as the caller read it at a final block: its first structure, the current ones and its members, in the shape of
/// `ua-rs`'s `poolCustodyCheck` (public data; the members give key data alone, who is one is read from the structures).
pub(crate) struct Group {
    pub msig: W,
    pub first: String,
    pub structures: Value,
    pub members: Value,
}

/// The record a cosigner is asked to approve, by its named fields as the transaction carries them, never its digest: `ua-rs`
/// rebuilds that.
pub(crate) enum Asked {
    /// the deposit's signed struct in its domain, and the payee this cosigner is shown (none: the group itself)
    Deposit {
        domain: Value,
        deposit: Value,
        payee: Option<Value>,
    },
    /// the `UAPaymentKemRecord`: the version an approval is kept under is its own
    KemVersion { record: Value },
    /// the `UAPaymentRequestRecord`, and the `kemPkHash` the registry holds for its version at a final block
    Request { record: Value, registered: W },
}

/// Who a verified role lets do what, as its display states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ZetherAnonCustodian {
    /// the attested member alone, with its own seed
    Member,
    /// the payee of the deposit
    Payee,
    /// the `msig`, by its threshold
    Group,
    /// no one yet: the record is no deposit
    Nobody,
}

/// What a cosigner is shown before it approves.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ZetherAnonCustody {
    pub role: u8,
    /// the attested member's id. None: the version's member is not verified, and nothing may be approved
    pub member: Option<String>,
    /// of a deposit: the payee the member attested; none: the group itself
    pub payee: Option<String>,
    pub spends: ZetherAnonCustodian,
    pub recovers: ZetherAnonCustodian,
    pub ragequits: ZetherAnonCustodian,
}

/// What the member is shown of `record` before it attests, from `ua-rs`: the decoded fields its seed rebuilt, nothing signed.
/// `Argument`: a record this seed did not build.
pub(crate) fn decode(h: &ZetherPoolSpend, record: &Value) -> Result<Value, SdkError> {
    let b = json_bytes(&json!({"record": record, "shown": {}}))?;
    let out = h.door("poolCustodyAttest", &b, &PoolHandles::default())?;
    let out: Value = serde_json::from_str(&out).map_err(|_| SdkError::Internal)?;
    out.get("record").cloned().ok_or(SdkError::Internal)
}

/// ZAP-0077's `zether_anon_custody_attest`: `key`, a member of the `msig` whose pool handle `h` is, attests `record`, one of
/// `deposit`, `kemRecord` and `request` by its named fields, once `confirmed`, the decoded fields the member approved
/// ([`decode`]), equals what `ua-rs` rebuilds. The attestation and the decoded record.
/// `Argument`, nothing signed: a record this seed did not build, or another `confirmed`. No lease of the wallet's store is held
/// here, on purpose: `key` may be the caller's own signer (a device, a hook), which may lock the wallet, and a lock waits for
/// every lease, so a lease held across it would never end; `ua-rs` uses the seed's secrets under the store's guard and lets no
/// copy out of it.
pub(crate) fn attest(
    h: &ZetherPoolSpend,
    key: &dyn Signer,
    msig: &W,
    member: &W,
    role: u8,
    record: &Value,
    confirmed: &Value,
) -> Result<Value, SdkError> {
    // the door reads a missing record as the call that only decodes
    if confirmed.is_null() {
        return Err(SdkError::Argument);
    }
    let b = json_bytes(&json!({"record": record,
        "shown": {"msig": hex(msig), "member": hex(member), "role": role, "record": confirmed}}))?;
    let signers = [key];
    let handles = PoolHandles {
        signers: &signers,
        ..PoolHandles::default()
    };
    let out = h.door("poolCustodyAttest", &b, &handles)?;
    serde_json::from_str(&out).map_err(|_| SdkError::Internal)
}

fn refused(e: SdkError) -> SdkError {
    match e.code() {
        "Argument" => SdkError::CustodyAttestationRefused,
        _ => e,
    }
}

/// `ua-rs`'s check of `a` for `asked`: the member, or none when a request's version has no kept maker.
fn verdict(g: &Group, asked: &Value, a: &Value) -> Result<Option<String>, SdkError> {
    let body = json!({"msig": hex(&g.msig), "first": g.first, "structures": g.structures,
        "members": g.members, "asked": asked, "attestation": a});
    let v = free("poolCustodyCheck", &body).map_err(refused)?;
    match v.get("verified").and_then(Value::as_str) {
        Some(m) => Ok(Some(m.to_owned())),
        None if v == json!("notVerified") => Ok(None),
        None => Err(SdkError::Internal),
    }
}

fn number(record: &Value, k: &str) -> Result<u64, SdkError> {
    let n = record.get(k).and_then(Value::as_u64);
    n.ok_or(SdkError::Argument)
}

fn prefix(version: u64) -> String {
    format!("kem-{version}-")
}

/// The role-2 attestations this cosigner approved for `version`, each opened. A record that does not open is a store fault.
async fn approved(
    at: &Shelf<'_>,
    h: &ZetherPoolSpend,
    version: u64,
) -> Result<Vec<Value>, SdkError> {
    let of = stored(at).await?;
    let mut out = vec![];
    for n in of.names()? {
        let ours =
            matches!(&n, Name::Record { kind: KIND, key } if key.starts_with(&prefix(version)));
        if !ours {
            continue;
        }
        let sealed = of.get(&n).await?;
        let r = on_handle(
            h,
            "poolOpenRecord",
            &json!({"recordType": KIND, "uaScope": true, "record": sealed.ok_or(SdkError::VaultFormat)?}),
        )?;
        let plain = r.get("plaintext").and_then(Value::as_str);
        let plain = crate::text::unhex(plain.ok_or(SdkError::Internal)?)?;
        out.push(serde_json::from_slice(&plain).map_err(|_| SdkError::VaultFormat)?);
    }
    Ok(out)
}

/// ZAP-0077's `zether_anon_custody_check` of a cosigner of `g`, on its pool handle `h` of that `msig` and the items `at` of
/// that UA: the attestation `a`
/// verifies under its member's key, names a member of the `msig` and carries the record asked (a deposit's with the payee
/// shown), else `CustodyAttestationRefused`. A published request is held to the role-2 attestation this cosigner itself kept
/// of the version now registered, never to one handed with it: another member is refused, and with none kept the member is
/// shown as not verified.
pub(crate) async fn check(
    at: &Shelf<'_>,
    h: &ZetherPoolSpend,
    g: &Group,
    asked: &Asked,
    a: &Value,
) -> Result<ZetherAnonCustody, SdkError> {
    use ZetherAnonCustodian::{Group as TheGroup, Member, Nobody, Payee};
    let shown = |role, member, payee: Option<String>, spends, ragequits| ZetherAnonCustody {
        role,
        member,
        payee,
        spends,
        // the opening and the creator memo key rest with the builder's seed alone, whoever is paid
        recovers: Member,
        ragequits,
    };
    match asked {
        Asked::Deposit {
            domain,
            deposit,
            payee,
        } => {
            let q = json!({"deposit": {"domain": domain, "deposit": deposit, "payee": payee}});
            let to = payee.as_ref().and_then(|p| p.get("recipient")?.as_str());
            let spends = if payee.is_some() { Payee } else { Member };
            Ok(shown(
                1,
                verdict(g, &q, a)?,
                to.map(str::to_owned),
                spends,
                TheGroup,
            ))
        }
        Asked::KemVersion { record } => {
            let q = json!({"kemRecord": record});
            Ok(shown(2, verdict(g, &q, a)?, None, Member, Nobody))
        }
        Asked::Request { record, registered } => {
            let version = number(record, "kemVersion")?;
            let ask = |kept: Option<&Value>| {
                let mut r = json!({"record": record, "registered": hex(registered)});
                if let Some(k) = kept {
                    super::set(&mut r, "kept", k.clone())?;
                }
                verdict(g, &json!({"request": r}), a)
            };
            // without a kept one: the attestation itself, and the answer when none counts
            let mut member = ask(None)?;
            for k in approved(at, h, version).await? {
                if let Some(m) = ask(Some(&k))? {
                    member = Some(m);
                }
            }
            Ok(shown(3, member, None, Member, Nobody))
        }
    }
}

/// Keeps the role-2 attestation `a` this cosigner approves for the payment KEM version `asked`, checked again first; a later
/// one of the version stands beside it.
pub(crate) async fn approve_version(
    at: &Shelf<'_>,
    h: &ZetherPoolSpend,
    g: &Group,
    asked: &Asked,
    a: &Value,
) -> Result<(), SdkError> {
    let Asked::KemVersion { record } = asked else {
        return Err(SdkError::Argument);
    };
    let version = number(record, "version")?;
    let member = check(at, h, g, asked, a).await?.member;
    let member = member.ok_or(SdkError::CustodyAttestationRefused)?;
    let plain = json_bytes(a)?;
    let r = on_handle(
        h,
        "poolSealRecord",
        &json!({"recordType": KIND, "uaScope": true, "plaintext": hex(&plain)}),
    )?;
    let sealed = r.get("record").and_then(Value::as_str);
    // the check held the attestation's digest to the record's
    let digest = a.get("recordDigest").and_then(Value::as_str);
    let digest = digest.ok_or(SdkError::Internal)?.to_ascii_lowercase();
    let id = scaas_ua::keccak256(format!("{digest}{member}").as_bytes());
    let name = Name::Record {
        kind: KIND,
        key: format!("{}{}", prefix(version), hex(&id).trim_start_matches("0x")),
    };
    put(at, &name, sealed.ok_or(SdkError::Internal)?).await
}

#[cfg(test)]
#[path = "pool_custody_tests.rs"]
mod tests;
