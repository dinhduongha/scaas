// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Group custody (PQZ anonymity L4 Task 17; PQP-0116's group-custody row, PQP-0090, PQP-0112): the building member of an `msig`
//! attests the record it built, and a cosigner checks that before it approves the group's deposit (role 1), payment KEM version
//! (2) or published request (3). `scaas-ua` rebuilds every digest from the named fields, signs only what the seed built and
//! verifies the member. Kept here, sealed under the UA, are the role-2 attestations this cosigner approved, the only evidence of who
//! made a version (PQP-0117). UNAUDITED.
use super::door::{free, set, Handle, Restricted, Tier, W};
use super::records::{hashed, keep, open, Kind, Name, PqzShelf};
use crate::confidential::pool_shelf::stored;
use crate::text::hex;
use crate::SdkError;
use scaas_ua::facade::pqz_pool::{PqzPoolHandles, PqzPoolRecordScope};
use scaas_ua::wallet::Signer;
use serde_json::{json, Value};

/// The `msig` as the caller read it at a final block: its first structure, the current ones and its members' key data, in the
/// shape of `scaas-ua`'s `poolCustodyCheck`.
pub(crate) struct Group {
    pub msig: W,
    pub first: String,
    pub structures: Value,
    pub members: Value,
}

/// The record a cosigner is asked to approve, by the named fields the transaction carries, never its digest.
pub(crate) enum Asked<'a> {
    /// the deposit in its domain, and the payee this cosigner is shown (none: the group itself)
    Deposit {
        domain: &'a Value,
        record: &'a Value,
        payee: Option<&'a Value>,
        /// the token's origin mode is `LINEAGE`
        lineage: bool,
    },
    /// the `UAPaymentKemRecord`
    KemVersion(&'a Value),
    /// the `UAPaymentRequestRecord`; the `kemPkHash` the registry holds for its version, read under the decryption-read rule; the
    /// role-2 attestations this cosigner itself kept for that version, never one handed with the request
    Request {
        record: &'a Value,
        registered: W,
        reads_agreed: bool,
        kept: &'a [Value],
    },
}

/// Who a verified role lets do what.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Custodian {
    /// the attested member alone, with its own seed
    Member,
    /// the payee of the deposit
    Payee,
    /// the `msig`, by its threshold
    Group,
    /// the record is no deposit
    Nobody,
}

/// What a cosigner is shown before it approves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Custody {
    pub role: u8,
    /// `None`: the version's member is not verified, and nothing is approved by default
    pub member: Option<String>,
    /// of a deposit: the payee the member attested; none: the group itself
    pub payee: Option<String>,
    pub spends: Custodian,
    pub recovers: Custodian,
    pub ragequits: Custodian,
}

fn refused(e: SdkError) -> SdkError {
    match e.code() {
        "Argument" => SdkError::CustodyAttestationRefused,
        _ => e,
    }
}

/// `pqz_anon_custody_attest`'s display: `record`, one of `deposit`, `kemRecord` and `request`, as this seed rebuilt it, or
/// `CustodyAttestationRefused` for one it did not build. Nothing is signed.
pub(crate) fn decode(h: &Handle, tier: Tier, record: &Value) -> Result<Value, SdkError> {
    tier.may(Restricted::CustodyAttest)?;
    let out = h.call(
        "poolCustodyDecode",
        &json!({"record": record}),
        &PqzPoolHandles::default(),
    );
    let mut out = out.map_err(refused)?;
    Ok(out.get_mut("record").ok_or(SdkError::Internal)?.take())
}

/// Who attests, as what.
#[derive(Clone, Copy)]
pub(crate) struct Attesting<'a> {
    pub key: &'a dyn Signer,
    pub msig: &'a W,
    pub member: &'a W,
    pub role: u8,
    /// role 1's payee as shown; none: the group itself
    pub payee: Option<&'a Value>,
}

/// `pqz_anon_custody_attest`: the attestation of `record` once `confirmed` equals the fields [`decode`] showed.
/// `CustodyAttestationRefused`, nothing signed: a record another seed built, another `confirmed`, a member that is not `key`'s.
pub(crate) fn attest(
    h: &Handle,
    tier: Tier,
    by: &Attesting<'_>,
    record: &Value,
    confirmed: &Value,
) -> Result<Value, SdkError> {
    tier.may(Restricted::CustodyAttest)?;
    let mut shown = json!({"msig": hex(by.msig), "member": hex(by.member), "role": by.role});
    if let Some(p) = by.payee {
        set(&mut shown, "payee", p.clone())?;
    }
    let signers = [by.key];
    let keys = PqzPoolHandles {
        signers: &signers,
        ..PqzPoolHandles::default()
    };
    let body = json!({"record": record, "shown": shown, "confirmed": confirmed});
    let mut out = h.call("poolCustodyAttest", &body, &keys).map_err(refused)?;
    Ok(out.get_mut("attestation").ok_or(SdkError::Internal)?.take())
}

/// `scaas-ua`'s check of `a`: the member, or none when a request's version has no kept maker.
fn verdict(g: &Group, asked: Value, a: &Value) -> Result<Option<String>, SdkError> {
    let body = json!({"msig": hex(&g.msig), "first": g.first, "structures": g.structures,
        "members": g.members, "asked": asked, "attestation": a});
    let v = free("poolCustodyCheck", &body, &PqzPoolHandles::default()).map_err(refused)?;
    match v.pointer("/verified/member").and_then(Value::as_str) {
        Some(m) => Ok(Some(m.to_owned())),
        None if v == json!("notVerified") => Ok(None),
        None => Err(SdkError::Internal),
    }
}

/// `pqz_anon_custody_check` of a cosigner of `g`: `a` verifies under its member's key, names a member of the `msig` and carries
/// the record asked (a deposit's with the payee shown), else `CustodyAttestationRefused`, nothing approved. A published request is
/// held to every role-2 attestation this cosigner kept of its version: one that names another member refuses; with none kept the
/// member is shown as not verified.
pub(crate) fn check(g: &Group, asked: &Asked<'_>, a: &Value) -> Result<Custody, SdkError> {
    let shown = |role, member, payee, spends, ragequits| Custody {
        role,
        member,
        payee,
        spends,
        // the opening and the creator memo's key rest with the builder's seed alone, whoever is paid
        recovers: Custodian::Member,
        ragequits,
    };
    match asked {
        Asked::Deposit {
            domain,
            record,
            payee,
            lineage,
        } => {
            let mut q = json!({"domain": domain, "record": record});
            let mut to = None;
            if let Some(p) = payee {
                set(&mut q, "payee", (*p).clone())?;
                to = p
                    .get("recipient")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            let member = verdict(g, json!({"deposit": q}), a)?;
            let spends = match payee {
                Some(_) => Custodian::Payee,
                None => Custodian::Member,
            };
            // PQP-0090: under `LINEAGE` a note of another owner has no ragequit by its depositor alone
            let own = hex(&g.msig);
            let theirs = to.as_ref().is_some_and(|t| !t.eq_ignore_ascii_case(&own));
            let ragequits = match *lineage && theirs {
                true => Custodian::Nobody,
                false => Custodian::Group,
            };
            Ok(shown(1, member, to, spends, ragequits))
        }
        Asked::KemVersion(record) => {
            let member = verdict(g, json!({"kemRecord": record}), a)?;
            Ok(shown(2, member, None, Custodian::Member, Custodian::Nobody))
        }
        Asked::Request {
            record,
            registered,
            reads_agreed,
            kept,
        } => {
            let ask = |kept: Option<&Value>| {
                let mut r = json!({"record": record, "registered": hex(registered), "readsAgreed": reads_agreed});
                if let Some(k) = kept {
                    set(&mut r, "kept", k.clone())?;
                }
                verdict(g, json!({"request": r}), a)
            };
            // alone first: the attestation itself, and the answer when none is kept
            let mut member = ask(None)?;
            for k in kept.iter() {
                if let Some(m) = ask(Some(k))? {
                    member = Some(m);
                }
            }
            Ok(shown(3, member, None, Custodian::Member, Custodian::Nobody))
        }
    }
}

/// The version of the role-2 attestation `a` this cosigner approves, checked again first.
fn approve_version(g: &Group, record: &Value, a: &Value) -> Result<u64, SdkError> {
    let c = check(g, &Asked::KemVersion(record), a)?;
    c.member.ok_or(SdkError::CustodyAttestationRefused)?;
    number(record, "version")
}

fn prefix(version: u64) -> String {
    format!("kem-{version}-")
}

/// Keeps the role-2 attestation `a` this cosigner approves for the version `record`, on `at` of the `msig`'s own scope; another one of the
/// version stands beside it.
pub(crate) async fn keep_version(
    at: &PqzShelf<'_>,
    h: &Handle,
    g: &Group,
    record: &Value,
    a: &Value,
) -> Result<(), SdkError> {
    let version = approve_version(g, record, a)?;
    // the check held both to the record and to a member's id
    let of = |k: &str| a.get(k).and_then(Value::as_str).ok_or(SdkError::Internal);
    let id = format!("{}{}", of("recordDigest")?, of("member")?).to_ascii_lowercase();
    let key = format!("{}{}", prefix(version), hashed(&id));
    let kind = (Kind::Attestation, key.as_str());
    keep(at, h, &PqzPoolRecordScope::Ua, kind, a).await
}

/// The role-2 attestations this cosigner kept of `version`. One that does not open is a store fault.
async fn kept_of(at: &PqzShelf<'_>, h: &Handle, version: u64) -> Result<Vec<Value>, SdkError> {
    let of = stored(at).await?;
    let mut out = vec![];
    for n in of.names()? {
        let ours = matches!(&n, Name::Record { kind, key }
            if *kind == Kind::Attestation as u8 && key.starts_with(&prefix(version)));
        if ours {
            let sealed = of.get(&n).await?.ok_or(SdkError::VaultFormat)?;
            out.push(open(
                h,
                Kind::Attestation,
                &PqzPoolRecordScope::Ua,
                &sealed,
            )?);
        }
    }
    Ok(out)
}

/// [`check`] of the published request `record` against the attestations this cosigner itself kept, never one handed with it.
pub(crate) async fn check_request(
    at: &PqzShelf<'_>,
    h: &Handle,
    g: &Group,
    record: &Value,
    (registered, reads_agreed): (W, bool),
    a: &Value,
) -> Result<Custody, SdkError> {
    let version = number(record, "kemVersion")?;
    let kept = kept_of(at, h, version).await?;
    let asked = Asked::Request {
        record,
        registered,
        reads_agreed,
        kept: &kept,
    };
    check(g, &asked, a)
}

fn number(record: &Value, k: &str) -> Result<u64, SdkError> {
    crate::op::dec(record.get(k).ok_or(SdkError::Argument)?)?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

#[cfg(test)]
#[path = "custody_tests.rs"]
mod tests;
