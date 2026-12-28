// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Group custody (PQZ anonymity L4 Task 17; PQP-0116's group-custody row, PQP-0090, PQP-0112): the building member of an `msig`
//! attests the record it built, and a cosigner checks that before it approves the group's deposit (role 1), payment KEM version
//! (2) or published request (3). `scaas-ua` rebuilds every digest from the named fields, signs only what the seed built and
//! verifies the member. Kept here, sealed under the UA, are the role-2 attestations this cosigner approved, the only evidence of who
//! made a version (PQP-0117). The public calls (L6 Task 20) take the record by its named fields and read the `msig`, its structures and
//! its members' keys themselves, at one final block: no caller hands a member set. UNAUDITED.
use super::door::{free, set, Handle, Restricted, Tier, FAMILY, W};
use super::hidden::{recorded, PqzAnonDepositHidden};
use super::public::{line, paid, payee_of, stated, At, PqzAnonDepositPublic, Terms};
use super::records::{hashed, keep, open, Kind, Name, Pqz, PqzShelf};
use super::scan::word32;
use super::viewkey::PqzAnonViewKey;
use crate::confidential::pool_shelf::{open_set, stored, Scope, Shelf};
use crate::confidential::receive::{facts, kem_hash_slot, member_id, msig_read, MsigRead};
use crate::confidential::Confidential;
use crate::op::{evm, final_block, KeyRef, ReviewField};
use crate::text::hex;
use crate::{Sdk, SdkError};
use scaas_ua::facade::pqz_pool::{PqzPoolHandles, PqzPoolRecordScope};
use scaas_ua::wallet::Signer;
use serde_json::{json, Value};
use std::sync::Arc;

// CLI-SDK-0002: a record of a deposit names it beside its payee, a link no log line may hold
crate::text::name_only!(
    PqzAnonCustodyAttest,
    PqzAnonCustodyAttested,
    PqzAnonCustodyCheck
);
crate::text::variant_only!(PqzAnonCustodyRecord {
    DepositPublic { .. },
    DepositHidden { .. },
    KemVersion { .. },
    Request { .. },
});

/// A record of the `msig` a member attests, by its named fields; its form is its role: 1 a deposit, 2 a payment KEM version, 3 a
/// published request. The `msig`, the family and, of a request, the chain and the token are the call's own.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[allow(clippy::large_enum_variant)] // one per call, never kept in a list
pub enum PqzAnonCustodyRecord {
    /// the deposit as its members prepare it, its `group` set: what the building member's wallet made
    DepositPublic { deposit: PqzAnonDepositPublic },
    /// the same of a hidden one
    DepositHidden { deposit: PqzAnonDepositHidden },
    KemVersion {
        version: u64,
        kem_pk: String,
        kem_pk_hash: String,
    },
    Request {
        seq: u32,
        kem_version: u64,
        /// the record's own word: the key's hash, or zero
        kem_pk_hash: String,
        k: u32,
        a_k: String,
    },
}

/// `PqzPoolCustody` and the member's signature (PQP-0112): off-chain evidence of who built a record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PqzAnonCustodyAttestation {
    pub msig: String,
    pub member: String,
    pub role: u8,
    pub record_digest: String,
    pub signature: String,
}

/// `pqz_anon_custody_attest`.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonCustodyAttest {
    /// the open set that built the record
    pub seed: String,
    /// the member's own key: a UA's or a native EVM one, of the same seed
    pub key: KeyRef,
    pub chain: String,
    pub token: String,
    pub msig: String,
    pub record: PqzAnonCustodyRecord,
    /// none: the fields are shown and nothing is signed; else what that answer's `shown` said and the member approved
    #[serde(default)]
    pub confirmed: Option<String>,
}

/// What [`Confidential::pqz_anon_custody_attest`] answers.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonCustodyAttested {
    /// JSON text `{msig, member, role, payee, record}`, `record` the decoded fields this seed rebuilt
    pub shown: String,
    /// once `confirmed` was that text
    pub attestation: Option<PqzAnonCustodyAttestation>,
}

/// `pqz_anon_custody_check`.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonCustodyCheck {
    pub seed: String,
    pub chain: String,
    pub token: String,
    pub msig: String,
    /// the record this device is asked to approve, a deposit with the payee it is shown
    pub record: PqzAnonCustodyRecord,
    pub attestation: PqzAnonCustodyAttestation,
    /// of a payment KEM version alone: this cosigner approves it, so the attestation is kept, sealed: what a later published
    /// request of the version is held to
    #[serde(default)]
    pub approve: bool,
}

/// The `msig` as the caller read it at a final block: its first structure, the current ones and its members' key data, in the
/// shape of `scaas-ua`'s `poolCustodyCheck`.
pub(crate) struct Group {
    pub msig: W,
    pub first: String,
    pub structures: Value,
    pub members: Value,
}

impl Group {
    /// `msig` as `r` read it.
    fn of(msig: W, r: &MsigRead) -> Group {
        Group {
            msig,
            first: hex(&r.first),
            structures: json!([{"id": hex(&msig), "keyData": hex(&r.current), "enabled": hex(&r.enabled),
                "tag": r.version}]),
            members: members(r),
        }
    }
}

/// The current members' key data of `r`, as `scaas-ua`'s custody check takes them.
pub(super) fn members(r: &MsigRead) -> Value {
    let member = |(kind, id, key): &(u16, W, Vec<u8>)| json!({"kind": kind, "id": hex(id), "keyData": hex(key)});
    r.members.iter().map(member).collect()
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonCustodian {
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
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonCustody {
    pub role: u8,
    /// `None`: the version's member is not verified, and nothing is approved by default
    pub member: Option<String>,
    /// of a deposit: the payee the member attested; none: the group itself
    pub payee: Option<String>,
    pub spends: PqzAnonCustodian,
    pub recovers: PqzAnonCustodian,
    pub ragequits: PqzAnonCustodian,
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

/// The `asked` of a deposit's custody.
fn asked_of(domain: &Value, record: &Value, payee: Option<&Value>) -> Result<Value, SdkError> {
    let mut q = json!({"domain": domain, "record": record});
    if let Some(p) = payee {
        set(&mut q, "payee", p.clone())?;
    }
    Ok(json!({"deposit": q}))
}

/// The custody a cosigner's signing call of `scaas-ua` checks itself: the attestation `a` of the deposit `asked` of `msig`, without the
/// structures and the members' keys, which are read when a slot signs ([`super::cosign`]).
pub(super) fn of(
    msig: &W,
    asked: &Asked<'_>,
    a: &PqzAnonCustodyAttestation,
) -> Result<Value, SdkError> {
    let Asked::Deposit {
        domain,
        record,
        payee,
        ..
    } = asked
    else {
        return Err(SdkError::Internal);
    };
    Ok(json!({"msig": hex(msig), "asked": asked_of(domain, record, *payee)?, "attestation": a}))
}

/// [`check`] of the deposit `asked` over the `msig` as a final block of `chain` holds it.
pub(super) async fn verified(
    sdk: &Sdk,
    chain: &str,
    msig: W,
    asked: &Asked<'_>,
    a: &PqzAnonCustodyAttestation,
) -> Result<PqzAnonCustody, SdkError> {
    let g = Group::of(msig, &msig_read(sdk, chain, msig, None).await?);
    check(&g, asked, &json!(a))
}

/// PQP-0090's custody lines of an `msig`'s deposit, from the attestation the registry's member keys verify.
pub(super) fn custody_lines(c: &PqzAnonCustody) -> Vec<ReviewField> {
    let who = |w: PqzAnonCustodian| match w {
        PqzAnonCustodian::Member => "the attesting member alone, with its own seed",
        PqzAnonCustodian::Payee => "the payee",
        PqzAnonCustodian::Group => "the msig, by its threshold",
        PqzAnonCustodian::Nobody => {
            "no one alone: only the cooperative exit with the payee's proof"
        }
    };
    let mut out = vec![
        line("custody.member", c.member.as_deref().unwrap_or_default()),
        line("custody.spends", who(c.spends)),
        line("custody.recovers", who(c.recovers)),
        line("custody.ragequits", who(c.ragequits)),
    ];
    if c.payee.is_some() {
        out.push(line(
            "custody.payee",
            "the payee is the attesting member's signed statement: no cosigner can open the deposit to check it",
        ));
    }
    out
}

/// `pqz_anon_custody_check` of a cosigner of `g`: `a` verifies under its member's key, names a member of the `msig` and carries
/// the record asked (a deposit's with the payee shown), else `CustodyAttestationRefused`, nothing approved. A published request is
/// held to every role-2 attestation this cosigner kept of its version: one that names another member refuses; with none kept the
/// member is shown as not verified.
pub(crate) fn check(g: &Group, asked: &Asked<'_>, a: &Value) -> Result<PqzAnonCustody, SdkError> {
    let shown = |role, member, payee, spends, ragequits| PqzAnonCustody {
        role,
        member,
        payee,
        spends,
        // the opening and the creator memo's key rest with the builder's seed alone, whoever is paid
        recovers: PqzAnonCustodian::Member,
        ragequits,
    };
    match asked {
        Asked::Deposit {
            domain,
            record,
            payee,
            lineage,
        } => {
            let to = payee.and_then(|p| p.get("recipient")?.as_str().map(str::to_owned));
            let member = verdict(g, asked_of(domain, record, *payee)?, a)?;
            let spends = match payee {
                Some(_) => PqzAnonCustodian::Payee,
                None => PqzAnonCustodian::Member,
            };
            // PQP-0090: under `LINEAGE` a note of another owner has no ragequit by its depositor alone
            let own = hex(&g.msig);
            let theirs = to.as_ref().is_some_and(|t| !t.eq_ignore_ascii_case(&own));
            let ragequits = match *lineage && theirs {
                true => PqzAnonCustodian::Nobody,
                false => PqzAnonCustodian::Group,
            };
            Ok(shown(1, member, to, spends, ragequits))
        }
        Asked::KemVersion(record) => {
            let member = verdict(g, json!({"kemRecord": record}), a)?;
            Ok(shown(
                2,
                member,
                None,
                PqzAnonCustodian::Member,
                PqzAnonCustodian::Nobody,
            ))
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
            Ok(shown(
                3,
                member,
                None,
                PqzAnonCustodian::Member,
                PqzAnonCustodian::Nobody,
            ))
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
) -> Result<PqzAnonCustody, SdkError> {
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

impl PqzAnonCustodyRecord {
    fn role(&self) -> u8 {
        match self {
            PqzAnonCustodyRecord::DepositPublic { .. }
            | PqzAnonCustodyRecord::DepositHidden { .. } => 1,
            PqzAnonCustodyRecord::KemVersion { .. } => 2,
            PqzAnonCustodyRecord::Request { .. } => 3,
        }
    }

    /// The record of roles 2 and 3 of the `msig` `ua` in the pool `at`; `None`: a deposit.
    fn public(&self, at: &At<'_>, ua: &W) -> Option<Value> {
        match self {
            PqzAnonCustodyRecord::KemVersion {
                version,
                kem_pk,
                kem_pk_hash,
            } => Some(
                json!({"ua": hex(ua), "family": FAMILY, "version": version, "kemPk": kem_pk, "kemPkHash": kem_pk_hash}),
            ),
            PqzAnonCustodyRecord::Request {
                seq,
                kem_version,
                kem_pk_hash,
                k,
                a_k,
            } => Some(
                json!({"ua": hex(ua), "family": FAMILY, "chainUid": hex(&at.chain_uid), "token": hex(&at.token),
                "seq": seq, "kemVersion": kem_version, "kemPkHash": kem_pk_hash, "k": k, "aK": a_k}),
            ),
            _ => None,
        }
    }

    /// The deposit's record of the `msig` `ua` under the token's terms `t`, and the payee's five terms. `Argument`: a deposit of
    /// another signer, chain or token than the call's.
    fn deposit(&self, at: &At<'_>, ua: &W, t: &Terms) -> Result<(Value, Option<Value>), SdkError> {
        let (key, chain, token, confirmed) = match self {
            PqzAnonCustodyRecord::DepositPublic { deposit: d } => {
                (&d.key, &d.chain, &d.token, &d.confirmed)
            }
            PqzAnonCustodyRecord::DepositHidden { deposit: d } => {
                (&d.key, &d.chain, &d.token, &d.confirmed)
            }
            _ => return Err(SdkError::Internal),
        };
        let KeyRef::Msig { ua: of, .. } = key else {
            return Err(SdkError::Argument);
        };
        let of = (word32(of)?, At::of(at.sdk, chain, token)?);
        if of.0 != *ua || (of.1.chain_uid, of.1.token) != (at.chain_uid, at.token) {
            return Err(SdkError::Argument);
        }
        let record = match self {
            PqzAnonCustodyRecord::DepositPublic { deposit: d } => {
                json!({"public": {"deposit": stated(at, ua, d, t)?}})
            }
            PqzAnonCustodyRecord::DepositHidden { deposit: d } => {
                recorded(d.group.as_ref().ok_or(SdkError::Argument)?)?
            }
            _ => return Err(SdkError::Internal),
        };
        Ok((record, payee_of(confirmed.as_ref())?))
    }

    /// The request the deposit pays, its terms the confirmed ones.
    async fn paid(&self, at: &At<'_>, t: &Terms) -> Result<Option<Value>, SdkError> {
        let (payee, confirmed) = match self {
            PqzAnonCustodyRecord::DepositPublic { deposit: d } => (&d.payee, &d.confirmed),
            PqzAnonCustodyRecord::DepositHidden { deposit: d } => (&d.payee, &d.confirmed),
            _ => return Err(SdkError::Internal),
        };
        paid(at, t, payee.as_ref(), confirmed.as_ref()).await
    }
}

async fn custody_attest(
    sdk: &Arc<Sdk>,
    r: PqzAnonCustodyAttest,
) -> Result<PqzAnonCustodyAttested, SdkError> {
    let at = At::of(sdk, &r.chain, &r.token)?;
    let msig = word32(&r.msig)?;
    let h = Handle::Spend(open_set(sdk, &r.seed)?.wallet.pqz_pool_spend(msig)?);
    let key = crate::op::key_opened(sdk, &r.key).await?;
    let member = member_id(&key)?;
    let (chain_profile, _, _) = evm(sdk, &r.chain)?;
    let last = final_block(&chain_profile);
    let mut payee = None;
    let record = match (&r.record, r.record.public(&at, &msig)) {
        (PqzAnonCustodyRecord::Request { kem_version, .. }, Some(record)) => {
            let t = at.terms(last).await?;
            let f = facts::<Pqz>(sdk, &r.chain, msig, at.token).await?;
            let hash = f.versions.get(kem_version);
            let hash = hash.ok_or(SdkError::CustodyAttestationRefused)?;
            json!({"request": {"token": t.token.json(), "record": record,
                "read": {"kemPkHash": hex(hash), "requestCount": f.count, "readsAgreed": true}}})
        }
        (_, Some(record)) => json!({"kemRecord": record}),
        (d, None) => {
            let t = at.terms(last).await?;
            let (record, to) = d.deposit(&at, &msig, &t)?;
            payee = to;
            let mut v = json!({"token": t.token.json(), "domain": super::deposit::domain(&t.token, at.chain_id),
                "record": record, "creator": t.creator});
            if let Some(q) = d.paid(&at, &t).await? {
                set(&mut v, "payee", q)?;
            }
            json!({"deposit": v})
        }
    };
    let role = r.record.role();
    let decoded = decode(&h, Tier::Spend, &record)?;
    let shown = json!({"msig": hex(&msig), "member": hex(&member), "role": role, "payee": payee, "record": decoded});
    let attestation = match &r.confirmed {
        None => None,
        Some(c) => {
            let c: Value =
                serde_json::from_str(c).map_err(|_| SdkError::CustodyAttestationRefused)?;
            if c != shown {
                return Err(SdkError::CustodyAttestationRefused);
            }
            let by = Attesting {
                key: key.signer(),
                msig: &msig,
                member: &member,
                role,
                payee: payee.as_ref(),
            };
            #[cfg(test)]
            sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let a = attest(&h, Tier::Spend, &by, &record, &decoded)?;
            Some(serde_json::from_value(a).map_err(|_| SdkError::Internal)?)
        }
    };
    Ok(PqzAnonCustodyAttested {
        shown: serde_json::to_string(&shown).map_err(|_| SdkError::Internal)?,
        attestation,
    })
}

async fn custody_check(
    sdk: &Arc<Sdk>,
    r: PqzAnonCustodyCheck,
    from: Option<&PqzAnonViewKey>,
) -> Result<PqzAnonCustody, SdkError> {
    let at = At::of(sdk, &r.chain, &r.token)?;
    let msig = word32(&r.msig)?;
    if let Some(v) = from {
        // it seals nothing: an approval it could not keep is none
        if r.approve {
            return Err(SdkError::AnonTierRefused);
        }
        let s = v.scope();
        if (&s.seed, &s.chain, word32(&s.ua)?) != (&r.seed, &r.chain, msig) {
            return Err(SdkError::Argument);
        }
    }
    if r.approve && r.record.role() != 2 {
        return Err(SdkError::Argument);
    }
    let kem = match &r.record {
        PqzAnonCustodyRecord::Request { kem_version, .. } => {
            Some(kem_hash_slot(&msig, FAMILY, *kem_version))
        }
        _ => None,
    };
    let a = json!(r.attestation);
    let Some(record) = r.record.public(&at, &msig) else {
        let (chain_profile, _, _) = evm(sdk, &r.chain)?;
        let t = at.terms(final_block(&chain_profile)).await?;
        let (record, payee) = r.record.deposit(&at, &msig, &t)?;
        let asked = Asked::Deposit {
            domain: &super::deposit::domain(&t.token, at.chain_id),
            record: &record,
            payee: payee.as_ref(),
            lineage: !t.creator,
        };
        return verified(sdk, &r.chain, msig, &asked, &r.attestation).await;
    };
    let read = msig_read(sdk, &r.chain, msig, kem).await?;
    let g = Group::of(msig, &read);
    // a view key holds no approval
    let mine = match from {
        Some(_) => None,
        None => {
            let set = open_set(sdk, &r.seed)?;
            let h = Handle::Spend(set.wallet.pqz_pool_spend(msig)?);
            Some((
                Shelf::<Pqz>::of(sdk, &r.seed, &set, &Scope::Ua { ua: msig })?,
                h,
            ))
        }
    };
    match (kem, &mine) {
        (Some(_), Some((shelf, h))) => {
            check_request(shelf, h, &g, &record, (read.kem, true), &a).await
        }
        (Some(_), None) => {
            let asked = Asked::Request {
                record: &record,
                registered: read.kem,
                reads_agreed: true,
                kept: &[],
            };
            check(&g, &asked, &a)
        }
        (None, mine) => {
            let out = check(&g, &Asked::KemVersion(&record), &a)?;
            if let (true, Some((shelf, h))) = (r.approve, mine) {
                keep_version(shelf, h, &g, &record, &a).await?;
            }
            Ok(out)
        }
    }
}

impl Confidential {
    /// A member of an `msig` attests a record its own seed built (PQP-0090, PQP-0112): off chain, for the cosigners. Without
    /// `confirmed` nothing is signed and the answer is what to show the member; with it, the same text handed back, the attestation too.
    /// The member alone withdraws and recovers what the record leads to, with its own seed. `CustodyAttestationRefused`, nothing
    /// signed: a record this seed did not build, a `confirmed` that is not the text shown; `AnonTierRefused`: on a view key `from`;
    /// `Argument`: a deposit of another `msig`, chain or token than the call's, a key `scaas-ua` does not hold.
    pub async fn pqz_anon_custody_attest(
        &self,
        req: PqzAnonCustodyAttest,
        from: Option<Arc<PqzAnonViewKey>>,
    ) -> Result<PqzAnonCustodyAttested, SdkError> {
        if from.is_some() {
            return Err(SdkError::AnonTierRefused);
        }
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { custody_attest(&sdk, req).await })
            .await
    }

    /// A cosigner's check of an attestation before it approves the record (PQP-0116): the `msig`, its members and their keys read from
    /// the registry at one final block, never the caller's. The answer names the attesting member, or none (the version's member is not
    /// verified: nothing may be approved), and who can spend, recover and ragequit. On a view key `from` it reads no kept approval, so a
    /// published request's member is not verified there. `CustodyAttestationRefused`: the signature, the member, the `msig`, the role, the
    /// payee or the record is another than asked; `AnonTierRefused`: `approve` on a view key; `Argument`: no `msig` of that id,
    /// `approve` of another record than a payment KEM version.
    pub async fn pqz_anon_custody_check(
        &self,
        req: PqzAnonCustodyCheck,
        from: Option<Arc<PqzAnonViewKey>>,
    ) -> Result<PqzAnonCustody, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { custody_check(&sdk, req, from.as_deref()).await })
            .await
    }
}

fn number(record: &Value, k: &str) -> Result<u64, SdkError> {
    crate::op::dec(record.get(k).ok_or(SdkError::Argument)?)?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

#[cfg(test)]
#[path = "custody_tests.rs"]
mod tests;
