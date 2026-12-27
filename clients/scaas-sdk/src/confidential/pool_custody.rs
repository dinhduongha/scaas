// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Group custody (Zether anonymity L4 Task 15; ZAP-0053 "Custody attestation", ZAP-0077's group-custody row): the building
//! member of an `msig` attests the record it built, and a cosigner checks that before it approves the group's deposit (role
//! 1), payment KEM version (2) or published request (3). `ua-rs` rebuilds every digest, signs only what the seed built and
//! verifies the member; kept here, sealed, are the role-2 attestations this cosigner approved, the only evidence of who made
//! a version. The public calls (L6 Task 24) take the record by its named fields and read the `msig`, its structures and its
//! members' keys themselves, at one final block ([`Read`]): no caller hands a member set. UNAUDITED.
use super::pool::{free, json_bytes, open_record, seal_record, spend, Door};
use super::pool_deposit::{stated, At, ZetherAnonGroupDeposit};
use super::pool_read::terms;
use super::pool_store::{put, stored, Name, Scope, Shelf};
use super::pool_view::ZetherAnonViewKey;
use super::receive::AnonPayeeTerms;
use super::words::W;
use crate::op::{addr20, evm, final_block, unhex, Key, KeyRef};
use crate::text::hex;
use crate::{Sdk, SdkError};
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::wallet::{Signer, ZetherPoolSpend};
use serde_json::{json, Value};
use std::sync::Arc;

// CLI-SDK-0002: a record of a deposit names it beside its payee, a link no log line may hold
crate::text::name_only!(
    ZetherAnonCustodyDeposit,
    ZetherAnonCustodyAttest,
    ZetherAnonCustodyAttested,
    ZetherAnonCustodyCheck
);
crate::text::variant_only!(ZetherAnonCustodyRecord {
    Deposit { .. },
    KemVersion { .. },
    Request { .. },
});

/// A record of the `msig` a member attests, by its named fields; its form is its role: 1 a deposit, 2 a payment KEM version,
/// 3 a published request. The `msig`, the family and, of a request, the chain and the token are the call's own.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[allow(clippy::large_enum_variant)] // one per call, never kept in a list
pub enum ZetherAnonCustodyRecord {
    Deposit {
        deposit: ZetherAnonCustodyDeposit,
    },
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

/// A public deposit of the `msig` as its cosigners are asked to sign it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonCustodyDeposit {
    pub denomination: String,
    /// the payee's five terms, as this device shows them; none: the `msig` itself
    #[serde(default)]
    pub payee: Option<AnonPayeeTerms>,
    pub valid_until_block: u64,
    /// what the building member's wallet made ([`super::Confidential::zether_anon_deposit_propose`])
    pub built: ZetherAnonGroupDeposit,
}

/// `ZetherPoolCustody` and the member's signature (ZAP-0053): off-chain evidence of who built a record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ZetherAnonCustodyAttestation {
    pub msig: String,
    pub member: String,
    pub role: u8,
    pub record_digest: String,
    pub signature: String,
}

/// `zether_anon_custody_attest`.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonCustodyAttest {
    /// the open set that built the record
    pub seed: String,
    /// the member's own key: a UA's or a native EVM one, of the same seed
    pub key: KeyRef,
    pub chain: String,
    pub token: String,
    pub msig: String,
    pub record: ZetherAnonCustodyRecord,
    /// none: the fields are shown and nothing is signed; else what that answer's `shown` said and the member approved
    #[serde(default)]
    pub confirmed: Option<String>,
}

/// What [`super::Confidential::zether_anon_custody_attest`] answers.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonCustodyAttested {
    /// JSON text `{msig, member, role, record}`, `record` the decoded fields this seed rebuilt
    pub shown: String,
    /// once `confirmed` was that text
    pub attestation: Option<ZetherAnonCustodyAttestation>,
}

/// `zether_anon_custody_check`.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonCustodyCheck {
    pub seed: String,
    pub chain: String,
    pub token: String,
    pub msig: String,
    /// the record this device is asked to approve
    pub record: ZetherAnonCustodyRecord,
    pub attestation: ZetherAnonCustodyAttestation,
    /// of a payment KEM version alone: this cosigner approves it, so the attestation is kept, sealed: what a later published
    /// request of the version is held to
    #[serde(default)]
    pub approve: bool,
}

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

/// The `msig` as its chain's registry holds it at one final block, and what its records there give.
#[cfg_attr(not(feature = "account"), allow(dead_code))]
pub(crate) struct Read {
    pub first: Vec<u8>,
    pub current: Vec<u8>,
    pub version: u64,
    pub enabled: W,
    /// each current member's kind, id and registered key data (none for a native id)
    pub members: Vec<(u16, W, Vec<u8>)>,
    /// the `kemPkHash` of the version asked
    pub kem: W,
}

/// The `msig` `ua` at a final block of `chain`, through its node list, with the `kemPkHash` of `version` when one is asked.
/// `Argument`: no `msig` of that id there.
#[cfg(feature = "account")]
pub(crate) async fn read(
    sdk: &Sdk,
    chain: &str,
    ua: W,
    version: Option<u64>,
) -> Result<Read, SdkError> {
    crate::account::msig::custody_read(sdk, chain, ua, version).await
}

#[cfg(not(feature = "account"))]
pub(crate) async fn read(_: &Sdk, _: &str, _: W, _: Option<u64>) -> Result<Read, SdkError> {
    Err(SdkError::FeatureMissing)
}

impl Group {
    /// `msig` as `r` read it.
    fn of(msig: W, r: &Read) -> Group {
        let member = |(kind, id, key): &(u16, W, Vec<u8>)| json!({"kind": kind, "id": hex(id), "keyData": hex(key)});
        Group {
            msig,
            first: hex(&r.first),
            structures: json!([{"id": hex(&msig), "keyData": hex(&r.current), "enabled": hex(&r.enabled),
                "tag": r.version}]),
            members: r.members.iter().map(member).collect(),
        }
    }
}

/// [`check`] of `a` over the `msig` as a final block of `chain` holds it, for a record that asks no kept approval.
pub(super) async fn verified(
    sdk: &Sdk,
    chain: &str,
    msig: W,
    asked: &Asked,
    a: &ZetherAnonCustodyAttestation,
) -> Result<ZetherAnonCustody, SdkError> {
    let g = Group::of(msig, &read(sdk, chain, msig, None).await?);
    let a = serde_json::to_value(a).map_err(|_| SdkError::Internal)?;
    check(None, &g, asked, &a).await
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
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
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
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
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
        let sealed = sealed.ok_or(SdkError::VaultFormat)?;
        out.push(open_record(h, KIND, true, &sealed)?);
    }
    Ok(out)
}

/// ZAP-0077's `zether_anon_custody_check` of a cosigner of `g`; `mine`: its pool handle of that `msig` and the items of that
/// UA, none on a view handle, which holds no approval. The attestation `a` verifies under its member's key, names a member of the `msig` and carries the record asked (a deposit's with the payee
/// shown), else `CustodyAttestationRefused`. A published request is held to the role-2 attestation this cosigner itself kept
/// of the version now registered, never to one handed with it: another member is refused, and with none kept the member is
/// shown as not verified.
pub(crate) async fn check(
    mine: Option<(&Shelf<'_>, &ZetherPoolSpend)>,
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
            let kept = match mine {
                Some((at, h)) => approved(at, h, version).await?,
                None => vec![],
            };
            for k in kept {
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
    let member = check(Some((at, h)), g, asked, a).await?.member;
    let member = member.ok_or(SdkError::CustodyAttestationRefused)?;
    let sealed = seal_record(h, KIND, true, a)?;
    // the check held the attestation's digest to the record's
    let digest = a.get("recordDigest").and_then(Value::as_str);
    let digest = digest.ok_or(SdkError::Internal)?.to_ascii_lowercase();
    let id = scaas_ua::keccak256(format!("{digest}{member}").as_bytes());
    let name = Name::Record {
        kind: KIND,
        key: format!("{}{}", prefix(version), hex(&id).trim_start_matches("0x")),
    };
    put(at, &name, &sealed).await
}

/// An id of 32 bytes.
pub(super) fn id(s: &str) -> Result<W, SdkError> {
    let b = unhex(&s.to_ascii_lowercase())?;
    b.try_into().map_err(|_| SdkError::Argument)
}

impl ZetherAnonCustodyRecord {
    fn role(&self) -> u8 {
        match self {
            ZetherAnonCustodyRecord::Deposit { .. } => 1,
            ZetherAnonCustodyRecord::KemVersion { .. } => 2,
            ZetherAnonCustodyRecord::Request { .. } => 3,
        }
    }

    /// The version whose registered `kemPkHash` the call reads.
    fn version(&self) -> Option<u64> {
        match self {
            ZetherAnonCustodyRecord::Request { kem_version, .. } => Some(*kem_version),
            _ => None,
        }
    }

    /// As `ua-rs` takes it, of the `msig` `ua` in the pool `at`; `registered`: the registry's hash of [`Self::version`].
    fn asked(&self, at: &At<'_>, ua: &W, registered: W) -> Result<Asked, SdkError> {
        Ok(match self {
            ZetherAnonCustodyRecord::Deposit { deposit: d } => {
                let s = stated(at, ua, &d.denomination, d.valid_until_block, &d.built)?;
                let payee = d.payee.as_ref().map(serde_json::to_value).transpose();
                Asked::Deposit {
                    domain: at.domain(),
                    deposit: s.message,
                    payee: payee.map_err(|_| SdkError::Internal)?,
                }
            }
            ZetherAnonCustodyRecord::KemVersion {
                version,
                kem_pk,
                kem_pk_hash,
            } => Asked::KemVersion {
                record: json!({"ua": hex(ua), "family": 1, "version": version, "kemPk": kem_pk,
                    "kemPkHash": kem_pk_hash}),
            },
            ZetherAnonCustodyRecord::Request {
                seq,
                kem_version,
                kem_pk_hash,
                k,
                a_k,
            } => Asked::Request {
                record: json!({"ua": hex(ua), "family": 1, "chainUid": hex(&at.chain_uid), "token": hex(&at.token),
                    "seq": seq, "kemVersion": kem_version, "kemPkHash": kem_pk_hash, "k": k, "aK": a_k}),
                registered,
            },
        })
    }
}

/// The member id `key` signs as. `Argument`: a stored external key (a passkey, a secure element), which signs no pool struct.
fn member_id(key: &Key) -> Result<W, SdkError> {
    match key {
        Key::Ua(_, k) => k.ua().ok_or(SdkError::Argument),
        Key::Native(_, k) => {
            let a = k.address().ok_or(SdkError::Argument)?;
            Ok(super::words::pad(&addr20(&a.to_ascii_lowercase())?))
        }
        _ => Err(SdkError::Argument),
    }
}

async fn custody_attest(
    sdk: &Arc<Sdk>,
    r: ZetherAnonCustodyAttest,
) -> Result<ZetherAnonCustodyAttested, SdkError> {
    let at = At::of(sdk, &r.chain, &r.token)?;
    let msig = id(&r.msig)?;
    let (_, h) = spend(sdk, &r.seed, msig, at.chain_uid, at.token)?;
    let key = crate::op::key_opened(sdk, &r.key).await?;
    let member = member_id(&key)?;
    let registered = match r.record.version() {
        Some(v) => {
            super::pool_view::version_hash(sdk, &r.chain, msig, v)
                .await?
                .0
        }
        None => [0; 32],
    };
    let record = match r.record.asked(&at, &msig, registered)? {
        Asked::Deposit {
            domain,
            deposit,
            payee,
        } => {
            let (chain_profile, _, _) = evm(sdk, &r.chain)?;
            let t = terms(sdk, &r.chain, at.token, &msig, final_block(&chain_profile)).await?;
            let ZetherAnonCustodyRecord::Deposit { deposit: d } = &r.record else {
                return Err(SdkError::Internal);
            };
            json!({"deposit": {"domain": domain, "deposit": deposit, "payee": payee,
                "delivery": d.built.delivery, "creator": t.creator}})
        }
        Asked::KemVersion { record } => json!({"kemRecord": record}),
        Asked::Request { record, registered } => {
            json!({"request": {"record": record, "registered": hex(&registered)}})
        }
    };
    let role = r.record.role();
    let shown = json!({"msig": hex(&msig), "member": hex(&member), "role": role, "record": decode(&h, &record)?});
    let attestation = match &r.confirmed {
        None => None,
        Some(c) => {
            let c: Value = serde_json::from_str(c).map_err(|_| SdkError::Argument)?;
            if c != shown {
                return Err(SdkError::Argument);
            }
            let confirmed = c.get("record").ok_or(SdkError::Argument)?;
            #[cfg(test)]
            sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let out = attest(&h, key.signer(), &msig, &member, role, &record, confirmed)?;
            let a = out.get("attestation").cloned().ok_or(SdkError::Internal)?;
            Some(serde_json::from_value(a).map_err(|_| SdkError::Internal)?)
        }
    };
    Ok(ZetherAnonCustodyAttested {
        shown: serde_json::to_string(&shown).map_err(|_| SdkError::Internal)?,
        attestation,
    })
}

async fn custody_check(
    sdk: &Arc<Sdk>,
    r: ZetherAnonCustodyCheck,
    from: Option<&ZetherAnonViewKey>,
) -> Result<ZetherAnonCustody, SdkError> {
    let at = At::of(sdk, &r.chain, &r.token)?;
    let msig = id(&r.msig)?;
    let mine = match from {
        // it seals nothing: an approval it could not keep is none
        Some(_) if r.approve => return Err(SdkError::AnonTierRefused),
        Some(v) if !v.is_of(&r.seed, &msig, &at.chain_uid, &at.token) => {
            return Err(SdkError::Argument)
        }
        Some(_) => None,
        None => {
            let (set, h) = spend(sdk, &r.seed, msig, at.chain_uid, at.token)?;
            Some((Shelf::of(sdk, &r.seed, &set, &Scope::Ua { ua: msig })?, h))
        }
    };
    if r.approve && r.record.role() != 2 {
        return Err(SdkError::Argument);
    }
    let read = read(sdk, &r.chain, msig, r.record.version()).await?;
    let asked = r.record.asked(&at, &msig, read.kem)?;
    let g = Group::of(msig, &read);
    let a = serde_json::to_value(&r.attestation).map_err(|_| SdkError::Internal)?;
    let mine = mine.as_ref().map(|(at, h)| (at, h));
    let out = check(mine, &g, &asked, &a).await?;
    if let (true, Some((at, h))) = (r.approve, mine) {
        approve_version(at, h, &g, &asked, &a).await?;
    }
    Ok(out)
}

impl super::Confidential {
    /// A member of an `msig` attests a record its own seed built (ZAP-0053, ZAP-0075): off chain, for the cosigners. Without
    /// `confirmed` nothing is signed and the answer is what to show the member; with it, the same text handed back, the
    /// attestation too. The member alone withdraws and recovers what the record leads to, with its own seed. `Argument`,
    /// nothing signed: a record this seed did not build, a `confirmed` that is not the text shown, a key `ua-rs` does not
    /// hold; `AnonTierRefused`: on a view key `from`; `LeafMismatch`: a deposit whose stated leaf is not its fields'.
    pub async fn zether_anon_custody_attest(
        &self,
        req: ZetherAnonCustodyAttest,
        from: Option<Arc<ZetherAnonViewKey>>,
    ) -> Result<ZetherAnonCustodyAttested, SdkError> {
        if from.is_some() {
            return Err(SdkError::AnonTierRefused);
        }
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { custody_attest(&sdk, req).await })
            .await
    }

    /// A cosigner's check of an attestation before it approves the record (ZAP-0077): the `msig`, its members and their keys
    /// read from the registry at one final block, never the caller's. The answer names the attesting member, or none (the
    /// version's member is not verified: nothing may be approved), and who can spend, recover and ragequit. On a view key
    /// `from` it reads no kept approval, so a published request's member is not verified there. `CustodyAttestationRefused`:
    /// the signature, the member, the `msig`, the role or the record is another than asked; `AnonTierRefused`: `approve` on a
    /// view key; `Argument`: no `msig` of that id, `approve` of another record than a payment KEM version; `LeafMismatch`.
    pub async fn zether_anon_custody_check(
        &self,
        req: ZetherAnonCustodyCheck,
        from: Option<Arc<ZetherAnonViewKey>>,
    ) -> Result<ZetherAnonCustody, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { custody_check(&sdk, req, from.as_deref()).await })
            .await
    }
}

#[cfg(test)]
#[path = "pool_custody_tests.rs"]
pub(crate) mod tests;
