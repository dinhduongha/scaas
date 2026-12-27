// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The view keys (PQZ anonymity L4 Task 16; PQP-0116's view-key row, PQP-0114's export row, PQP-0126 with its Changes of
//! 2026-12-14 and 2026-12-22): what an export and an import are held to beside `scaas-ua`'s own checks, and what each shows. The
//! dedications an export carries and what an import keeps are [`Dedications`].
//!
//! An imported handle lives in this process; the bytes it came from are its caller's to keep. That its `check` was compared is kept,
//! sealed by the handle itself in the store of the set it was imported beside, and holds for the same bytes imported again. It takes
//! no other call of the pool: each of those takes a set's own handle, so [`Tier::may`]'s refusal is its type's. UNAUDITED.
use super::door::{answer, bytes, set, Handle, Tier, W};
use super::pages::kem_versions;
use super::records::{keep, kept, Kind, PqzShelf};
use super::request::{Dedications, VersionUse};
use super::scan::{
    self, word32, On, PqzAnonAspLists, PqzAnonNote, PqzAnonNotes, PqzAnonScanRequest,
};
use crate::confidential::pool_shelf::{Scope, Shelf};
use crate::confidential::receive::AnonDedication;
use crate::confidential::words::PURPOSE;
use crate::op::{evm, final_block};
use crate::text::hex;
use crate::{Sdk, SdkError};
use scaas_ua::facade::pqz_pool::{
    pqz_pool_view_import, PqzPoolHandles, PqzPoolRecordScope, PqzPoolViewHandle,
};
use scaas_ua::wallet::{SecretBytes, Wallet};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use zeroize::Zeroizing;

/// What the sealed store keeps with a handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Kept {
    pub tier: Tier,
    pub dedications: Dedications,
    /// an imported handle: the `check` `scaas-ua` recomputed, and whether the user compared it with the exporting device's
    pub check: Option<(W, bool)>,
}

impl Kept {
    pub(crate) fn spend(dedications: Dedications) -> Kept {
        Kept {
            tier: Tier::Spend,
            dedications,
            check: None,
        }
    }

    /// `ViewKeyCheckUnconfirmed`: an imported handle, until its `check` was compared. It scans and reads; it issues no request
    /// and exports nothing.
    pub(crate) fn compared(&self) -> Result<(), SdkError> {
        match self.check {
            Some((_, false)) => Err(SdkError::ViewKeyCheckUnconfirmed),
            _ => Ok(()),
        }
    }

    /// `pqz_anon_view_key_check_confirm`: `value`, the `check` its display showed. `Argument`: another value, or a handle that is no
    /// import; nothing kept.
    pub(crate) fn confirm_check(&mut self, value: &W) -> Result<(), SdkError> {
        match &mut self.check {
            Some((check, ok)) if check == value => {
                *ok = true;
                Ok(())
            }
            _ => Err(SdkError::Argument),
        }
    }
}

/// The condition a shared or a full form's row states (PQP-0114): the publish step, and what bytes exported before it do.
pub(crate) const PUBLISH_CONDITION: &str =
    "the bytes import on a chain only once a payment KEM version of their scope is registered there, by pqz_anon_publish_kem on \
the spend handle of this seed, a public and permanent registry write; exported before it landed they give a handle that watches \
and issues no request until a new export";
/// The same of one version's key, whose requests its own entries decide, whenever it was exported.
pub(crate) const PUBLISH_CONDITION_VERSION: &str =
    "the bytes import on a chain only once this payment KEM version is registered there, by pqz_anon_publish_kem on the spend \
handle of this seed, a public and permanent registry write; they issue requests for the pools they carry and for no other";
/// The notice, from what this wallet's store knows alone.
pub(crate) const NONE_REGISTERED: &str =
    "this wallet knows no registered version of this scope: if none is registered, the bytes import on no chain until the step \
has landed";

/// An export asked and allowed: its fields for `scaas-ua`, and the lines its row shows beside the terms.
#[derive(Debug)]
pub(crate) struct Export {
    body: Value,
    pub lines: Vec<&'static str>,
}

/// Whether the export makes the issuance's read of the UA's `paymentKemVersions` first: a shared or a full one does, a
/// per-version one never.
pub(crate) fn reads_versions(form: Tier) -> bool {
    !matches!(form, Tier::Version(_))
}

/// `pqz_anon_view_key_export` of `form` by the handle `kept`, `listed` the versions its own read found ([`reads_versions`];
/// `None`: not made, or failed). In order, each with nothing exported: `AnonTierRefused` (a tier or scope at or above the
/// handle's), `ViewKeyCheckUnconfirmed`, `KemDedicationsUnconfirmed` (the list not confirmed; for a shared or a full form a
/// listed version this handle does not know, or no read). A view handle's list is its import's: a confirm call changes nothing.
pub(crate) fn export(kept: &Kept, form: Tier, listed: Option<&[u64]>) -> Result<Export, SdkError> {
    kept.tier.may_export(form)?;
    kept.compared()?;
    let d = &kept.dedications;
    let read = match (reads_versions(form), listed) {
        (false, _) => true,
        (true, None) => false,
        (true, Some(l)) => l.iter().all(|v| d.what(*v) != VersionUse::Unconfirmed),
    };
    if !d.confirmed || !read {
        return Err(SdkError::KemDedicationsUnconfirmed);
    }
    let (tier, version) = match form {
        Tier::Full => (2, None),
        Tier::Version(v) => (1, Some(v)),
        _ => (1, None),
    };
    let of = d.entries.iter();
    let entries: Vec<Value> = of
        .filter(|e| version.is_none_or(|v| v == e.version))
        .map(|e| json!({"chainUid": hex(&e.pool.0), "token": hex(&e.pool.1), "version": e.version}))
        .collect();
    let mut body = json!({"tier": tier, "dedications": entries});
    match version {
        Some(v) => set(&mut body, "version", v.into())?,
        None => set(
            &mut body,
            "knownVersions",
            d.known.iter().copied().collect(),
        )?,
    }
    let registered = match version {
        Some(v) => d.known.contains(&v),
        None => !d.known.is_empty(),
    };
    let mut lines = vec![match version {
        Some(_) => PUBLISH_CONDITION_VERSION,
        None => PUBLISH_CONDITION,
    }];
    lines.extend((!registered).then_some(NONE_REGISTERED));
    Ok(Export { body, lines })
}

impl Export {
    /// The terms the row shows, their `check` among them; no bytes.
    pub(crate) fn terms(&self, h: &Handle) -> Result<Value, SdkError> {
        let mut out = h.call("poolViewKeyExport", &self.body, &PqzPoolHandles::default())?;
        Ok(out.get_mut("terms").ok_or(SdkError::Internal)?.take())
    }

    /// The bytes, once the user confirmed `terms` as [`Export::terms`] answered them.
    pub(crate) fn bytes(&self, h: &Handle, terms: &Value) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        // absent, the door would answer the terms again
        if terms.is_null() {
            return Err(SdkError::Argument);
        }
        let mut b = self.body.clone();
        set(&mut b, "confirmed", terms.clone())?;
        let b = bytes(&b)?;
        Ok(match h {
            Handle::Spend(h) => h.pool_view_key_export(&b)?,
            Handle::Full(h) => h.pool_view_key_export(&b)?,
            Handle::Incoming(h) => h.pool_view_key_export(&b)?,
        })
    }
}

/// The notice before an import reads anything (PQP-0126): every read of it, and of the scans after it, names the watched UA.
pub(crate) fn before_import(ua: &W) -> String {
    format!(
        "the chain's nodes see that this device watches {}: the import's reads, and every scan of a shared or a full key after it, \
name it",
        hex(ua)
    )
}

/// What an import shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImportShown {
    /// all 32 bytes, to compare with the value the exporting device showed
    pub check: String,
    /// a shared or a full key: every version registered on the chain
    pub versions: Vec<(u64, VersionUse)>,
    /// those of them whose registered key is not of this key's root: another seed's of the same UA (an `msig`'s)
    pub outside: BTreeSet<u64>,
    /// a shared or a full key with an unconfirmed version: it issues nothing on this chain until a new export
    pub issues_nothing_here: bool,
    /// a per-version key: the pools it issues for, its carried entries; empty: it watches only
    pub pools: Vec<super::door::Pool>,
}

/// `pqz_anon_view_key_import` of `key` for the watched UA the caller names, `records` its family-2 records as read on the chain,
/// each read keyed by that UA. `Argument` from `scaas-ua`, nothing kept: bytes of another UA, a malformed key, a registry
/// that holds no version of its KEM material, or reads that did not agree.
pub(crate) fn import(
    w: &Wallet,
    key: &[u8],
    ua: &W,
    chain_uid: &W,
    records: &[(u64, W)],
    reads_agreed: bool,
) -> Result<(Handle, Kept, ImportShown), SdkError> {
    let list = |(v, h): &(u64, W)| json!({"version": v, "kemPkHash": hex(h)});
    let body = json!({"ua": hex(ua), "chainUid": hex(chain_uid), "readsAgreed": reads_agreed,
        "records": records.iter().map(list).collect::<Vec<_>>()});
    let (h, out) = pqz_pool_view_import(w, key, &bytes(&body)?)?;
    let out = answer(&out)?;
    let version = match out.get("version") {
        None | Some(Value::Null) => None,
        Some(v) => Some(number(v)?),
    };
    let (h, tier) = match (h, version) {
        (PqzPoolViewHandle::Full(h), _) => (Handle::Full(h), Tier::Full),
        (PqzPoolViewHandle::Incoming(h), None) => (Handle::Incoming(h), Tier::Incoming),
        (PqzPoolViewHandle::Incoming(h), Some(v)) => (Handle::Incoming(h), Tier::Version(v)),
    };
    let mut d = Dedications {
        confirmed: true,
        ..Dedications::default()
    };
    for v in array(&out, "knownVersions") {
        d.known.insert(number(v)?);
    }
    for e in array(&out, "dedications") {
        let e = super::request::Dedicated {
            pool: (field(e, "chainUid")?, field(e, "token")?),
            version: number(e.get("version").ok_or(SdkError::Internal)?)?,
        };
        d.entries.push(e);
    }
    let check = field(&out, "check")?;
    let shared = !matches!(tier, Tier::Version(_));
    let versions: Vec<_> = records
        .iter()
        .filter(|_| shared)
        .map(|(v, _)| (*v, d.what(*v)))
        .collect();
    let outside: Result<_, _> = array(&out, "outside").iter().map(number).collect();
    let shown = ImportShown {
        check: hex(&check),
        outside: outside?,
        issues_nothing_here: versions.iter().any(|(_, u)| *u == VersionUse::Unconfirmed),
        versions,
        pools: match shared {
            true => vec![],
            false => d.entries.iter().map(|e| e.pool).collect(),
        },
    };
    let kept = Kept {
        tier,
        dedications: d,
        check: Some((check, false)),
    };
    Ok((h, kept, shown))
}

fn array<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v.get(k)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn number(v: &Value) -> Result<u64, SdkError> {
    let n = crate::op::dec(v).map_err(|_| SdkError::Internal)?;
    n.try_into().map_err(|_| SdkError::Internal)
}

fn field<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], SdkError> {
    let s = v.get(k).and_then(Value::as_str).ok_or(SdkError::Internal)?;
    crate::text::unhex(s)?
        .try_into()
        .map_err(|_| SdkError::Internal)
}

/// A view key's tier (PQP-0126).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonTier {
    /// every note and spend, watched
    Full,
    /// the received notes alone, every version's or one version's
    Incoming,
}

/// The key a view-key call names, and the chain whose registry it is held to.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonViewScope {
    /// the open set: whose pool keys are exported, or beside which an import is kept
    pub seed: String,
    /// the UA, `0x` + 64 hex; an import's: the watched one, as its user names it
    pub ua: String,
    pub chain: String,
    pub tier: PqzAnonTier,
    /// one payment KEM version's incoming key; none: the shared key, or the full one
    #[serde(default)]
    pub version: Option<u64>,
}

/// What a registered version is for.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonVersionUse {
    /// to this pool alone; for one of the chain asked about, `point` the block its key landed at (absent when the logs are not
    /// served) and `earlier` the shared versions listed before it, under which the token may have received: display data the
    /// wallet has and an imported key does not
    Dedicated {
        chain_uid: String,
        token: String,
        point: Option<u64>,
        earlier: Vec<u64>,
    },
    Shared,
    /// the key's bytes do not know it: nothing is issued on this chain until a new export
    Unconfirmed,
}

/// A registered version and its use.
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonVersion {
    pub version: u64,
    pub used: PqzAnonVersionUse,
    /// its registered key is not this key's: another seed of the same UA (an `msig`'s) made it, and no delivery sent under it opens here
    pub outside: bool,
}

/// What the user is shown of an export before its bytes are given out (PQP-0114's view-key row).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonViewExport {
    /// all 32 bytes, which the importing device shows too
    pub check: String,
    /// `scaas-ua`'s terms as JSON text, fields alone: the tier, the scope, the version and the dedications. The client puts the rest
    /// of PQP-0114's view-key row in words: what a key of this tier reads, that it cannot be revoked, that two devices that issue
    /// under one version can hand out one address, and for one version the point it was dedicated at and the versions before it
    pub terms: String,
    /// what the publication of a payment KEM version decides about these bytes
    pub lines: Vec<String>,
}

/// What the user is shown of an import.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonViewImport {
    /// the value to compare with the exporting device's
    pub check: String,
    /// these bytes were compared here before
    pub confirmed: bool,
    /// a shared or a full key: every version registered on the chain
    pub versions: Vec<PqzAnonVersion>,
    /// one of them is [`PqzAnonVersionUse::Unconfirmed`]: the handle issues nothing on this chain until a new export
    pub issues_nothing_here: bool,
    /// one version's key: what it issues for; empty: it watches only
    pub pools: Vec<AnonDedication>,
}

/// An imported view handle (opaque, of this process).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct PqzAnonViewKey {
    h: Handle,
    scope: PqzAnonViewScope,
    kept: Mutex<Kept>,
    shown: PqzAnonViewImport,
}

impl std::fmt::Debug for PqzAnonViewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqzAnonViewKey")
            .field("scope", &self.scope)
            .finish()
    }
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl PqzAnonViewKey {
    pub fn scope(&self) -> PqzAnonViewScope {
        self.scope.clone()
    }
    pub fn shown(&self) -> PqzAnonViewImport {
        self.shown.clone()
    }
}

impl PqzAnonViewKey {
    pub(super) fn handle(&self) -> &Handle {
        &self.h
    }

    pub(super) fn kept(&self) -> Kept {
        self.kept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(super) fn request(
        &self,
        token: String,
        asp: Option<PqzAnonAspLists>,
    ) -> PqzAnonScanRequest {
        PqzAnonScanRequest {
            seed: self.scope.seed.clone(),
            ua: self.scope.ua.clone(),
            chain: self.scope.chain.clone(),
            token,
            signer: None,
            asp,
        }
    }
}

/// `Argument`: a full key of one version.
fn form(s: &PqzAnonViewScope) -> Result<Tier, SdkError> {
    match (s.tier, s.version) {
        (PqzAnonTier::Full, None) => Ok(Tier::Full),
        (PqzAnonTier::Full, Some(_)) => Err(SdkError::Argument),
        (PqzAnonTier::Incoming, None) => Ok(Tier::Incoming),
        (PqzAnonTier::Incoming, Some(v)) => Ok(Tier::Version(v)),
    }
}

/// The UA's payment KEM versions on `chain` at its final block, under the rule of a read a decryption depends on.
async fn registered(sdk: &Sdk, chain: &str, ua: W) -> Result<Vec<(u64, W)>, SdkError> {
    let (chain_profile, _, _) = evm(sdk, chain)?;
    let (registry, pool) = crate::line::bound(sdk, chain)?;
    let p = &pool;
    let read = pool.read_at_block(final_block(&chain_profile), PURPOSE, |at| async move {
        kem_versions(p, &at, registry, ua).await
    });
    read.await?.value.ok_or(SdkError::Argument)
}

/// The UA's own items in the store of the set `s` names.
fn shelf<'a>(sdk: &'a Sdk, s: &PqzAnonViewScope, ua: W) -> Result<PqzShelf<'a>, SdkError> {
    Shelf::of(sdk, &s.seed, &sdk.open_seed(&s.seed)?, &Scope::Ua { ua })
}

/// The export `s` from its set's spend handle or the imported `from`: its terms, and its bytes for the `check` `confirmed`.
async fn exported(
    sdk: &Sdk,
    s: &PqzAnonViewScope,
    from: Option<&PqzAnonViewKey>,
    confirmed: Option<&str>,
) -> Result<(PqzAnonViewExport, Option<SecretBytes>), SdkError> {
    let (form, ua) = (form(s)?, word32(&s.ua)?);
    let own;
    let (h, state) = match from {
        Some(v) => {
            let same = |a: &PqzAnonViewScope| (a.seed.clone(), a.chain.clone(), word32(&a.ua).ok());
            if same(s) != same(&v.scope) {
                return Err(SdkError::Argument);
            }
            (&v.h, v.kept())
        }
        None => {
            own = Handle::Spend(sdk.open_seed(&s.seed)?.wallet.pqz_pool_spend(ua)?);
            let at = shelf(sdk, s, ua)?;
            let of = (Kind::Dedications, scan::DEDICATIONS);
            let list = kept(&at, &own, &PqzPoolRecordScope::Ua, of).await?;
            (&own, Kept::spend(list.unwrap_or_default()))
        }
    };
    // what needs no read is refused before any
    state.tier.may_export(form)?;
    state.compared()?;
    if !state.dedications.confirmed {
        return Err(SdkError::KemDedicationsUnconfirmed);
    }
    let listed: Option<Vec<u64>> = match reads_versions(form) {
        true => {
            let l = registered(sdk, &s.chain, ua).await?;
            Some(l.into_iter().map(|(v, _)| v).collect())
        }
        false => None,
    };
    let e = export(&state, form, listed.as_deref())?;
    let terms = e.terms(h)?;
    let check = terms.get("check").and_then(Value::as_str);
    let out = PqzAnonViewExport {
        check: check.ok_or(SdkError::Internal)?.to_owned(),
        terms: terms.to_string(),
        lines: e.lines.iter().map(|l| (*l).to_owned()).collect(),
    };
    let bytes = match confirmed {
        None => None,
        Some(c) if c.eq_ignore_ascii_case(&out.check) => {
            Some(SecretBytes::from_zeroizing(e.bytes(h, &terms)?)?)
        }
        // what the user confirmed is not what this key is now
        Some(_) => return Err(SdkError::Argument),
    };
    Ok((out, bytes))
}

/// The record that the `check` of an imported handle was compared, under the `check` itself.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Compared {
    check: String,
}

fn compared_name(check: &str) -> (Kind, &str) {
    (Kind::ViewCheck, check.trim_start_matches("0x"))
}

/// `bytes` as the key `s` names, its versions held to the chain's registry at one final block.
async fn imported(
    sdk: &Sdk,
    key: &SecretBytes,
    s: PqzAnonViewScope,
) -> Result<PqzAnonViewKey, SdkError> {
    let (form, ua) = (form(&s)?, word32(&s.ua)?);
    let set = sdk.open_seed(&s.seed)?;
    let (chain_profile, _, _) = evm(sdk, &s.chain)?;
    let chain_uid = word32(&chain_profile.chain_uid)?;
    let records = registered(sdk, &s.chain, ua).await?;
    let (h, mut state, shown) =
        key.with(|b| import(&set.wallet, b, &ua, &chain_uid, &records, true))?;
    if state.tier != form {
        return Err(SdkError::Argument);
    }
    let at = shelf(sdk, &s, ua)?;
    let name = compared_name(&shown.check);
    let before: Option<Compared> = kept(&at, &h, &PqzPoolRecordScope::Ua, name).await?;
    let confirmed = before.is_some_and(|c| c.check == shown.check);
    if confirmed {
        state.confirm_check(&word32(&shown.check)?)?;
    }
    let dedicated = |(uid, token): super::door::Pool| (hex(&uid), hex(&token));
    let outside = shown.outside;
    let version = |(version, used)| PqzAnonVersion {
        version,
        outside: outside.contains(&version),
        used: match used {
            VersionUse::Dedicated(p) => {
                let (chain_uid, token) = dedicated(p);
                PqzAnonVersionUse::Dedicated {
                    chain_uid,
                    token,
                    point: None,
                    earlier: vec![],
                }
            }
            VersionUse::Shared => PqzAnonVersionUse::Shared,
            VersionUse::Unconfirmed => PqzAnonVersionUse::Unconfirmed,
        },
    };
    let pool = |p| {
        let (chain_uid, token) = dedicated(p);
        AnonDedication {
            chain_uid,
            token,
            // a per-version key's entries are of its version (`scaas-ua` holds them to it)
            version: s.version.unwrap_or_default(),
        }
    };
    let shown = PqzAnonViewImport {
        confirmed,
        versions: shown.versions.into_iter().map(version).collect(),
        issues_nothing_here: shown.issues_nothing_here,
        pools: shown.pools.into_iter().map(pool).collect(),
        check: shown.check,
    };
    Ok(PqzAnonViewKey {
        h,
        scope: s,
        kept: Mutex::new(state),
        shown,
    })
}

/// `check` compared on `v`: kept, then said by the handle.
async fn confirm(sdk: &Sdk, v: &PqzAnonViewKey, check: &str) -> Result<(), SdkError> {
    let mut state = v.kept();
    state.confirm_check(&word32(check)?)?;
    let at = shelf(sdk, &v.scope, word32(&v.scope.ua)?)?;
    let (name, of) = (compared_name(&v.shown.check), &PqzPoolRecordScope::Ua);
    let check = v.shown.check.clone();
    keep(&at, &v.h, of, name, &Compared { check }).await?;
    *v.kept.lock().unwrap_or_else(PoisonError::into_inner) = state;
    Ok(())
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl crate::confidential::Confidential {
    /// What the user is shown of the view key `scope` (PQP-0126), exported by its set's spend handle or by the wider imported
    /// `from`: the `check` to confirm, no bytes. `Argument`: `from` is another UA's, chain's or set's. `AnonTierRefused`,
    /// `ViewKeyCheckUnconfirmed`, `KemDedicationsUnconfirmed`; a shared or a full key's own read of the registry, whose failure
    /// exports nothing.
    pub async fn pqz_anon_view_key_terms(
        &self,
        scope: PqzAnonViewScope,
        from: Option<Arc<PqzAnonViewKey>>,
    ) -> Result<PqzAnonViewExport, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { Ok(exported(&sdk, &scope, from.as_deref(), None).await?.0) })
            .await
    }

    /// The view key's bytes once the user confirmed `check`, the one [`Self::pqz_anon_view_key_terms`] answered (`Argument`: another,
    /// or a key that changed since); else that call's errors.
    pub async fn pqz_anon_view_key_export(
        &self,
        scope: PqzAnonViewScope,
        from: Option<Arc<PqzAnonViewKey>>,
        check: String,
    ) -> Result<Arc<SecretBytes>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let e = exported(&sdk, &scope, from.as_deref(), Some(&check)).await?;
                e.1.map(Arc::new).ok_or(SdkError::Internal)
            })
            .await
    }

    /// The notice to show before an import of `scope`, and before it alone: the nodes learn which UA this device watches. Asks nothing.
    pub fn pqz_anon_view_key_import_notice(
        &self,
        scope: PqzAnonViewScope,
    ) -> Result<String, SdkError> {
        Ok(before_import(&word32(&scope.ua)?))
    }

    /// Imports a view key as `scope` names it. `ConfirmationMissing`, before any read, until the user was shown
    /// [`Self::pqz_anon_view_key_import_notice`] (`told`). `Argument`, nothing kept: the bytes are not that key, or the registry
    /// holds no version of it. The handle scans and reads; it issues and exports once
    /// [`Self::pqz_anon_view_key_check_confirm`] was called for these bytes.
    pub async fn pqz_anon_view_key_import(
        &self,
        bytes: Arc<SecretBytes>,
        scope: PqzAnonViewScope,
        told: bool,
    ) -> Result<Arc<PqzAnonViewKey>, SdkError> {
        if !told {
            return Err(SdkError::ConfirmationMissing);
        }
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { Ok(Arc::new(imported(&sdk, &bytes, scope).await?)) })
            .await
    }

    /// The user compared `check`, the import's, with what the exporting device showed. Kept with the handle, for the same bytes imported
    /// again too. `Argument`: another value, nothing kept.
    pub async fn pqz_anon_view_key_check_confirm(
        &self,
        view: Arc<PqzAnonViewKey>,
        check: String,
    ) -> Result<(), SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { confirm(&sdk, &view, &check).await })
            .await
    }

    /// [`Self::pqz_anon_scan`] of the pool of `token` on an imported handle: a full one's notes as watched, an incoming one's
    /// received notes.
    pub async fn pqz_anon_view_scan(
        &self,
        view: Arc<PqzAnonViewKey>,
        token: String,
        asp: Option<PqzAnonAspLists>,
    ) -> Result<PqzAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let r = view.request(token, asp);
                let on = On::of(&sdk, &r, &view.h, view.kept().tier)?;
                Ok(scan::scan(&on, &r, None).await?.0)
            })
            .await
    }

    /// [`Self::pqz_anon_notes`] on an imported handle.
    pub async fn pqz_anon_view_notes(
        &self,
        view: Arc<PqzAnonViewKey>,
        token: String,
    ) -> Result<PqzAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let r = view.request(token, None);
                scan::notes(&On::of(&sdk, &r, &view.h, view.kept().tier)?).await
            })
            .await
    }

    /// [`Self::pqz_anon_import_opening`] on an imported handle.
    pub async fn pqz_anon_view_import_opening(
        &self,
        view: Arc<PqzAnonViewKey>,
        token: String,
        opening: String,
    ) -> Result<PqzAnonNote, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let r = view.request(token, None);
                let on = On::of(&sdk, &r, &view.h, view.kept().tier)?;
                scan::import(&on, &r, &opening).await
            })
            .await
    }
}

#[cfg(test)]
#[path = "viewkey_tests.rs"]
mod tests;
