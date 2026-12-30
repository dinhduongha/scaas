// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! View keys (Zether anonymity L4 Task 16; ZAP-0087, ZAP-0077's view-key row): an export from the spend handle or a wider
//! imported one, its bytes given out only for the `check` the user confirmed; an import as a handle that scans and, once
//! the user compared its `check`, issues payment requests. A handle proves, signs and seals for nobody: the group calls that
//! would are refused on one (`AnonTierRefused`), and no other pool call takes one, so the refusal is its type's. A handle
//! lives in this process; its notes are kept in the store of the set it was imported beside. UNAUDITED.
use super::pool::{on_handle, open_set, spend, view_import, Door};
use super::pool_dedications::{self as dedications, Held, Listed, ZetherAnonVersion};
use super::pool_notes::{
    import_view, notes_view, scan_view, view_shelf, ZetherAnonNote, ZetherAnonNotes,
    ZetherAnonScanRequest,
};
use super::pool_receive::{index, issue};
use super::pool_store::{Scope, Shelf, Zether};
use super::receive::{facts, AnonDedication};
use super::words::{add, be, code_within, held_at, map_slot, word, PURPOSE, W};
use crate::op::{evm, final_block, hex, unhex};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_ua::wallet::{SecretBytes, ZetherPoolViewHandle};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// A view key's tier (ZAP-0087).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherAnonTier {
    /// every note and spend, watched
    Full,
    /// the received notes alone, every version's or one version's
    Incoming,
}

impl ZetherAnonTier {
    fn code(self) -> u8 {
        match self {
            ZetherAnonTier::Incoming => 1,
            ZetherAnonTier::Full => 2,
        }
    }
}

/// The pool and the key a view-key call names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonViewScope {
    /// the open set: whose pool keys are exported, or beside which an import is kept
    pub seed: String,
    /// the UA, `0x` + 64 hex
    pub ua: String,
    pub chain: String,
    pub token: String,
    pub tier: ZetherAnonTier,
    /// one payment KEM version's incoming key; none: the shared key, or the full one
    #[serde(default)]
    pub version: Option<u64>,
}

/// What the user is shown of an export before its bytes are given out (ZAP-0075's view-key row).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ZetherAnonViewExport {
    pub scope: ZetherAnonViewScope,
    /// all 32 bytes, which the importing device shows too
    pub check: String,
    /// the importing device may issue payment requests; false: it watches alone
    pub issues: bool,
    /// what each registered version is for, a shared or a full key's (none for one version's)
    pub versions: Vec<ZetherAnonVersion>,
    /// one version's export while it is the last published (ZTX-0004): the key also opens the envelopes of taxed payments to
    /// this UA on every other token, until another version is published after it
    pub taxed_envelopes: bool,
}

/// What the user is shown of an import.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ZetherAnonViewImport {
    /// the value to compare with the exporting device's
    pub check: String,
    pub issues: bool,
    /// a shared or a full key's versions; with one `Unconfirmed` the handle issues nothing until a new export
    pub versions: Vec<ZetherAnonVersion>,
    /// those of them whose registered key is not of this key's root: another seed of the same UA (an `msig`'s) made it, and no
    /// envelope sent under it opens here
    pub outside: Vec<u64>,
    /// the key is the pool key of the set it is imported beside
    pub own_seed: bool,
}

/// An imported view handle (opaque, of this process).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct ZetherAnonViewKey {
    h: ZetherPoolViewHandle,
    scope: ZetherAnonViewScope,
    ua: W,
    chain_uid: W,
    token: [u8; 20],
    /// the entries its bytes carried, and the versions they know
    entries: Vec<AnonDedication>,
    known: Option<Vec<u64>>,
    shown: ZetherAnonViewImport,
    confirmed: AtomicBool,
    /// the UA's public Zether key (a full handle's): it finds the own hidden deposits and the received credits
    y: Option<Vec<u8>>,
}

impl std::fmt::Debug for ZetherAnonViewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZetherAnonViewKey")
            .field("scope", &self.scope)
            .finish()
    }
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl ZetherAnonViewKey {
    pub fn scope(&self) -> ZetherAnonViewScope {
        self.scope.clone()
    }
    pub fn shown(&self) -> ZetherAnonViewImport {
        self.shown.clone()
    }
    /// Whether an entry its bytes carried dedicates its token to the version `v`.
    fn carries(&self, v: u64) -> bool {
        let (uid, token) = (hex(&self.chain_uid), hex(&self.token));
        let mut e = self.entries.iter();
        e.any(|e| e.version == v && e.chain_uid == uid && e.token == token)
    }
    /// Whether it is a key of `ua` in this pool, imported beside `seed`.
    pub(super) fn is_of(&self, seed: &str, ua: &W, chain_uid: &W, token: &[u8; 20]) -> bool {
        (&self.ua, &self.chain_uid, &self.token) == (ua, chain_uid, token)
            && self.scope.seed == seed
    }
    fn held(&self) -> Result<Held, SdkError> {
        Held::carried(&self.entries, self.known.as_deref())
    }
    fn request(&self) -> ZetherAnonScanRequest {
        ZetherAnonScanRequest {
            seed: self.scope.seed.clone(),
            ua: self.scope.ua.clone(),
            chain: self.scope.chain.clone(),
            token: self.scope.token.clone(),
            account: None,
            table_bits: None,
            bound_bits: None,
            asp: None,
        }
    }
}

/// `(ua, chain_uid, token)` of `s`. `Argument`: a full key of one version.
fn named(sdk: &Sdk, s: &ZetherAnonViewScope) -> Result<(W, W, [u8; 20]), SdkError> {
    if s.tier == ZetherAnonTier::Full && s.version.is_some() {
        return Err(SdkError::Argument);
    }
    let (chain_profile, _, _) = evm(sdk, &s.chain)?;
    let w =
        |h: &str| -> Result<W, SdkError> { unhex(h)?.try_into().map_err(|_| SdkError::Argument) };
    let token = crate::op::addr20(&s.token.to_ascii_lowercase())?;
    Ok((w(&s.ua)?, w(&chain_profile.chain_uid)?, token))
}

/// The registry's slot of the UA's `kemPkHash` of `version` in the Zether family.
pub(crate) fn kem_slot(ua: &W, version: u64) -> W {
    super::receive::kem_hash_slot(ua, 1, version)
}

/// The registry's `kemPkHash` of the UA's `version` at the final block, and whether it is the last published: what a
/// per-version export needs, no list read.
pub(super) async fn version_hash(
    sdk: &Sdk,
    chain: &str,
    ua: W,
    version: u64,
) -> Result<(W, bool), SdkError> {
    let (chain_profile, _, _) = evm(sdk, chain)?;
    let (reg, pool) = crate::line::bound(sdk, chain)?;
    let p = &pool;
    let read = pool.read_at_block(final_block(&chain_profile), PURPOSE, |at| async move {
        let (held, _) = held_at(p, &at, reg, &ua).await?;
        let of = |slot| map_slot(&be(1), &map_slot(&ua, &be(slot)));
        let hash = word(p, &at, held, &kem_slot(&ua, version)).await?;
        // the version list's length, then its last element, a word each
        let n = alloy::primitives::U256::from_be_bytes(word(p, &at, held, &of(29)).await?);
        let last = u64::try_from(n).unwrap_or(0).saturating_sub(1);
        let last = add(&scaas_ua::keccak256(&of(29)), last);
        Ok((hash, word(p, &at, held, &last).await? == be(version)))
    });
    Ok(read.await?.value)
}

/// The UA's registered Zether key (kind `0x0141`), held to its id; none for a UA of another kind.
async fn zether_y(sdk: &Sdk, chain: &str, ua: W) -> Result<Option<Vec<u8>>, SdkError> {
    let (chain_profile, _, _) = evm(sdk, chain)?;
    let (reg, pool) = crate::line::bound(sdk, chain)?;
    let p = &pool;
    let read = pool.read_at_block(final_block(&chain_profile), PURPOSE, |at| async move {
        let (held, _) = held_at(p, &at, reg, &ua).await?;
        let rec = word(p, &at, held, &map_slot(&ua, &be(0))).await?;
        let ptr: [u8; 20] = rec[5..25].try_into().unwrap_or_default();
        let code = match u16::from_be_bytes([rec[30], rec[31]]) == super::ZETHER_KIND {
            true => code_within(p, &at, Address::from(ptr), 1 << 10).await?,
            false => vec![],
        };
        Ok((rec, code))
    });
    let (rec, code) = read.await?.value;
    if code.is_empty() {
        return Ok(None);
    }
    super::read::registered(&ua, &rec, &code).map(Some)
}

/// What an export is made with: the handle's door, the command's body, the statuses shown.
struct Export {
    body: Value,
    versions: Vec<ZetherAnonVersion>,
    /// the one version exported is the last published
    taxed: bool,
}

/// ZAP-0087's checks before an export, and its body: a version of `h`'s seed registered (`KemKeyNotOwn`), every listed
/// version known to the store of a shared or a full key (`KemDedicationsUnconfirmed`).
async fn export_body<H: Door>(
    sdk: &Sdk,
    s: &ZetherAnonViewScope,
    h: &H,
    held: Held,
    (tier, known): (Option<u8>, Option<Vec<u64>>),
) -> Result<Export, SdkError> {
    let (ua, chain_uid, token) = named(sdk, s)?;
    let own = |v: u64, hash: &W| h.kem_pk_hash(v).is_ok_and(|k| k == *hash);
    let (mut versions, mut taxed) = (vec![], false);
    match s.version {
        Some(v) => {
            let (hash, last) = version_hash(sdk, &s.chain, ua, v).await?;
            if !own(v, &hash) {
                return Err(SdkError::KemKeyNotOwn);
            }
            taxed = last;
        }
        None => {
            let f = facts::<Zether>(sdk, &s.chain, ua, token).await?;
            if !f.versions.iter().any(|(v, hash)| own(*v, hash)) {
                return Err(SdkError::KemKeyNotOwn);
            }
            held.knows(&f.order)?;
            let l = Listed {
                versions: f.order,
                points: BTreeMap::new(),
            };
            versions = held.uses(&chain_uid, &l);
        }
    }
    let mut body = json!({"dedications": held.entries(s.version)});
    let out = body.as_object_mut().ok_or(SdkError::Internal)?;
    if let Some(t) = tier {
        out.insert("tier".into(), t.into());
    }
    if let Some(v) = s.version {
        out.insert("version".into(), v.into());
    }
    if let Some(k) = known.filter(|_| s.version.is_none()) {
        out.insert("knownVersions".into(), json!(k));
    }
    Ok(Export {
        body,
        versions,
        taxed,
    })
}

/// The terms of the export `e` on the door `h`, and its bytes for the `check` confirmed.
fn finish(
    h: &dyn Exports,
    s: &ZetherAnonViewScope,
    mut e: Export,
    confirmed: Option<&str>,
) -> Result<(ZetherAnonViewExport, Option<SecretBytes>), SdkError> {
    let v = h.terms(&e.body)?;
    let t = v.get("terms").ok_or(SdkError::Internal)?;
    let check = t.get("check").and_then(Value::as_str);
    let issues = t.get("issues").and_then(Value::as_bool);
    let out = ZetherAnonViewExport {
        scope: s.clone(),
        check: check.ok_or(SdkError::Internal)?.to_owned(),
        issues: issues.ok_or(SdkError::Internal)?,
        versions: e.versions,
        taxed_envelopes: e.taxed,
    };
    let bytes = match confirmed {
        Some(c) => {
            super::set(&mut e.body, "confirmed", json!(c))?;
            Some(h.bytes(&e.body)?)
        }
        None => None,
    };
    Ok((out, bytes))
}

/// The export `s` from its spend handle, or from the imported handle `from`: its terms, and its bytes for the `check`
/// `confirmed`. `AnonTierRefused`: a tier or a scope not below an imported handle's; `ViewKeyCheckUnconfirmed`.
async fn export(
    sdk: &Sdk,
    s: &ZetherAnonViewScope,
    from: Option<&ZetherAnonViewKey>,
    confirmed: Option<&str>,
) -> Result<(ZetherAnonViewExport, Option<SecretBytes>), SdkError> {
    let (ua, chain_uid, token) = named(sdk, s)?;
    let Some(v) = from else {
        let (set, h) = spend(sdk, &s.seed, ua, chain_uid, token)?;
        let at = Shelf::of(sdk, &s.seed, &set, &Scope::Ua { ua })?;
        let held = dedications::held(&at, &h).await?;
        let with = (Some(s.tier.code()), Some(held.versions()));
        let e = export_body(sdk, s, &h, held, with).await?;
        return finish(&h, s, e, confirmed);
    };
    if (ua, chain_uid, token) != (v.ua, v.chain_uid, v.token) || s.seed != v.scope.seed {
        return Err(SdkError::Argument);
    }
    let below = match (v.scope.tier, v.scope.version) {
        (ZetherAnonTier::Full, _) => s.tier == ZetherAnonTier::Incoming,
        (ZetherAnonTier::Incoming, None) => s.version.is_some(),
        (ZetherAnonTier::Incoming, Some(_)) => false,
    };
    if !below || (s.tier, s.version) == (v.scope.tier, v.scope.version) {
        return Err(SdkError::AnonTierRefused);
    }
    if !v.confirmed.load(Ordering::Acquire) {
        return Err(SdkError::ViewKeyCheckUnconfirmed);
    }
    let with = (None, v.known.clone());
    let e = export_body(sdk, s, &v.h, v.held()?, with).await?;
    finish(&v.h, s, e, confirmed)
}

/// In a private module: the FRB scan of this crate (spec §16.1) reads every trait of a public one, a mark on it or not, and would
/// put the types its functions name on the Dart surface.
mod door {
    use super::*;

    /// A handle's export door: its terms as JSON, its bytes by `ua-rs`'s secret route.
    pub(crate) trait Exports {
        fn terms(&self, body: &Value) -> Result<Value, SdkError>;
        fn bytes(&self, body: &Value) -> Result<SecretBytes, SdkError>;
    }
}
use door::Exports;

macro_rules! exports {
    ($t:ty) => {
        impl Exports for $t {
            fn terms(&self, body: &Value) -> Result<Value, SdkError> {
                on_handle(self, "poolViewKeyExport", body)
            }
            fn bytes(&self, body: &Value) -> Result<SecretBytes, SdkError> {
                let b = self.pool_view_key_export(&super::pool::json_bytes(body)?)?;
                Ok(SecretBytes::from_zeroizing(b)?)
            }
        }
    };
}
exports!(scaas_ua::wallet::ZetherPoolSpend);
exports!(ZetherPoolViewHandle);

/// The notice before an import reads anything (ZAP-0087): its reads, and those of the scans after it, name the watched UA.
fn before_import(ua: &W) -> String {
    format!(
        "the nodes read learn that this device watches {}, now and at every later scan of a shared or a full key",
        hex(ua)
    )
}

/// ZAP-0077's import: `bytes` as the handle `s` names, its versions held to the registry's at one final block.
async fn import(
    sdk: &Sdk,
    bytes: &SecretBytes,
    s: ZetherAnonViewScope,
) -> Result<ZetherAnonViewKey, SdkError> {
    let (ua, chain_uid, token) = named(sdk, &s)?;
    let set = open_set(sdk, &s.seed)?;
    let f = facts::<Zether>(sdk, &s.chain, ua, token).await?;
    let y = match s.tier {
        ZetherAnonTier::Full => zether_y(sdk, &s.chain, ua).await?,
        ZetherAnonTier::Incoming => None,
    };
    let records: Vec<Value> = (f.versions.iter())
        .map(|(v, h)| json!({"version": v, "kemPkHash": hex(h)}))
        .collect();
    let body = json!({"named": {"ua": hex(&ua), "chainUid": hex(&chain_uid), "token": hex(&token),
        "tier": s.tier.code(), "scope": u8::from(s.version.is_some()), "version": s.version},
        "kemRecords": records});
    let (h, v) = bytes.with(|b| view_import(b, &body))?;
    let entries = v.get("dedications").cloned().unwrap_or(json!([]));
    let entries: Vec<Value> = serde_json::from_value(entries).map_err(|_| SdkError::Internal)?;
    let of = |e: &Value| {
        Some(AnonDedication {
            chain_uid: e.get("chainUid")?.as_str()?.to_owned(),
            token: e.get("token")?.as_str()?.to_owned(),
            version: e.get("version")?.as_u64()?,
        })
    };
    let entries: Option<Vec<_>> = entries.iter().map(of).collect();
    let numbers = |k: &str| -> Result<Option<Vec<u64>>, SdkError> {
        let l = v.get(k).cloned().unwrap_or(Value::Null);
        serde_json::from_value(l).map_err(|_| SdkError::Internal)
    };
    let (known, outside) = (numbers("knownVersions")?, numbers("outside")?);
    let check = v.get("check").and_then(Value::as_str);
    let mine = set.wallet.zether_pool_spend(ua, chain_uid, token)?;
    let probe = s.version.unwrap_or(1);
    let mut out = ZetherAnonViewKey {
        shown: ZetherAnonViewImport {
            check: check.ok_or(SdkError::Internal)?.to_owned(),
            issues: false,
            versions: vec![],
            outside: outside.unwrap_or_default(),
            own_seed: h.kem_pk_hash(probe)? == mine.kem_pk_hash(probe)?,
        },
        h,
        scope: s,
        ua,
        chain_uid,
        token,
        entries: entries.ok_or(SdkError::Internal)?,
        known,
        confirmed: AtomicBool::new(false),
        y,
    };
    out.shown.issues = match out.scope.version {
        Some(v) => out.carries(v),
        None => {
            let held = out.held()?;
            let l = Listed {
                versions: f.order.clone(),
                points: BTreeMap::new(),
            };
            out.shown.versions = held.uses(&chain_uid, &l);
            held.knows(&f.order).is_ok()
        }
    };
    Ok(out)
}

/// A payment request on an imported handle (ZAP-0077's request row, ZAP-0087's Changes of 2026-12-14).
async fn request(
    sdk: &Sdk,
    v: &ZetherAnonViewKey,
    version: u64,
    k: Option<u32>,
    confirmed: bool,
) -> Result<Value, SdkError> {
    if !v.confirmed.load(Ordering::Acquire) {
        return Err(SdkError::ViewKeyCheckUnconfirmed);
    }
    // the address is another seed's: said at the import, confirmed here
    if !v.shown.own_seed && !confirmed {
        return Err(SdkError::ConfirmationMissing);
    }
    let hash = match v.scope.version {
        // from the carried entries, before any read
        Some(own) => {
            if version != own || !v.carries(own) {
                return Err(SdkError::KemVersionDedicated);
            }
            version_hash(sdk, &v.scope.chain, v.ua, version).await?.0
        }
        None => {
            let f = facts::<Zether>(sdk, &v.scope.chain, v.ua, v.token).await?;
            let held = v.held()?;
            held.knows(&f.order)?;
            // the first receive signs registry records, which no view handle does
            let none = || SdkError::AnonTierRefused;
            f.versions.get(&1).ok_or_else(none)?;
            let hash = *f.versions.get(&version).ok_or_else(none)?;
            held.may_issue(&v.chain_uid, &v.token, version)?;
            hash
        }
    };
    let r = v.request();
    let (at, tier) = view_shelf(sdk, &r, &v.h)?;
    if v.h.kem_pk_hash(version)? != hash {
        return Err(SdkError::KemKeyNotOwn);
    }
    let k = index(&v.h, &at, tier, version, k, true).await?;
    issue(&v.h, version, k, &hash)
}

impl super::Confidential {
    /// The terms of the view key `scope` (ZAP-0087), exported by the spend handle of its set or by the wider imported
    /// handle `from`: the `check` to confirm; no bytes. `AnonTierRefused`, `KemKeyNotOwn`, `KemDedicationsUnconfirmed`,
    /// `ViewKeyCheckUnconfirmed`.
    pub async fn zether_anon_view_key_terms(
        &self,
        scope: ZetherAnonViewScope,
        from: Option<Arc<ZetherAnonViewKey>>,
    ) -> Result<ZetherAnonViewExport, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { Ok(export(&sdk, &scope, from.as_deref(), None).await?.0) })
            .await
    }

    /// The view key's bytes once the user confirmed `check`, the terms' own (another value, or terms that changed since:
    /// `Argument`); else as [`Self::zether_anon_view_key_terms`].
    pub async fn zether_anon_view_key_export(
        &self,
        scope: ZetherAnonViewScope,
        from: Option<Arc<ZetherAnonViewKey>>,
        check: String,
    ) -> Result<Arc<SecretBytes>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let e = export(&sdk, &scope, from.as_deref(), Some(&check)).await?;
                e.1.map(Arc::new).ok_or(SdkError::Internal)
            })
            .await
    }

    /// The notice to show before an import of `scope`, and before it alone (ZAP-0087): the nodes learn which UA this device
    /// watches. Asks nothing. `Argument`: a scope no import takes.
    pub fn zether_anon_view_key_import_notice(
        &self,
        scope: ZetherAnonViewScope,
    ) -> Result<String, SdkError> {
        let (ua, _, _) = named(&self.sdk, &scope)?;
        Ok(before_import(&ua))
    }

    /// Imports a view key as `scope` names it (ZAP-0087). `ConfirmationMissing`, before any read, until the user was shown
    /// [`Self::zether_anon_view_key_import_notice`] (`told`). `Argument`: the bytes are not that key.
    pub async fn zether_anon_view_key_import(
        &self,
        bytes: Arc<SecretBytes>,
        scope: ZetherAnonViewScope,
        told: bool,
    ) -> Result<Arc<ZetherAnonViewKey>, SdkError> {
        if !told {
            return Err(SdkError::ConfirmationMissing);
        }
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { Ok(Arc::new(import(&sdk, &bytes, scope).await?)) })
            .await
    }

    /// The user compared the `check` the exporting device showed with the import's: the handle may issue and export.
    /// `Argument`: another value.
    pub fn zether_anon_view_key_check_confirm(
        &self,
        view: Arc<ZetherAnonViewKey>,
        check: String,
    ) -> Result<(), SdkError> {
        if check.to_ascii_lowercase() != view.shown.check {
            return Err(SdkError::Argument);
        }
        view.confirmed.store(true, Ordering::Release);
        Ok(())
    }

    /// [`Self::zether_anon_scan`] on an imported handle: a full one's lines as watched, an incoming one's received notes.
    pub async fn zether_anon_view_scan(
        &self,
        view: Arc<ZetherAnonViewKey>,
    ) -> Result<ZetherAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { scan_view(&sdk, &view.request(), &view.h, view.y.clone()).await })
            .await
    }

    /// [`Self::zether_anon_notes`] on an imported handle.
    pub async fn zether_anon_view_notes(
        &self,
        view: Arc<ZetherAnonViewKey>,
    ) -> Result<ZetherAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { notes_view(&sdk, &view.request(), &view.h).await })
            .await
    }

    /// [`Self::zether_anon_import_opening`] on an imported handle.
    pub async fn zether_anon_view_import_opening(
        &self,
        view: Arc<ZetherAnonViewKey>,
        opening: String,
    ) -> Result<ZetherAnonNote, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                import_view(&sdk, &view.request(), &view.h, view.y.clone(), &opening).await
            })
            .await
    }

    /// A payment request on an imported handle, as [`Self::zether_anon_request`] issues one: named fields in JSON text.
    /// `not_own_seed`: the user confirmed that the address is not one this wallet's own seed spends from
    /// (`ConfirmationMissing`). `ViewKeyCheckUnconfirmed`; `KemVersionDedicated`, `KemDedicationsUnconfirmed`;
    /// `AnonTierRefused`: a version not registered yet.
    pub async fn zether_anon_view_request(
        &self,
        view: Arc<ZetherAnonViewKey>,
        version: u64,
        k: Option<u32>,
        not_own_seed: bool,
    ) -> Result<String, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let v = request(&sdk, &view, version, k, not_own_seed).await?;
                Ok(v.to_string())
            })
            .await
    }

    /// [`Self::zether_anon_dedications_confirm`]'s checks on an imported handle: `entries` shown and held to the registry;
    /// nothing kept, no version's status changed.
    pub async fn zether_anon_view_dedications_confirm(
        &self,
        view: Arc<ZetherAnonViewKey>,
        entries: Vec<AnonDedication>,
    ) -> Result<(), SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let l = super::pool_receive::listed_of(&sdk, view.ua, view.token).await?;
                dedications::confirm_view(&view.held()?, &entries, &l, view.scope.version)
            })
            .await
    }
}

#[cfg(test)]
#[path = "pool_view_tests.rs"]
mod tests;
