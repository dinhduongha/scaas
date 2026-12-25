// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The view keys (PQZ anonymity L4 Task 16; PQP-0116's view-key row, PQP-0114's export row, PQP-0126 with its Changes of
//! 2026-12-14 and 2026-12-22): what an export and an import are held to beside `scaas-ua`'s own checks, and what each shows. The
//! dedications an export carries and what an import keeps are [`Dedications`]. UNAUDITED.
use super::door::{answer, bytes, set, Handle, Tier, W};
use super::request::{Dedications, VersionUse};
use crate::text::hex;
use crate::SdkError;
use scaas_ua::facade::pqz_pool::{pqz_pool_view_import, PqzPoolHandles, PqzPoolViewHandle};
use scaas_ua::wallet::Wallet;
use serde_json::{json, Value};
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

/// The condition every form's row states (PQP-0114): the publish step, and what bytes exported before it do.
pub(crate) const PUBLISH_CONDITION: &str =
    "the bytes import on a chain only once a payment KEM version of their scope is registered there, by pqz_anon_publish_kem on \
the spend handle of this seed, a public and permanent registry write; exported before it landed they give a handle that watches \
and issues no request until a new export";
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
    let mut lines = vec![PUBLISH_CONDITION];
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
    let shown = ImportShown {
        check: hex(&check),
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

#[cfg(test)]
#[path = "viewkey_tests.rs"]
mod tests;
