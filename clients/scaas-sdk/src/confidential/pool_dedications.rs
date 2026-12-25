// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payment KEM versions dedicated to a token (Zether anonymity L4 Task 12; ZAP-0087 "Dedicated versions", ZAP-0077's
//! dedication row, ZAP-0078 "Kept"): one sealed list per UA, outside seed-only recovery, and the refusals it decides. The
//! registry shows which versions a UA has, never which token uses which: until the user confirmed the list once this wallet
//! issues no request. `ua-rs` checks a list's form at an export and decides none of these refusals. UNAUDITED.
// Tasks 11, 13, 14 and 16 make the calls that take these
#![cfg_attr(not(test), allow(dead_code))]

use super::pool::on_handle;
use super::pool_store::{begin_again, get, replace, Name, Shelf};
use super::words::W;
use crate::text::hex;
use crate::SdkError;
use scaas_ua::wallet::{ZetherPoolSpend, POOL_DEDICATIONS_MAX};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// `ua-rs`'s record type of the list (ZAP-0074), under the UA's scope
const KIND: u8 = 4;

/// A dedication: `token` of the chain `chain_uid` receives under the payment KEM version `version` alone.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonDedication {
    /// `0x` hex
    pub chain_uid: String,
    pub token: String,
    pub version: u64,
}

/// What a listed version is for this wallet.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ZetherAnonVersionUse {
    /// to this token of the chain; `point` the block its key landed at (absent when the logs are not served) and `earlier`
    /// the shared versions listed before it, under which the token may have received: display data alone
    Dedicated {
        token: String,
        point: Option<u64>,
        earlier: Vec<u64>,
    },
    /// to a token of another chain alone
    DedicatedElsewhere,
    /// every token no dedication names
    Shared,
    /// not confirmed here
    Unconfirmed,
}

/// The notice of payment by UA beside a late dedication (ARCH-POS-0031 "Payment by UA after a late dedication").
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ZetherAnonPaymentNotice {
    /// the version of the token's latest published request, the one payers by UA use; none: no request is published and
    /// payment by UA is unavailable
    pub published: Option<u64>,
    /// a signed request that did not land yet: anyone may land it
    pub pending: bool,
}

/// A chain's `paymentKemVersions` of the UA in the registry's order (that of publication), and the blocks its
/// `UAPaymentKemSet` events name where the logs are served.
#[derive(Debug, Clone, Default)]
pub(crate) struct Listed {
    pub versions: Vec<u64>,
    pub points: BTreeMap<u64, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    chain_uid: W,
    token: [u8; 20],
    version: u64,
    point: Option<u64>,
    earlier: Vec<u64>,
}

/// The sealed list.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Held {
    /// the user confirmed the list here, or this wallet registered the UA
    confirmed: bool,
    /// the versions this store knows: its publications, those a confirmation covered
    known: BTreeSet<u64>,
    rows: Vec<Row>,
}

/// `entries` as rows. `Argument`: more than 1,024, a field of another shape, one that breaks the list's form against
/// `held`'s rows and its own (per chain one version per token and one token per version), a version its chain does not
/// list, or, on a handle of one version (`only`), another version.
fn checked(
    held: &Held,
    entries: &[ZetherAnonDedication],
    listed: &BTreeMap<W, Listed>,
    only: Option<u64>,
) -> Result<Vec<Row>, SdkError> {
    if entries.len() > POOL_DEDICATIONS_MAX {
        return Err(SdkError::Argument);
    }
    let mut out: Vec<Row> = vec![];
    for e in entries {
        let chain_uid: W = crate::text::unhex(&e.chain_uid)?
            .try_into()
            .map_err(|_| SdkError::Argument)?;
        let token = crate::op::addr20(&e.token)?;
        let on = listed.get(&chain_uid).ok_or(SdkError::Argument)?;
        let ok = on.versions.contains(&e.version) && only.is_none_or(|v| v == e.version);
        let broken =
            held.rows.iter().chain(&out).any(|r| {
                r.chain_uid == chain_uid && (r.token == token) != (r.version == e.version)
            });
        if !ok || broken {
            return Err(SdkError::Argument);
        }
        out.push(Row {
            chain_uid,
            token,
            version: e.version,
            point: on.points.get(&e.version).copied(),
            earlier: vec![],
        });
    }
    Ok(out)
}

/// The shared versions of `order` before `version`: what a token's earlier notes may have been sent under.
fn shared_before(order: &[u64], version: u64, dedicated: &BTreeSet<u64>) -> Vec<u64> {
    let before = order.iter().copied().take_while(|v| *v != version);
    before.filter(|v| !dedicated.contains(v)).collect()
}

impl Held {
    /// This list after the user confirmed `entries` over `listed`, each chain's versions of the UA: the entries of versions
    /// not yet confirmed here added, every other listed version shared. A version confirmed as shared stays so.
    pub(crate) fn confirm(
        &self,
        entries: &[ZetherAnonDedication],
        listed: &BTreeMap<W, Listed>,
    ) -> Result<Held, SdkError> {
        let rows = checked(self, entries, listed, None)?;
        let mut out = self.clone();
        for r in rows {
            let shared = self.known.contains(&r.version)
                && !self.rows.iter().any(|h| h.version == r.version);
            let same =
                |h: &Row| (h.chain_uid, h.token, h.version) == (r.chain_uid, r.token, r.version);
            if !shared && !out.rows.iter().any(same) {
                out.rows.push(r);
            }
        }
        for l in listed.values() {
            out.known.extend(&l.versions);
        }
        out.confirmed = true;
        // the shared versions its chain listed before a new row's
        let dedicated: BTreeSet<u64> = out.rows.iter().map(|r| r.version).collect();
        for r in out.rows.iter_mut().skip(self.rows.len()) {
            if let Some(l) = listed.get(&r.chain_uid) {
                r.earlier = shared_before(&l.versions, r.version, &dedicated);
            }
        }
        Ok(out)
    }

    /// This list once this wallet publishes `version` dedicated to every pair of `pairs`, the pairs the user chose
    /// (ZAP-0077's payment KEM row), `listed` whether a registry the wallet uses holds the version. `KemVersionDedicated`:
    /// version 1 (the shared one); a version used already but by exactly these dedications; a pair whose token has another
    /// version, or whose chain's version another token; a dedication the version has that `pairs` leaves out. `orders`: each
    /// chain's versions in the order of their publication.
    pub(crate) fn dedicate(
        &self,
        version: u64,
        pairs: &[(W, [u8; 20])],
        listed: bool,
        orders: &BTreeMap<W, Vec<u64>>,
    ) -> Result<Held, SdkError> {
        let its: Vec<&Row> = self.rows.iter().filter(|r| r.version == version).collect();
        let used = listed || self.known.contains(&version);
        let kept = its.iter().all(|r| pairs.contains(&(r.chain_uid, r.token)));
        if version == 1 || (used && its.is_empty()) || !kept {
            return Err(SdkError::KemVersionDedicated);
        }
        let mut out = self.clone();
        let dedicated: BTreeSet<u64> = out.rows.iter().map(|r| r.version).collect();
        for (chain_uid, token) in pairs {
            let on = |r: &&Row| r.chain_uid == *chain_uid;
            if (out.rows.iter().filter(on)).any(|r| (r.token == *token) != (r.version == version)) {
                return Err(SdkError::KemVersionDedicated);
            }
            if !out.rows.iter().any(|r| r.version == version && on(&r)) {
                out.rows.push(Row {
                    chain_uid: *chain_uid,
                    token: *token,
                    version,
                    point: None,
                    earlier: (orders.get(chain_uid))
                        .map_or(vec![], |l| shared_before(l, version, &dedicated)),
                });
            }
        }
        out.known.insert(version);
        Ok(out)
    }

    /// This list once this wallet publishes `version` as a shared one. `KemVersionDedicated`: it is a token's.
    pub(crate) fn share(&self, version: u64) -> Result<Held, SdkError> {
        if self.rows.iter().any(|r| r.version == version) {
            return Err(SdkError::KemVersionDedicated);
        }
        let mut out = self.clone();
        out.known.insert(version);
        Ok(out)
    }

    /// The list an imported view key carries (ZAP-0087): `entries` and the versions its bytes know, confirmed by the export.
    pub(crate) fn carried(
        entries: &[ZetherAnonDedication],
        known: Option<&[u64]>,
    ) -> Result<Held, SdkError> {
        let mut out = Held {
            confirmed: true,
            known: known.into_iter().flatten().copied().collect(),
            rows: vec![],
        };
        for e in entries {
            out.known.insert(e.version);
            out.rows.push(Row {
                chain_uid: crate::text::unhex(&e.chain_uid)?
                    .try_into()
                    .map_err(|_| SdkError::Argument)?,
                token: crate::op::addr20(&e.token)?,
                version: e.version,
                point: None,
                earlier: vec![],
            });
        }
        Ok(out)
    }

    /// `KemDedicationsUnconfirmed`: a version of `listed` this list does not know, or no confirmation yet.
    pub(crate) fn knows(&self, listed: &[u64]) -> Result<(), SdkError> {
        match self.confirmed && listed.iter().all(|v| self.known.contains(v)) {
            true => Ok(()),
            false => Err(SdkError::KemDedicationsUnconfirmed),
        }
    }

    /// The versions known, rising: an export's `knownVersions`.
    pub(crate) fn versions(&self) -> Vec<u64> {
        self.known.iter().copied().collect()
    }

    /// The entries as an export's command takes them, `only` one version's.
    pub(crate) fn entries(&self, only: Option<u64>) -> Vec<Value> {
        let of = self
            .rows
            .iter()
            .filter(|r| only.is_none_or(|v| v == r.version));
        of.map(|r| {
            json!({"chainUid": hex(&r.chain_uid), "token": hex(&r.token), "version": r.version})
        })
        .collect()
    }

    /// The pairs `version` is dedicated to.
    pub(crate) fn pairs(&self, version: u64) -> Vec<(W, [u8; 20])> {
        let of = self.rows.iter().filter(|r| r.version == version);
        of.map(|r| (r.chain_uid, r.token)).collect()
    }

    /// Held to one confirmation: `KemDedicationsUnconfirmed` before it, unless no registry lists a version of the UA
    /// (`listed` false): the wallet that publishes the first one knows them all.
    pub(crate) fn known_here(mut self, listed: bool) -> Result<Held, SdkError> {
        if !self.confirmed && listed {
            return Err(SdkError::KemDedicationsUnconfirmed);
        }
        self.confirmed = true;
        Ok(self)
    }

    /// What each version `listed` on `chain_uid` is.
    pub(crate) fn uses(&self, chain_uid: &W, listed: &Listed) -> Vec<(u64, ZetherAnonVersionUse)> {
        listed
            .versions
            .iter()
            .map(|v| {
                let mut rows = self.rows.iter().filter(|r| r.version == *v).peekable();
                let any = rows.peek().is_some();
                let what = match rows.find(|r| r.chain_uid == *chain_uid) {
                    Some(r) => ZetherAnonVersionUse::Dedicated {
                        token: hex(&r.token),
                        point: r.point,
                        earlier: r.earlier.clone(),
                    },
                    None if any => ZetherAnonVersionUse::DedicatedElsewhere,
                    None if self.confirmed && self.known.contains(v) => {
                        ZetherAnonVersionUse::Shared
                    }
                    None => ZetherAnonVersionUse::Unconfirmed,
                };
                (*v, what)
            })
            .collect()
    }

    /// Whether the spend handle may issue a request for `token` of `chain_uid` under `version`.
    /// `KemDedicationsUnconfirmed`: before the confirmation, or a version this store does not know. `KemVersionDedicated`:
    /// the token has a version of its own and it is another, or the version is another token's (its key is one on every
    /// chain).
    pub(crate) fn may_issue(
        &self,
        chain_uid: &W,
        token: &[u8; 20],
        version: u64,
    ) -> Result<(), SdkError> {
        if !self.confirmed || !self.known.contains(&version) {
            return Err(SdkError::KemDedicationsUnconfirmed);
        }
        let here = |r: &Row| (&r.chain_uid, &r.token) == (chain_uid, token);
        let other_version = self.rows.iter().any(|r| here(r) && r.version != version);
        let mut its = self.rows.iter().filter(|r| r.version == version).peekable();
        if other_version || (its.peek().is_some() && !its.any(here)) {
            return Err(SdkError::KemVersionDedicated);
        }
        Ok(())
    }
}

/// The notice of a token with `count` published requests, the latest under `latest`, and this wallet's signed requests
/// `pending`, by their `seq`: one lands at the count that is its `seq` and is dead once the count passed it.
pub(crate) fn payment_notice(
    count: u64,
    latest: Option<u64>,
    pending: &[u64],
) -> ZetherAnonPaymentNotice {
    ZetherAnonPaymentNotice {
        published: latest.filter(|_| count > 0),
        pending: pending.iter().any(|seq| *seq >= count),
    }
}

fn name() -> Name {
    Name::Record {
        kind: KIND,
        key: "list".into(),
    }
}

fn open_list(h: &ZetherPoolSpend, sealed: &str) -> Result<Held, SdkError> {
    let r = on_handle(
        h,
        "poolOpenRecord",
        &json!({"recordType": KIND, "uaScope": true, "record": sealed}),
    )?;
    let plain = r.get("plaintext").and_then(Value::as_str);
    let plain = crate::text::unhex(plain.ok_or(SdkError::Internal)?)?;
    serde_json::from_slice(&plain).map_err(|_| SdkError::VaultFormat)
}

fn seal_list(h: &ZetherPoolSpend, l: &Held) -> Result<String, SdkError> {
    let plain = super::pool::json_bytes(l)?;
    let r = on_handle(
        h,
        "poolSealRecord",
        &json!({"recordType": KIND, "uaScope": true, "plaintext": hex(&plain)}),
    )?;
    let sealed = r.get("record").and_then(Value::as_str);
    Ok(sealed.ok_or(SdkError::Internal)?.to_owned())
}

/// The list this wallet keeps of the UA whose items `at` holds; none kept: nothing confirmed.
pub(crate) async fn held(at: &Shelf<'_>, h: &ZetherPoolSpend) -> Result<Held, SdkError> {
    match get(at, &name()).await? {
        None => Ok(Held::default()),
        Some(sealed) => open_list(h, &sealed),
    }
}

/// ZAP-0077's `zether_anon_dedications_confirm` on the spend handle `h` of the UA whose items `at` holds: [`Held::confirm`] of the list kept, one
/// confirmation at a time. It names the whole list, so one whose index is refused begins again here.
pub(crate) async fn confirm(
    at: &Shelf<'_>,
    h: &ZetherPoolSpend,
    entries: &[ZetherAnonDedication],
    listed: &BTreeMap<W, Listed>,
) -> Result<Held, SdkError> {
    begin_again(at).await?;
    replace(at, &name(), |was| {
        let was = was.map(|t| open_list(h, t)).transpose()?;
        let next = was.unwrap_or_default().confirm(entries, listed)?;
        Ok((seal_list(h, &next)?, next))
    })
    .await
}

/// The kept list changed by `f`, one change at a time.
pub(crate) async fn change(
    at: &Shelf<'_>,
    h: &ZetherPoolSpend,
    f: impl Fn(Held) -> Result<Held, SdkError>,
) -> Result<(), SdkError> {
    replace(at, &name(), |was| {
        let was = was.map(|t| open_list(h, t)).transpose()?;
        Ok((seal_list(h, &f(was.unwrap_or_default())?)?, ()))
    })
    .await
}

/// ZAP-0077's `zether_anon_dedications_confirm` on a view handle, `only` the version of a per-version one: the same checks
/// against the list `held` its import carried; nothing kept, no version's status changed.
pub(crate) fn confirm_view(
    held: &Held,
    entries: &[ZetherAnonDedication],
    listed: &BTreeMap<W, Listed>,
    only: Option<u64>,
) -> Result<(), SdkError> {
    checked(held, entries, listed, only).map(|_| ())
}

#[cfg(test)]
#[path = "pool_dedications_tests.rs"]
mod tests;
