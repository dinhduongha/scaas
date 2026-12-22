// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool's sealed records (Zether anonymity L4 Task 5; ZAP-0078 "Kept"; ZAP-0059's cache rule; the L3 plan's
//! controller call 12): the container, never the seal. `ua-rs` seals every kept entry and record on its own under the
//! handle's keys (ZAP-0074 "The SDK's own records"); the SDK keeps the sealed text it is given under the item's scope
//! and public name, hands it back to the facade sealed, and holds no sealing key. Nothing here is in clear but the
//! public names: a kept entry's line root, position and mark; an outgoing entry's name as `ua-rs` gives it; a record's
//! type and the key its caller names it by.
//!
//! - **Where.** A seed's main set: one `SecureStore` item per entry or record, `zether-pool.<scope>.<name>`, and per
//!   scope an index item of the names (so the entries of a line or a position are found without a listing call), each
//!   written by revision (`put_if`), a conflicting write read again and retried. A hidden set (CLI-SDK-0004): the
//!   session only, dropped when its seed locks: no item, no index, no `sdk.state` write.
//! - **Scope.** One pool of one UA (`chainUid`, UA, token), or the UA as a whole (the dedication list, a cosigner's
//!   role-2 attestations: ZAP-0074's record scope 1, the spend handle's only, no chain and no token); two tokens of a
//!   chain and two chains of one chain id are two scopes.
//! - **What a call takes.** Only the entries at the positions or line roots it names, at most the facade's count per
//!   command ([`POOL_KEPT_MAX`]); the rest are named back for a further call over the same pages. No count limit, no
//!   eviction: nothing is removed to make room.
//!
//! UNAUDITED.
// the pool's calls (Tasks 6 to 28) keep their records here; until they land only the store's tests (Task 5) do
#![cfg_attr(not(test), allow(dead_code))]

use super::words::W;
use crate::vault::{io, StoreError, StorePolicy};
use crate::{Sdk, SdkError};
use scaas_ua::wallet::POOL_KEPT_MAX;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::PoisonError;

/// A pool's items' scope (ZAP-0078): one pool of one UA, or the UA as a whole (ZAP-0074's record scope 1: no chain, no
/// token; the dedication list and a cosigner's role-2 attestations, the spend handle's only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Scope {
    Pool {
        chain_uid: W,
        ua: W,
        token: [u8; 20],
    },
    Ua {
        ua: W,
    },
}

impl Scope {
    fn key(&self) -> String {
        let hex = |b: &[u8]| crate::text::hex(b).trim_start_matches("0x").to_owned();
        match self {
            Scope::Pool {
                chain_uid,
                ua,
                token,
            } => format!("{}.{}.{}", hex(chain_uid), hex(ua), hex(token)),
            Scope::Ua { ua } => format!("ua.{}", hex(ua)),
        }
    }
}

/// An item's public name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Name {
    /// a kept entry (L3 Task 10): its line's root position, its own position, its mark
    Entry { root: u64, position: u64, mark: u8 },
    /// an outgoing entry, by the name `ua-rs` gives it (`poolOutgoingName`: hex)
    Outgoing(String),
    /// a record of `ua-rs`'s type `kind` (ZAP-0074: 1 a deposit's public data … 7 a `check` confirmation), under a key of
    /// its caller (ASCII letters, digits, `-`)
    Record { kind: u8, key: String },
}

impl Name {
    fn text(&self) -> Result<String, SdkError> {
        let ok =
            |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        match self {
            Name::Entry {
                root,
                position,
                mark,
            } => Ok(format!("e.{root}.{position}.{mark}")),
            Name::Outgoing(h) if ok(h) => Ok(format!("o.{h}")),
            Name::Record { kind, key } if ok(key) => Ok(format!("r.{kind}.{key}")),
            _ => Err(SdkError::Argument),
        }
    }

    fn parse(s: &str) -> Option<Name> {
        let mut p = s.splitn(4, '.');
        match (p.next()?, p.next(), p.next(), p.next()) {
            ("e", Some(r), Some(q), Some(m)) => Some(Name::Entry {
                root: r.parse().ok()?,
                position: q.parse().ok()?,
                mark: m.parse().ok()?,
            }),
            ("o", Some(h), None, None) => Some(Name::Outgoing(h.into())),
            ("r", Some(k), Some(key), None) => Some(Name::Record {
                kind: k.parse().ok()?,
                key: key.into(),
            }),
            _ => None,
        }
    }
}

/// in a profile, `user_profile::POOL_ZETHER` sends these names to CLI-UPR-0019's Zether tree
const PREFIX: &str = "zether-pool";
/// How many times a write read again after a conflicting one tries before `StoreConflict`.
const RETRIES: usize = 3;

fn item_name(scope: &Scope, name: &Name) -> Result<String, SdkError> {
    Ok(format!("{PREFIX}.{}.{}", scope.key(), name.text()?))
}

fn index_name(scope: &Scope) -> String {
    format!("{PREFIX}.{}.index", scope.key())
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    rev: u64,
    v: String,
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Index {
    rev: u64,
    names: BTreeSet<String>,
}

/// The session's items of the hidden sets (session id -> item name -> sealed text); never written.
pub(crate) type Session = BTreeMap<String, BTreeMap<String, String>>;

/// Whether `seed` names a hidden set of this session.
fn hidden(sdk: &Sdk, seed: &str) -> bool {
    sdk.hidden
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains_key(seed)
}

fn session<T>(sdk: &Sdk, seed: &str, f: impl FnOnce(&mut BTreeMap<String, String>) -> T) -> T {
    let mut s = sdk
        .pool_session
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    f(s.entry(seed.to_owned()).or_default())
}

/// Drops a hidden set's session items (at its seed's lock).
pub(crate) fn drop_session(sdk: &Sdk, seed: &str) {
    sdk.pool_session
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(seed);
}

async fn read<T: serde::de::DeserializeOwned>(
    sdk: &Sdk,
    name: &str,
) -> Result<Option<(T, u64)>, SdkError> {
    match sdk
        .store
        .get(name.to_owned(), "zether-pool".into())
        .await
        .map_err(io)?
    {
        None => Ok(None),
        Some(i) => {
            let t = serde_json::from_slice(&i.bytes).map_err(|_| SdkError::VaultFormat)?;
            Ok(Some((t, i.rev)))
        }
    }
}

async fn write<T: serde::Serialize>(
    sdk: &Sdk,
    name: &str,
    prev: Option<u64>,
    t: &T,
) -> Result<(), StoreError> {
    let bytes = serde_json::to_vec(t).map_err(|_| StoreError::Unexpected)?;
    sdk.store
        .put_if(name.to_owned(), prev, bytes, StorePolicy::default())
        .await
}

/// `f` on the scope's index, written by revision; a conflicting write read again and retried.
async fn with_index(
    sdk: &Sdk,
    scope: &Scope,
    f: impl Fn(&mut BTreeSet<String>),
) -> Result<(), SdkError> {
    let name = index_name(scope);
    for _ in 0..RETRIES {
        let (mut ix, prev) = match read::<Index>(sdk, &name).await? {
            Some((ix, rev)) => (ix, Some(rev)),
            None => (Index::default(), None),
        };
        let before = ix.names.clone();
        f(&mut ix.names);
        if ix.names == before {
            return Ok(());
        }
        ix.rev = prev.map_or(1, |r| r.saturating_add(1));
        match write(sdk, &name, prev, &ix).await {
            Err(StoreError::Conflict) => continue,
            r => return r.map_err(io),
        }
    }
    Err(SdkError::StoreConflict)
}

/// Keeps the sealed text `sealed` as `name` in `scope` of `seed`'s set (replacing an earlier one of that name).
pub(crate) async fn put(
    sdk: &Sdk,
    seed: &str,
    scope: &Scope,
    name: &Name,
    sealed: &str,
) -> Result<(), SdkError> {
    let item = item_name(scope, name)?;
    if hidden(sdk, seed) {
        session(sdk, seed, |s| s.insert(item, sealed.to_owned()));
        return Ok(());
    }
    let _held = sdk.store.lock(index_name(scope)).await.map_err(io)?;
    let mut done = false;
    for _ in 0..RETRIES {
        let prev = read::<Item>(sdk, &item).await?.map(|(_, rev)| rev);
        let it = Item {
            rev: prev.map_or(1, |r| r.saturating_add(1)),
            v: sealed.to_owned(),
        };
        match write(sdk, &item, prev, &it).await {
            Err(StoreError::Conflict) => continue,
            r => {
                r.map_err(io)?;
                done = true;
                break;
            }
        }
    }
    if !done {
        return Err(SdkError::StoreConflict);
    }
    let text = name.text()?;
    with_index(sdk, scope, |n| {
        n.insert(text.clone());
    })
    .await
}

/// The sealed text kept as `name` in `scope` of `seed`'s set.
pub(crate) async fn get(
    sdk: &Sdk,
    seed: &str,
    scope: &Scope,
    name: &Name,
) -> Result<Option<String>, SdkError> {
    let item = item_name(scope, name)?;
    if hidden(sdk, seed) {
        return Ok(session(sdk, seed, |s| s.get(&item).cloned()));
    }
    Ok(read::<Item>(sdk, &item).await?.map(|(i, _)| i.v))
}

/// Removes `name` from `scope` (a stale entry the facade named, a record that ended).
pub(crate) async fn remove(
    sdk: &Sdk,
    seed: &str,
    scope: &Scope,
    name: &Name,
) -> Result<(), SdkError> {
    let item = item_name(scope, name)?;
    if hidden(sdk, seed) {
        session(sdk, seed, |s| s.remove(&item));
        return Ok(());
    }
    let _held = sdk.store.lock(index_name(scope)).await.map_err(io)?;
    let text = name.text()?;
    with_index(sdk, scope, |n| {
        n.remove(&text);
    })
    .await?;
    sdk.store.delete(item).await.map_err(io)
}

/// Every name kept in `scope`.
pub(crate) async fn names(sdk: &Sdk, seed: &str, scope: &Scope) -> Result<Vec<Name>, SdkError> {
    let prefix = format!("{PREFIX}.{}.", scope.key());
    let texts: Vec<String> = if hidden(sdk, seed) {
        session(sdk, seed, |s| {
            s.keys()
                .filter_map(|k| k.strip_prefix(&prefix).map(str::to_owned))
                .collect()
        })
    } else {
        read::<Index>(sdk, &index_name(scope))
            .await?
            .map(|(ix, _)| ix.names.into_iter().collect())
            .unwrap_or_default()
    };
    texts
        .iter()
        .map(|t| Name::parse(t).ok_or(SdkError::VaultFormat))
        .collect()
}

/// An entry's place in a selection's order: `(position, root, mark)`.
pub(crate) type At = (u64, u64, u8);

/// One call's entries: the kept entries at the positions asked, or on the lines whose root positions are asked, in
/// [`At`] order, at most [`POOL_KEPT_MAX`]; `next` where a further call over the same pages goes on (none: all given).
#[derive(Debug, Default)]
pub(crate) struct Selection {
    pub entries: Vec<(Name, String)>,
    pub next: Option<At>,
}

/// The entries of `scope` at `positions` or on the lines rooted at `roots`, after `after` (L3 controller call 12: only
/// those, never the set), within the facade's count per command.
pub(crate) async fn select(
    sdk: &Sdk,
    seed: &str,
    scope: &Scope,
    positions: &[u64],
    roots: &[u64],
    after: Option<At>,
) -> Result<Selection, SdkError> {
    let (ps, rs): (BTreeSet<u64>, BTreeSet<u64>) = (
        positions.iter().copied().collect(),
        roots.iter().copied().collect(),
    );
    let mut hits: Vec<(At, Name)> = names(sdk, seed, scope)
        .await?
        .into_iter()
        .filter_map(|n| match n {
            Name::Entry {
                root,
                position,
                mark,
            } if ps.contains(&position) || rs.contains(&root) => Some(((position, root, mark), n)),
            _ => None,
        })
        .filter(|(at, _)| after.is_none_or(|a| *at > a))
        .collect();
    hits.sort_by_key(|(at, _)| *at);
    let mut out = Selection::default();
    for (at, n) in hits {
        if out.entries.len() == POOL_KEPT_MAX {
            out.next = out.entries.last().and_then(|(n, _)| match n {
                Name::Entry {
                    root,
                    position,
                    mark,
                } => Some((*position, *root, *mark)),
                _ => None,
            });
            break;
        }
        let _ = at;
        if let Some(v) = get(sdk, seed, scope, &n).await? {
            out.entries.push((n, v));
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "pool_store_tests.rs"]
mod tests;
