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
//! - **The kept pages** (ZAP-0078's Change of 2026-12-22, owner 2026-12-22: always kept): the leaf words and the spend
//!   records below the checkpoint, public words, the same for every reader, as items each named by its range and its
//!   content's keccak256, written in the checkpoint's commit and dropped with it.
//!
//! UNAUDITED.
// the pool's calls (Tasks 6 to 28) keep their records here; until they land only the store's tests (Task 5) do
#![cfg_attr(not(test), allow(dead_code))]

use super::pool_read::{Cursor, Mark};
use super::words::W;
use crate::vault::{io, StoreError, StorePolicy};
use crate::{Sdk, SdkError};
use scaas_rpc::pool::ReadBy;
use scaas_ua::facade::zether_pool::tree::{TreeState, DEPTH};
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
    /// one pool as an imported view handle reads it (ZAP-0087): its tier, and the version of a per-version handle (else
    /// 0). Its records are sealed under its own keys, and its lines and checkpoint are not the spend handle's
    View {
        chain_uid: W,
        ua: W,
        token: [u8; 20],
        tier: u8,
        version: u64,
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
            Scope::View {
                chain_uid,
                ua,
                token,
                tier,
                version,
            } => format!(
                "view-{tier}-{version}.{}.{}.{}",
                hex(chain_uid),
                hex(ua),
                hex(token)
            ),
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
    /// the SDK's mark beside an imported or outgoing entry whose position holds another leaf: unused, never deleted
    /// (ZAP-0078 "Proven stale")
    Unused { root: u64, position: u64, mark: u8 },
    /// a posted ASP root's leaf list (public bytes), by its root and its content's hash (ZAP-0056 "`NAMED_ASP` lists")
    AspList { root: W, hash: W },
    /// kept pages (`spends`: the spend records, else the leaves) of the positions `from..to`, by their content's hash
    Pages {
        spends: bool,
        from: u64,
        to: u64,
        hash: String,
    },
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
            Name::Unused {
                root,
                position,
                mark,
            } => Ok(format!("u.{root}.{position}.{mark}")),
            Name::Pages {
                spends,
                from,
                to,
                hash,
            } if ok(hash) => Ok(format!(
                "{}.{from}.{to}.{hash}",
                if *spends { "s" } else { "l" }
            )),
            Name::AspList { root, hash } => {
                let x = |w: &W| crate::text::hex(w).trim_start_matches("0x").to_owned();
                Ok(format!("a.{}.{}", x(root), x(hash)))
            }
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
            ("u", Some(r), Some(q), Some(m)) => Some(Name::Unused {
                root: r.parse().ok()?,
                position: q.parse().ok()?,
                mark: m.parse().ok()?,
            }),
            (k @ ("l" | "s"), Some(f), Some(t), Some(h)) => Some(Name::Pages {
                spends: k == "s",
                from: f.parse().ok()?,
                to: t.parse().ok()?,
                hash: h.into(),
            }),
            ("a", Some(r), Some(h), None) => {
                let w = |s: &str| W::try_from(crate::text::unhex(&format!("0x{s}")).ok()?).ok();
                Some(Name::AspList {
                    root: w(r)?,
                    hash: w(h)?,
                })
            }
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
    /// each handle tier's checkpoint (ZAP-0056: one; a discarded one rereads from position 0), published with the names
    /// it covers
    #[serde(default)]
    ckpts: BTreeMap<String, Checkpoint>,
}

/// A final checkpoint (ZAP-0056 "Checkpoints"; ARCH-POS-0031 "Delivery coverage"): the final block it was read at
/// (number and hash), the reader's cursor after it with its `assocEpoch`, and per verified payment KEM key the
/// contiguous delivery prefix processed with the evidence of the records tried. Public chain data and the holder's own
/// key hashes; kept with the scope's names, committed with them (a revision of the index).
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Checkpoint {
    pub number: u64,
    pub hash: String,
    pub epoch: u32,
    pub next: u64,
    pub frontier: Vec<String>,
    pub delivery: u64,
    pub assoc_next: u64,
    pub assoc_frontier: Vec<String>,
    /// the first deposit record and the first spend record not read
    pub deposit: u64,
    pub spend: u64,
    /// every read behind it was recovered with the Zether account's key (ZAP-0053 (1), (3)): a scan with the account
    /// resumes only from such a checkpoint, so no own hidden deposit or credit read without the key stays missed
    pub account: bool,
    /// `family:version:kemPkHash` -> the delivery prefix processed under that key
    pub coverage: BTreeMap<String, u64>,
    /// `family:version:kemPkHash` -> the digest of the records of that prefix as tried (ARCH-POS-0031)
    pub evidence: BTreeMap<String, String>,
    /// the leaf index of the last delivery record below the checkpoint: it closes the records around a change of the next
    /// pages from below (a leaf with no record of its own)
    pub last_delivery: Option<u64>,
    /// how the reads it and the pages kept with it came from were made: each one's agreement setting and its sources, by an
    /// identifier that shows no URL (ARCH-POS-0031 "Read policy for delivery replay"). One the current policy would not take
    /// discards the checkpoint
    pub reads: BTreeSet<ReadBy>,
    /// under `CHAIN_DERIVED`: the labels whose deposit record says `excluded` as of the checkpoint (public words), for a
    /// note found below it, whose record is not read again (ZAP-0056 "Before showing")
    pub excluded: BTreeSet<String>,
    /// [`lines_digest`] of the scope's live and waiting lines at the commit
    pub lines_digest: String,
}

/// ZAP-0078's `linesDigest` over the live and waiting lines in ascending root position, each its record's and its entry's
/// stored text: keccak256 of `u64be(n)` and, for each, keccak256 of the one and of the other.
pub(crate) fn lines_digest<'a>(lines: impl ExactSizeIterator<Item = (&'a str, &'a str)>) -> String {
    let mut b = (lines.len() as u64).to_be_bytes().to_vec();
    for (record, entry) in lines {
        b.extend_from_slice(&scaas_ua::keccak256(record.as_bytes()));
        b.extend_from_slice(&scaas_ua::keccak256(entry.as_bytes()));
    }
    crate::text::hex(&scaas_ua::keccak256(&b))
}

fn frontier_text(f: &[W; DEPTH]) -> Vec<String> {
    f.iter().map(|w| crate::text::hex(w)).collect()
}

fn frontier_of(v: &[String]) -> Result<[W; DEPTH], SdkError> {
    let ws = v
        .iter()
        .map(|t| {
            crate::text::unhex(t)
                .ok()
                .and_then(|b| W::try_from(b).ok())
                .ok_or(SdkError::VaultFormat)
        })
        .collect::<Result<Vec<W>, SdkError>>()?;
    ws.try_into().map_err(|_| SdkError::VaultFormat)
}

impl Checkpoint {
    /// The checkpoint of a final read at `mark`, with its coverage and evidence.
    pub(crate) fn of(
        mark: &Mark,
        coverage: BTreeMap<String, u64>,
        evidence: BTreeMap<String, String>,
    ) -> Checkpoint {
        let c = &mark.cursor;
        Checkpoint {
            number: mark.number,
            hash: crate::text::hex(&mark.hash),
            epoch: c.epoch,
            next: c.tree.next,
            frontier: frontier_text(&c.tree.frontier),
            delivery: c.delivery,
            assoc_next: c.assoc.next,
            assoc_frontier: frontier_text(&c.assoc.frontier),
            deposit: c.deposit,
            spend: c.spend,
            account: false,
            coverage,
            evidence,
            last_delivery: None,
            reads: BTreeSet::new(),
            excluded: BTreeSet::new(),
            lines_digest: lines_digest(std::iter::empty()),
        }
    }

    /// Its block and cursor, for [`super::pool_read::final_resume`].
    pub(crate) fn mark(&self) -> Result<Mark, SdkError> {
        Ok(Mark {
            number: self.number,
            hash: crate::text::unhex(&self.hash)
                .ok()
                .and_then(|b| W::try_from(b).ok())
                .ok_or(SdkError::VaultFormat)?,
            cursor: Cursor {
                tree: TreeState {
                    next: self.next,
                    frontier: frontier_of(&self.frontier)?,
                },
                delivery: self.delivery,
                assoc: TreeState {
                    next: self.assoc_next,
                    frontier: frontier_of(&self.assoc_frontier)?,
                },
                epoch: self.epoch,
                deposit: self.deposit,
                spend: self.spend,
            },
        })
    }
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

pub(crate) fn session<T>(
    sdk: &Sdk,
    seed: &str,
    f: impl FnOnce(&mut BTreeMap<String, String>) -> T,
) -> T {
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
    replace(sdk, seed, scope, name, |_| Ok((sealed.to_owned(), ()))).await
}

/// Keeps as `name` the sealed text `f` makes of the one kept there (`None`: none), one read and write of it at a time, and
/// returns what `f` returns beside it; `f` refusing, nothing is written. A store may have one lock for every name
/// (`MemoryStore`, an app's own): whoever holds one takes no second, so a caller never locks around these calls.
pub(crate) async fn replace<T>(
    sdk: &Sdk,
    seed: &str,
    scope: &Scope,
    name: &Name,
    f: impl Fn(Option<&str>) -> Result<(String, T), SdkError>,
) -> Result<T, SdkError> {
    let item = item_name(scope, name)?;
    if hidden(sdk, seed) {
        return session(sdk, seed, |s| {
            let (sealed, out) = f(s.get(&item).map(String::as_str))?;
            s.insert(item, sealed);
            Ok(out)
        });
    }
    let _held = sdk.store.lock(index_name(scope)).await.map_err(io)?;
    let mut done = None;
    for _ in 0..RETRIES {
        let was = read::<Item>(sdk, &item).await?;
        let (sealed, out) = f(was.as_ref().map(|(i, _)| i.v.as_str()))?;
        let prev = was.map(|(_, rev)| rev);
        let it = Item {
            rev: prev.map_or(1, |r| r.saturating_add(1)),
            v: sealed,
        };
        match write(sdk, &item, prev, &it).await {
            Err(StoreError::Conflict) => continue,
            r => {
                r.map_err(io)?;
                done = Some(out);
                break;
            }
        }
    }
    let out = done.ok_or(SdkError::StoreConflict)?;
    let text = name.text()?;
    with_index(sdk, scope, |n| {
        n.insert(text.clone());
    })
    .await?;
    Ok(out)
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
                .filter(|k| k != "index")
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

/// The scope's stored state for tier `tier`: its checkpoint and the revision it was read at, which a [`commit`] names as
/// its base.
pub(crate) async fn checkpoint(
    sdk: &Sdk,
    seed: &str,
    scope: &Scope,
    tier: &str,
) -> Result<(Option<Checkpoint>, Option<u64>), SdkError> {
    let hid = hidden(sdk, seed);
    if !hid {
        // the anchor rule before the stored revision is read (a write that failed after publishing it)
        sdk.store.settle().await.map_err(io)?;
    }
    let ix = if hid {
        session(sdk, seed, |s| s.get(&index_name(scope)).cloned())
            .map(|t| serde_json::from_str::<Index>(&t).map_err(|_| SdkError::VaultFormat))
            .transpose()?
            .map(|ix| {
                let r = ix.rev;
                (ix, r)
            })
    } else {
        read::<Index>(sdk, &index_name(scope)).await?
    };
    Ok(match ix {
        None => (None, None),
        Some((mut ix, rev)) => (ix.ckpts.remove(tier), Some(rev)),
    })
}

/// One scan's result for tier `tier` of `scope`: the items `staged` (new or replaced) and `removed`, and the checkpoint
/// `next` in place of the stored one.
pub(crate) struct Commit<'a> {
    pub tier: &'a str,
    pub base: Option<u64>,
    pub staged: &'a [(Name, String)],
    pub removed: &'a [Name],
    pub next: Checkpoint,
}

/// Publishes `c` (ARCH-POS-0031 "Storage failure"): every staged item written first; then the names, the checkpoint
/// and its coverage together, by revision against `c.base` (another revision: `StoreConflict`, nothing published);
/// then the removed items deleted. A failed write is returned by name: before publication the previous revision stays
/// in force; after it the new one may stand, and the caller reads [`checkpoint`] again before any retry. A hidden
/// set keeps the same order in its session.
pub(crate) async fn commit(
    sdk: &Sdk,
    seed: &str,
    scope: &Scope,
    c: Commit<'_>,
) -> Result<(), SdkError> {
    let staged = c
        .staged
        .iter()
        .map(|(n, v)| Ok((item_name(scope, n)?, n.text()?, v)))
        .collect::<Result<Vec<_>, SdkError>>()?;
    let removed = c
        .removed
        .iter()
        .map(|n| Ok((item_name(scope, n)?, n.text()?)))
        .collect::<Result<Vec<_>, SdkError>>()?;
    let publish = |ix: &mut Index| {
        for (_, t, _) in &staged {
            ix.names.insert(t.clone());
        }
        for (_, t) in &removed {
            ix.names.remove(t);
        }
        ix.ckpts.insert(c.tier.to_owned(), c.next.clone());
        ix.rev = ix.rev.saturating_add(1);
    };
    if hidden(sdk, seed) {
        let key = index_name(scope);
        return session(sdk, seed, |s| {
            let mut ix = match s.get(&key) {
                Some(t) => serde_json::from_str::<Index>(t).map_err(|_| SdkError::VaultFormat)?,
                None => Index::default(),
            };
            if s.get(&key).map(|_| ix.rev) != c.base {
                return Err(SdkError::StoreConflict);
            }
            for (k, _, v) in &staged {
                s.insert(k.clone(), (*v).clone());
            }
            publish(&mut ix);
            s.insert(
                key,
                serde_json::to_string(&ix).map_err(|_| SdkError::Internal)?,
            );
            for (k, _) in &removed {
                s.remove(k);
            }
            Ok(())
        });
    }
    let _held = sdk.store.lock(index_name(scope)).await.map_err(io)?;
    for (k, _, v) in &staged {
        let prev = read::<Item>(sdk, k).await?.map(|(_, rev)| rev);
        let it = Item {
            rev: prev.map_or(1, |r| r.saturating_add(1)),
            v: (*v).clone(),
        };
        write(sdk, k, prev, &it).await.map_err(io)?;
    }
    let name = index_name(scope);
    let (mut ix, prev) = match read::<Index>(sdk, &name).await? {
        Some((ix, rev)) => (ix, Some(rev)),
        None => (Index::default(), None),
    };
    if prev != c.base {
        return Err(SdkError::StoreConflict);
    }
    publish(&mut ix);
    write(sdk, &name, prev, &ix).await.map_err(io)?;
    for (k, _) in &removed {
        sdk.store.delete(k.clone()).await.map_err(io)?;
    }
    Ok(())
}

/// The most positions of one item of kept pages.
const SEGMENT: usize = 4_096;

/// The kept pages below a checkpoint: each leaf word, and each spend record's `nf`, record word and `withdrawMemos[nf]`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Kept {
    pub leaves: Vec<W>,
    pub spends: Vec<[W; 3]>,
}

fn pages_item(spends: bool, from: u64, words: &[W], width: usize) -> (Name, String) {
    use base64::Engine;
    let b = words.concat();
    let hash = crate::text::hex(&scaas_ua::keccak256(&b));
    (
        Name::Pages {
            spends,
            from,
            to: from + (words.len() / width) as u64,
            hash: hash.trim_start_matches("0x").to_owned(),
        },
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(b),
    )
}

/// The kept pages among `names`, whole: `None` when the items are missing, changed, or do not hold exactly the leaves
/// `0..next` and the spend records `0..spend` (ZAP-0078: a store fault, taken as a digest mismatch).
// ponytail: read whole at every scan (0.13 MB per 1,000 spends); per item when a pool passes ~10^6 records
pub(crate) async fn kept_pages(
    sdk: &Sdk,
    seed: &str,
    scope: &Scope,
    names: &[Name],
    next: u64,
    spend: u64,
) -> Result<Option<Kept>, SdkError> {
    use base64::Engine;
    let mut out = [vec![], vec![]];
    for (words, spends, count, width) in [(0, false, next, 1), (1, true, spend, 3)] {
        let mut items: Vec<(u64, &Name)> = names
            .iter()
            .filter_map(|n| match n {
                Name::Pages {
                    spends: s, from, ..
                } if *s == spends => Some((*from, n)),
                _ => None,
            })
            .collect();
        items.sort_by_key(|(f, _)| *f);
        let Some(all) = out.get_mut(words) else {
            return Err(SdkError::Internal);
        };
        for (from, n) in items {
            let Some(text) = get(sdk, seed, scope, n).await? else {
                return Ok(None);
            };
            let Ok(b) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(&text) else {
                return Ok(None);
            };
            let ws: Vec<W> = b.chunks(32).filter_map(|c| W::try_from(c).ok()).collect();
            if from != (all.len() / width) as u64 || pages_item(spends, from, &ws, width).0 != *n {
                return Ok(None);
            }
            all.extend(ws);
        }
        if all.len() as u64 != count * width as u64 {
            return Ok(None);
        }
    }
    let [leaves, spends] = out;
    Ok(Some(Kept {
        leaves,
        spends: spends.as_chunks::<3>().0.to_vec(),
    }))
}

impl Kept {
    /// The items that keep `leaves` and `spends` after these: the short last item of each list written again longer under
    /// a new name, and the names it replaces.
    pub(crate) fn extend(
        &mut self,
        leaves: &[W],
        spends: &[[W; 3]],
        names: &[Name],
    ) -> (Vec<(Name, String)>, Vec<Name>) {
        let (l0, s0) = (self.leaves.len(), self.spends.len());
        self.leaves.extend_from_slice(leaves);
        self.spends.extend_from_slice(spends);
        let (mut staged, mut removed) = (vec![], vec![]);
        for (spends, was, now) in [
            (false, l0, self.leaves.len()),
            (true, s0, self.spends.len()),
        ] {
            if was == now {
                continue;
            }
            let from = was - was % SEGMENT;
            removed.extend(names.iter().filter(|n| matches!(n, Name::Pages { spends: s, from: f, .. } if *s == spends && *f == from as u64)).cloned());
            for at in (from..now).step_by(SEGMENT) {
                let end = now.min(at + SEGMENT);
                staged.push(if spends {
                    let ws = self.spends.get(at..end).unwrap_or_default().concat();
                    pages_item(true, at as u64, &ws, 3)
                } else {
                    let ws = self.leaves.get(at..end).unwrap_or_default();
                    pages_item(false, at as u64, ws, 1)
                });
            }
        }
        (staged, removed)
    }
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
pub(crate) mod tests;

#[cfg(test)]
#[path = "pool_ckpt_tests.rs"]
pub(crate) mod ckpt_tests;
