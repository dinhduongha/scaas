// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool's sealed records (Zether anonymity L4 Task 5; ZAP-0078 "Kept"; ZAP-0059's cache rule; the L3 plan's
//! controller call 12): the container, never the seal. `ua-rs` seals every kept entry and record on its own under the
//! handle's keys (ZAP-0074 "The SDK's own records"); the SDK keeps the sealed text it is given under the item's scope
//! and name, hands it back to the facade sealed, and holds no sealing key.
//!
//! - **Where.** A [`Shelf`], chosen once by the call that opened the set. A seed's main set: one `SecureStore` item per
//!   entry or record, and per scope an index item that says which item holds which name. A name kept again goes to a new
//!   item, and the index written by revision (`put_if`) puts it in place: until then, and after a write that failed, the
//!   earlier bytes stand. A hidden set (CLI-SDK-0004): the session only, dropped when its seed locks, refused
//!   (`WalletLocked`) from then on: no item, no index, no `sdk.state` write.
//! - **An item's name** is 32 hex digits and says nothing (owner 2026-12-25): random, or for the two items found without an
//!   index, a scope's index and its head, given by the wallet's key.
//! - **The index** is one record, sealed by `ua-rs` under the spend handle of the wallet that opened the set: the names (a
//!   line's root and position, a label) and the checkpoints. Beside it rests its head, sealed the same way: the store's
//!   random id, and the revision and hash of the last index. An index that does not open, of another scope or store, older
//!   than the head or without one is `PoolIndexRefused`, never used and never taken as empty. What the chain gives, the
//!   next scan writes again from position 0 under a new index; the UA's own list begins again with the confirmation. A
//!   store put back whole, the head with it, is not told from itself: that needs a user profile's anchor.
//! - **Its ranges.** The index holds the lowest [`RANGE`] names itself; the others rest in sealed items of their own, each a
//!   range of the names in order, that the index names. A range is written once: one whose names changed goes to a new item
//!   under a new random name before the index that names it, and the old one is deleted after, so a stop between any two
//!   writes leaves the index before or the one after, whole. A range lost or not the one named is the index refused. A
//!   reader of the device sees more items, about one for each 2,048 to 4,096 names, and which are written together.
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
use crate::vault::{io, OpenSeed, StoreError, StorePolicy};
use crate::{Sdk, SdkError};
use scaas_rpc::pool::ReadBy;
use scaas_ua::facade::zether_pool::tree::{TreeState, DEPTH};
use scaas_ua::wallet::{Error, Wallet, ZetherPoolSpend, POOL_KEPT_MAX};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError};

/// A pool's items' scope (ZAP-0078): one pool of one UA, or the UA as a whole (ZAP-0074's record scope 1: no chain, no
/// token; the dedication list and a cosigner's role-2 attestations, the spend handle's only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Scope {
    Pool {
        chain_uid: W,
        ua: W,
        token: [u8; 20],
    },
    /// one pool as an imported view handle reads it (ZAP-0087): its tier, and the version of a per-version handle (none:
    /// the shared one, another scope than version 0's). Its records are sealed under its own keys, and its lines and checkpoint are not the spend handle's
    View {
        chain_uid: W,
        ua: W,
        token: [u8; 20],
        tier: u8,
        version: Option<u64>,
    },
    Ua {
        ua: W,
    },
}

impl Scope {
    /// The scope's fields, as its index's name takes them.
    fn bytes(&self) -> Vec<u8> {
        let mut b = b"scaas-sdk/zether-pool/scope/1".to_vec();
        match self {
            Scope::Pool {
                chain_uid,
                ua,
                token,
            } => b.extend([&[1u8][..], chain_uid, ua, token].concat()),
            Scope::View {
                chain_uid,
                ua,
                token,
                tier,
                version,
            } => {
                b.extend([2, *tier, u8::from(version.is_some())]);
                b.extend(version.unwrap_or(0).to_be_bytes());
                b.extend([&chain_uid[..], ua, token].concat());
            }
            Scope::Ua { ua } => b.extend([&[3u8][..], ua].concat()),
        }
        b
    }
}

/// What an item holds, as its index names it.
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
    /// the excluded labels as of the checkpoint (public words), by their content's hash
    Labels(String),
    /// kept pages of the list `of`, its positions `from..to`, by their content's hash
    Pages {
        of: List,
        from: u64,
        to: u64,
        hash: String,
    },
}

/// A list whose pages below the checkpoint are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum List {
    /// each leaf word
    Leaves,
    /// each spend record's `nf`, record word and `withdrawMemos[nf]`
    Spends,
    /// each deposit's label, its depositor, its record's third word with `excluded` cleared, and its `ref`
    Deposits,
}

impl List {
    /// Its letter in a name, and the words of one position.
    fn of(self) -> (&'static str, usize) {
        match self {
            List::Leaves => ("l", 1),
            List::Spends => ("s", 3),
            List::Deposits => ("d", 4),
        }
    }
}

impl Name {
    /// Whether a scan writes it: every item but the records other calls keep (ZAP-0074's types, a line's two excepted).
    fn scanned(&self) -> bool {
        let Name::Record { kind, .. } = self else {
            return true;
        };
        [
            super::pool_notes::DEPOSIT_RECORD,
            super::pool_notes::LINE_RECORD,
        ]
        .contains(kind)
    }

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
            Name::Pages { of, from, to, hash } if ok(hash) => {
                Ok(format!("{}.{from}.{to}.{hash}", of.of().0))
            }
            Name::AspList { root, hash } => {
                let x = |w: &W| crate::text::hex(w).trim_start_matches("0x").to_owned();
                Ok(format!("a.{}.{}", x(root), x(hash)))
            }
            Name::Labels(h) if ok(h) => Ok(format!("x.{h}")),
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
            (k @ ("l" | "s" | "d"), Some(f), Some(t), Some(h)) => Some(Name::Pages {
                of: match k {
                    "l" => List::Leaves,
                    "s" => List::Spends,
                    _ => List::Deposits,
                },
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
            ("x", Some(h), None, None) => Some(Name::Labels(h.into())),
            ("o", Some(h), None, None) => Some(Name::Outgoing(h.into())),
            ("r", Some(k), Some(key), None) => Some(Name::Record {
                kind: k.parse().ok()?,
                key: key.into(),
            }),
            _ => None,
        }
    }
}

/// How many times a write read again after a conflicting one tries before `StoreConflict`.
const RETRIES: usize = 3;
/// [`Stored::base`] of a scan that found the index refused: its commit begins another.
const LOST: u64 = u64::MAX;

fn digits(b: &[u8]) -> String {
    crate::text::hex(b).trim_start_matches("0x").to_owned()
}

/// Where one call keeps a scope's items, and the scope: chosen once, from the open set the call holds, and handed to every
/// read and write of it. A hidden set's is its session's to the end: after its lock each is `WalletLocked`, never the
/// persistent store.
#[derive(Clone)]
pub(crate) struct Shelf<'a> {
    sdk: &'a Sdk,
    /// the hidden set's id; none: the main set's items in the store
    hidden: Option<String>,
    /// what a hidden set's names begin with in its session
    prefix: String,
    /// what seals the index: the spend handle of the wallet that opened the set, for an imported view handle's items too
    key: Arc<ZetherPoolSpend>,
    /// the UA's scope (ZAP-0074's record scope 1)
    of_ua: bool,
    /// the names of the scope's index and of its head
    pub(crate) index: String,
    head: String,
}

impl<'a> Shelf<'a> {
    /// Whether these are a hidden set's: nothing of it leaves its session, no event either.
    pub(crate) fn hidden(&self) -> bool {
        self.hidden.is_some()
    }

    /// The items of `scope` of the open set `set`, which `id` named. `WalletLocked`: it is no longer the set of that name.
    pub(crate) fn of(
        sdk: &'a Sdk,
        id: &str,
        set: &Arc<OpenSeed>,
        scope: &Scope,
    ) -> Result<Shelf<'a>, SdkError> {
        let same = |s: &Arc<OpenSeed>| Arc::ptr_eq(s, set);
        let hidden = {
            let hidden = sdk.hidden.lock().unwrap_or_else(PoisonError::into_inner);
            match hidden.get(id) {
                Some((_, s)) if same(s) => Some(id.to_owned()),
                None if same(&sdk.open_seed(id)?) => None,
                _ => return Err(locked()),
            }
        };
        let at = Shelf::with(sdk, hidden, &set.wallet, scope)?;
        let opened = sdk.pool_opened.lock();
        let mut opened = opened.unwrap_or_else(PoisonError::into_inner);
        opened.insert((id.to_owned(), *scope));
        Ok(at)
    }

    fn with(
        sdk: &'a Sdk,
        hidden: Option<String>,
        wallet: &Wallet,
        scope: &Scope,
    ) -> Result<Shelf<'a>, SdkError> {
        let (key, of_ua) = match *scope {
            Scope::Pool {
                chain_uid,
                ua,
                token,
            }
            | Scope::View {
                chain_uid,
                ua,
                token,
                ..
            } => (wallet.zether_pool_spend(ua, chain_uid, token)?, false),
            Scope::Ua { ua } => (wallet.zether_pool_spend(ua, [0; 32], [0; 20])?, true),
        };
        let of = scope.bytes();
        let name = |what: &[u8]| -> Result<String, SdkError> {
            Ok(digits(&key.store_name(&[what, &of].concat())?))
        };
        let (index, head) = (name(b"index/")?, name(b"head/")?);
        #[cfg(test)]
        by_id::found(&index, &head);
        Ok(Shelf {
            sdk,
            hidden,
            prefix: format!("{}.", digits(&scaas_ua::keccak256(&of))),
            key: Arc::new(key),
            of_ua,
            index,
            head,
        })
    }

    /// The key of a hidden set's index in its session.
    fn session_index(&self) -> String {
        format!("{}index", self.prefix)
    }

    /// `v` sealed as revision `rev` of the item `name` of the store `store`.
    fn bind<T: serde::Serialize>(
        &self,
        name: &str,
        rev: u64,
        store: &str,
        v: T,
    ) -> Result<Item, SdkError> {
        let plain = super::pool::json_bytes(&Bound {
            of: name.to_owned(),
            rev,
            store: store.to_owned(),
            v,
        })?;
        let v = self.key.seal_index(self.of_ua, &plain)?;
        Ok(Item { rev, v })
    }

    /// The sealed item `name` and its sealed text; `PoolIndexRefused`: not one this wallet sealed as that item.
    async fn bound<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
    ) -> Result<Option<(Bound<T>, String)>, SdkError> {
        let i: Item = match read(self.sdk, name).await {
            Ok(None) => return Ok(None),
            Ok(Some((i, _))) => i,
            Err(SdkError::VaultFormat) => return Err(SdkError::PoolIndexRefused),
            Err(e) => return Err(e),
        };
        let plain = match self.key.open_index(self.of_ua, &i.v) {
            Ok(p) => p,
            Err(Error::Aead | Error::Argument) => return Err(SdkError::PoolIndexRefused),
            Err(e) => return Err(e.into()),
        };
        let b: Bound<T> = serde_json::from_slice(&plain).map_err(|_| SdkError::PoolIndexRefused)?;
        match b.of == name && b.rev == i.rev {
            true => Ok(Some((b, i.v))),
            false => Err(SdkError::PoolIndexRefused),
        }
    }

    /// `f` on the hidden set's items, by `<prefix><name>`; `WalletLocked` once the set is locked.
    fn session<T>(
        &self,
        id: &str,
        f: impl FnOnce(&mut BTreeMap<String, String>) -> T,
    ) -> Result<T, SdkError> {
        // held to the end: a lock drops the items under it
        let h = self
            .sdk
            .hidden
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !h.contains_key(id) {
            return Err(locked());
        }
        let s = self.sdk.pool_session.lock();
        let mut s = s.unwrap_or_else(PoisonError::into_inner);
        Ok(f(s.entry(id.to_owned()).or_default()))
    }
}

fn locked() -> SdkError {
    SdkError::Ua(Error::WalletLocked)
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    rev: u64,
    v: String,
}

/// What an index or a head seals: its own name and revision, and the random id of the store it was written in.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Bound<T> {
    of: String,
    rev: u64,
    store: String,
    v: T,
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Index {
    /// each name below the ranges and the item that holds it
    names: BTreeMap<String, String>,
    /// the items that hold the ranges above
    #[serde(default)]
    ranges: Vec<String>,
    /// each handle tier's checkpoint (ZAP-0056: one; a discarded one rereads from position 0) as its handle sealed it,
    /// published with the names it covers
    #[serde(default)]
    ckpts: BTreeMap<String, String>,
    /// raised by every write a scan reads ([`Name::scanned`]): what a [`commit`] compares, so a request issued while a scan
    /// reads costs it nothing
    #[serde(default)]
    scans: u64,
}

/// A final checkpoint (ZAP-0056 "Checkpoints"; ARCH-POS-0031 "Delivery coverage"): the final block it was read at
/// (number and hash), the reader's cursor after it with its `assocEpoch`, and per verified payment KEM key the
/// contiguous delivery prefix processed with the evidence of the records tried. Public chain data and the holder's own
/// key hashes, sealed under the handle's key like every record; kept with the scope's names, committed with them (a revision
/// of the index).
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
    /// the delivery records tried, as a chain (ARCH-POS-0031): after how many of them -> its value there, at the last of them
    /// and at each prefix `coverage` names: as many as the versions, never as the records
    pub evidence: BTreeMap<u64, String>,
    /// `family:version:kemPkHash` of the listed versions whose key is not this handle's (another seed's of a group UA)
    pub skipped: BTreeSet<String>,
    /// the leaf index of the last delivery record below the checkpoint: it closes the records around a change of the next
    /// pages from below (a leaf with no record of its own)
    pub last_delivery: Option<u64>,
    /// how the reads it and the pages kept with it came from were made: each one's agreement setting and its sources, by an
    /// identifier that shows no URL (ARCH-POS-0031 "Read policy for delivery replay"). One the current policy would not take
    /// discards the checkpoint
    pub reads: BTreeSet<ReadBy>,
    /// under `CHAIN_DERIVED`: the hash of the kept labels ([`Name::Labels`]) whose deposit record says `excluded` as of the
    /// checkpoint (public words), for a note found below it, whose record is not read again (ZAP-0056 "Before showing")
    pub excluded: Option<String>,
    /// the end of the token's pause at the block (unix seconds), past or not; none: not paused
    pub paused_until: Option<u64>,
    /// the highest `k` a received note used, per payment KEM version, a note a ragequit ended since included: the default
    /// of the next request (ZAP-0077 "a restore never issues a paid `k` again")
    pub used: BTreeMap<u64, u32>,
    /// [`lines_digest`] of the scope's live and waiting lines at the commit
    pub lines_digest: String,
    /// [`names_digest`] of the scope at the commit
    pub names_digest: String,
}

/// The digest of the names among `texts` that say what is kept in clear: the pages, ASP lists and labels, each named by its
/// content's hash, and the marks. With it the sealed checkpoint answers for them all.
pub(crate) fn names_digest<'a>(texts: impl Iterator<Item = &'a str>) -> String {
    let clear = |t: &&str| matches!(t.split('.').next(), Some("l" | "s" | "d" | "u" | "a" | "x"));
    let set: BTreeSet<&str> = texts.filter(clear).collect();
    let b: Vec<u8> = set
        .iter()
        .flat_map(|t| [t.as_bytes(), b"\n"])
        .flatten()
        .copied()
        .collect();
    crate::text::hex(&scaas_ua::keccak256(&b))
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
        evidence: BTreeMap<u64, String>,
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
            skipped: BTreeSet::new(),
            last_delivery: None,
            reads: BTreeSet::new(),
            excluded: None,
            paused_until: None,
            used: BTreeMap::new(),
            lines_digest: lines_digest(std::iter::empty()),
            names_digest: names_digest(std::iter::empty()),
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

/// The scopes whose items this session opened, each with the seed that did: how a call that names an operation alone finds
/// the wallet that keeps its choice.
pub(crate) type Opened = std::collections::HashSet<(String, Scope)>;

/// Drops a hidden set's session items (at its seed's lock), and with them every trace of what it opened.
pub(crate) fn drop_session(sdk: &Sdk, seed: &str) {
    sdk.pool_opened
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|(s, _)| s != seed);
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

/// The most names of the index's own record and of each range: under 1 MiB sealed.
// ponytail: the index lists its ranges in 35 bytes each, so its own 11 MiB is met at about 3 * 10^5 ranges, some 6 * 10^8 names
// of ranges half full, each name an item of the store (terabytes); a second level of ranges if a store ever holds that
const RANGE: usize = 4_096;

/// A range of a scope's names above the index's own.
struct Range {
    /// the item that holds it as it is; none: changed since it was read
    item: Option<String>,
    names: BTreeMap<String, String>,
}

/// The scope's index as stored, its revision, the store's id and the head's revision (none, empty: none yet).
#[derive(Default)]
struct Held {
    ix: Index,
    /// its ranges, each by a bound no name of it is below and every name before it is
    ranges: BTreeMap<String, Range>,
    /// the items of ranges changed since they were read
    gone: Vec<String>,
    prev: Option<u64>,
    store: String,
    head: Option<u64>,
}

impl Held {
    /// The names `t` is or would be among, about to change.
    fn among(&mut self, t: &str) -> &mut BTreeMap<String, String> {
        use std::ops::Bound::{Included, Unbounded};
        let mut above = self.ranges.range_mut::<str, _>((Unbounded, Included(t)));
        match above.next_back() {
            Some((_, r)) => {
                self.gone.extend(r.item.take());
                &mut r.names
            }
            None => &mut self.ix.names,
        }
    }

    fn insert(&mut self, t: String, item: String) -> Option<String> {
        self.among(&t).insert(t, item)
    }

    fn remove(&mut self, t: &str) -> Option<String> {
        self.among(t).remove(t)
    }

    /// Every name and its item.
    fn names(&mut self) -> BTreeMap<String, String> {
        let mut all = std::mem::take(&mut self.ix.names);
        for (_, mut r) in std::mem::take(&mut self.ranges) {
            all.append(&mut r.names);
        }
        all
    }

    /// No range over [`RANGE`] names, none empty.
    fn settle(&mut self) {
        self.ranges.retain(|_, r| !r.names.is_empty());
        loop {
            let over = self.ranges.values_mut().find(|r| r.names.len() > RANGE);
            let names = match over {
                Some(r) => {
                    self.gone.extend(r.item.take());
                    &mut r.names
                }
                None => &mut self.ix.names,
            };
            if names.len() <= RANGE {
                return;
            }
            let Some(mid) = names.keys().nth(names.len() / 2).cloned() else {
                return;
            };
            let names = names.split_off(&mid);
            self.ranges.insert(mid, Range { item: None, names });
        }
    }
}

fn hash(sealed: &str) -> String {
    digits(&scaas_ua::keccak256(sealed.as_bytes()))
}

/// The scope's index, under its lock. `PoolIndexRefused`: not the one its head tells of, nor a later one of the same store
/// (the head is written after the index).
async fn index(at: &Shelf<'_>) -> Result<Held, SdkError> {
    let head = at.bound::<String>(&at.head).await?;
    let ix = at.bound::<Index>(&at.index).await?;
    match (head, ix) {
        (None, None) => Ok(Held::default()),
        // the first index did not get there
        (Some((h, _)), None) if h.rev == 0 => Ok(Held {
            store: h.store,
            head: Some(0),
            ..Held::default()
        }),
        (Some((h, _)), Some((b, sealed)))
            if b.store == h.store
                && (b.rev > h.rev || (b.rev == h.rev && h.v == hash(&sealed))) =>
        {
            let mut ranges = BTreeMap::new();
            for item in &b.v.ranges {
                let r = at.bound::<BTreeMap<String, String>>(item).await?;
                let names = r.ok_or(SdkError::PoolIndexRefused)?.0.v;
                let from = names.keys().next().cloned();
                let item = Some(item.clone());
                ranges.insert(
                    from.ok_or(SdkError::PoolIndexRefused)?,
                    Range { item, names },
                );
            }
            Ok(Held {
                ix: b.v,
                ranges,
                gone: vec![],
                prev: Some(b.rev),
                store: h.store,
                head: Some(h.rev),
            })
        }
        _ => Err(SdkError::PoolIndexRefused),
    }
}

/// The next revision of an index, sealed with the heads around it before anything is written.
struct Next {
    /// a store's first index: the head that names its store, written before it
    first: Option<Item>,
    index: Item,
    prev: Option<u64>,
    head: Item,
    head_prev: Option<u64>,
    /// the items the index names that are to be written before it: its changed ranges, and what the caller adds
    fresh: Vec<(String, Item)>,
    /// the items of the ranges these replace, deleted after
    gone: Vec<String>,
}

fn next(at: &Shelf<'_>, o: &mut Held) -> Result<Next, SdkError> {
    let store = match o.head {
        Some(_) => o.store.clone(),
        None => random()?,
    };
    let first = match o.head {
        Some(_) => None,
        None => Some(at.bind(&at.head, 0, &store, "")?),
    };
    let rev = o.prev.unwrap_or(0).checked_add(1);
    let rev = rev.ok_or(SdkError::Internal)?;
    o.settle();
    let (mut fresh, mut ranges) = (vec![], vec![]);
    for r in o.ranges.values() {
        ranges.push(match &r.item {
            Some(item) => item.clone(),
            None => {
                let item = random()?;
                fresh.push((item.clone(), at.bind(&item, 1, &store, &r.names)?));
                item
            }
        });
    }
    o.ix.ranges = ranges;
    let index = at.bind(&at.index, rev, &store, &o.ix)?;
    let head = at.bind(&at.head, rev, &store, hash(&index.v))?;
    Ok(Next {
        first,
        index,
        prev: o.prev,
        head,
        head_prev: Some(o.head.unwrap_or(0)),
        fresh,
        gone: std::mem::take(&mut o.gone),
    })
}

/// `n` in the stored index's place, under its lock: every item it names first, none left when one fails or another index
/// came before; then the index; the head follows, best effort: until the next write brings it on, the index before this one
/// passes too, unless a range of it went.
async fn publish(at: &Shelf<'_>, n: &Next) -> Result<(), StoreError> {
    let fresh = async {
        for (item, i) in &n.fresh {
            write(at.sdk, item, None, i).await?;
        }
        match &n.first {
            Some(first) => write(at.sdk, &at.head, None, first).await,
            None => Ok(()),
        }
    };
    let ready = fresh.await;
    let r = match ready {
        Ok(()) => write(at.sdk, &at.index, n.prev, &n.index).await,
        _ => ready,
    };
    // an index whose write failed otherwise may stand: what it names stays
    if ready.is_err() || r == Err(StoreError::Conflict) {
        let all: Vec<String> = n.fresh.iter().map(|(i, _)| i.clone()).collect();
        discard(at.sdk, &all).await;
    }
    r?;
    let _ = write(at.sdk, &at.head, n.head_prev, &n.head).await;
    discard(at.sdk, &n.gone).await;
    Ok(())
}

/// A refused index dropped with its head, under its lock; one that is not refused stays. The items it named stay unread.
async fn dropped(at: &Shelf<'_>) -> Result<(), SdkError> {
    match index(at).await {
        Err(SdkError::PoolIndexRefused) => {}
        r => return r.map(drop),
    }
    for n in [&at.index, &at.head] {
        at.sdk.store.delete(n.clone()).await.map_err(io)?;
    }
    Ok(())
}

/// Begins again a scope whose index is refused, for a call that gives its records anew.
pub(crate) async fn begin_again(at: &Shelf<'_>) -> Result<(), SdkError> {
    if at.hidden() {
        return Ok(());
    }
    let _held = at.sdk.store.lock(at.index.clone()).await.map_err(io)?;
    dropped(at).await
}

fn random() -> Result<String, SdkError> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| SdkError::Internal)?;
    Ok(digits(&b))
}

/// Items no index names, deleted: what a write that did not get in place leaves. A failure leaves an item nobody reads.
// ponytail: a process killed between an item's write and the index's leaves one such item for good, a refused index all it
// named; a sweep needs a listing call `SecureStore` has not
async fn discard(sdk: &Sdk, items: &[String]) {
    for i in items {
        let _ = sdk.store.delete(i.clone()).await;
    }
}

/// Keeps the sealed text `sealed` as `name` on `at` (replacing an earlier one of that name).
pub(crate) async fn put(at: &Shelf<'_>, name: &Name, sealed: &str) -> Result<(), SdkError> {
    replace(at, name, |_| Ok((sealed.to_owned(), ()))).await
}

/// Keeps as `name` the sealed text `f` makes of the one kept there (`None`: none), one read and write of it at a time, and
/// returns what `f` returns beside it; `f` refusing, nothing is written. A store may have one lock for every name
/// (`MemoryStore`, an app's own): whoever holds one takes no second, so a caller never locks around these calls.
pub(crate) async fn replace<T>(
    at: &Shelf<'_>,
    name: &Name,
    f: impl Fn(Option<&str>) -> Result<(String, T), SdkError>,
) -> Result<T, SdkError> {
    let text = name.text()?;
    if let Some(id) = &at.hidden {
        let key = format!("{}{text}", at.prefix);
        return at.session(id, |s| {
            let (sealed, out) = f(s.get(&key).map(String::as_str))?;
            s.insert(key, sealed);
            Ok(out)
        })?;
    }
    let _held = at.sdk.store.lock(at.index.clone()).await.map_err(io)?;
    for _ in 0..RETRIES {
        let mut o = index(at).await?;
        let was = match o.among(&text).get(&text) {
            Some(i) => read::<Item>(at.sdk, i).await?,
            None => None,
        };
        let (v, out) = f(was.as_ref().map(|(i, _)| i.v.as_str()))?;
        let item = random()?;
        let old = o.insert(text.clone(), item.clone());
        o.ix.scans += u64::from(name.scanned());
        let mut n = next(at, &mut o)?;
        n.fresh.push((item, Item { rev: 1, v }));
        match publish(at, &n).await {
            Err(StoreError::Conflict) => continue,
            r => {
                r.map_err(io)?;
                if let Some(old) = old {
                    at.sdk.store.delete(old).await.map_err(io)?;
                }
                return Ok(out);
            }
        }
    }
    Err(SdkError::StoreConflict)
}

/// The sealed text kept as `name` on `at`.
pub(crate) async fn get(at: &Shelf<'_>, name: &Name) -> Result<Option<String>, SdkError> {
    stored(at).await?.get(name).await
}

/// Removes `name` (a stale entry the facade named, a record that ended).
pub(crate) async fn remove(at: &Shelf<'_>, name: &Name) -> Result<(), SdkError> {
    let text = name.text()?;
    if let Some(id) = &at.hidden {
        return at.session(id, |s| {
            s.remove(&format!("{}{text}", at.prefix));
        });
    }
    let _held = at.sdk.store.lock(at.index.clone()).await.map_err(io)?;
    for _ in 0..RETRIES {
        let mut o = index(at).await?;
        let Some(item) = o.remove(&text) else {
            return Ok(());
        };
        o.ix.scans += u64::from(name.scanned());
        match publish(at, &next(at, &mut o)?).await {
            Err(StoreError::Conflict) => continue,
            r => r.map_err(io)?,
        }
        return at.sdk.store.delete(item).await.map_err(io);
    }
    Err(SdkError::StoreConflict)
}

/// Every name kept on `at`.
pub(crate) async fn names(at: &Shelf<'_>) -> Result<Vec<Name>, SdkError> {
    stored(at).await?.names()
}

/// One revision of what a scope keeps: its names, its checkpoints, and the revision a [`commit`] names as its base. An
/// item replaced since is gone from it: a store fault to its reader, whose commit is refused.
pub(crate) struct Stored<'a> {
    at: &'a Shelf<'a>,
    /// each name and the item that holds it (a hidden set's: the key of its session)
    pub(crate) items: BTreeMap<String, String>,
    ckpts: BTreeMap<String, String>,
    pub base: u64,
    /// the index's store revision: how many writes the scope had
    #[cfg(test)]
    pub rev: Option<u64>,
}

/// What `at` keeps now. `PoolIndexRefused`: the index is not the wallet's last one of this store.
pub(crate) async fn stored<'a>(at: &'a Shelf<'a>) -> Result<Stored<'a>, SdkError> {
    if let Some(id) = &at.hidden {
        return at.session(id, |s| {
            let ix = s
                .get(&at.session_index())
                .map(|t| serde_json::from_str::<Index>(t));
            let ix = ix.transpose().map_err(|_| SdkError::VaultFormat)?;
            let ix = ix.unwrap_or_default();
            let items = s
                .keys()
                .filter_map(|k| Some((k.strip_prefix(&at.prefix)?.to_owned(), k.clone())))
                .filter(|(t, _)| t != "index")
                .collect();
            Ok(Stored {
                at,
                items,
                ckpts: ix.ckpts,
                base: ix.scans,
                #[cfg(test)]
                rev: None,
            })
        })?;
    }
    // the anchor rule before the stored revision is read (a write that failed after publishing it)
    at.sdk.store.settle().await.map_err(io)?;
    // the index and its head of one write
    let _held = at.sdk.store.lock(at.index.clone()).await.map_err(io)?;
    let mut o = index(at).await?;
    Ok(Stored {
        at,
        items: o.names(),
        ckpts: o.ix.ckpts,
        base: o.ix.scans,
        #[cfg(test)]
        rev: o.prev,
    })
}

/// [`stored`] for a scan, which takes nothing from a refused index and writes another: every list is read from position 0.
pub(crate) async fn stored_for_scan<'a>(at: &'a Shelf<'a>) -> Result<Stored<'a>, SdkError> {
    match stored(at).await {
        Err(SdkError::PoolIndexRefused) => Ok(Stored {
            at,
            items: BTreeMap::new(),
            ckpts: BTreeMap::new(),
            base: LOST,
            #[cfg(test)]
            rev: None,
        }),
        r => r,
    }
}

impl Stored<'_> {
    pub(crate) fn names(&self) -> Result<Vec<Name>, SdkError> {
        self.items
            .keys()
            .map(|t| Name::parse(t).ok_or(SdkError::VaultFormat))
            .collect()
    }

    /// The sealed text kept as `name`.
    pub(crate) async fn get(&self, name: &Name) -> Result<Option<String>, SdkError> {
        let Some(item) = self.items.get(&name.text()?) else {
            return Ok(None);
        };
        match &self.at.hidden {
            Some(id) => self.at.session(id, |s| s.get(item).cloned()),
            None => Ok(read::<Item>(self.at.sdk, item).await?.map(|(i, _)| i.v)),
        }
    }

    /// The checkpoint of the handle tier `tier`, as its handle sealed it.
    pub(crate) fn checkpoint(&self, tier: &str) -> Option<&str> {
        self.ckpts.get(tier).map(String::as_str)
    }

    /// [`names_digest`] of these names less `removed`, with `staged`.
    pub(crate) fn digest<'n>(
        &self,
        staged: impl Iterator<Item = &'n Name>,
        removed: impl Iterator<Item = &'n Name>,
    ) -> Result<String, SdkError> {
        let text = |n: &Name| n.text();
        let gone = removed.map(text).collect::<Result<BTreeSet<_>, _>>()?;
        let new = staged.map(text).collect::<Result<Vec<_>, _>>()?;
        let left = self.items.keys().filter(|t| !gone.contains(*t));
        Ok(names_digest(left.chain(&new).map(String::as_str)))
    }
}

/// One scan's result for tier `tier` of `scope`: the items `staged` (new or replaced) and `removed`, and the checkpoint
/// `next` in place of the stored one.
pub(crate) struct Commit<'a> {
    pub tier: &'a str,
    pub base: u64,
    pub staged: &'a [(Name, String)],
    pub removed: &'a [Name],
    /// the checkpoint, sealed by the handle whose scan it is
    pub next: &'a str,
}

/// Publishes `c` (ARCH-POS-0031 "Storage failure"): on `c.base` alone (another revision: `StoreConflict`, nothing
/// written; [`LOST`]: a refused index begun again); every staged item written first, beside the one it replaces; then the
/// names, the checkpoint and its coverage together, by revision; then the replaced and removed items deleted. A failed
/// write is returned by name: before
/// publication the previous revision stays in force, its items as they were; after it the new one may stand, and the
/// caller reads [`stored`] again before any retry. A hidden set's is one step of its session.
pub(crate) async fn commit(at: &Shelf<'_>, c: Commit<'_>) -> Result<(), SdkError> {
    let staged = c
        .staged
        .iter()
        .map(|(n, v)| Ok((n.text()?, v)))
        .collect::<Result<Vec<_>, SdkError>>()?;
    let removed = c
        .removed
        .iter()
        .map(Name::text)
        .collect::<Result<Vec<_>, SdkError>>()?;
    if let Some(id) = &at.hidden {
        return at.session(id, |s| {
            let ix = s
                .get(&at.session_index())
                .map(|t| serde_json::from_str::<Index>(t));
            let ix = ix.transpose().map_err(|_| SdkError::VaultFormat)?;
            let mut ix = ix.unwrap_or_default();
            if ix.scans != c.base {
                return Err(SdkError::StoreConflict);
            }
            ix.scans += 1;
            ix.ckpts.insert(c.tier.to_owned(), c.next.to_owned());
            let ix = serde_json::to_string(&ix).map_err(|_| SdkError::Internal)?;
            for t in &removed {
                s.remove(&format!("{}{t}", at.prefix));
            }
            s.extend(
                staged
                    .iter()
                    .map(|(t, v)| (format!("{}{t}", at.prefix), (*v).clone())),
            );
            s.insert(at.session_index(), ix);
            Ok(())
        })?;
    }
    let _held = at.sdk.store.lock(at.index.clone()).await.map_err(io)?;
    if c.base == LOST {
        dropped(at).await?;
    }
    let mut o = index(at).await?;
    if o.ix.scans != c.base && !(c.base == LOST && o.prev.is_none()) {
        return Err(SdkError::StoreConflict);
    }
    let (mut fresh, mut old) = (vec![], vec![]);
    for (t, v) in staged {
        let item = random()?;
        old.extend(o.insert(t, item.clone()));
        let v = v.clone();
        fresh.push((item, Item { rev: 1, v }));
    }
    old.extend(removed.iter().filter_map(|t| o.remove(t)));
    o.ix.ckpts.insert(c.tier.to_owned(), c.next.to_owned());
    o.ix.scans += 1;
    let mut n = next(at, &mut o)?;
    n.fresh.extend(fresh);
    match publish(at, &n).await {
        Err(StoreError::Conflict) => return Err(SdkError::StoreConflict),
        r => r.map_err(io)?,
    }
    // published: an item no index names any more, whose deletion failing takes nothing back
    discard(at.sdk, &old).await;
    Ok(())
}

/// The item of the excluded labels `set`, named by its content's hash.
pub(crate) fn labels_item(set: &BTreeSet<String>) -> (Name, String, String) {
    let text = set.iter().cloned().collect::<Vec<_>>().join(",");
    let hash = crate::text::hex(&scaas_ua::keccak256(text.as_bytes()));
    let hash = hash.trim_start_matches("0x").to_owned();
    (Name::Labels(hash.clone()), text, hash)
}

/// The excluded labels kept under `hash` (none: no label); `None`: missing or changed.
pub(crate) async fn labels(
    of: &Stored<'_>,
    hash: Option<&String>,
) -> Result<Option<BTreeSet<String>>, SdkError> {
    let Some(hash) = hash else {
        return Ok(Some(BTreeSet::new()));
    };
    let text = of.get(&Name::Labels(hash.clone())).await?;
    let set: Option<BTreeSet<String>> = text.map(|t| t.split(',').map(str::to_owned).collect());
    Ok(set.filter(|s| labels_item(s).2 == *hash))
}

/// The most positions of one item of kept pages.
const SEGMENT: usize = 4_096;

/// The kept pages below a checkpoint, each list as [`List`] says.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Kept {
    pub leaves: Vec<W>,
    pub spends: Vec<[W; 3]>,
    pub deposits: Vec<[W; 4]>,
}

/// How many positions of each list ([`Kept`]'s order).
pub(crate) type Counts = [usize; 3];

fn pages_item(of: List, from: u64, words: &[W]) -> (Name, String) {
    use base64::Engine;
    let b = words.concat();
    let hash = crate::text::hex(&scaas_ua::keccak256(&b));
    (
        Name::Pages {
            of,
            from,
            to: from + (words.len() / of.of().1) as u64,
            hash: hash.trim_start_matches("0x").to_owned(),
        },
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(b),
    )
}

/// The kept pages of `list` among `names`, whole: `None` as [`kept_pages`].
async fn kept_list(
    of: &Stored<'_>,
    names: &[Name],
    list: List,
    count: u64,
) -> Result<Option<Vec<W>>, SdkError> {
    use base64::Engine;
    let width = list.of().1;
    let mut items: Vec<(u64, &Name)> = names
        .iter()
        .filter_map(|n| match n {
            Name::Pages { of, from, .. } if *of == list => Some((*from, n)),
            _ => None,
        })
        .collect();
    items.sort_by_key(|(f, _)| *f);
    let mut all: Vec<W> = vec![];
    for (from, n) in items {
        let Some(text) = of.get(n).await? else {
            return Ok(None);
        };
        let Ok(b) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(&text) else {
            return Ok(None);
        };
        let ws: Vec<W> = b.chunks(32).filter_map(|c| W::try_from(c).ok()).collect();
        if from != (all.len() / width) as u64 || pages_item(list, from, &ws).0 != *n {
            return Ok(None);
        }
        all.extend(ws);
    }
    Ok(Some(all).filter(|a| a.len() as u64 == count * width as u64))
}

/// The kept pages among `names`, whole: `None` when the items are missing, changed, or do not hold exactly the leaves
/// `0..next`, the spend records `0..spend` and the deposits `0..deposit` (ZAP-0078: a store fault, taken as a digest mismatch).
// ponytail: read whole at every scan (0.13 MB per 1,000 spends); per item when a pool passes ~10^6 records
pub(crate) async fn kept_pages(
    of: &Stored<'_>,
    names: &[Name],
    [next, spend, deposit]: [u64; 3],
) -> Result<Option<Kept>, SdkError> {
    let Some(leaves) = kept_list(of, names, List::Leaves, next).await? else {
        return Ok(None);
    };
    let Some(spends) = kept_list(of, names, List::Spends, spend).await? else {
        return Ok(None);
    };
    let Some(deposits) = kept_list(of, names, List::Deposits, deposit).await? else {
        return Ok(None);
    };
    Ok(Some(Kept {
        leaves,
        spends: spends.as_chunks::<3>().0.to_vec(),
        deposits: deposits.as_chunks::<4>().0.to_vec(),
    }))
}

impl Kept {
    pub(crate) fn counts(&self) -> Counts {
        [self.leaves.len(), self.spends.len(), self.deposits.len()]
    }

    /// The items that keep what each list holds after its first `was` positions, which `names` keep: the short last item
    /// of each list written again longer under a new name, and the names it replaces.
    pub(crate) fn staged(&self, was: Counts, names: &[Name]) -> (Vec<(Name, String)>, Vec<Name>) {
        let (mut staged, mut removed) = (vec![], vec![]);
        let lists = [List::Leaves, List::Spends, List::Deposits];
        for ((list, was), now) in lists.into_iter().zip(was).zip(self.counts()) {
            if was == now {
                continue;
            }
            let from = was - was % SEGMENT;
            removed.extend(names.iter().filter(|n| matches!(n, Name::Pages { of, from: f, .. } if *of == list && *f == from as u64)).cloned());
            for at in (from..now).step_by(SEGMENT) {
                let r = at..now.min(at + SEGMENT);
                let ws = match list {
                    List::Leaves => self.leaves.get(r).unwrap_or_default().to_vec(),
                    List::Spends => self.spends.get(r).unwrap_or_default().concat(),
                    List::Deposits => self.deposits.get(r).unwrap_or_default().concat(),
                };
                staged.push(pages_item(list, at as u64, &ws));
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

/// The entries of `of` at `positions` or on the lines rooted at `roots`, after `after` (L3 controller call 12: only
/// those, never the set), within the facade's count per command.
pub(crate) async fn select(
    of: &Stored<'_>,
    positions: &[u64],
    roots: &[u64],
    after: Option<At>,
) -> Result<Selection, SdkError> {
    let (ps, rs): (BTreeSet<u64>, BTreeSet<u64>) = (
        positions.iter().copied().collect(),
        roots.iter().copied().collect(),
    );
    let mut hits: Vec<(At, Name)> = of
        .names()?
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
        if let Some(v) = of.get(&n).await? {
            out.entries.push((n, v));
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
#[path = "pool_by_id.rs"]
pub(crate) mod by_id;

#[cfg(test)]
#[path = "pool_store_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "pool_ckpt_tests.rs"]
pub(crate) mod ckpt_tests;
