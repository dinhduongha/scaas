// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a pool wallet keeps between calls, one implementation of both pools (ZAP-0078 "Kept" and its Change of 2026-12-25;
//! PQP-0117 and its Change of 2026-12-26): the container, never the seal. A [`Family`] is what differs: how a scope and an
//! item are named, and the `ua-rs` handle whose keys seal the index and name it. `ua-rs` seals every kept entry and record on
//! its own under the handle's keys; the SDK keeps the sealed text it is given under the item's scope and name, hands it back
//! to the facade sealed, and holds no sealing key.
//!
//! - **Where.** A [`Shelf`], chosen once by the call that opened the set. A seed's main set: one `SecureStore` item per
//!   entry or record, and per scope an index item that says which item holds which name. A name kept again goes to a new
//!   item, and the index written by revision (`put_if`) puts it in place: until then, and after a write that failed, the
//!   earlier bytes stand. A hidden set (CLI-SDK-0004): the session only, dropped when its seed locks, refused
//!   (`WalletLocked`) from then on: no item, no index, no `sdk.state` write.
//! - **An item's name** is 32 hex digits, a PQZ pool's after a `q` (the user profile's tree it goes to; a plain store shows as much by
//!   an item's length), and says nothing else (owner 2026-12-25): random, or for the two items found without an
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
//! - **The kept pages** (owner 2026-12-22: always kept): the public words below the checkpoint, the same for every reader, as
//!   items each named by its range and its content's keccak256, written in the checkpoint's commit and dropped with it.
//!
//! PQZ ≠ Zether: nothing but this container is shared. UNAUDITED.
// without the Zether pool: the PQZ pool's scan (PQZ L4 Task 10) calls the rest
#![cfg_attr(not(feature = "zether-anon"), allow(dead_code))]

use super::words::W;
use crate::vault::{io, OpenSeed, StoreError, StorePolicy};
use crate::{Sdk, SdkError};
use scaas_ua::wallet::{Error, Wallet};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError};
use zeroize::Zeroizing;

/// `t` as JSON, in a buffer cleared on drop and never regrown (a grown one leaves its earlier part uncleared on the
/// heap): a record's plaintext and a command that carries it.
pub(crate) fn json_bytes<T: serde::Serialize>(
    t: &T,
) -> Result<zeroize::Zeroizing<Vec<u8>>, SdkError> {
    struct Len(usize);
    impl std::io::Write for Len {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut n = Len(0);
    serde_json::to_writer(&mut n, t).map_err(|_| SdkError::Internal)?;
    let mut b = zeroize::Zeroizing::new(Vec::with_capacity(n.0));
    serde_json::to_writer(&mut *b, t).map_err(|_| SdkError::Internal)?;
    Ok(b)
}

/// A pool's items' scope (ZAP-0078, PQP-0117): one pool of one UA, or the UA as a whole (no chain, no token; the dedication
/// list and a cosigner's role-2 attestations, the spend handle's only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Scope {
    Pool {
        chain_uid: W,
        ua: W,
        token: [u8; 20],
    },
    /// one pool as an imported view handle reads it (ZAP-0087, PQP-0126): its tier, and the version of a per-version handle (none:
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
    /// The scope's fields, as its index's name takes them, after its family's `prefix`.
    fn bytes(&self, prefix: &[u8]) -> Vec<u8> {
        let mut b = prefix.to_vec();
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

/// A pool family's names and keys over the shared container.
pub(crate) trait Family: 'static {
    /// what a scope's bytes begin with
    const SCOPE: &'static [u8];
    /// what an item's name begins with: a user profile keeps each pool's items in a tree of its own (CLI-UPR-0019) and has
    /// only the name to tell them by
    const ITEM: &'static str;
    type Name: ItemName;
    /// the spend handle of the wallet that opened the set, at the scope
    type Key;
    fn key(wallet: &Wallet, scope: &Scope) -> Result<Self::Key, SdkError>;
    fn store_name(key: &Self::Key, of: &[u8]) -> Result<[u8; 16], SdkError>;
    fn seal(key: &Self::Key, plain: &[u8]) -> Result<String, SdkError>;
    fn open(key: &Self::Key, sealed: &str) -> Result<Zeroizing<Vec<u8>>, Error>;
}

/// The scopes whose items this session opened, each with the seed that did: how a call that names an operation alone finds
/// the wallet that keeps its choice.
pub(crate) type Opened = std::collections::HashSet<(String, Scope)>;

/// What an item holds, as its index names it: fields joined by `.`, the first one the kind's letter.
pub(crate) trait ItemName: Clone + Ord {
    /// `Argument` for a field no name takes.
    fn text(&self) -> Result<String, SdkError>;
    fn parse(s: &str) -> Option<Self>;
    /// whether a scan writes it: every item but the records other calls keep
    fn scanned(&self) -> bool;
    /// the kept pages of the list `of`, its positions `from..to`, by their content's hash
    fn pages(of: ListOf, from: u64, to: u64, hash: String) -> Self;
    /// the first position of kept pages of the list `of`
    fn pages_from(&self, of: ListOf) -> Option<u64>;
}

/// A list whose pages below the checkpoint are kept: its letter in a name, and the words of one position.
pub(crate) type ListOf = (&'static str, usize);

/// Whether `s` is a field of a name: ASCII letters, digits, `-`.
pub(super) fn field(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// How many times a write read again after a conflicting one tries before `StoreConflict`.
pub(super) const RETRIES: usize = 3;
/// [`Stored::base`] of a scan that found the index refused: its commit begins another.
pub(super) const LOST: u64 = u64::MAX;

pub(super) fn digits(b: &[u8]) -> String {
    crate::text::hex(b).trim_start_matches("0x").to_owned()
}

/// The open set `id` names: a seed's main set, or a hidden set of this session (CLI-SDK-0004). `WalletLocked`.
pub(crate) fn open_set(sdk: &Sdk, id: &str) -> Result<Arc<OpenSeed>, SdkError> {
    sdk.open_seed(id).or_else(|e| {
        sdk.hidden
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .map(|(_, s)| s.clone())
            .ok_or(e)
    })
}

/// Where one call keeps a scope's items, and the scope: chosen once, from the open set the call holds, and handed to every
/// read and write of it. A hidden set's is its session's to the end: after its lock each is `WalletLocked`, never the
/// persistent store.
#[derive(Clone)]
pub(crate) struct Shelf<'a, F: Family> {
    sdk: &'a Sdk,
    /// the hidden set's id; none: the main set's items in the store
    hidden: Option<String>,
    /// what a hidden set's names begin with in its session
    prefix: String,
    /// what seals the index: the spend handle of the wallet that opened the set, for an imported view handle's items too
    pub(super) key: Arc<F::Key>,
    /// the names of the scope's index and of its head
    pub(crate) index: String,
    pub(super) head: String,
}

impl<'a, F: Family> Shelf<'a, F> {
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
    ) -> Result<Shelf<'a, F>, SdkError> {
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
        drop(opened);
        Ok(at)
    }

    pub(super) fn with(
        sdk: &'a Sdk,
        hidden: Option<String>,
        wallet: &Wallet,
        scope: &Scope,
    ) -> Result<Shelf<'a, F>, SdkError> {
        let (key, of) = (F::key(wallet, scope)?, scope.bytes(F::SCOPE));
        let name = |what: &[u8]| -> Result<String, SdkError> {
            let n = F::store_name(&key, &[what, &of].concat())?;
            Ok(format!("{}{}", F::ITEM, digits(&n)))
        };
        let (index, head) = (name(b"index/")?, name(b"head/")?);
        #[cfg(test)]
        found::add(&index, &head);
        Ok(Shelf {
            sdk,
            hidden,
            prefix: format!("{}.", digits(&scaas_ua::keccak256(&of))),
            key: Arc::new(key),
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
        let plain = json_bytes(&Bound {
            of: name.to_owned(),
            rev,
            store: store.to_owned(),
            v,
        })?;
        let v = F::seal(&self.key, &plain)?;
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
        let plain = match F::open(&self.key, &i.v) {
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
pub(super) struct Item {
    pub(super) rev: u64,
    pub(super) v: String,
}

/// What an index or a head seals: its own name and revision, and the random id of the store it was written in.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Bound<T> {
    pub(super) of: String,
    pub(super) rev: u64,
    pub(super) store: String,
    pub(super) v: T,
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Index {
    /// each name below the ranges and the item that holds it
    pub(super) names: BTreeMap<String, String>,
    /// the items that hold the ranges above
    #[serde(default)]
    pub(super) ranges: Vec<String>,
    /// each handle tier's checkpoint (ZAP-0056: one; a discarded one rereads from position 0) as its handle sealed it,
    /// published with the names it covers
    #[serde(default)]
    pub(super) ckpts: BTreeMap<String, String>,
    /// raised by every write a scan reads ([`ItemName::scanned`]): what a [`commit`] compares, so a request issued while a scan
    /// reads costs it nothing
    #[serde(default)]
    pub(super) scans: u64,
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

/// The session's items of the hidden sets of both families (session id -> item name -> sealed text); never written.
pub(crate) type Session = BTreeMap<String, BTreeMap<String, String>>;

pub(super) async fn read<T: serde::de::DeserializeOwned>(
    sdk: &Sdk,
    name: &str,
) -> Result<Option<(T, u64)>, SdkError> {
    match sdk
        .store
        .get(name.to_owned(), "the pool's records".into())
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

pub(super) async fn write<T: serde::Serialize>(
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
pub(super) const RANGE: usize = 4_096;

/// A range of a scope's names above the index's own.
pub(super) struct Range {
    /// the item that holds it as it is; none: changed since it was read
    pub(super) item: Option<String>,
    pub(super) names: BTreeMap<String, String>,
}

/// The scope's index as stored, its revision, the store's id and the head's revision (none, empty: none yet).
#[derive(Default)]
pub(super) struct Held {
    pub(super) ix: Index,
    /// its ranges, each by a bound no name of it is below and every name before it is
    pub(super) ranges: BTreeMap<String, Range>,
    /// the items of ranges changed since they were read
    pub(super) gone: Vec<String>,
    pub(super) prev: Option<u64>,
    pub(super) store: String,
    pub(super) head: Option<u64>,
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

pub(super) fn hash(sealed: &str) -> String {
    digits(&scaas_ua::keccak256(sealed.as_bytes()))
}

/// The scope's index, under its lock. `PoolIndexRefused`: not the one its head tells of, nor a later one of the same store
/// (the head is written after the index).
pub(super) async fn index<F: Family>(at: &Shelf<'_, F>) -> Result<Held, SdkError> {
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
pub(super) struct Next {
    /// a store's first index: the head that names its store, written before it
    pub(super) first: Option<Item>,
    pub(super) index: Item,
    pub(super) prev: Option<u64>,
    pub(super) head: Item,
    pub(super) head_prev: Option<u64>,
    /// the items the index names that are to be written before it: its changed ranges, and what the caller adds
    pub(super) fresh: Vec<(String, Item)>,
    /// the items of the ranges these replace, deleted after
    pub(super) gone: Vec<String>,
}

pub(super) fn next<F: Family>(at: &Shelf<'_, F>, o: &mut Held) -> Result<Next, SdkError> {
    let store = match o.head {
        Some(_) => o.store.clone(),
        None => random::<F>()?,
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
                let item = random::<F>()?;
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
pub(super) async fn publish<F: Family>(at: &Shelf<'_, F>, n: &Next) -> Result<(), StoreError> {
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
pub(super) async fn dropped<F: Family>(at: &Shelf<'_, F>) -> Result<(), SdkError> {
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
pub(crate) async fn begin_again<F: Family>(at: &Shelf<'_, F>) -> Result<(), SdkError> {
    if at.hidden() {
        return Ok(());
    }
    let _held = at.sdk.store.lock(at.index.clone()).await.map_err(io)?;
    dropped(at).await
}

/// The name of a new item.
pub(super) fn random<F: Family>() -> Result<String, SdkError> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| SdkError::Internal)?;
    Ok(format!("{}{}", F::ITEM, digits(&b)))
}

/// Items no index names, deleted: what a write that did not get in place leaves. A failure leaves an item nobody reads.
// ponytail: a process killed between an item's write and the index's leaves one such item for good, a refused index all it
// named; a sweep needs a listing call `SecureStore` has not
pub(super) async fn discard(sdk: &Sdk, items: &[String]) {
    for i in items {
        let _ = sdk.store.delete(i.clone()).await;
    }
}

/// Keeps the sealed text `sealed` as `name` on `at` (replacing an earlier one of that name).
pub(crate) async fn put<F: Family>(
    at: &Shelf<'_, F>,
    name: &F::Name,
    sealed: &str,
) -> Result<(), SdkError> {
    replace(at, name, |_| Ok((sealed.to_owned(), ()))).await
}

/// Keeps as `name` the sealed text `f` makes of the one kept there (`None`: none), one read and write of it at a time, and
/// returns what `f` returns beside it; `f` refusing, nothing is written. A store may have one lock for every name
/// (`MemoryStore`, an app's own): whoever holds one takes no second, so a caller never locks around these calls.
pub(crate) async fn replace<F: Family, T>(
    at: &Shelf<'_, F>,
    name: &F::Name,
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
        let item = random::<F>()?;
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
pub(crate) async fn get<F: Family>(
    at: &Shelf<'_, F>,
    name: &F::Name,
) -> Result<Option<String>, SdkError> {
    stored(at).await?.get(name).await
}

/// Removes `name` (a stale entry the facade named, a record that ended).
pub(crate) async fn remove<F: Family>(at: &Shelf<'_, F>, name: &F::Name) -> Result<(), SdkError> {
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
pub(crate) async fn names<F: Family>(at: &Shelf<'_, F>) -> Result<Vec<F::Name>, SdkError> {
    stored(at).await?.names()
}

/// One revision of what a scope keeps: its names, its checkpoints, and the revision a [`commit`] names as its base. An
/// item replaced since is gone from it: a store fault to its reader, whose commit is refused.
pub(crate) struct Stored<'a, F: Family> {
    at: &'a Shelf<'a, F>,
    /// each name and the item that holds it (a hidden set's: the key of its session)
    pub(crate) items: BTreeMap<String, String>,
    ckpts: BTreeMap<String, String>,
    pub base: u64,
    /// the index's store revision: how many writes the scope had
    #[cfg(test)]
    pub rev: Option<u64>,
}

/// What `at` keeps now. `PoolIndexRefused`: the index is not the wallet's last one of this store.
pub(crate) async fn stored<'a, F: Family>(at: &'a Shelf<'a, F>) -> Result<Stored<'a, F>, SdkError> {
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
pub(crate) async fn stored_for_scan<'a, F: Family>(
    at: &'a Shelf<'a, F>,
) -> Result<Stored<'a, F>, SdkError> {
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

impl<F: Family> Stored<'_, F> {
    pub(crate) fn names(&self) -> Result<Vec<F::Name>, SdkError> {
        self.items
            .keys()
            .map(|t| F::Name::parse(t).ok_or(SdkError::VaultFormat))
            .collect()
    }

    /// The sealed text kept as `name`.
    pub(crate) async fn get(&self, name: &F::Name) -> Result<Option<String>, SdkError> {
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
        staged: impl Iterator<Item = &'n F::Name>,
        removed: impl Iterator<Item = &'n F::Name>,
    ) -> Result<String, SdkError> {
        let text = |n: &F::Name| n.text();
        let gone = removed.map(text).collect::<Result<BTreeSet<_>, _>>()?;
        let new = staged.map(text).collect::<Result<Vec<_>, _>>()?;
        let left = self.items.keys().filter(|t| !gone.contains(*t));
        Ok(names_digest(left.chain(&new).map(String::as_str)))
    }
}

/// One scan's result for tier `tier` of `scope`: the items `staged` (new or replaced) and `removed`, and the checkpoint
/// `next` in place of the stored one.
pub(crate) struct Commit<'a, N> {
    pub tier: &'a str,
    pub base: u64,
    pub staged: &'a [(N, String)],
    pub removed: &'a [N],
    /// the checkpoint, sealed by the handle whose scan it is
    pub next: &'a str,
}

/// Publishes `c` (ARCH-POS-0031 "Storage failure"): on `c.base` alone (another revision: `StoreConflict`, nothing
/// written; [`LOST`]: a refused index begun again); every staged item written first, beside the one it replaces; then the
/// names, the checkpoint and its coverage together, by revision; then the replaced and removed items deleted. A failed
/// write is returned by name: before
/// publication the previous revision stays in force, its items as they were; after it the new one may stand, and the
/// caller reads [`stored`] again before any retry. A hidden set's is one step of its session.
pub(crate) async fn commit<F: Family>(
    at: &Shelf<'_, F>,
    c: Commit<'_, F::Name>,
) -> Result<(), SdkError> {
    let staged = c
        .staged
        .iter()
        .map(|(n, v)| Ok((n.text()?, v)))
        .collect::<Result<Vec<_>, SdkError>>()?;
    let removed = c
        .removed
        .iter()
        .map(F::Name::text)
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
        let item = random::<F>()?;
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

/// Drops a hidden set's session items (at its seed's lock), and with them every trace of what it opened.
pub(crate) fn drop_session(sdk: &Sdk, seed: &str) {
    let opened = sdk.pool_opened.lock();
    let mut opened = opened.unwrap_or_else(PoisonError::into_inner);
    opened.retain(|(s, _)| s != seed);
    drop(opened);
    sdk.pool_session
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(seed);
}

/// The most positions of one item of kept pages.
pub(super) const SEGMENT: usize = 4_096;

pub(super) fn pages_item<N: ItemName>(of: ListOf, from: u64, words: &[W]) -> (N, String) {
    use base64::Engine;
    let b = words.concat();
    let to = from + (words.len() / of.1) as u64;
    (
        N::pages(of, from, to, digits(&scaas_ua::keccak256(&b))),
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(b),
    )
}

/// The kept pages of the list `list` among `names`, whole: `None` when the items are missing, changed, or do not hold exactly
/// the positions `0..count` (a store fault, taken as a digest mismatch).
// ponytail: read whole at every scan; per item when a pool passes ~10^6 records
pub(super) async fn kept_list<F: Family>(
    of: &Stored<'_, F>,
    names: &[F::Name],
    list: ListOf,
    count: u64,
) -> Result<Option<Vec<W>>, SdkError> {
    use base64::Engine;
    let mut items: Vec<(u64, &F::Name)> = names
        .iter()
        .filter_map(|n| Some((n.pages_from(list)?, n)))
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
        if from != (all.len() / list.1) as u64 || pages_item::<F::Name>(list, from, &ws).0 != *n {
            return Ok(None);
        }
        all.extend(ws);
    }
    Ok(Some(all).filter(|a| a.len() as u64 == count * list.1 as u64))
}

/// The items that keep what the list `list`, whose words are `words`, holds after its first `was` positions, which `names`
/// keep: the short last item written again longer under a new name, and the names it replaces.
pub(super) fn staged_list<N: ItemName>(
    list: ListOf,
    words: &[W],
    was: usize,
    names: &[N],
) -> (Vec<(N, String)>, Vec<N>) {
    if words.len() / list.1 == was {
        return (vec![], vec![]);
    }
    let from = was - was % SEGMENT;
    let replaced = |n: &&N| n.pages_from(list) == Some(from as u64);
    let removed = names.iter().filter(replaced).cloned().collect();
    let after = words.get(from * list.1..).unwrap_or_default();
    let staged = after.chunks(SEGMENT * list.1).enumerate();
    let staged = staged.map(|(i, ws)| pages_item(list, (from + i * SEGMENT) as u64, ws));
    (staged.collect(), removed)
}

/// The names found without an index so far, for the tests: whether each is an index's, or its head's.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod found {
    use std::collections::BTreeMap;
    static FOUND: std::sync::Mutex<BTreeMap<String, bool>> = std::sync::Mutex::new(BTreeMap::new());

    pub(super) fn add(index: &str, head: &str) {
        let mut all = FOUND.lock().unwrap();
        all.extend([(index.to_owned(), true), (head.to_owned(), false)]);
    }

    pub(crate) fn is_index(name: &str) -> bool {
        FOUND.lock().unwrap().get(name) == Some(&true)
    }

    /// Whether `name` is an entry's or a record's item.
    pub(crate) fn is_item(name: &str) -> bool {
        let n = name.strip_prefix('q').unwrap_or(name);
        let of_the_pool = n.len() == 32 && n.bytes().all(|b| b.is_ascii_hexdigit());
        of_the_pool && !FOUND.lock().unwrap().contains_key(name)
    }
}

#[cfg(test)]
#[path = "pool_shelf_testing.rs"]
pub(crate) mod testing;
