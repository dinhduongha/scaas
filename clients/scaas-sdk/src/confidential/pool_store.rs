// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool's sealed records (Zether anonymity L4 Task 5; ZAP-0078 "Kept"; ZAP-0059's cache rule; the L3 plan's
//! controller call 12): the container, never the seal. `ua-rs` seals every kept entry and record on its own under the
//! handle's keys (ZAP-0074 "The SDK's own records"); the SDK keeps the sealed text it is given under the item's scope
//! and name, hands it back to the facade sealed, and holds no sealing key.
//!
//! - **Where.** The container both pools share ([`super::pool_shelf`]): sealed items under random names, one sealed index in
//!   ranges per scope with its head, a hidden set's items in its session alone.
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
pub(super) use super::pool_shelf::*;
use super::words::W;
use crate::{Sdk, SdkError};
use scaas_rpc::pool::ReadBy;
use scaas_ua::facade::zether_pool::tree::{TreeState, DEPTH};
use scaas_ua::wallet::{Error, Wallet, ZetherPoolSpend, POOL_KEPT_MAX};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::PoisonError;
use zeroize::Zeroizing;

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

impl From<&str> for List {
    fn from(letter: &str) -> List {
        match letter {
            "l" => List::Leaves,
            "s" => List::Spends,
            _ => List::Deposits,
        }
    }
}

impl List {
    fn of(self) -> ListOf {
        match self {
            List::Leaves => ("l", 1),
            List::Spends => ("s", 3),
            List::Deposits => ("d", 4),
        }
    }
}

impl ItemName for Name {
    /// Every item but the records other calls keep (ZAP-0074's types, a line's two excepted).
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
        let ok = field;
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
            Name::AspList { root, hash } => Ok(format!("a.{}.{}", digits(root), digits(hash))),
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
                of: List::from(k),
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

    fn pages((l, _): ListOf, from: u64, to: u64, hash: String) -> Name {
        let of = List::from(l);
        Name::Pages { of, from, to, hash }
    }

    fn pages_from(&self, list: ListOf) -> Option<u64> {
        match self {
            Name::Pages { of, from, .. } if of.of() == list => Some(*from),
            _ => None,
        }
    }
}

/// The Zether pool's side of the container.
pub(crate) struct Zether;

impl Family for Zether {
    const SCOPE: &'static [u8] = b"scaas-sdk/zether-pool/scope/1";
    const ITEM: &'static str = "";
    type Name = Name;
    /// with whether it is the UA's scope (ZAP-0074's record scope 1)
    type Key = (ZetherPoolSpend, bool);

    fn key(wallet: &Wallet, scope: &Scope) -> Result<Self::Key, SdkError> {
        Ok(match *scope {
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
        })
    }

    fn store_name((key, _): &Self::Key, of: &[u8]) -> Result<[u8; 16], SdkError> {
        Ok(key.store_name(of)?)
    }

    fn seal((key, of_ua): &Self::Key, plain: &[u8]) -> Result<String, SdkError> {
        Ok(key.seal_index(*of_ua, plain)?)
    }

    fn open((key, of_ua): &Self::Key, sealed: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        key.open_index(*of_ua, sealed)
    }

    fn opened(sdk: &Sdk, id: &str, scope: &Scope) {
        let opened = sdk.pool_opened.lock();
        let mut opened = opened.unwrap_or_else(PoisonError::into_inner);
        opened.insert((id.to_owned(), *scope));
    }
}

pub(crate) type Shelf<'a> = super::pool_shelf::Shelf<'a, Zether>;
pub(crate) type Stored<'a> = super::pool_shelf::Stored<'a, Zether>;
pub(crate) type Commit<'a> = super::pool_shelf::Commit<'a, Name>;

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

/// The scopes whose items this session opened, each with the seed that did: how a call that names an operation alone finds
/// the wallet that keeps its choice.
pub(crate) type Opened = std::collections::HashSet<(String, Scope)>;

/// Every trace of what a hidden set opened, dropped at its seed's lock.
pub(super) fn forget(sdk: &Sdk, seed: &str) {
    sdk.pool_opened
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|(s, _)| s != seed);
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

/// The kept pages below a checkpoint, each list as [`List`] says.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Kept {
    pub leaves: Vec<W>,
    pub spends: Vec<[W; 3]>,
    pub deposits: Vec<[W; 4]>,
}

/// How many positions of each list ([`Kept`]'s order).
pub(crate) type Counts = [usize; 3];

/// The kept pages among `names`, whole: `None` when the items are missing, changed, or do not hold exactly the leaves
/// `0..next`, the spend records `0..spend` and the deposits `0..deposit` (ZAP-0078: a store fault, taken as a digest mismatch).
pub(crate) async fn kept_pages(
    of: &Stored<'_>,
    names: &[Name],
    [next, spend, deposit]: [u64; 3],
) -> Result<Option<Kept>, SdkError> {
    let Some(leaves) = kept_list(of, names, List::Leaves.of(), next).await? else {
        return Ok(None);
    };
    let Some(spends) = kept_list(of, names, List::Spends.of(), spend).await? else {
        return Ok(None);
    };
    let Some(deposits) = kept_list(of, names, List::Deposits.of(), deposit).await? else {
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
        let lists = [
            (List::Leaves, self.leaves.clone()),
            (List::Spends, self.spends.concat()),
            (List::Deposits, self.deposits.concat()),
        ];
        for ((list, words), was) in lists.into_iter().zip(was) {
            let (s, r) = staged_list(list.of(), &words, was, names);
            staged.extend(s);
            removed.extend(r);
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
