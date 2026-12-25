// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's side of the container of kept items (PQZ anonymity L4 Task 6; PQP-0117 "Kept" and its Changes of
//! 2026-12-14 and 2026-12-26; PQP-0112's record form). The container is [`crate::confidential::pool_shelf`]; here is what
//! this pool names and how: an item's name, the record types, the checkpoint. `ua-rs` seals and opens every one.
//!
//! - **An entry** is named by its delivery's public identity, a deposit by its number and a change by its leaf index, and its
//!   mark: the two kinds never share a name, whatever leaf index a pending deposit's record shows.
//! - **A record** is one of [`Kind`]'s, sealed under its pool's scope or, for the UA's own, the UA's. An unrequested note, a
//!   payment that pays no request this handle issued, is a line record as every note, marked so in it.
//! - **A record past the seal's bound** ([`POOL_RECORD_MAX`]) is refused by `ua-rs`, never cut.
//!
//! PQZ ≠ Zether. UNAUDITED.
use super::door::Handle;
use crate::confidential::pool_shelf::{
    digits, field, get, json_bytes, put, Family, ItemName, ListOf, Scope, Shelf, Stored,
};
use crate::confidential::words::W;
use crate::SdkError;
use scaas_ua::facade::pqz_pool::{
    PqzPoolIdentity as Id, PqzPoolRecordScope, PqzPoolSpend, POOL_SCAN_MAX,
};
use scaas_ua::wallet::{Error, Wallet};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// The record types (PQP-0112: the value is the SDK's; 255 is the index's, which no record call takes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(crate) enum Kind {
    /// an own deposit: its salt, its step, the step-2 proof's hash with its statement
    Deposit = 1,
    /// an outgoing deposit, for another owner
    Outgoing = 2,
    /// a change passed to a paid request
    Passed = 3,
    /// a note's line
    Line = 4,
    /// what a spend still owes, with what re-proving needs
    Owes = 5,
    /// a verifier request with its verified parts
    Verifier = 6,
    /// the auditor's verified link evidence
    Link = 7,
    /// a payment request this handle issued
    Issued = 8,
    /// a signed `setPaymentRequest` until it lands or is dead
    Published = 9,
    /// the UA's payment KEM versions dedicated to a pool
    Dedications = 10,
    /// a cosigner's approved role-2 custody attestation
    Attestation = 11,
    /// an imported view handle's `check` confirmation, with the versions its import carried
    ViewCheck = 12,
    /// a step of a registry sequence owed and not signed
    OwedStep = 13,
    /// a taxed or plain payment's own record: its reference among it
    Payment = 14,
}

impl Kind {
    pub(crate) const ALL: [Kind; 14] = [
        Kind::Deposit,
        Kind::Outgoing,
        Kind::Passed,
        Kind::Line,
        Kind::Owes,
        Kind::Verifier,
        Kind::Link,
        Kind::Issued,
        Kind::Published,
        Kind::Dedications,
        Kind::Attestation,
        Kind::ViewCheck,
        Kind::OwedStep,
        Kind::Payment,
    ];

    /// Whether it is the UA's as a whole, no pool's (PQP-0117: the dedication list, a role-2 attestation, the `check`
    /// confirmation, an owed step; and a payment from the UA's PQZ balance).
    pub(crate) fn of_the_ua(self) -> bool {
        use Kind::*;
        matches!(
            self,
            Dedications | Attestation | ViewCheck | OwedStep | Payment
        )
    }
}

/// What an item holds, as its index names it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Name {
    /// a kept entry: its delivery's identity and its mark
    Entry { of: Id, mark: u8 },
    /// the SDK's mark beside an imported or outgoing entry proven unmatched: unused, never deleted
    Unused { of: Id, mark: u8 },
    /// a record of type `kind` under a key of its caller (ASCII letters, digits, `-`)
    Record { kind: u8, key: String },
    /// a posted ASP root's leaf list (public bytes), by its root and its content's hash
    AspList { root: [u8; 64], hash: W },
    /// the excluded deposit numbers as of the checkpoint (public), by their content's hash
    Excluded(String),
    /// kept pages of the list whose letter is `of`, its positions `from..to`, by their content's hash
    Pages {
        of: List,
        from: u64,
        to: u64,
        hash: String,
    },
    /// the code a pointer of the pages named (a step-1 credit's blob), by the position that named it and its content's hash:
    /// public bytes
    Code {
        of: List,
        position: u64,
        hash: String,
    },
    /// a key part's bytes ([`super::keys::Part`]), by their hash as the registry computes it: public bytes
    Key(String),
}

/// A list whose pages below the checkpoint are kept, each position in words of 32 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum List {
    /// each leaf
    Leaves,
    /// each spend log entry: its key and the words a match and a continuation use
    Spends,
    /// each deposit record's words that never change
    Deposits,
    /// each completion's deposit number with the leaf its step 2 made
    Completions,
}

impl List {
    pub(crate) const ALL: [List; 4] = [
        List::Leaves,
        List::Spends,
        List::Deposits,
        List::Completions,
    ];

    pub(crate) fn of(self) -> ListOf {
        match self {
            List::Leaves => ("l", 2),
            List::Spends => ("s", SPEND_WORDS),
            List::Deposits => ("d", DEPOSIT_WORDS),
            List::Completions => ("c", 1),
        }
    }

    fn parse(letter: &str) -> Option<List> {
        List::ALL.into_iter().find(|l| l.of().0 == letter)
    }
}

/// The words of one kept spend log entry and of one deposit record.
pub(crate) const SPEND_WORDS: usize = 8;
pub(crate) const DEPOSIT_WORDS: usize = 5;

fn id_text(of: &Id) -> String {
    match of {
        Id::Deposit(n) => format!("d{n}"),
        Id::Leaf(i) => format!("l{i}"),
    }
}

fn id_of(s: &str) -> Option<Id> {
    match s.split_at_checked(1)? {
        ("d", n) => Some(Id::Deposit(n.parse().ok()?)),
        ("l", i) => Some(Id::Leaf(i.parse().ok()?)),
        _ => None,
    }
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    crate::text::unhex(&format!("0x{s}")).ok()?.try_into().ok()
}

impl ItemName for Name {
    /// Every item but the records other calls keep: a line's and an own deposit's are a scan's.
    fn scanned(&self) -> bool {
        let Name::Record { kind, .. } = self else {
            return true;
        };
        [Kind::Deposit as u8, Kind::Line as u8].contains(kind)
    }

    fn text(&self) -> Result<String, SdkError> {
        Ok(match self {
            Name::Entry { of, mark } => format!("e.{}.{mark}", id_text(of)),
            Name::Unused { of, mark } => format!("u.{}.{mark}", id_text(of)),
            Name::Record { kind, key } if field(key) => format!("r.{kind}.{key}"),
            Name::AspList { root, hash } => format!("a.{}.{}", digits(root), digits(hash)),
            Name::Excluded(h) if field(h) => format!("x.{h}"),
            Name::Pages { of, from, to, hash } if field(hash) => {
                format!("{}.{from}.{to}.{hash}", of.of().0)
            }
            Name::Code { of, position, hash } if field(hash) => {
                format!("b.{}.{position}.{hash}", of.of().0)
            }
            Name::Key(h) if field(h) => format!("k.{h}"),
            _ => return Err(SdkError::Argument),
        })
    }

    fn parse(s: &str) -> Option<Name> {
        let p: Vec<&str> = s.split('.').collect();
        Some(match p.as_slice() {
            ["e", of, mark] => Name::Entry {
                of: id_of(of)?,
                mark: mark.parse().ok()?,
            },
            ["u", of, mark] => Name::Unused {
                of: id_of(of)?,
                mark: mark.parse().ok()?,
            },
            ["r", kind, key] => Name::Record {
                kind: kind.parse().ok()?,
                key: (*key).into(),
            },
            ["a", root, hash] => Name::AspList {
                root: unhex(root)?,
                hash: unhex(hash)?,
            },
            ["x", h] => Name::Excluded((*h).into()),
            ["k", h] => Name::Key((*h).into()),
            ["b", of, position, hash] => Name::Code {
                of: List::parse(of)?,
                position: position.parse().ok()?,
                hash: (*hash).into(),
            },
            [of, from, to, hash] => Name::Pages {
                of: List::parse(of)?,
                from: from.parse().ok()?,
                to: to.parse().ok()?,
                hash: (*hash).into(),
            },
            _ => return None,
        })
    }

    fn pages(of: ListOf, from: u64, to: u64, hash: String) -> Name {
        // `of` is one of [`List::of`]'s
        let of = List::parse(of.0).unwrap_or(List::Leaves);
        Name::Pages { of, from, to, hash }
    }

    fn pages_from(&self, list: ListOf) -> Option<u64> {
        match self {
            Name::Pages { of, from, .. } if of.of() == list => Some(*from),
            _ => None,
        }
    }
}

/// The PQZ pool's side of the container.
pub(crate) struct Pqz;

pub(crate) type PqzShelf<'a> = Shelf<'a, Pqz>;

/// The record scope of `scope`.
pub(crate) fn record_scope(scope: &Scope) -> PqzPoolRecordScope {
    match *scope {
        Scope::Pool {
            chain_uid, token, ..
        }
        | Scope::View {
            chain_uid, token, ..
        } => PqzPoolRecordScope::Pool { chain_uid, token },
        Scope::Ua { .. } => PqzPoolRecordScope::Ua,
    }
}

impl Family for Pqz {
    const SCOPE: &'static [u8] = b"scaas-sdk/pqz-pool/scope/1";
    const ITEM: &'static str = "q";
    type Name = Name;
    type Key = (PqzPoolSpend, PqzPoolRecordScope);

    fn key(wallet: &Wallet, scope: &Scope) -> Result<Self::Key, SdkError> {
        let (Scope::Pool { ua, .. } | Scope::View { ua, .. } | Scope::Ua { ua }) = scope;
        Ok((wallet.pqz_pool_spend(*ua)?, record_scope(scope)))
    }

    fn store_name((key, scope): &Self::Key, of: &[u8]) -> Result<[u8; 16], SdkError> {
        Ok(key.pool_store_name(scope, of)?)
    }

    fn seal((key, scope): &Self::Key, plain: &[u8]) -> Result<String, SdkError> {
        Ok(key.pool_index_seal(scope, plain)?)
    }

    fn open((key, scope): &Self::Key, sealed: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        key.pool_index_open(scope, sealed)
    }
}

/// `v` sealed by `h` as a record of type `kind` under the scope the type has in `pool`'s.
pub(crate) fn seal<T: serde::Serialize>(
    h: &Handle,
    kind: Kind,
    pool: &PqzPoolRecordScope,
    v: &T,
) -> Result<String, SdkError> {
    let (plain, scope) = (json_bytes(v)?, scope_of(kind, pool));
    Ok(match h {
        Handle::Spend(h) => h.pool_record_seal(kind as u8, scope, &plain)?,
        Handle::Full(h) => h.pool_record_seal(kind as u8, scope, &plain)?,
        Handle::Incoming(h) => h.pool_record_seal(kind as u8, scope, &plain)?,
    })
}

/// The record `sealed` of type `kind`, as [`seal`] made it. `VaultFormat`: it is not one.
pub(crate) fn open<T: serde::de::DeserializeOwned>(
    h: &Handle,
    kind: Kind,
    pool: &PqzPoolRecordScope,
    sealed: &str,
) -> Result<T, SdkError> {
    let scope = scope_of(kind, pool);
    let plain = match h {
        Handle::Spend(h) => h.pool_record_open(kind as u8, scope, sealed)?,
        Handle::Full(h) => h.pool_record_open(kind as u8, scope, sealed)?,
        Handle::Incoming(h) => h.pool_record_open(kind as u8, scope, sealed)?,
    };
    serde_json::from_slice(&plain).map_err(|_| SdkError::VaultFormat)
}

fn scope_of(kind: Kind, pool: &PqzPoolRecordScope) -> &PqzPoolRecordScope {
    match kind.of_the_ua() {
        true => &PqzPoolRecordScope::Ua,
        false => pool,
    }
}

/// A record's name: `key` as it is where it says nothing of its own, else by [`hashed`].
pub(crate) fn record(kind: Kind, key: &str) -> Name {
    Name::Record {
        kind: kind as u8,
        key: key.to_owned(),
    }
}

/// A caller's string (a payment id may be a seller's number) as a record's key.
pub(crate) fn hashed(s: &str) -> String {
    digits(&scaas_ua::keccak256(s.as_bytes()))
}

/// Keeps `v` on `at` as the record `key` of type `kind`, sealed by `h`.
pub(crate) async fn keep<T: serde::Serialize>(
    at: &PqzShelf<'_>,
    h: &Handle,
    pool: &PqzPoolRecordScope,
    (kind, key): (Kind, &str),
    v: &T,
) -> Result<(), SdkError> {
    put(at, &record(kind, key), &seal(h, kind, pool, v)?).await
}

/// The record `key` of type `kind` kept on `at`.
pub(crate) async fn kept<T: serde::de::DeserializeOwned>(
    at: &PqzShelf<'_>,
    h: &Handle,
    pool: &PqzPoolRecordScope,
    (kind, key): (Kind, &str),
) -> Result<Option<T>, SdkError> {
    let sealed = get(at, &record(kind, key)).await?;
    sealed.map(|s| open(h, kind, pool, &s)).transpose()
}

/// One call's entries, at most [`POOL_SCAN_MAX`], in the order of their names; `next` where a further call over the same pages
/// goes on (none: all given).
#[derive(Debug, Default)]
pub(crate) struct Selection {
    pub entries: Vec<(Name, String)>,
    pub next: Option<Name>,
}

/// The entries of `of` at the identities `ids`, after `after` (L3 controller call 11: only those, never the set). One marked
/// unused is given to a reread from position 0 alone (`unused`).
pub(crate) async fn select(
    of: &Stored<'_, Pqz>,
    ids: &BTreeSet<Id>,
    unused: bool,
    after: Option<&Name>,
) -> Result<Selection, SdkError> {
    let names: BTreeSet<Name> = of.names()?.into_iter().collect();
    let asked = |n: &&Name| match n {
        Name::Entry { of, mark } => {
            let gone = Name::Unused {
                of: *of,
                mark: *mark,
            };
            ids.contains(of) && (unused || !names.contains(&gone))
        }
        _ => false,
    };
    let mut out = Selection::default();
    for n in names
        .iter()
        .filter(asked)
        .filter(|n| after.is_none_or(|a| *n > a))
    {
        if out.entries.len() == POOL_SCAN_MAX {
            out.next = out.entries.last().map(|(n, _)| n.clone());
            break;
        }
        if let Some(v) = of.get(n).await? {
            out.entries.push((n.clone(), v));
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "records_tests.rs"]
mod tests;
