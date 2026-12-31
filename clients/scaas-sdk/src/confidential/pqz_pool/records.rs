// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's side of the container of kept items (PQZ anonymity L4 Task 6; PQP-0117 "Kept" and its Changes of
//! 2026-12-14 and 2026-12-26; PQP-0112's record form). The container is [`crate::confidential::pool_shelf`]; here is what
//! this pool names and how: an item's name, the record types, the checkpoint. `ua-rs` seals and opens every one.
//!
//! - **An entry** is named by its delivery's public identity, a deposit by its number and a change by its leaf index, and its
//!   mark: the two kinds never share a name, whatever leaf index a pending deposit's record shows.
//! - **A record** is one of [`Kind`]'s, sealed under its pool's scope or, for the UA's own, the UA's. A note's line has none: the
//!   public pages and the roots' entries are kept, and each scan follows every line over them again ([`super::lines`]).
//! - **A record past the seal's bound** ([`POOL_RECORD_MAX`]) is refused by `ua-rs`, never cut.
//!
//! PQZ ≠ Zether. UNAUDITED.
use super::door::Handle;
use super::keys::PartOf;
use super::pages::{DEPOSIT, DIGEST, NUMBER, SECOND, SPEND};
use crate::confidential::pool_shelf::{
    digits, field, get, json_bytes, put, Family, ItemName, ListOf, Scope, Shelf,
};
use crate::confidential::words::W;
use crate::SdkError;
use scaas_ua::facade::pqz_pool::{
    PqzPoolIdentity as Id, PqzPoolRecordScope, PqzPoolSpend, POOL_CREATOR_MEMO, POOL_KEM_CT,
    POOL_SEALED_NOTE,
};
use scaas_ua::wallet::{Error, Wallet};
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
    /// an imported view handle's `check` confirmation: that value alone
    ViewCheck = 12,
    /// a step of a registry sequence owed and not signed
    OwedStep = 13,
    /// a taxed or plain payment's own record: its reference among it
    Payment = 14,
    /// a piece of where the read of a pool stands ([`Name::State`])
    Read = 15,
}

impl Kind {
    pub(crate) fn of(code: u8) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| *k as u8 == code)
    }

    pub(crate) const ALL: [Kind; 14] = [
        Kind::Deposit,
        Kind::Outgoing,
        Kind::Passed,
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
        Kind::Read,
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
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Name {
    /// a kept entry: its delivery's identity and its mark
    Entry { of: Id, mark: u8 },
    /// a record of type `kind` under a key of its caller (ASCII letters, digits, `-`)
    Record { kind: u8, key: String },
    /// a posted ASP root's leaf list (public bytes), by its root and its content's hash
    AspList { root: [u8; 64], hash: W },
    /// a sealed piece of where the read of the pool stands: its source, the versions tried, the followed UAs' current key words and how
    /// each was read, by its content's hash
    State(String),
    /// the highest address number `k` this wallet saw or issued under a payment KEM version, outliving the note it was seen on
    Used { version: u64, k: u32 },
    /// kept pages of the list whose letter is `of`, its positions `from..to`, by their content's hash
    Pages {
        of: List,
        from: u64,
        to: u64,
        hash: String,
    },
    /// the code of a pointer the pages named (a step-1 credit's or a payout's blob), by its content's hash: public bytes
    Code { ptr: [u8; 20], hash: String },
    /// the PQZ key a blob of the pages records, by its UA, version and content's hash: public bytes
    Key { ua: W, version: u64, hash: String },
    /// a part of a followed UA's current key, by its content's hash: public bytes
    Part { of: PartOf, hash: String },
}

crate::text::name_only!(Name);

/// The three byte strings of a delivery record, kept after a word of its numbers.
const DELIVERY_BYTES: usize = POOL_KEM_CT + POOL_SEALED_NOTE + POOL_CREATOR_MEMO;

/// A list whose pages below the checkpoint are kept, each position in words of 32 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum List {
    Leaves,
    /// each spend log entry with the records under its key
    Spends,
    Deposits,
    /// each completion's deposit number
    Completions,
    /// each delivery record, its bytes with it
    Deliveries,
    /// each hidden deposit's step-1 credit: its number, its word, its entry's auditor
    Sinks,
    /// what each delivery's trial rested on ([`super::scan`])
    Evidence,
    /// each blob of a taxed payout with its record, as `taxedBlob` gives it
    Taxed,
    /// each payment KEM key a taxed payout's envelope was sealed to: whose, its version, its bytes
    Kems,
    /// each spend with a second auditor: its key, whom it names, its landing's words
    Second,
}

impl List {
    pub(crate) const ALL: [List; 10] = [
        List::Leaves,
        List::Spends,
        List::Deposits,
        List::Completions,
        List::Deliveries,
        List::Sinks,
        List::Evidence,
        List::Taxed,
        List::Kems,
        List::Second,
    ];

    pub(crate) fn of(self) -> ListOf {
        match self {
            // the ABI's own widths: a record that gains a field is never kept at the old one, which no load would take
            List::Leaves => ("l", DIGEST / 32),
            List::Spends => ("s", SPEND / 32),
            List::Deposits => ("d", DEPOSIT / 32),
            List::Completions => ("c", NUMBER / 32),
            List::Deliveries => ("v", 1 + DELIVERY_BYTES.div_ceil(32)),
            List::Sinks => ("w", 3),
            List::Evidence => ("t", 1),
            List::Taxed => ("x", 16),
            List::Kems => ("n", 53),
            List::Second => ("o", SECOND / 32),
        }
    }

    fn parse(letter: &str) -> Option<List> {
        List::ALL.into_iter().find(|l| l.of().0 == letter)
    }
}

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
    /// Every item but the records other calls keep: an own deposit's is a scan's.
    fn scanned(&self) -> bool {
        let Name::Record { kind, .. } = self else {
            return true;
        };
        *kind == Kind::Deposit as u8
    }

    fn text(&self) -> Result<String, SdkError> {
        Ok(match self {
            Name::Entry { of, mark } => format!("e.{}.{mark}", id_text(of)),
            Name::Record { kind, key } if field(key) => format!("r.{kind}.{key}"),
            Name::AspList { root, hash } => format!("a.{}.{}", digits(root), digits(hash)),
            Name::State(h) if field(h) => format!("x.{h}"),
            Name::Used { version, k } => format!("m.{version}.{k}"),
            Name::Pages { of, from, to, hash } if field(hash) => {
                format!("{}.{from}.{to}.{hash}", of.of().0)
            }
            Name::Code { ptr, hash } if field(hash) => format!("b.{}.{hash}", digits(ptr)),
            Name::Key { ua, version, hash } if field(hash) => {
                format!("k.{}.{version}.{hash}", digits(ua))
            }
            Name::Part { of, hash } if field(hash) => {
                let (ua, ptr, o) = (digits(&of.ua), digits(of.ptr.as_slice()), of.opening);
                format!("p.{ua}.{}.{ptr}.{}.{hash}", of.version, u8::from(o))
            }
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
            ["r", kind, key] => Name::Record {
                kind: kind.parse().ok()?,
                key: (*key).into(),
            },
            ["a", root, hash] => Name::AspList {
                root: unhex(root)?,
                hash: unhex(hash)?,
            },
            ["x", h] => Name::State((*h).into()),
            ["m", version, k] => Name::Used {
                version: version.parse().ok()?,
                k: k.parse().ok()?,
            },
            ["b", ptr, hash] => Name::Code {
                ptr: unhex(ptr)?,
                hash: (*hash).into(),
            },
            ["k", ua, version, hash] => Name::Key {
                ua: unhex(ua)?,
                version: version.parse().ok()?,
                hash: (*hash).into(),
            },
            ["p", ua, version, ptr, opening @ ("0" | "1"), hash] => Name::Part {
                of: PartOf {
                    ua: unhex(ua)?,
                    version: version.parse().ok()?,
                    ptr: unhex::<20>(ptr)?.into(),
                    opening: *opening == "1",
                },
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
    seal_bytes(h, kind, pool, &json_bytes(v)?)
}

pub(crate) fn seal_bytes(
    h: &Handle,
    kind: Kind,
    pool: &PqzPoolRecordScope,
    plain: &[u8],
) -> Result<String, SdkError> {
    let scope = scope_of(kind, pool);
    Ok(match h {
        Handle::Spend(h) => h.pool_record_seal(kind as u8, scope, plain)?,
        Handle::Full(h) => h.pool_record_seal(kind as u8, scope, plain)?,
        Handle::Incoming(h) => h.pool_record_seal(kind as u8, scope, plain)?,
    })
}

/// `plain` sealed as a record of type `kind` by the wallet `at` is of, whatever handle its call is made with.
pub(super) fn seal_at(at: &PqzShelf<'_>, kind: Kind, plain: &[u8]) -> Result<String, SdkError> {
    let (h, pool) = &*at.key;
    Ok(h.pool_record_seal(kind as u8, scope_of(kind, pool), plain)?)
}

/// What [`seal_at`] sealed; `None`: the text is not it.
pub(super) fn open_at(at: &PqzShelf<'_>, kind: Kind, sealed: &str) -> Option<Zeroizing<Vec<u8>>> {
    let (h, pool) = &*at.key;
    let plain = h.pool_record_open(kind as u8, scope_of(kind, pool), sealed);
    plain.ok()
}

/// The record `sealed` of type `kind`, as [`seal`] made it. `VaultFormat`: it is not one.
pub(crate) fn open<T: serde::de::DeserializeOwned>(
    h: &Handle,
    kind: Kind,
    pool: &PqzPoolRecordScope,
    sealed: &str,
) -> Result<T, SdkError> {
    serde_json::from_slice(&open_bytes(h, kind, pool, sealed)?).map_err(|_| SdkError::VaultFormat)
}

pub(crate) fn open_bytes(
    h: &Handle,
    kind: Kind,
    pool: &PqzPoolRecordScope,
    sealed: &str,
) -> Result<Zeroizing<Vec<u8>>, SdkError> {
    let scope = scope_of(kind, pool);
    Ok(match h {
        Handle::Spend(h) => h.pool_record_open(kind as u8, scope, sealed)?,
        Handle::Full(h) => h.pool_record_open(kind as u8, scope, sealed)?,
        Handle::Incoming(h) => h.pool_record_open(kind as u8, scope, sealed)?,
    })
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
// no caller yet: a payment's id
#[cfg_attr(not(test), allow(dead_code))]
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

#[cfg(test)]
#[path = "records_tests.rs"]
pub(crate) mod tests;
