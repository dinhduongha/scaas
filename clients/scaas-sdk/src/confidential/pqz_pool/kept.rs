// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a pool's scans keep between them, as items of its container (PQZ anonymity L4 Task 8; PQP-0092 "Checkpoints", "The
//! cache"; PQP-0117 "Kept"; ARCH-POS-0031 "Delivery replay"; PKR-0003's opening check): the public lists and pointer bytes the
//! read holds, each item named by its content's hash, and where the read stands. One commit writes a scan's items with its
//! checkpoint. The index that names them is sealed, so what stands here is what a scan wrote.
//!
//! - **In clear** only the pool's own public words and the keys' bytes. Where the read stands says who reads and through which nodes: it
//!   is sealed, in pieces of at most a record's length, and the followed keys are items of their own.
//!
//! - **Checked** before a scan's first request, every item of them: what is found missing later, a key having decided that it is
//!   needed, is an error and no request (PQP-0117's Change of 2026-12-27).
//! - **Used again** only whole and only while the chain profile's list and policy would take every answer of it now: else the next
//!   scan reads from position 0.
//! - **No line is kept**: the notes are followed again over these lists by each call ([`super::lines`]), so they are a fresh
//!   wallet's over the same read, and no digest of them is needed.
//!
//! PQZ ≠ Zether. UNAUDITED.
use super::pages::{
    Block, Delivery, Deposit, El, Facts, Held, KeyAt, Pos, SecondSpend, Sink, Spend, State,
};
use super::records::{open_at, seal_at, Kind, List, Name, Pqz, PqzShelf};
use crate::confidential::pool_shelf::{
    commit, digits, kept_list, pages_item, stored, stored_for_scan, Commit, Stored, SEGMENT,
};
use crate::confidential::pqz_received::abi::TaxedBlobView;
use crate::confidential::words::{pad, PURPOSE, W};
use crate::SdkError;
use alloy::primitives::{Address, U256};
use alloy::sol_types::SolValue;
use base64::engine::{general_purpose::STANDARD_NO_PAD, Engine};
use scaas_rpc::evm::EvmPool;
use scaas_ua::facade::pqz_pool::{
    POOL_CREATOR_MEMO, POOL_KEM_CT, POOL_RECORD_MAX, POOL_SEALED_NOTE,
};
use scaas_ua::ua_portable::KEM_PK_LENGTH;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The checkpoint's name in the index: a scope has one handle, so one.
const TIER: &str = "scan";

/// The checkpoint: the name of the read's state and what its lists hold, which a stopped read moves; and the last whole scan.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ckpt {
    /// the pieces of [`Place`], in their order
    state: Vec<String>,
    /// the positions kept of each list, by its letter
    counts: BTreeMap<String, u64>,
    seen: Option<Seen>,
}

/// The last whole scan: what `pqz_anon_notes` answers from.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Seen {
    pub facts: Facts,
    pub block: Block,
    /// the received notes shown, by identity: what the next scan's events compare, and what it shows of one that no longer checks
    pub received: BTreeMap<String, Received>,
}

crate::text::name_only!(Seen);

/// A received note as the last whole scan showed it: whether its label was excluded, its label's deposit number, and the payment KEM
/// version and address number it was paid to.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Received(pub bool, pub u64, pub u64, pub u32);

crate::text::name_only!(Received);

/// Where the read stands: sealed.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    pos: Pos,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    since: BTreeSet<u64>,
    keys: super::keys::Keys,
}

/// The items of a pool as one call found them.
pub(crate) struct Kept<'a> {
    of: Stored<'a, Pqz>,
    pub names: BTreeSet<Name>,
    /// the read it holds is whole: what its names say is there
    whole: bool,
    pub seen: Option<Seen>,
}

fn digest(b: &[u8]) -> String {
    digits(&scaas_ua::keccak256(b))
}

fn hash(text: &str) -> String {
    digest(text.as_bytes())
}

fn json<T: Serialize>(v: &T) -> Result<String, SdkError> {
    serde_json::to_string(v).map_err(|_| SdkError::Internal)
}

fn word(n: u64) -> W {
    U256::from(n).to_be_bytes()
}

fn number(w: &W) -> Option<u64> {
    u64::try_from(U256::from_be_bytes(*w)).ok()
}

fn words(b: &[u8]) -> Vec<W> {
    b.as_chunks::<32>().0.to_vec()
}

/// A record as its ABI words.
fn rows<T: SolValue>(l: &[T]) -> Vec<W> {
    l.iter().flat_map(|r| words(&r.abi_encode())).collect()
}

fn unrows<T>(w: &[W], n: usize) -> Option<Vec<T>>
where
    T: SolValue + From<<T::SolType as alloy::sol_types::SolType>::RustType>,
{
    w.chunks(n)
        .map(|r| T::abi_decode(&r.concat()).ok())
        .collect()
}

/// `leafIndex ‖ depositNo ‖ kemScheme`, then the three byte strings at their fixed lengths (the pages' check).
fn delivery_words(d: &Delivery) -> Vec<W> {
    let (r, mut head) = (&d.delivery, [0u8; 32]);
    let named = [
        &d.leafIndex.to_be_bytes()[..],
        &d.depositNo.to_be_bytes(),
        &[r.kemScheme],
    ]
    .concat();
    head[..13].copy_from_slice(&named);
    let mut b = [&head[..], &r.kemCt, &r.sealedNote, &r.creatorMemo].concat();
    b.resize(List::Deliveries.of().1 * 32, 0);
    words(&b)
}

fn delivery_of(w: &[W]) -> Option<Delivery> {
    let b = w.concat();
    let (head, b) = b.split_at_checked(32)?;
    let (leaf, rest) = head.split_first_chunk::<4>()?;
    let (no, rest) = rest.split_first_chunk::<8>()?;
    let (ct, b) = b.split_at_checked(POOL_KEM_CT)?;
    let (note, b) = b.split_at_checked(POOL_SEALED_NOTE)?;
    let mut d = Delivery {
        leafIndex: u32::from_be_bytes(*leaf),
        depositNo: u64::from_be_bytes(*no),
        ..Delivery::default()
    };
    d.delivery.kemScheme = *rest.first()?;
    d.delivery.kemCt = ct.to_vec().into();
    d.delivery.sealedNote = note.to_vec().into();
    d.delivery.creatorMemo = b.get(..POOL_CREATOR_MEMO)?.to_vec().into();
    Some(d)
}

/// The list `l` of `h` as the words its items keep.
fn list_words(h: &Held, l: List) -> Vec<W> {
    match l {
        List::Leaves => h.leaves.iter().flat_map(|e| words(e.as_slice())).collect(),
        List::Spends => rows::<Spend>(&h.spends),
        List::Deposits => rows::<Deposit>(&h.deposits),
        List::Completions => h.completions.iter().map(|n| word(*n)).collect(),
        List::Deliveries => h.deliveries.iter().flat_map(delivery_words).collect(),
        List::Sinks => h
            .sinks
            .iter()
            .flat_map(|s| [word(s.no), s.word, s.auditor])
            .collect(),
        List::Evidence => h.evidence.clone(),
        List::Taxed => {
            let row = |(a, r): (&Address, &TaxedBlobView)| {
                [vec![pad(&a.into_array())], words(&r.abi_encode())].concat()
            };
            h.taxed.iter().flat_map(row).collect()
        }
        List::Kems => {
            let row = |((ua, version), k): (&(W, u64), &Vec<u8>)| {
                let mut k = k.clone();
                k.resize((l.of().1 - 2) * 32, 0);
                [vec![*ua, word(*version)], words(&k)].concat()
            };
            h.kems.iter().flat_map(row).collect()
        }
        List::Second => {
            let of = h.second.values();
            of.flat_map(|s| words(&s.abi_encode())).collect()
        }
    }
}

fn take_list(h: &mut Held, l: List, w: Vec<W>) -> Option<()> {
    let n = l.of().1;
    match l {
        List::Leaves => h.leaves = w.chunks(n).map(|c| El::from_slice(&c.concat())).collect(),
        List::Spends => h.spends = unrows::<Spend>(&w, n)?,
        List::Deposits => h.deposits = unrows::<Deposit>(&w, n)?,
        List::Completions => h.completions = w.iter().map(number).collect::<Option<_>>()?,
        List::Deliveries => h.deliveries = w.chunks(n).map(delivery_of).collect::<Option<_>>()?,
        List::Sinks => {
            let sink = |c: &[W]| {
                let [no, word, auditor] = *c else { return None };
                Some(Sink {
                    no: number(&no)?,
                    word,
                    auditor,
                })
            };
            h.sinks = w.chunks(n).map(sink).collect::<Option<_>>()?;
        }
        List::Evidence => h.evidence = w,
        List::Taxed => {
            let row = |c: &[W]| {
                let (a, r) = c.split_first()?;
                let r = TaxedBlobView::abi_decode(&r.concat()).ok()?;
                Some((Address::from_slice(&a[12..]), r))
            };
            h.taxed = w.chunks(n).map(row).collect::<Option<_>>()?;
        }
        List::Kems => {
            let row = |c: &[W]| {
                let [ua, version, k @ ..] = c else {
                    return None;
                };
                let k = k.concat().get(..KEM_PK_LENGTH)?.to_vec();
                Some(((*ua, number(version)?), k))
            };
            h.kems = w.chunks(n).map(row).collect::<Option<_>>()?;
        }
        List::Second => {
            let l = unrows::<SecondSpend>(&w, n)?;
            h.second = l.into_iter().map(|s| (s.key, s)).collect();
        }
    }
    Some(())
}

impl<'a> Kept<'a> {
    /// The pool's items with the read they hold; an empty one where none serves ([module doc](self)). `scan`: a refused index is
    /// empty too, and the scan's commit begins it again.
    pub(crate) async fn load(
        at: &'a PqzShelf<'a>,
        pool: &EvmPool,
        scan: bool,
    ) -> Result<(Kept<'a>, State), SdkError> {
        let of = match scan {
            true => stored_for_scan(at).await?,
            false => stored(at).await?,
        };
        let names = of.names()?.into_iter().collect();
        let mut kept = Kept {
            of,
            names,
            whole: false,
            seen: None,
        };
        let st = match kept.read(at, pool).await? {
            // an item of a scan's is lost or altered: every list from position 0, and the notes shown before are no news
            Some((_, seen)) if scan && !kept.stands().await? => {
                kept.seen = seen;
                State::default()
            }
            Some((st, seen)) => {
                (kept.whole, kept.seen) = (true, seen);
                st
            }
            None => State::default(),
        };
        Ok((kept, st))
    }

    /// Whether every code and key named here is there, whatever this reader needs of them.
    async fn stands(&self) -> Result<bool, SdkError> {
        for n in &self.names {
            if matches!(n, Name::Code { .. } | Name::Key { .. }) {
                match self.hashed(n).await {
                    Err(SdkError::VaultFormat) => return Ok(false),
                    r => _ = r?,
                }
            }
        }
        Ok(true)
    }

    /// The pieces `of` of [`Place`], whole.
    async fn place(&self, at: &PqzShelf<'_>, of: &[String]) -> Result<Option<Place>, SdkError> {
        let mut all = zeroize::Zeroizing::new(vec![]);
        for h in of {
            let text = self.of.get(&Name::State(h.clone())).await?;
            let piece = text.and_then(|t| open_at(at, Kind::Read, &t));
            let Some(piece) = piece.filter(|p| digest(p) == *h) else {
                return Ok(None);
            };
            all.extend_from_slice(&piece);
        }
        Ok(serde_json::from_slice(&all).ok())
    }

    async fn read(
        &self,
        at: &PqzShelf<'_>,
        pool: &EvmPool,
    ) -> Result<Option<(State, Option<Seen>)>, SdkError> {
        let Some(c) = self
            .of
            .checkpoint(TIER)
            .and_then(|t| serde_json::from_str::<Ckpt>(t).ok())
        else {
            return Ok(None);
        };
        let Some(Place {
            pos,
            since,
            mut keys,
        }) = self.place(at, &c.state).await?
        else {
            return Ok(None);
        };
        // one answer the current list and policy would not take: none of it is used (ARCH-POS-0031, PKR-0003)
        if !pos
            .by
            .iter()
            .chain(keys.reads())
            .all(|by| pool.accepts(by, PURPOSE))
        {
            return Ok(None);
        }
        let part = |n: &Name| match n {
            Name::Part { of, .. } => Some((*of, n.clone())),
            _ => None,
        };
        let parts: BTreeMap<_, Name> = self.names.iter().filter_map(part).collect();
        for (of, p) in &mut keys.parts {
            let bytes = match parts.get(of) {
                Some(n) => self.bytes(n).await,
                None => Err(SdkError::VaultFormat),
            };
            p.bytes = match bytes {
                Err(SdkError::VaultFormat) => return Ok(None),
                b => b?.into(),
            };
        }
        let mut held = Held {
            since,
            ..Held::default()
        };
        let names: Vec<Name> = self.names.iter().cloned().collect();
        for l in List::ALL {
            let n = c.counts.get(l.of().0).copied().unwrap_or(0);
            let w = kept_list(&self.of, &names, l.of(), n).await?;
            if w.and_then(|w| take_list(&mut held, l, w)).is_none() {
                return Ok(None);
            }
        }
        for n in &self.names {
            match n {
                Name::Code { ptr, .. } => _ = held.stored.0.insert((*ptr).into()),
                Name::Key { ua, version, .. } => _ = held.stored.1.insert((*ua, *version)),
                _ => {}
            }
        }
        Ok(Some((State { held, keys, pos }, c.seen)))
    }

    pub(crate) async fn get(&self, name: &Name) -> Result<Option<String>, SdkError> {
        self.of.get(name).await
    }

    fn code_name(&self, a: &Address) -> Option<&Name> {
        self.names
            .iter()
            .find(|n| matches!(n, Name::Code { ptr, .. } if *ptr == a.0 .0))
    }

    /// The text of `name`, where it is the one whose hash `name` has. `VaultFormat`: it is lost or altered.
    async fn hashed(&self, name: &Name) -> Result<String, SdkError> {
        let text = self.of.get(name).await?;
        let own = |t: &String| match name {
            Name::Code { hash: h, .. } | Name::Key { hash: h, .. } | Name::Part { hash: h, .. } => {
                *h == hash(t)
            }
            _ => false,
        };
        text.filter(own).ok_or(SdkError::VaultFormat)
    }

    /// The bytes [`Kept::hashed`] has as text.
    async fn bytes(&self, name: &Name) -> Result<Vec<u8>, SdkError> {
        let b = STANDARD_NO_PAD.decode(self.hashed(name).await?);
        b.map_err(|_| SdkError::VaultFormat)
    }

    /// The code of a pointer the pages named, whose reads are these of the state [`Kept::load`] gave with it.
    pub(crate) async fn code(&self, h: &Held, a: &Address) -> Result<Vec<u8>, SdkError> {
        if let Some(c) = h.codes.get(a) {
            return Ok(c.clone());
        }
        let name = self.code_name(a).ok_or(SdkError::VaultFormat)?;
        self.bytes(name).await
    }

    /// That code's content hash, its item's name's where the store has it.
    pub(crate) fn code_hash(&self, h: &Held, a: &Address) -> Option<String> {
        if let Some(c) = h.codes.get(a) {
            return Some(hash(&STANDARD_NO_PAD.encode(c)));
        }
        match self.code_name(a)? {
            Name::Code { hash, .. } => Some(hash.clone()),
            _ => None,
        }
    }

    /// `ua`'s key at a version the pages record.
    pub(crate) async fn key(
        &self,
        h: &Held,
        ua: &W,
        version: u64,
    ) -> Result<Option<KeyAt>, SdkError> {
        if let Some(k) = h.keys.get(&(*ua, version)) {
            return Ok(Some(k.clone()));
        }
        let of = |n: &&Name| matches!(n, Name::Key { ua: u, version: v, .. } if (u, *v) == (ua, version));
        let Some(name) = self.names.iter().find(of) else {
            return Ok(None);
        };
        parsed(&self.hashed(name).await?).map(Some)
    }

    /// Writes `st` with `staged`, `removed` and the scan it completes, or for a stopped read (`seen` none) keeps the last one:
    /// every item, then the checkpoint, in one commit. `StoreConflict`: another scan committed since [`Kept::load`].
    pub(crate) async fn commit(
        self,
        at: &PqzShelf<'_>,
        st: &State,
        seen: Option<Seen>,
        mut staged: Vec<(Name, String)>,
        mut removed: BTreeSet<Name>,
    ) -> Result<(), SdkError> {
        let (h, mut keep) = (&st.held, BTreeSet::new());
        let mut counts = BTreeMap::new();
        for l in List::ALL {
            let (of, w) = (l.of(), list_words(h, l));
            counts.insert(of.0.to_owned(), (w.len() / of.1) as u64);
            let run = (SEGMENT / of.1).max(1);
            for (i, ws) in w.chunks(run * of.1).enumerate() {
                staged.push(pages_item(of, (i * run) as u64, ws));
            }
        }
        for (a, c) in &h.codes {
            let text = STANDARD_NO_PAD.encode(c);
            let (ptr, hash) = (a.0 .0, hash(&text));
            staged.push((Name::Code { ptr, hash }, text));
        }
        for ((ua, version), k) in &h.keys {
            let text = json(k)?;
            let (ua, version, hash) = (*ua, *version, hash(&text));
            staged.push((Name::Key { ua, version, hash }, text));
        }
        let (pos, mut keys) = (st.pos.clone(), st.keys.clone());
        keys.trim();
        for (of, p) in &keys.parts {
            let text = STANDARD_NO_PAD.encode(&p.bytes);
            let (of, hash) = (*of, hash(&text));
            staged.push((Name::Part { of, hash }, text));
        }
        let place = zeroize::Zeroizing::new(json(&Place {
            pos,
            since: h.since.clone(),
            keys,
        })?);
        let mut state = vec![];
        for piece in place.as_bytes().chunks(POOL_RECORD_MAX) {
            let h = digest(piece);
            let name = Name::State(h.clone());
            staged.push((name, seal_at(at, Kind::Read, piece)?));
            state.push(h);
        }
        keep.extend(staged.iter().map(|(n, _)| n.clone()));
        removed.extend(
            self.names
                .iter()
                .filter(|n| !keep.contains(n))
                .filter(|n| match n {
                    Name::Pages { .. } | Name::State(_) | Name::Part { .. } => true,
                    // a pointer or a version this read had from the store stays; one it asked again is what it answered
                    Name::Code { ptr, .. } => !h.stored.0.contains(&Address::from(*ptr)),
                    Name::Key { ua, version, .. } => !h.stored.1.contains(&(*ua, *version)),
                    _ => false,
                })
                .cloned(),
        );
        // an item of that name holds those bytes already, but an entry's or a record's, one this read asked for again, and any where the
        // kept read was not whole
        let new = |n: &Name| {
            use Name::{Code, Entry, Key, Record};
            matches!(n, Entry { .. } | Record { .. } | Code { .. } | Key { .. })
        };
        let same = |n: &Name| self.whole && self.names.contains(n) && !new(n);
        staged.retain(|(n, _)| !same(n));
        let removed: Vec<Name> = removed.into_iter().filter(|n| !keep.contains(n)).collect();
        let seen = seen.or(self.seen);
        let next = json(&Ckpt {
            state,
            counts,
            seen,
        })?;
        let base = self.of.base;
        let c = Commit {
            tier: TIER,
            base,
            staged: &staged,
            removed: &removed,
            next: &next,
        };
        commit(at, c).await
    }
}

fn parsed<T: DeserializeOwned>(text: &str) -> Result<T, SdkError> {
    serde_json::from_str(text).map_err(|_| SdkError::VaultFormat)
}
