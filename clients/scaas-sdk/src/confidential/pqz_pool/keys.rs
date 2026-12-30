// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Which keys a scheduled read of a pool asks (PQZ anonymity L4 Task 9 as changed by the key-refresh plan's Task 5; PQP-0092
//! "Which keys"; PKR-0001, PKR-0002, PKR-0003, PKR-0005, PKR-0006): each registry generation's rotation list by its tail, the
//! current key word of each followed UA that is not confirmed, then each part not held of the entry a word names. What is
//! asked is a function of the pin's public state, the kept state and the sources' answers, never of which record is the
//! wallet's own; a destination is never looked up by a build.
//!
//! - **The followed set** is the caller's (the pages': the recipient of every pending step-A record, the active auditor, the
//!   auditor of every epoch a pending step-A record or an unlanded link names).
//! - **A word is confirmed** from the pin that answered it until a tail names its UA, the words of all are asked, or the UA
//!   leaves the set.
//! - **The words** are asked by a stateless call whose creation code this file writes ([`KeySpace::code`]); `scaas-rpc` halves a
//!   refused batch (CLI-RPC-0004).
//! - **A part** (the key; on an opening scope the opening KEM key) is named by UA, version and pointer, read once and kept
//!   with the evidence of its own read. One that a source which still serves the pin did not give is missing: what uses it waits.
//!
//! The pins of one read, the choice of the next source, the opening check of the kept evidence and the commit are the scan's
//! (Tasks 8 and 10). Two reads of the rule are the pages' ([`super::pages`]): the key-version list of each UA a page names, and
//! the key at the `(ua, version)` a page's blob records. PQZ ≠ Zether. UNAUDITED.
use crate::confidential::words::{code_within, pad, PURPOSE, W};
use crate::line::{call_at, malformed, At};
use crate::SdkError;
use alloy::primitives::{Address, Bytes, B256, U256};
use alloy::sol_types::SolCall;
use scaas_rpc::evm::{BatchCall, EvmPool, BATCH_HASH};
use scaas_rpc::pool::{BlockChoice, ReadBy, ReadError, Source};
use scaas_rpc::RpcError;
use scaas_ua::facade::pqz_pool::pqz_key_hash;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod abi {
    alloy::sol! {
        struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
        function pqzKeyOf(bytes32 ua) external view returns (uint64 version, address ptr, bytes32 pqzPopHash, bool proven);
        function pqzScopedKeyOf(bytes32 ua, address scope) external view returns (uint64 version, address ptr, bytes32 pqzPopHash, bool proven);
        function pqzOpenKemAt(bytes32 ua, address scope, uint64 version) external view returns (KemKey);
        function pqzRotationCount() external view returns (uint256);
        function pqzScopedRotationCount(address scope) external view returns (uint256);
        function pqzRotationPage(uint256 start, uint256 n) external view returns (bytes32[]);
        function pqzScopedRotationPage(address scope, uint256 start, uint256 n) external view returns (bytes32[]);
    }
}
use abi::*;

/// The bytes of a current-key word: version, pointer, proof hash, proven.
pub(crate) const WORD: usize = 128;
/// The words of one page of a rotation list (CTR-UA-0078).
pub(crate) const TAIL_PAGE: u64 = 1_024;

/// Where the token reads a UA's key (PKR-0001): its registry, the registry key or a scope's (0, or the token), and whether that
/// scope's records carry an opening KEM key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KeySpace {
    pub registry: Address,
    pub scope: Option<Address>,
    pub opening: bool,
}

impl KeySpace {
    /// By the token's slot 0 (CTR-PQZ-0037).
    pub(crate) fn of(slot0: &W, token: Address, registry: Address) -> KeySpace {
        let on = |k| crate::confidential::pqz::field(slot0, k) == 1;
        KeySpace {
            registry,
            scope: on("pqzVerifyMode").then_some(match on("pqzOwnKey") {
                true => token,
                false => Address::ZERO,
            }),
            opening: on("pqzOpening"),
        }
    }

    /// As `scaas-ua` numbers it: 1 the registry's, 2 the shared scope's, 3 the token's own.
    pub(crate) fn number(&self) -> u8 {
        match self.scope {
            None => 1,
            Some(Address::ZERO) => 2,
            Some(_) => 3,
        }
    }

    /// A token's own key without the opening: it exists only where its holder accepted what the token's verifier can learn of it
    /// (CTR-PQZ-0037), which the SDK never does for them.
    pub(crate) fn exposed(&self) -> bool {
        self.number() == 3 && !self.opening
    }

    /// The current-key view's calldata for `ua`: a selector, the UA and, for a scoped key, the scope.
    pub(crate) fn call(&self, ua: W) -> Vec<u8> {
        match self.scope {
            None => pqzKeyOfCall { ua: ua.into() }.abi_encode(),
            Some(scope) => pqzScopedKeyOfCall {
                ua: ua.into(),
                scope,
            }
            .abi_encode(),
        }
    }

    /// The batch's creation code (the key-refresh spec §4): it asks the view for each UA, requires each call to succeed with 128 B,
    /// and returns one zero byte (EIP-3541 refuses code that begins `0xEF`), then the words' `keccak256` or, for `words`, the
    /// words. Nothing is deployed: it runs in an `eth_call`.
    pub(crate) fn code(&self, uas: &[B256], words: bool) -> Bytes {
        const OUT: u8 = 0x60; // the words' start in memory; the calldata (at most 68 B) below it, byte 0x5f zero
        const SIZE: u8 = WORD as u8;
        let call = self.call([0; 32]);
        let (selector, args) = (call.get(..4).unwrap_or_default(), call.len() as u8);
        let n = (uas.len() as u16).to_be_bytes(); // at most `BATCH_HASH`
                                                  // the code with its three later offsets, and those offsets: written twice, first to find them
        let write = |end: u8, fail: u8, keys: u8| {
            let mut c = vec![0x63];
            c.extend(selector);
            c.extend([0x60, 0xe0, 0x1b, 0x60, 0, 0x52, 0x73]); // the selector at 0; PUSH20
            c.extend(self.scope.unwrap_or_default().as_slice());
            c.extend([0x60, 0x24, 0x52]); // the scope word at 36
            c.extend([0x60, 0]); // i = 0
            let top = c.len() as u8;
            c.extend([0x5b, 0x80, 0x61, n[0], n[1], 0x14, 0x60, end, 0x57]); // i == n: end
            c.extend([
                0x60, 32, 0x81, 0x60, 5, 0x1b, 0x60, keys, 0x01, 0x60, 4, 0x39,
            ]); // UA i to 4 (CODECOPY)
            c.extend([0x60, SIZE, 0x81, 0x60, 7, 0x1b, 0x60, OUT, 0x01]); // answer i at OUT + 128 i
            c.extend([0x60, args, 0x60, 0, 0x73]);
            c.extend(self.registry.as_slice());
            c.extend([0x5a, 0xfa, 0x15, 0x60, fail, 0x57]); // STATICCALL with all gas; it failed: fail
            c.extend([0x3d, 0x60, SIZE, 0x18, 0x60, fail, 0x57]); // another length than 128 B: fail
            c.extend([0x60, 1, 0x01, 0x60, top, 0x56]); // i + 1, again
            let end = c.len() as u8;
            c.extend([0x5b, 0x60, 7, 0x1b]); // the words' length
            if words {
                c.extend([0x60, 1, 0x01]);
            } else {
                c.extend([0x60, OUT, 0x20, 0x60, OUT, 0x52, 0x60, 33]); // their KECCAK256 in their place
            }
            c.extend([0x60, OUT - 1, 0xf3]); // RETURN from the zero byte
            let fail = c.len() as u8;
            c.extend([0x5b, 0x60, 0, 0x60, 0, 0xfd]);
            ((end, fail, c.len() as u8), c)
        };
        let ((end, fail, keys), _) = write(0, 0, 0);
        let (_, mut c) = write(end, fail, keys);
        c.extend(uas.iter().flat_map(|u| u.0));
        c.into()
    }
}

/// A UA's current key word as the registry answered it: `None` of a pointer is a UA with no key, kept as that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Held {
    raw: Bytes,
    /// the version and pointer of the entry it names
    entry: Option<(u64, Address)>,
    by: Evidence,
    confirmed: bool,
}

/// `raw` as a current-key word: `None` for any other form.
fn word_of(raw: &[u8]) -> Option<Option<(u64, Address)>> {
    if raw.len() != WORD {
        return None;
    }
    let w = pqzKeyOfCall::abi_decode_returns_validate(raw).ok()?;
    Some((w.ptr != Address::ZERO).then_some((w.version, w.ptr)))
}

/// Where an answer was read (PKR-0003): the pin's block and how the list's endpoints gave it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Evidence {
    pub number: u64,
    pub hash: W,
    pub by: ReadBy,
}

/// A part's name (PKR-0001): a word with another pointer at a held version names another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct PartOf {
    pub ua: W,
    pub version: u64,
    pub ptr: Address,
    /// the opening KEM key, else the PQZ key
    pub opening: bool,
}

/// A part read: its bytes (a PQZ key; an opening KEM key in its 1,601 B form, or empty where the record has none), their hash
/// as the registry computes it (`pqzKeyHash`; `openKemHash`, zero without one) and the evidence of that read, never replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Part {
    /// an item of its own beside the rest ([`super::kept`])
    #[serde(skip)]
    pub bytes: Bytes,
    pub hash: W,
    pub by: Evidence,
}

/// The rotation lists of the line's generations at a pin, oldest first ([`lists`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Lists {
    /// each list's length
    pub ends: Vec<u64>,
    /// each list's words from the reader's cursor on, as many as were read; none: no tail was read
    pub tails: Option<Vec<Vec<W>>>,
}

/// What a pin's lists did to the read ([`Keys::take`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Taken {
    Whole,
    /// a length below a cursor that this read took or moved under this same source: the source failed (PKR-0006)
    Failed,
    /// a length below a cursor of another source: the read starts again from position 0 at this one
    Restart,
    /// what is held and the source's answers contradict each other
    Untrue,
}

/// What the kept answers say of a UA's part, for what uses it (PKR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Got<'a> {
    /// no confirmed word: not read yet, or not followed
    Unread,
    /// its current word states no key
    NoKey,
    /// its current word names a part that is not held: an earlier version's is never answered in its place
    Missing,
    Part(&'a Part),
}

/// The keys of one pool's scan on one [`KeySpace`]: its cursors, words and parts, and what this read did.
// ponytail: every part in memory at once (22.5 kB a followed UA); read by the one asked if a pool passes ~10^4 pending payouts
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Kept", into = "Kept")]
pub(crate) struct Keys {
    /// one a generation of the line, oldest first; none: no cursor serves
    cursors: Option<Vec<u64>>,
    /// the pin's list lengths
    ends: Vec<u64>,
    /// the source this read took or moved a cursor under
    moved_by: Option<ReadBy>,
    /// this read had a pin before: its tails are read whatever their length
    begun: bool,
    /// this read asks the words of all
    all: bool,
    followed: BTreeSet<W>,
    /// the followed UAs that this pin's tails name or that joined the set at it: asked first
    first: BTreeSet<W>,
    words: BTreeMap<W, Held>,
    pub(super) parts: BTreeMap<PartOf, Part>,
    /// the parts this read recorded missing at its source, and the endpoint that did not give the last of them
    missing: BTreeSet<PartOf>,
    pub silent: Option<usize>,
}

/// [`Keys`] between two scans: what [`Keys::begin`] resets is left out.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    cursors: Option<Vec<u64>>,
    followed: BTreeSet<W>,
    words: Vec<(W, Held)>,
    parts: Vec<(PartOf, Part)>,
}

impl From<Keys> for Kept {
    fn from(k: Keys) -> Kept {
        Kept {
            cursors: k.cursors,
            followed: k.followed,
            words: k.words.into_iter().collect(),
            parts: k.parts.into_iter().collect(),
        }
    }
}

impl From<Kept> for Keys {
    fn from(k: Kept) -> Keys {
        Keys {
            cursors: k.cursors,
            followed: k.followed,
            words: k.words.into_iter().collect(),
            parts: k.parts.into_iter().collect(),
            ..Keys::default()
        }
    }
}

impl Keys {
    /// A scheduled read begins: what an earlier one left missing is asked again.
    pub(crate) fn begin(&mut self) {
        (self.begun, self.all, self.moved_by) = (false, false, None);
        self.missing.clear();
    }

    /// Drops the words and the parts of the UAs followed no more and the parts no word names (a superseded version's): what is kept is
    /// bounded by the followed set.
    pub(crate) fn trim(&mut self) {
        let (followed, words) = (&self.followed, &mut self.words);
        words.retain(|ua, _| followed.contains(ua));
        let entry = |p: &PartOf| words.get(&p.ua).and_then(|w| w.entry);
        self.parts
            .retain(|p, _| entry(p) == Some((p.version, p.ptr)));
    }

    /// The read goes on at another source, which is asked every part not held (PKR-0006).
    pub(crate) fn other_source(&mut self) {
        self.missing.clear();
    }

    /// Whether a pin's tails up to `ends` are read (PKR-0002): not where no cursor serves (none, or a length below one), and at
    /// a read's first pin not where together they are longer than the followed set.
    fn reads_tails(&self, ends: &[u64], followed: usize) -> bool {
        let Some(c) = self.cursors.as_ref().filter(|c| c.len() == ends.len()) else {
            return false;
        };
        let new: Option<Vec<u64>> = ends.iter().zip(c).map(|(e, c)| e.checked_sub(*c)).collect();
        new.is_some_and(|n| {
            self.begun || n.iter().fold(0u64, |a, b| a.saturating_add(*b)) <= followed as u64
        })
    }

    /// The lists a pin's scan unit read ([`lists`]) `by` a source, with that pin's followed set: which words are confirmed, and
    /// which are asked. Anything but [`Taken::Whole`] changes nothing.
    pub(crate) fn take(&mut self, l: &Lists, followed: &BTreeSet<W>, by: &ReadBy) -> Taken {
        let old = self.cursors.as_deref().unwrap_or_default();
        let short = l.ends.len() != old.len() || l.ends.iter().zip(old).any(|(e, c)| e < c);
        if self.begun && short {
            let same = self.moved_by.as_ref() == Some(by);
            return if same { Taken::Failed } else { Taken::Restart };
        }
        let named: BTreeSet<W> = match (&l.tails, &mut self.cursors) {
            (Some(t), Some(c)) => {
                for (c, t) in c.iter_mut().zip(t) {
                    *c += t.len() as u64;
                }
                t.iter().flatten().copied().collect()
            }
            _ => {
                (self.cursors, self.all) = (Some(l.ends.clone()), true);
                self.words.keys().copied().collect()
            }
        };
        if l.tails.is_none() || !named.is_empty() {
            self.moved_by = Some(by.clone());
        }
        for (ua, w) in &mut self.words {
            w.confirmed &= followed.contains(ua) && !named.contains(ua);
        }
        let joined = |ua: &&W| named.contains(*ua) || !self.followed.contains(*ua);
        self.first = followed.iter().filter(joined).copied().collect();
        self.followed.clone_from(followed);
        self.ends.clone_from(&l.ends);
        self.begun = true;
        Taken::Whole
    }

    /// The followed UAs whose word is not confirmed, in the order they are asked: those of this pin, then those an earlier one
    /// left, each by UA.
    pub(crate) fn asks(&self) -> Vec<W> {
        let open = |ua: &&W| !self.words.get(*ua).is_some_and(|w| w.confirmed);
        let rest = self.followed.difference(&self.first);
        self.first
            .iter()
            .chain(rest)
            .filter(open)
            .copied()
            .collect()
    }

    /// The parts not held of the entries that the confirmed words of the followed UAs name, but those this read found missing.
    pub(crate) fn wants(&self, space: &KeySpace) -> Vec<PartOf> {
        let of = |ua: &W| {
            let w = self.words.get(ua).filter(|w| w.confirmed)?;
            w.entry.map(|e| (*ua, e))
        };
        let parts = self
            .followed
            .iter()
            .filter_map(of)
            .flat_map(|(ua, (version, ptr))| {
                [false, true].map(|opening| PartOf {
                    ua,
                    version,
                    ptr,
                    opening,
                })
            });
        parts
            .filter(|p| space.opening || !p.opening)
            .filter(|p| !self.parts.contains_key(p) && !self.missing.contains(p))
            .collect()
    }

    /// Whether the scan may commit at this pin (PKR-0006): every cursor at its list's length, every followed UA's word confirmed,
    /// every part of the entries they name held, or missing at this read's source.
    // no caller now: its tests alone read it
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn complete(&self, space: &KeySpace) -> bool {
        self.begun && self.at_the_ends() && self.asks().is_empty() && self.wants(space).is_empty()
    }

    /// Whether every cursor is at its list's length at the last pin.
    pub(crate) fn at_the_ends(&self) -> bool {
        self.cursors.as_ref() == Some(&self.ends)
    }

    /// Every kept answer's evidence.
    pub(crate) fn reads(&self) -> impl Iterator<Item = &ReadBy> {
        let words = self.words.values().map(|w| &w.by.by);
        words.chain(self.parts.values().map(|p| &p.by.by))
    }

    /// Whether this read left a part missing (PKR-0005: its round goes on).
    pub(crate) fn lacks(&self) -> bool {
        !self.missing.is_empty()
    }

    /// The version `ua`'s confirmed word names; none: no such word, or one that states no key.
    pub(crate) fn version(&self, ua: &W) -> Option<u64> {
        let w = self.words.get(ua).filter(|w| w.confirmed)?;
        w.entry.map(|e| e.0)
    }

    /// The part of `ua`'s current entry (its opening KEM key for `opening`).
    pub(crate) fn part(&self, ua: &W, opening: bool) -> Got<'_> {
        let Some(w) = self.words.get(ua).filter(|w| w.confirmed) else {
            return Got::Unread;
        };
        let Some((version, ptr)) = w.entry else {
            return Got::NoKey;
        };
        let of = PartOf {
            ua: *ua,
            version,
            ptr,
            opening,
        };
        self.parts.get(&of).map_or(Got::Missing, Got::Part)
    }

    fn answered(&mut self, ua: W, raw: Vec<u8>, by: &Evidence) {
        let entry = word_of(&raw).flatten();
        let w = Held {
            raw: raw.into(),
            entry,
            by: by.clone(),
            confirmed: true,
        };
        self.words.insert(ua, w);
    }
}

/// The length of generation `g`'s rotation list. A revert is the contract's: a registry without the views (PKR-0003).
pub(crate) async fn length(
    pool: &EvmPool,
    at: &At,
    space: &KeySpace,
    g: Address,
) -> Result<u64, ReadError> {
    let n = match space.scope {
        None => call_at(pool, at, g, "pqzRotationCount()", &[]).await?,
        Some(s) => {
            let s = [pad(&s.0 .0)];
            call_at(pool, at, g, "pqzScopedRotationCount(address)", &s).await?
        }
    };
    let n = (n.len() == 32).then(|| U256::from_be_slice(&n));
    let n = n.and_then(|n| u64::try_from(n).ok());
    n.ok_or_else(|| malformed(at, "a rotation list's length"))
}

/// The lists of `line`'s generations (oldest first) at the read's block, part of the pin's scan unit: every length, then,
/// where `keys` reads tails, each tail from its cursor in pages of 1,024 up to that length, at most `pages` in all. A length
/// view's revert is the contract's (PKR-0003: a registry without the views).
pub(crate) async fn lists(
    pool: &EvmPool,
    at: &At,
    space: &KeySpace,
    line: &[Address],
    keys: &Keys,
    followed: usize,
    mut pages: usize,
) -> Result<Lists, ReadError> {
    let mut ends = Vec::with_capacity(line.len());
    for g in line {
        ends.push(length(pool, at, space, *g).await?);
    }
    if !keys.reads_tails(&ends, followed) {
        return Ok(Lists { ends, tails: None });
    }
    let mut tails = Vec::with_capacity(line.len());
    for ((g, end), from) in line.iter().zip(&ends).zip(keys.cursors.iter().flatten()) {
        let mut tail: Vec<W> = vec![];
        while from + (tail.len() as u64) < *end && pages > 0 {
            let start = from + tail.len() as u64;
            let n = (end - start).min(TAIL_PAGE);
            let (from_word, n_word) = (U256::from(start), U256::from(n));
            let data = match space.scope {
                None => pqzRotationPageCall {
                    start: from_word,
                    n: n_word,
                }
                .abi_encode(),
                Some(scope) => pqzScopedRotationPageCall {
                    scope,
                    start: from_word,
                    n: n_word,
                }
                .abi_encode(),
            };
            let page = pool.call_at(at, *g, data.into()).await?;
            let page = pqzRotationPageCall::abi_decode_returns_validate(&page).ok();
            let page = page.filter(|p| p.len() as u64 == n);
            tail.extend(
                page.ok_or_else(|| malformed(at, "a rotation list's page"))?
                    .iter()
                    .map(|w| w.0),
            );
            pages -= 1;
        }
        tails.push(tail);
    }
    Ok(Lists {
        ends,
        tails: Some(tails),
    })
}

/// The endpoint whose failure `e` is.
pub(crate) fn silent(e: &SdkError) -> Option<usize> {
    match e {
        SdkError::Rpc(RpcError::EndpointAllFailed { last, .. }) => last.as_ref(),
        SdkError::Rpc(RpcError::EndpointNoMajority { failures, .. }) => failures.first(),
        _ => None,
    }
    .map(|f| f.endpoint)
}

/// One source at one pin of a read: every answer of a pin comes from the node or group that gave its scan unit (PKR-0003).
#[derive(Clone, Copy)]
pub(crate) struct Pin<'a> {
    pub pool: &'a EvmPool,
    pub number: u64,
    pub hash: B256,
    pub source: Source<'a>,
}

impl Pin<'_> {
    /// `f`'s whole answer at the pin, with its evidence.
    pub(super) async fn read<T, F, Fut>(&self, f: F) -> Result<(T, Evidence), SdkError>
    where
        T: Clone + PartialEq,
        F: Fn(At) -> Fut,
        Fut: std::future::Future<Output = Result<T, ReadError>>,
    {
        let hash = self.hash;
        let (f, choice) = (&f, BlockChoice::Number(self.number));
        let a = self
            .pool
            .read_at_block_from(choice, PURPOSE, self.source, |at| async move {
                if at.hash != hash {
                    return Err(malformed(&at, "another block at the pin's number"));
                }
                f(at).await
            })
            .await?;
        let by = self.pool.read_by(&a.members);
        Ok((
            a.value,
            Evidence {
                number: self.number,
                hash: hash.0,
                by,
            },
        ))
    }
}

/// The words `keys` asks, at `pin`, in batches of 1,024 whatever is held; each batch, once answered, stands. Where the words of
/// all are asked, a batch's hash that equals the held words' answers for them. An error is the pin's: the caller takes a
/// newer pin or another source, and what stands is not asked again.
pub(crate) async fn read_words(
    pin: &Pin<'_>,
    batch: &BatchCall<'_>,
    keys: &mut Keys,
) -> Result<(), SdkError> {
    for uas in keys.asks().chunks(BATCH_HASH) {
        let ids: Vec<B256> = uas.iter().map(|u| B256::from(*u)).collect();
        let raw = |u: &W| keys.words.get(u).map(|w| w.raw.to_vec());
        let held: Option<Vec<Option<Vec<u8>>>> = keys.all.then(|| uas.iter().map(raw).collect());
        let held = held.filter(|h| h.iter().any(Option::is_some));
        let (pool, ids, held) = (pin.pool, &ids, held.as_deref());
        let (words, by) = pin
            .read(|at| async move {
                let words = pool.batch_at(&at, batch, ids, held).await?;
                if words.iter().any(|w| word_of(w).is_none()) {
                    return Err(malformed(&at, "a current-key word"));
                }
                Ok(words)
            })
            .await?;
        for (ua, raw) in uas.iter().zip(words) {
            keys.answered(*ua, raw, &by);
        }
    }
    Ok(())
}

/// Every part `keys` wants, at `pin`, each its own unit. One that a source which still serves the pin does not give is recorded
/// missing and the rest is read; where the source no longer serves the pin, nothing is recorded and the error is the pin's.
pub(crate) async fn read_parts(
    pin: &Pin<'_>,
    space: &KeySpace,
    keys: &mut Keys,
) -> Result<(), SdkError> {
    let (pool, space) = (pin.pool, *space);
    for p in keys.wants(&space) {
        match pin
            .read(|at| async move { part_at(pool, &at, &space, &p).await })
            .await
        {
            Ok(((bytes, hash), by)) => {
                let bytes = bytes.into();
                keys.parts.insert(p, Part { bytes, hash, by });
            }
            Err(e) => {
                pin.read(|at| async move { pool.code_at(&at, space.registry).await })
                    .await?;
                keys.missing.insert(p);
                keys.silent = silent(&e);
            }
        }
    }
    Ok(())
}

/// The code of a key's pointer: a zero byte, then the longest key the registry takes.
pub(crate) const KEY_CODE: usize = 1 + scaas_ua::PQZ_KEY_LENGTHS[3];

/// A part's bytes and hash. The key: the pointer's code after its zero byte, of a length the registry takes. The opening KEM key:
/// the record's, as `kemPk` (its scheme byte, ML-KEM key and X25519 key), empty where the record has none.
async fn part_at(
    pool: &EvmPool,
    at: &At,
    space: &KeySpace,
    p: &PartOf,
) -> Result<(Vec<u8>, W), ReadError> {
    if !p.opening {
        let code = code_within(pool, at, p.ptr, KEY_CODE).await?;
        let key = code.strip_prefix(&[0]).unwrap_or_default();
        let hash =
            pqz_key_hash(key).map_err(|_| malformed(at, "a key pointer without a PQZ key"))?;
        return Ok((key.to_vec(), hash));
    }
    let b = open_kem(pool, at, space, p.ua, p.version).await?;
    let hash = match b.is_empty() {
        true => [0; 32],
        false => scaas_ua::keccak256(&b),
    };
    Ok((b, hash))
}

/// A UA's current key at the scope a token reads it at: PQP-0092's `scope` (1 the registry key, 2 the shared scoped one, 3 the
/// token's own), its version, and its parts as [`part_at`] reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Current {
    pub scope: u8,
    pub version: u64,
    /// the PQZ key and its hash; the opening KEM key, empty where the record has none, and its hash
    pub key: (Vec<u8>, W),
    pub open_kem: (Vec<u8>, W),
}

/// `ua`'s [`Current`] key at `at`'s block; `None`: it has none.
pub(crate) async fn current(
    pool: &EvmPool,
    at: &At,
    space: &KeySpace,
    ua: W,
) -> Result<Option<Current>, ReadError> {
    let raw = pool
        .call_at(at, space.registry, space.call(ua).into())
        .await?;
    let Some((version, ptr)) = word_of(&raw).ok_or_else(|| malformed(at, "a current-key word"))?
    else {
        return Ok(None);
    };
    let of = |opening| PartOf {
        ua,
        version,
        ptr,
        opening,
    };
    Ok(Some(Current {
        scope: space.number(),
        version,
        key: part_at(pool, at, space, &of(false)).await?,
        open_kem: match space.number() {
            1 => (vec![], [0; 32]),
            _ => part_at(pool, at, space, &of(true)).await?,
        },
    }))
}

/// The opening KEM key of `ua`'s record at `version` ([`part_at`]).
pub(crate) async fn open_kem(
    pool: &EvmPool,
    at: &At,
    space: &KeySpace,
    ua: W,
    version: u64,
) -> Result<Vec<u8>, ReadError> {
    let c = pqzOpenKemAtCall {
        ua: ua.into(),
        scope: space.scope.unwrap_or_default(),
        version,
    };
    let k = pool
        .call_at(at, space.registry, c.abi_encode().into())
        .await?;
    let k = pqzOpenKemAtCall::abi_decode_returns_validate(&k).ok();
    let k = k.ok_or_else(|| malformed(at, "an opening KEM key that does not decode"))?;
    match (k.scheme, k.mlkemEk.len()) {
        (0, 0) => Ok(vec![]),
        (1, 1_568) => Ok([&[1u8][..], &k.mlkemEk, &k.x25519[..]].concat()),
        _ => Err(malformed(at, "an opening KEM key of another form")),
    }
}

#[cfg(test)]
#[path = "keys_tests.rs"]
pub(crate) mod tests;
