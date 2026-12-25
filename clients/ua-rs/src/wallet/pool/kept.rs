// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The kept entries and the SDK's records (zether-pool L3 Task 10; ZAP-0074's Change of 2026-12-09 "where a kept `ρ` and a
//! replacement opening rest", its Change of 2026-12-14 "no count limit, no eviction", "The SDK's own records"; the
//! plan's controller call 12; clientkeys `zether-pool.js`, rows `derivations.json` `box`, `record`):
//!
//! ```text
//! boxKey    = HKDF(branchSeed, ∅, "SCAAS-ZAP-BOX-V1" ‖ u8(tier) ‖ u8(scope) ‖ chainUid ‖ token ‖ u64be(version), 32)
//! boxAad    = "SCAAS-ZAP-BOX-V1" ‖ ua ‖ chainUid ‖ token ‖ u8(tier) ‖ u8(scope) ‖ u64be(version)
//! recordKey = the same with "SCAAS-ZAP-RECORD-V1";  recordAad = the same ‖ u8(type) ‖ u8(recordScope)
//! entry     = u8(mark) ‖ u64be(position) ‖ u64be(v) ‖ Fr32be(label) ‖ Fr32be(ρ) ‖ u8(passed) ‖ u32be(k) ‖ Fr32be(owner)  (118 B)
//! form      = {iv, ct}: AES-256-GCM, a fresh 12-byte IV of the OS generator per seal, base64url (seal_balance_cache's)
//! ```
//!
//! The spend handle's `branchSeed` is `poolSeed`, tier 0, scope 0, version 0. Each entry is sealed on its own and named
//! by the caller from public fields; the store has no count limit and no entry is removed to make room. A call takes at
//! most [`POOL_KEPT_MAX`] entries, each exactly [`POOL_ENTRY_LEN`] characters (`Argument` before any parse), opens every
//! one before any is used (one refusal, `Aead`, nothing returned), reads each entry's position and mark inside the seal,
//! never from a name, and uses an entry only at a position the call names and only when the leaf rebuilt from its
//! sealed opening equals the pages' word there; an entry whose position holds another leaf, or lies at or above the
//! tree's leaf count, is stale (dropped from the returned set, named); one whose word the call was not given is returned
//! as it was. Record types (one byte in the record's AAD): 1 a deposit's public data, 2 a paid request, 3 an issued
//! request, 4 the dedication entries, 5 a pending `setPaymentRequest`, 6 an approved role-2 attestation, 7 a `check`
//! confirmation, 8 a line's public outputs, 9 an owed step (ZAP-0074's Change of 2026-12-22 (6)), 10 the index of the
//! caller's store (owner 2026-12-25; its own two calls alone, never the record calls'); `recordScope` 0 the
//! handle's pool, 1 the UA as a whole (`chainUid` and `token` zero in the key and the AAD; the spend handle only). A record call
//! returns the plaintext; a kept entry's call never does. UNAUDITED.
use super::delivery::{Note, Rd};
use super::{canonical, key_used, Word, ZetherPoolSpend};
use crate::facade::zether::BOX_MAX;
use crate::facade::zether_pool::tree::{PAGE_MAX, RUN_MAX_PAGES};
use crate::wallet::aead::{aead_open, aead_seal, hkdf_sha256, Alg};
use crate::wallet::{bounded, Error, Result, MAX_PT};
use base64ct::{Base64UrlUnpadded, Encoding};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// A kept entry's mark (fix rounds 3 and 4): a received note's `ρ` its delivery record opens again.
pub const POOL_MARK_REOPENABLE: u8 = 1;
/// The live opening of a line past its first spend (Task 22), and at the root of an own deposit and of a followed
/// `CREATOR` deposit with no spend (ZAP-0074's Change of 2026-12-22 (1)).
pub const POOL_MARK_HEAD: u8 = 2;
/// Under `LINEAGE`, the opening of a deposit this handle built for another owner (Task 16).
pub const POOL_MARK_OUTGOING: u8 = 3;
/// A replacement opening `poolImport` took (Task 21).
pub const POOL_MARK_IMPORTED: u8 = 4;
/// The continuation of a line whose value the handle does not know: no value, no proving (Task 22).
pub const POOL_MARK_HEAD_UNKNOWN: u8 = 5;
/// An outgoing entry's position (Task 16): the deposit's leaf index is not known before it lands (the label's
/// `poolDeposits` record gives it, Task 21), and no tree holds a leaf at this index, so no call that names a position uses it.
pub const POOL_POSITION_UNKNOWN: u64 = u64::MAX;
/// A kept entry's plaintext length.
pub const POOL_ENTRY_PLAIN: usize = 1 + 8 + 8 + 32 + 32 + 1 + 4 + 32;
/// Base64url, unpadded.
const fn b64(n: usize) -> usize {
    (4 * n).div_ceil(3)
}
/// A kept entry's length: `{"ct":"…","iv":"…"}` of a 12-byte IV and the entry's ciphertext with its 16-byte tag.
pub const POOL_ENTRY_LEN: usize = 7 + b64(POOL_ENTRY_PLAIN + 16) + 8 + b64(12) + 2;
/// The most entries one call takes (controller call 12: so that this count beside a page run at its bound fits the
/// command reader's cap, `facade::zether::CMD_MAX`; a caller with more lines follows them in further calls).
pub const POOL_KEPT_MAX: usize = 1_024;
/// The SDK's record types.
pub const POOL_RECORD_TYPES: core::ops::RangeInclusive<u8> = 1..=9;

/// The record type of the index of the caller's store, outside [`POOL_RECORD_TYPES`]: no record call seals or opens one.
const INDEX_RECORD: u8 = 10;
/// The most bytes an index has: sealed, it fits one item of the SDK's store (16 MiB).
const INDEX_MAX: usize = 11 << 20;
/// The length of the sealed form of a longest index.
const INDEX_FORM_MAX: usize = 7 + b64(INDEX_MAX + 16) + 8 + b64(12) + 2;

pub(super) const BOX: &[u8] = b"SCAAS-ZAP-BOX-V1";
pub(super) const RECORD: &[u8] = b"SCAAS-ZAP-RECORD-V1";
const STORE_NAME: &[u8] = b"SCAAS-ZAP-STORE-NAME-V1";

thread_local! {
    static PARSES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many kept entries this thread parsed (a bound's refusal comes before any).
#[cfg(feature = "vectors")]
pub fn vectors_pool_entry_parses() -> usize {
    PARSES.with(|n| n.get())
}

pub(super) fn key_of(
    label: &[u8],
    branch: &[u8],
    tier: u8,
    scope: u8,
    chain_uid: &Word,
    token: &[u8; 20],
    version: u64,
) -> Result<Zeroizing<[u8; 32]>> {
    let info = [
        label,
        &[tier, scope],
        chain_uid,
        token,
        &version.to_be_bytes(),
    ]
    .concat();
    let k = hkdf_sha256(branch, &[], &info, 32)?;
    Ok(Zeroizing::new(
        k.as_slice().try_into().map_err(|_| Error::Argument)?,
    ))
}

pub(super) fn aad_of(
    label: &[u8],
    ua: &Word,
    chain_uid: &Word,
    token: &[u8; 20],
    tier: u8,
    scope: u8,
    version: u64,
) -> Vec<u8> {
    [
        label,
        ua,
        chain_uid,
        token,
        &[tier, scope],
        &version.to_be_bytes(),
    ]
    .concat()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_aad_of(
    ua: &Word,
    chain_uid: &Word,
    token: &[u8; 20],
    tier: u8,
    scope: u8,
    version: u64,
    record_type: u8,
    record_scope: u8,
) -> Vec<u8> {
    [
        aad_of(RECORD, ua, chain_uid, token, tier, scope, version),
        vec![record_type, record_scope],
    ]
    .concat()
}

fn fresh_iv() -> Result<[u8; 12]> {
    let mut iv = [0u8; 12];
    OsRng.try_fill_bytes(&mut iv).map_err(|_| Error::Rng)?;
    Ok(iv)
}

/// The form `{iv, ct}` of `plain`.
fn seal_form(key: &[u8; 32], aad: &[u8], plain: &[u8], iv: &[u8; 12]) -> Result<String> {
    let ct = aead_seal(Alg::Aes256Gcm, key, iv, aad, plain)?;
    Ok(json!({
        "iv": Base64UrlUnpadded::encode_string(iv),
        "ct": Base64UrlUnpadded::encode_string(&ct),
    })
    .to_string())
}

/// The plaintext of the form `s` (at most `max` bytes): `Argument` for another shape, `Aead` for a tag that does not
/// verify under `key` and `aad`.
fn open_form(key: &[u8; 32], aad: &[u8], s: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let Value::Object(o) = bounded::json(s.as_bytes(), max, 1)? else {
        return Err(Error::Argument);
    };
    let field = |k: &str| {
        o.get(k)
            .and_then(Value::as_str)
            .and_then(|s| Base64UrlUnpadded::decode_vec(s).ok())
            .ok_or(Error::Argument)
    };
    if o.len() != 2 {
        return Err(Error::Argument);
    }
    let iv: [u8; 12] = field("iv")?.try_into().map_err(|_| Error::Argument)?;
    aead_open(Alg::Aes256Gcm, key, &iv, aad, &field("ct")?)
}

/// A kept entry as sealed.
pub(super) struct Entry {
    pub(super) mark: u8,
    pub(super) position: u64,
    pub(super) note: Note,
    pub(super) owner: Word,
}

/// The entries `entries` opened, in order, in a list of its full size from the start (one that grew would leave earlier
/// `ρ` uncleared on the heap).
fn open_all(key: &[u8; 32], aad: &[u8], entries: &[String]) -> Result<Vec<Entry>> {
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        PARSES.with(|n| n.set(n.get() + 1));
        out.push(entry_of(&open_form(key, aad, e, POOL_ENTRY_LEN)?)?);
    }
    Ok(out)
}

fn entry_plain(mark: u8, position: u64, note: &Note, owner: &Word) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        [
            &[mark][..],
            &position.to_be_bytes(),
            &note.v.to_be_bytes(),
            &note.label,
            &*note.rho,
            &[u8::from(note.passed)],
            &note.k.to_be_bytes(),
            owner,
        ]
        .concat(),
    )
}

fn entry_of(p: &[u8]) -> Result<Entry> {
    if p.len() != POOL_ENTRY_PLAIN {
        return Err(Error::Argument);
    }
    let mut r = Rd(p);
    let [mark] = r.take()?;
    let position = u64::from_be_bytes(r.take()?);
    let v = u64::from_be_bytes(r.take()?);
    let label = r.take()?;
    let rho = Zeroizing::new(r.take()?);
    let [passed] = r.take()?;
    let k = u32::from_be_bytes(r.take()?);
    let owner = r.take()?;
    if !(1..=5).contains(&mark) || passed > 1 {
        return Err(Error::Argument);
    }
    Ok(Entry {
        mark,
        position,
        note: Note {
            v,
            label,
            rho,
            passed: passed == 1,
            k,
        },
        owner,
    })
}

/// A kept entry a call used: its public outputs (never `ρ`). `Debug` prints the name alone (the value).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeptNote {
    /// The index in the entries handed of the entry this note was read from (review cx-F-8: two entries may name one
    /// position and mark, one of them stale).
    pub entry: usize,
    pub position: u64,
    pub mark: u8,
    pub v: u64,
    pub label: Word,
    pub passed: bool,
    pub k: u32,
}

/// Prints its name alone: a log line that holds a wallet's answer must not tell an amount it holds (row 16's class).
impl core::fmt::Debug for KeptNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeptNote").finish_non_exhaustive()
    }
}

/// What a call did with the entries it was handed: the notes it used, the entries returned (every one not stale, as
/// handed) and the positions of those it found stale.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeptRead {
    pub notes: Vec<KeptNote>,
    pub kept: Vec<String>,
    pub stale: Vec<u64>,
}

/// A handle's box and records (the spend handle's, a view handle's: Task 14): the keys and AADs of its fields and its
/// branch seed.
pub(super) trait Pocket {
    /// `f` over the handle's branch seed under its store's guard: `KeyRevoked` once that store was locked.
    fn with_branch<T>(&self, f: impl FnOnce(&[u8]) -> Result<T>) -> Result<T>;
    /// A read lease of the handle's store (T21 L82), taken before any of its guards by a call that uses a copy of a
    /// store secret after the guard (re-review FR1-1).
    fn lease(&self) -> crate::wallet::store::Lease<'_>;
    fn box_key(&self, branch: &[u8]) -> Result<Zeroizing<[u8; 32]>>;
    fn box_aad(&self) -> Vec<u8>;
    fn record_key(&self, branch: &[u8], ua_scope: bool) -> Result<Zeroizing<[u8; 32]>>;
    fn record_aad(&self, record_type: u8, ua_scope: bool) -> Vec<u8>;

    /// The kept entry of `note` owned by `owner` at `position`, with `mark`, sealed under this handle's box key.
    fn keep(&self, mark: u8, position: u64, note: &Note, owner: &Word) -> Result<String> {
        self.keep_with(mark, position, note, owner, &fresh_iv()?)
    }

    /// [`Pocket::keep`] under the IV `iv` (drawn by the caller: the deposit's draws, Task 16).
    fn keep_with(
        &self,
        mark: u8,
        position: u64,
        note: &Note,
        owner: &Word,
        iv: &[u8; 12],
    ) -> Result<String> {
        let plain = entry_plain(mark, position, note, owner);
        self.with_branch(|ps| seal_form(&*self.box_key(ps)?, &self.box_aad(), &plain, iv))
    }

    /// The kept entries `entries` read against the pages `leaves` (the words from index `start`) and the tree's leaf
    /// count `next_index` of the same read, for the positions the call names (`positions`). `Argument`: more than
    /// [`POOL_KEPT_MAX`] entries or positions, an entry of another length than [`POOL_ENTRY_LEN`], a run longer than
    /// its bound, a word `≥ r`, pages past the leaf count, or entries without a leaf count (each before any parse);
    /// `Aead`: an entry not sealed by this handle, or changed (nothing returned).
    fn kept_read(
        &self,
        positions: &[u64],
        entries: &[String],
        start: u64,
        leaves: &[Word],
        next_index: Option<u64>,
    ) -> Result<KeptRead> {
        if entries.len() > POOL_KEPT_MAX
            || positions.len() > POOL_KEPT_MAX
            || leaves.len() > RUN_MAX_PAGES * PAGE_MAX
            || entries.iter().any(|e| e.len() != POOL_ENTRY_LEN)
        {
            return Err(Error::Argument);
        }
        let next = match next_index {
            Some(n) => n,
            None if entries.is_empty() => return Ok(KeptRead::default()),
            None => return Err(Error::Argument),
        };
        let end = start
            .checked_add(leaves.len() as u64)
            .ok_or(Error::Argument)?;
        if end > next {
            return Err(Error::Argument);
        }
        leaves.iter().try_for_each(canonical)?;
        // re-review RR2-2 (T21 L82): the opened entries' `ρ` rebuild their leaves after the guard: leased to the last use
        let _lease = self.lease();
        key_used();
        let opened =
            self.with_branch(|ps| open_all(&*self.box_key(ps)?, &self.box_aad(), entries))?;
        crate::wallet::store::copied();
        let mut out = KeptRead::default();
        for (i, (e, s)) in opened.iter().zip(entries).enumerate() {
            let at = e.position;
            if !positions.contains(&at) {
                out.kept.push(s.clone());
                continue;
            }
            if at >= next {
                out.stale.push(at);
                continue;
            }
            let word = at
                .checked_sub(start)
                .and_then(|i| leaves.get(usize::try_from(i).ok()?));
            // no word given, or no value to rebuild a leaf from (a head of unknown value, Task 22): as it was
            let Some(word) = word.filter(|_| e.mark != POOL_MARK_HEAD_UNKNOWN) else {
                out.kept.push(s.clone());
                continue;
            };
            if e.note.leaf(&e.owner).ok() != Some(*word) {
                out.stale.push(at);
                continue;
            }
            out.notes.push(KeptNote {
                entry: i,
                position: at,
                mark: e.mark,
                v: e.note.v,
                label: e.note.label,
                passed: e.note.passed,
                k: e.note.k,
            });
            out.kept.push(s.clone());
        }
        Ok(out)
    }

    /// The kept entries `entries` opened, in order (Task 21: an entry's owner and opening beside [`Pocket::kept_read`]'s
    /// recheck): `Argument` for more than [`POOL_KEPT_MAX`] or one of another length (before any parse), `Aead` for one
    /// not sealed by this handle or changed.
    fn open_entries(&self, entries: &[String]) -> Result<Vec<Entry>> {
        if entries.len() > POOL_KEPT_MAX || entries.iter().any(|e| e.len() != POOL_ENTRY_LEN) {
            return Err(Error::Argument);
        }
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        key_used();
        self.with_branch(|ps| open_all(&*self.box_key(ps)?, &self.box_aad(), entries))
    }

    /// One of the SDK's records (ZAP-0078's kept records that are no opening) sealed under this handle: `record_type` of
    /// [`POOL_RECORD_TYPES`], `ua_scope` the UA as a whole (else this pool); `Argument` for another type or a plaintext
    /// over 1 MiB.
    fn seal_record(&self, record_type: u8, ua_scope: bool, plaintext: &[u8]) -> Result<String> {
        if !POOL_RECORD_TYPES.contains(&record_type) || plaintext.len() > MAX_PT {
            return Err(Error::Argument);
        }
        let iv = fresh_iv()?;
        self.with_branch(|ps| {
            seal_form(
                &*self.record_key(ps, ua_scope)?,
                &self.record_aad(record_type, ua_scope),
                plaintext,
                &iv,
            )
        })
    }

    /// The plaintext of a record of `record_type` and scope sealed under this handle: `Aead` for a record of another UA,
    /// tier, type or scope, a kept entry, or one changed; `Argument` for another shape.
    fn open_record(
        &self,
        record_type: u8,
        ua_scope: bool,
        record: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if !POOL_RECORD_TYPES.contains(&record_type) {
            return Err(Error::Argument);
        }
        key_used();
        self.with_branch(|ps| {
            open_form(
                &*self.record_key(ps, ua_scope)?,
                &self.record_aad(record_type, ua_scope),
                record,
                BOX_MAX,
            )
        })
    }
}

impl Pocket for ZetherPoolSpend {
    fn with_branch<T>(&self, f: impl FnOnce(&[u8]) -> Result<T>) -> Result<T> {
        self.with_seed(f)
    }

    fn lease(&self) -> crate::wallet::store::Lease<'_> {
        self.secret.lease()
    }

    fn box_key(&self, ps: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        key_of(BOX, ps, 0, 0, &self.chain_uid, &self.token, 0)
    }

    fn box_aad(&self) -> Vec<u8> {
        aad_of(BOX, &self.ua, &self.chain_uid, &self.token, 0, 0, 0)
    }

    fn record_key(&self, ps: &[u8], ua_scope: bool) -> Result<Zeroizing<[u8; 32]>> {
        let (c, t) = self.record_pool(ua_scope);
        key_of(RECORD, ps, 0, 0, &c, &t, 0)
    }

    fn record_aad(&self, record_type: u8, ua_scope: bool) -> Vec<u8> {
        let (c, t) = self.record_pool(ua_scope);
        record_aad_of(&self.ua, &c, &t, 0, 0, 0, record_type, u8::from(ua_scope))
    }
}

impl ZetherPoolSpend {
    /// [`Pocket::kept_read`] under this handle's box.
    pub fn kept_read(
        &self,
        positions: &[u64],
        entries: &[String],
        start: u64,
        leaves: &[Word],
        next_index: Option<u64>,
    ) -> Result<KeptRead> {
        Pocket::kept_read(self, positions, entries, start, leaves, next_index)
    }

    /// [`Pocket::seal_record`] under this handle (the UA's scope included).
    pub fn seal_record(&self, record_type: u8, ua_scope: bool, plaintext: &[u8]) -> Result<String> {
        Pocket::seal_record(self, record_type, ua_scope, plaintext)
    }

    /// [`Pocket::open_record`] under this handle (the UA's scope included).
    pub fn open_record(
        &self,
        record_type: u8,
        ua_scope: bool,
        record: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        Pocket::open_record(self, record_type, ua_scope, record)
    }

    /// The index of the caller's store (which item holds which record; owner 2026-12-25) in the record form, under its own
    /// type; `Argument` for one longer than [`INDEX_MAX`].
    pub fn seal_index(&self, ua_scope: bool, plaintext: &[u8]) -> Result<String> {
        if plaintext.len() > INDEX_MAX {
            return Err(Error::Argument);
        }
        let iv = fresh_iv()?;
        let aad = self.record_aad(INDEX_RECORD, ua_scope);
        self.with_seed(|ps| seal_form(&*self.record_key(ps, ua_scope)?, &aad, plaintext, &iv))
    }

    /// The plaintext of an index [`Self::seal_index`] sealed: `Aead` for one of another wallet, UA or scope, a record, or one
    /// changed; `Argument` for another shape.
    pub fn open_index(&self, ua_scope: bool, index: &str) -> Result<Zeroizing<Vec<u8>>> {
        key_used();
        let aad = self.record_aad(INDEX_RECORD, ua_scope);
        self.with_seed(|ps| {
            let key = self.record_key(ps, ua_scope)?;
            open_form(&key, &aad, index, INDEX_FORM_MAX)
        })
    }

    /// The name of the item of the caller's store that is found without an index, for the caller's `of`: 16 bytes of
    /// `HKDF(poolSeed, "", "SCAAS-ZAP-STORE-NAME-V1" ‖ chainUid ‖ token ‖ of)`. They tell nothing of `of` without the seed.
    pub fn store_name(&self, of: &[u8]) -> Result<[u8; 16]> {
        let info = [STORE_NAME, &self.chain_uid, &self.token, of].concat();
        let n = self.with_seed(|ps| hkdf_sha256(ps, &[], &info, 16))?;
        n.as_slice().try_into().map_err(|_| Error::Argument)
    }

    /// The name of an outgoing entry this handle sealed (Task 16; controller call 12, R5-1): its label and the leaf rebuilt
    /// from its sealed opening, never a name the caller gives. `Argument` for an entry of another length or mark (an
    /// outgoing entry's position is [`POOL_POSITION_UNKNOWN`]), `Aead` for one not sealed by this handle or changed.
    pub fn outgoing_name(&self, entry: &str) -> Result<(Word, Word)> {
        // re-review RR2-2 (T21 L82): the opened entry's `ρ` rebuilds the leaf after the guard
        let _lease = self.secret.lease();
        let e = self.open_entry(entry)?;
        crate::wallet::store::copied();
        if e.mark != POOL_MARK_OUTGOING || e.position != POOL_POSITION_UNKNOWN {
            return Err(Error::Argument);
        }
        Ok((e.note.label, e.note.leaf(&e.owner)?))
    }

    /// One kept entry this handle sealed, opened: `Argument` for another length or shape, `Aead` for one not sealed by
    /// this handle or changed.
    pub(super) fn open_entry(&self, entry: &str) -> Result<Entry> {
        if entry.len() != POOL_ENTRY_LEN {
            return Err(Error::Argument);
        }
        key_used();
        self.with_seed(|ps| {
            PARSES.with(|n| n.set(n.get() + 1));
            entry_of(&open_form(
                &*self.box_key(ps)?,
                &self.box_aad(),
                entry,
                POOL_ENTRY_LEN,
            )?)
        })
    }

    /// The record scope's `(chainUid, token)`: the pool's, or zero for the UA's.
    fn record_pool(&self, ua_scope: bool) -> (Word, [u8; 20]) {
        if ua_scope {
            ([0; 32], [0; 20])
        } else {
            (self.chain_uid, self.token)
        }
    }
}

/// Test-only entry points (feature `vectors`, never in a release build): the keys handed out.
#[cfg(feature = "vectors")]
mod vectors {
    use super::*;

    /// The box's key and AAD of the given fields (derivations.json `box`).
    pub fn vectors_box_key_aad(
        branch: &[u8],
        ua: &Word,
        chain_uid: &Word,
        token: &[u8; 20],
        tier: u8,
        scope: u8,
        version: u64,
    ) -> Result<(Word, Vec<u8>)> {
        Ok((
            *key_of(BOX, branch, tier, scope, chain_uid, token, version)?,
            aad_of(BOX, ua, chain_uid, token, tier, scope, version),
        ))
    }

    /// The record form's key and AAD of the given fields; `record_label` false: the box's label in its place
    /// (derivations.json `record`).
    #[allow(clippy::too_many_arguments)]
    pub fn vectors_record_key_aad(
        record_label: bool,
        branch: &[u8],
        ua: &Word,
        chain_uid: &Word,
        token: &[u8; 20],
        tier: u8,
        scope: u8,
        version: u64,
        record_type: u8,
        record_scope: u8,
    ) -> Result<(Word, Vec<u8>)> {
        if !record_label {
            return Ok((
                *key_of(BOX, branch, tier, scope, chain_uid, token, version)?,
                [
                    aad_of(BOX, ua, chain_uid, token, tier, scope, version),
                    [record_type, record_scope].to_vec(),
                ]
                .concat(),
            ));
        }
        Ok((
            *key_of(RECORD, branch, tier, scope, chain_uid, token, version)?,
            record_aad_of(
                ua,
                chain_uid,
                token,
                tier,
                scope,
                version,
                record_type,
                record_scope,
            ),
        ))
    }

    impl ZetherPoolSpend {
        /// The key and AAD this handle seals its entries with.
        pub fn vectors_box_key_aad(&self) -> Result<(Word, Vec<u8>)> {
            self.with_seed(|ps| Ok((*self.box_key(ps)?, self.box_aad())))
        }
        /// The key and AAD this handle seals a record of `record_type` and scope with.
        pub fn vectors_record_key_aad(
            &self,
            record_type: u8,
            ua_scope: bool,
        ) -> Result<(Word, Vec<u8>)> {
            self.with_seed(|ps| {
                Ok((
                    *self.record_key(ps, ua_scope)?,
                    self.record_aad(record_type, ua_scope),
                ))
            })
        }
        /// A kept entry of the given opening and its leaf.
        #[allow(clippy::too_many_arguments)]
        pub fn vectors_keep(
            &self,
            mark: u8,
            position: u64,
            v: u64,
            label: &Word,
            rho: &Word,
            passed: bool,
            k: u32,
            owner: &Word,
        ) -> Result<(String, Word)> {
            let note = Note {
                v,
                label: *label,
                rho: Zeroizing::new(*rho),
                passed,
                k,
            };
            let leaf = note.leaf(owner)?;
            Ok((self.keep(mark, position, &note, owner)?, leaf))
        }
    }
}
#[cfg(feature = "vectors")]
pub use vectors::{vectors_box_key_aad, vectors_record_key_aad};
