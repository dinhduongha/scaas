// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The published-request check (ZAP-0054's payer rule, ZAP-0076's published request; the PQZ design's PQP-0115; controller
//! calls 79, 93, 94, 102, 105 and 106 of both overviews), **one rule for both families** (pqz-pool L3 controller call 6,
//! Task 7): written by the Zether round (zether-pool L3 Task 11) and made family-generic here; each facade builds its own
//! request form from what [`published_step`] returns (the Zether pool's `facade/zether_pool/published.rs`, family 1; the
//! PQZ pool's `facade/pqz_pool/request.rs`, family 2). This file is compiled under either pool feature as
//! `wallet::published` (`wallet/mod.rs`).
//!
//! From the registry's storage words at the pinned layout (`UAStore.Layout` at slot 0, `UAStoreLayout.t.sol`) and the
//! code of the `SSTORE2` pointers they name, as `registrationOf`, `msigStateOf` / `msigAt`, `paymentKemAt(ua, family, v)`
//! and `paymentRequests(ua, family, token, seq, 1)` read them: both digests rebuilt (`seq` the index read, `kemPkHash` the
//! word read) and both stored signatures verified by the portable record checks ([`check_payment_kem_record_current`],
//! [`check_payment_request_record`], both over `check_portable_current`, CTR-UA-0074's reader rule for an `msig`) under
//! the key data `registrationOf` returns, hashed whole against the id (validated against the kind's form first,
//! `derive_ua`; a `bls12381-multi` pointer's limb count bounded by `bls_multi::expand` before it is expanded); an `msig`
//! payee, or a quorum using an `msig` member, only when the caller's reads agreed (ARCH-POS-0015's majority option, at
//! least three nodes); a quorum needing an ERC-1271 member refused (`NotVerifiable`). The payment KEM record's pointer
//! list is counted first (controller call 106): its length word above [`kem_pieces_max`] of the payee's kind is refused
//! with no piece read. Any failure `AnonRequestUnverified`, nothing built. Public data only. UNAUDITED.
use crate::ua_portable::{
    check_payment_kem_record_current, check_payment_request_record, decode_member_sigs,
    split_stored_tag, tag_version, Accepted, PaymentRequestRecord, UASig, KEM_PK_LENGTH,
};
use crate::wallet::{Error, Result};
use std::collections::BTreeMap;

type Word = [u8; 32];

/// The most storage words, pointers and bytes of one pointer's code a check takes (`Argument` past them, before any
/// read): a request reads about 30 words and 6 pointers; an `msig` of 16 slots updated a few times stays far under. A
/// pointer's code is at most `SSTORE2.write`'s bound plus its STOP byte.
pub(crate) const WORDS_MAX: usize = 4_096;
pub(crate) const CODE_MAX: usize = 256;
pub(crate) const CODE_LEN_MAX: usize = 0x1_0000;

const MSIG: u16 = 0x0120;
const BLS_MULTI: u16 = 0x0121;

/// `SSTORE2.BLOB_CHUNK`: one piece of a `writeChunks` record.
const PIECE: usize = 32_768;
/// The largest signature of a kind `ua-rs` verifies: SLH-DSA-128s (FIPS 205), 7,856 B. Every single-key kind's KEM record
/// (1,601 B of key and its stored signature, a group kind's hints included) fits one piece.
const SIG_MAX: usize = 7_856;
/// An `msig`'s slots at each of its two levels (`decode_member_sigs`): 256 members in all.
const SLOTS: usize = 16;
const fn pad(n: usize) -> usize {
    n.div_ceil(32) * 32
}
/// The largest stored `msig` signature its structure allows: `abi.encode(MemberSig[16])`, each slot with 16 inner
/// signatures and its own, every signature [`SIG_MAX`] (an `InnerSig` its offset, two head words, the length and the
/// padded bytes; a `MemberSig` its offset, three head words, the inner list's length, the inner signatures, its own), then
/// the 8-byte version tag.
const MSIG_SIG_MAX: usize =
    64 + SLOTS * (32 + 96 + 32 + SLOTS * (32 + 96 + pad(SIG_MAX)) + 32 + pad(SIG_MAX)) + 8;
/// The pieces an `msig`'s payment KEM record can take (controller call 106): 67.
pub(crate) const KEM_PIECES_MSIG: u64 = (KEM_PK_LENGTH + MSIG_SIG_MAX).div_ceil(PIECE) as u64;

/// The most pieces the payment KEM record of a payee of `kind` can take (ZAP-0054 "The record's read", controller call
/// 106): one for every single-key kind, [`KEM_PIECES_MSIG`] for an `msig`. A length word above it is refused before any
/// piece is read.
pub(crate) const fn kem_pieces_max(kind: u16) -> u64 {
    if kind == MSIG {
        KEM_PIECES_MSIG
    } else {
        1
    }
}

thread_local! {
    static KEM_PIECES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// How many payment KEM record pieces this thread read (a test's counter: 0 on a refused length word).
#[cfg(feature = "vectors")]
pub(crate) fn kem_pieces_read() -> usize {
    KEM_PIECES.with(|n| n.get())
}

fn kem_piece() {
    KEM_PIECES.with(|n| n.set(n.get() + 1));
}

fn no_count() {}

/// `UAStore.vkLength`: the stored `vk`'s length of a stored kind (its key data's prefix in `keyPtr`), 0 otherwise;
/// `bls12381-multi` takes its own branch.
fn vk_length(kind: u16) -> usize {
    match kind {
        0x0110 | 0x0111 => 33,
        0x0112 | 0x0113 => 64,
        0x0141 => 128,
        0x0130 => 1312,
        0x0131 => 1952,
        0x0132 => 897,
        0x0133 => 32,
        0x0134 => 2592,
        0x0135 => 1793,
        _ => 0,
    }
}

fn unverified<T>(_: T) -> Error {
    Error::AnonRequestUnverified
}

fn at(n: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

/// Solidity's mapping slot of `key` in the mapping at `slot`.
fn map(key: &Word, slot: &Word) -> Word {
    crate::keccak256(&[&key[..], &slot[..]].concat())
}

/// `w + n` modulo 2^256 (an array element's slot).
fn plus(w: &Word, n: u64) -> Word {
    let mut out = *w;
    let mut carry = n as u128;
    for b in out.iter_mut().rev() {
        if carry == 0 {
            break;
        }
        let s = *b as u128 + (carry & 0xff);
        *b = s as u8;
        carry = (carry >> 8) + (s >> 8);
    }
    out
}

/// `d[r]`, a range past its end no answer.
fn part(d: &[u8], r: core::ops::Range<usize>) -> Result<&[u8]> {
    d.get(r).ok_or(Error::AnonRequestUnverified)
}

fn addr(w: &[u8]) -> Result<[u8; 20]> {
    w.try_into().map_err(unverified)
}

fn small(w: &Word) -> Result<u64> {
    if w[..24].iter().any(|b| *b != 0) {
        return Err(Error::AnonRequestUnverified);
    }
    Ok(u64::from_be_bytes(w[24..].try_into().map_err(unverified)?))
}

/// The reads given: each slot once, each pointer's data (its code after the STOP byte).
struct Reads<'a> {
    words: BTreeMap<Word, Word>,
    code: BTreeMap<[u8; 20], &'a [u8]>,
}

impl<'a> Reads<'a> {
    fn of(words: &[(Word, Word)], code: &'a [([u8; 20], Vec<u8>)]) -> Result<Self> {
        if words.len() > WORDS_MAX
            || code.len() > CODE_MAX
            || code.iter().any(|(_, c)| c.len() > CODE_LEN_MAX)
        {
            return Err(Error::Argument);
        }
        let mut r = Reads {
            words: BTreeMap::new(),
            code: BTreeMap::new(),
        };
        for (s, v) in words {
            if r.words.insert(*s, *v).is_some_and(|o| o != *v) {
                return Err(Error::Argument);
            }
        }
        for (a, c) in code {
            if r.code.insert(*a, c).is_some_and(|o| o != c.as_slice()) {
                return Err(Error::Argument);
            }
        }
        Ok(r)
    }

    /// The word at `slot`: a slot not given is no answer.
    fn word(&self, slot: &Word) -> Result<Word> {
        self.words
            .get(slot)
            .copied()
            .ok_or(Error::AnonRequestUnverified)
    }

    /// `SSTORE2.read(ptr)`: no code read as empty data, as the registry does; a pointer named and not given, no answer.
    fn data(&self, ptr: &[u8; 20]) -> Result<&'a [u8]> {
        if *ptr == [0; 20] {
            return Ok(&[]);
        }
        let c = self.code.get(ptr).ok_or(Error::AnonRequestUnverified)?;
        Ok(c.get(1..).unwrap_or(&[]))
    }

    /// `SSTORE2.readChunks` of the pointer array at `slot`, its length word at most `max` before any piece is read;
    /// `piece` runs once for each piece taken.
    fn chunks(&self, slot: &Word, max: u64, piece: fn()) -> Result<Vec<u8>> {
        let n = small(&self.word(slot)?)?;
        if n > max {
            return Err(Error::AnonRequestUnverified);
        }
        let base = crate::keccak256(slot);
        let mut out = Vec::new();
        for i in 0..n {
            let p = self.word(&plus(&base, i))?;
            piece();
            out.extend_from_slice(self.data(&addr(&p[12..])?)?);
        }
        Ok(out)
    }
}

/// `abi.decode(blob, (bytes, bytes))`'s first item (the registration blob's `keyRest`).
fn first_bytes(blob: &[u8]) -> Result<&[u8]> {
    let w = |o: usize| crate::verify::word_usize(blob, o).ok_or(Error::AnonRequestUnverified);
    let o = w(0)?;
    let n = w(o)?;
    let s = o.checked_add(32).ok_or(Error::AnonRequestUnverified)?;
    blob.get(s..s.checked_add(n).ok_or(Error::AnonRequestUnverified)?)
        .ok_or(Error::AnonRequestUnverified)
}

/// One structure of an `msig`: its CTR-UA-0009 bytes, its `enabled` word, its version.
type Structure = (Vec<u8>, [u8; 32], u64);

/// The CTR-UA-0009 byte length the structure prefix of `d` states.
fn structure_len(d: &[u8]) -> Result<usize> {
    let c: [u8; 2] = part(d, 2..4)?.try_into().map_err(unverified)?;
    Ok(4 + 36 * usize::from(u16::from_be_bytes(c)))
}

/// One `updateMsig` blob, the code of `ptr` (`structure ‖ enabled (32) ‖ version (8) ‖ prev (20)`): its structure, its
/// version (never 0) and the `prev` pointer it stores.
fn blob(reads: &Reads, ptr: &[u8; 20]) -> Result<(Structure, [u8; 20])> {
    let d = reads.data(ptr)?;
    let (len, cut) = (d.len(), structure_len(d)?);
    if len != cut + 60 {
        return Err(Error::AnonRequestUnverified);
    }
    let enabled: [u8; 32] = part(d, cut..cut + 32)?.try_into().map_err(unverified)?;
    let v = u64::from_be_bytes(
        part(d, cut + 32..cut + 40)?
            .try_into()
            .map_err(unverified)?,
    );
    if v == 0 {
        return Err(Error::AnonRequestUnverified);
    }
    let prev = addr(part(d, cut + 40..len)?)?;
    Ok(((part(d, 0..cut)?.to_vec(), enabled, v), prev))
}

/// Version 0: the registration's structure `first`, every slot enabled.
fn first_structure(first: &[u8]) -> Result<Structure> {
    if structure_len(first)? != first.len() {
        return Err(Error::AnonRequestUnverified);
    }
    let slots = (first.len() - 4) / 36;
    let mut all = [0u8; 32];
    for i in 0..slots.min(256) {
        if let Some(b) = all.get_mut(31 - i / 8) {
            *b |= 1 << (i % 8);
        }
    }
    Ok((first.to_vec(), all, 0))
}

/// Where the walk over an `msig` payee's updates stands between two steps of [`published_step`] (Codex P2-2, row 9;
/// CTR-UA-0074: every version stays readable, and `updateMsig` has no cap, so neither has the walk). Public: every field is
/// a value the chain holds, and none is trusted. It is the caller's own state between its own steps, never another party's:
/// its `found` is bounded by nothing here (review MC-2). A step reads the payee's current state again and must find `current`
/// and `lowest`; it reads `next`'s blob and requires it to hold that version, and only then takes the `prev` that blob
/// stores; the last step reads each of `found` again and requires its version. The step ties `next` and `found` to no `prev`
/// read before, and takes its reads as given (ARCH-POS-0015 is the caller's): a changed carry is refused when a version it
/// names is not stored, and otherwise walks genuine versions, whose stored signatures the record checks then judge as they
/// judge any (review F-1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedCarry {
    /// The payee's `keyPtr` and the version its blob holds: the state the walk started from.
    pub current: ([u8; 20], u64),
    /// The lowest version the walk reads: the lowest the stored tags of the request and its key record name below the
    /// current one.
    pub lowest: u64,
    /// The next blob to read and the version it must hold: the `prev` of the last blob read.
    pub next: ([u8; 20], u64),
    /// The tagged versions reached so far, each by the pointer of its blob.
    pub found: Vec<(u64, [u8; 20])>,
}

/// A step of [`published_step`]: the request built, or where the walk stands.
pub(crate) enum PublishedStep {
    Done(Published),
    More(PublishedCarry),
}

/// The structures of the `msig` payee whose registration bytes are `first` and whose `keyPtr` is `key_ptr` that its stored
/// tags `tags` name, and its current one first: the blobs from the current version down to the lowest tagged version only
/// (`msigAt` walks as far as the version asked, `UARegistryAuxLib`), as far as `reads` holds them, resumed from `carry`.
/// `Err(carry)` inside: the next blob is not in these reads.
fn walk(
    reads: &Reads,
    first: &[u8],
    key_ptr: [u8; 20],
    tags: &[u64],
    carry: Option<&PublishedCarry>,
) -> Result<core::result::Result<Vec<Structure>, PublishedCarry>> {
    let zero = first_structure(first)?;
    if key_ptr == [0; 20] {
        // never updated: version 0 is its one structure
        if carry.is_some() {
            return Err(Error::Argument);
        }
        return Ok(Ok(vec![zero]));
    }
    let (cur, prev) = blob(reads, &key_ptr)?;
    let c = cur.2;
    // down to the lowest tagged version below the current one; the reads are taken as given (ARCH-POS-0015)
    let lowest = tags.iter().copied().filter(|v| *v >= 1 && *v < c).min();
    let (mut next, mut found) = match carry {
        Some(k) => {
            if k.current != (key_ptr, c) || Some(k.lowest) != lowest {
                return Err(Error::Argument);
            }
            (Some(k.next), k.found.clone())
        }
        None => (lowest.map(|_| (prev, c - 1)), Vec::new()),
    };
    while let Some((ptr, v)) = next {
        let Some(low) = lowest else {
            return Err(Error::Argument);
        };
        if ptr == [0; 20] || v < low {
            return Err(Error::AnonRequestUnverified);
        }
        if !reads.code.contains_key(&ptr) {
            return Ok(Err(PublishedCarry {
                current: (key_ptr, c),
                lowest: low,
                next: (ptr, v),
                found,
            }));
        }
        let ((_, _, got), p) = blob(reads, &ptr)?;
        if got != v {
            return Err(Error::AnonRequestUnverified);
        }
        if tags.contains(&v) {
            found.push((v, ptr));
        }
        next = (v > low).then(|| (p, v - 1));
    }
    let mut out = vec![cur];
    for (v, ptr) in &found {
        let (s, _) = blob(reads, ptr)?;
        if s.2 != *v {
            return Err(Error::AnonRequestUnverified);
        }
        out.push(s);
    }
    out.push(zero);
    Ok(Ok(out))
}

/// The structures of the `msig` whose registration bytes are `first` and whose record's `keyPtr` is `ptr`, current
/// first, each `updateMsig` blob's `prev` followed to version 0 (`msigAt`, CTR-UA-0074).
fn structures(reads: &Reads, first: &[u8], mut ptr: [u8; 20]) -> Result<Vec<Structure>> {
    let n = structure_len;
    let mut out = Vec::new();
    while ptr != [0; 20] {
        let d = reads.data(&ptr)?;
        let (len, cut) = (d.len(), n(d)?);
        if len != cut + 60 || out.len() >= CODE_MAX {
            return Err(Error::AnonRequestUnverified);
        }
        let enabled: [u8; 32] = part(d, cut..cut + 32)?.try_into().map_err(unverified)?;
        let v = u64::from_be_bytes(
            part(d, cut + 32..cut + 40)?
                .try_into()
                .map_err(unverified)?,
        );
        if v == 0
            || out
                .last()
                .is_some_and(|(_, _, p): &Structure| Some(*p) != v.checked_add(1))
        {
            return Err(Error::AnonRequestUnverified);
        }
        out.push((part(d, 0..cut)?.to_vec(), enabled, v));
        ptr = addr(part(d, cut + 40..len)?)?;
    }
    if out.last().is_some_and(|(_, _, v)| *v != 1) || n(first)? != first.len() {
        return Err(Error::AnonRequestUnverified);
    }
    let slots = (first.len() - 4) / 36;
    let mut all = [0u8; 32];
    for i in 0..slots.min(256) {
        if let Some(b) = all.get_mut(31 - i / 8) {
            *b |= 1 << (i % 8);
        }
    }
    out.push((first.to_vec(), all, 0));
    Ok(out)
}

/// A UA's registration as the reads give it (`registrationOf`): its kind, its key data (validated against the kind's form
/// and hashed to the id where it is used), its blob's `keyRest` and its record's `keyPtr`.
struct Registered {
    kind: u16,
    key_data: Vec<u8>,
    rest: Vec<u8>,
    key_ptr: [u8; 20],
}

fn registered(reads: &Reads, ua: &Word) -> Result<Registered> {
    let rec = reads.word(&map(ua, &at(0)))?;
    let kind = u16::from_be_bytes([rec[30], rec[31]]);
    let key_ptr = addr(&rec[5..25])?;
    let blob = reads.chunks(&map(ua, &at(6)), CODE_MAX as u64, no_count)?;
    let rest = first_bytes(&blob)?.to_vec();
    let key_data = match kind {
        0 => return Err(Error::AnonRequestUnverified),
        BLS_MULTI => {
            let p = reads.data(&key_ptr)?;
            crate::bls_multi::expand(p.get(32..).ok_or(Error::AnonRequestUnverified)?)
                .map_err(unverified)?
        }
        k if vk_length(k) == 0 => rest.clone(),
        _ => [reads.data(&key_ptr)?, &rest].concat(),
    };
    Ok(Registered {
        kind,
        key_data,
        rest,
        key_ptr,
    })
}

/// A stored portable signature (`UAPayKem.sigBytes`) as its `UASig`: a single key's raw signature; an `msig`'s
/// `abi.encode(MemberSig[])` and its version tag.
fn sig_of(kind: u16, stored: &[u8]) -> Result<UASig> {
    if kind != MSIG {
        return Ok(UASig {
            signature: stored.to_vec(),
            ..UASig::default()
        });
    }
    let (body, tag) = split_stored_tag(stored);
    Ok(UASig {
        key_data: vec![],
        signature: tag.to_vec(),
        members: decode_member_sigs(body).ok_or(Error::AnonRequestUnverified)?,
    })
}

/// A published request whose two stored signatures verified: the record's words and its version's key record.
pub(crate) struct Published {
    pub kem_version: u64,
    pub k: u32,
    /// The family's width: 32 B for family 1, 64 B (8 `u64be` words) for family 2.
    pub a_k: Vec<u8>,
    pub kem_pk: Vec<u8>,
    /// The key record's stored `kemPkHash` (`paymentKemAt`'s hash word).
    pub key_hash: Word,
    /// The request record's own `kemPkHash` word (zero: the request names no key).
    pub request_hash: Word,
}

impl Published {
    /// The request's own `kemPkHash` word, when non-zero, the hash of the key read (ZAP-0054, owner 2026-12-13): another
    /// is `KemHashMismatch`. A zero word adds no check (the stated limit). Each facade runs it after its form's checks.
    pub(crate) fn request_word_check(&self) -> Result<()> {
        if self.request_hash != [0; 32] && self.request_hash != crate::keccak256(&self.kem_pk) {
            return Err(Error::KemHashMismatch);
        }
        Ok(())
    }
}

/// `payee`'s published request `seq` for `token` of payment KEM `family` (1 or 2) on the registry whose chain word is
/// `chain_uid`, from the words and the pointer code given (module doc), `agreed` whether those reads agreed under
/// ARCH-POS-0015's majority option with at least three nodes. `Argument`: more reads than the bounds, a slot or a pointer
/// given twice with two values (before any is used); any other failure `AnonRequestUnverified`.
///
/// In resumable steps (Codex P2-2, row 9): an `msig` payee's structures are read from its current
/// version down to the lowest version a stored tag names, each step as far as its reads go ([`PublishedCarry`]); the
/// number of updates has no limit, each step has the bounds of one call. **What the caller owes between steps:** every
/// step's reads are of one block (ARCH-POS-0015: under the majority option, with at least three nodes, for an `msig`),
/// each holds the payee's registration, its current blob, the request and the key record again, the blobs from the
/// carry's `next` down as far as it gives, and the last one the blobs of the carry's `found`. A step that finds another
/// current state or another lowest tag than its carry's is `Argument` (the block moved: start again).
#[allow(clippy::too_many_arguments)]
pub(crate) fn published_step(
    words: &[(Word, Word)],
    code: &[([u8; 20], Vec<u8>)],
    chain_uid: &Word,
    payee: &Word,
    family: u8,
    token: &[u8; 20],
    seq: u32,
    agreed: bool,
    carry: Option<&PublishedCarry>,
) -> Result<PublishedStep> {
    let reads = Reads::of(words, code)?;
    // registrationOf: the record (kind, keyPtr) and the blob's key data
    let Registered {
        kind,
        key_data,
        rest,
        key_ptr,
    } = registered(&reads, payee)?;
    // the request and its key record first: their stored tags say how far down an msig's walk goes
    let fam = at(u64::from(family));
    let mut t = [0u8; 32];
    t[12..].copy_from_slice(token);
    let list = map(&t, &map(&fam, &map(payee, &at(30))));
    if small(&reads.word(&list)?)? <= u64::from(seq) {
        return Err(Error::AnonRequestUnverified);
    }
    let e = plus(&crate::keccak256(&list), 4 * u64::from(seq));
    let w0 = reads.word(&e)?;
    let mut a_k = reads.word(&plus(&e, 1))?.to_vec();
    if family != 1 {
        a_k.extend_from_slice(&reads.word(&plus(&e, 2))?);
    }
    let request_hash = reads.word(&plus(&e, 3))?;
    let kem_version = u64::from_be_bytes(w0[24..].try_into().map_err(unverified)?);
    let k = u32::from_be_bytes(w0[20..24].try_into().map_err(unverified)?);
    let req_sig = sig_of(kind, reads.data(&addr(&w0[..20])?)?)?;
    // paymentKemAt(payee, family, kemVersion): the record `kemPk ‖ sig`, its pieces counted first, and its hash
    let kem_at = |slot: u64| map(&at(kem_version), &map(&fam, &map(payee, &at(slot))));
    let kem = reads.chunks(&kem_at(27), kem_pieces_max(kind), kem_piece)?;
    let key_hash = reads.word(&kem_at(28))?;
    let (kem_pk, kem_sig) = kem
        .split_at_checked(KEM_PK_LENGTH)
        .ok_or(Error::AnonRequestUnverified)?;
    let kem_sig = sig_of(kind, kem_sig)?;
    // an msig's structures, by the versions its two stored tags name, and its accepted slots
    let (versions, accepted) = if kind == MSIG {
        let tags = [&req_sig, &kem_sig]
            .map(|s| tag_version(&s.signature).ok_or(Error::AnonRequestUnverified));
        let tags = [tags[0]?, tags[1]?];
        match walk(&reads, &rest, key_ptr, &tags, carry)? {
            Ok(v) => (v, reads.word(&map(payee, &at(15)))?),
            Err(more) => return Ok(PublishedStep::More(more)),
        }
    } else {
        if carry.is_some() {
            return Err(Error::Argument);
        }
        (Vec::new(), [0; 32])
    };
    // the members, derived and `msig` alike, resolved from the same reads (Codex P2-1, row 8): a member's record word and
    // blob as the payee's, an `msig` member's structures and accepted word too; a member whose reads are not given, or do not
    // hash to its id (`member_keys`), is no answer
    let member = |id: Word| registered(&reads, &id).ok();
    let msig_at = |id: Word, v: Option<u64>| -> Option<Structure> {
        let own;
        let list = if id == *payee {
            &versions
        } else {
            let m = member(id).filter(|m| m.kind == MSIG)?;
            own = structures(&reads, &m.rest, m.key_ptr).ok()?;
            &own
        };
        match v {
            None => list.first().cloned(),
            Some(v) => list.iter().find(|s| s.2 == v).cloned(),
        }
    };
    let acc = |id: Word, i: u16| -> bool {
        let word = if id == *payee {
            Some(accepted)
        } else {
            reads.word(&map(&id, &at(15))).ok()
        };
        i < 256
            && word.is_some_and(|w| {
                w.get(31 - usize::from(i / 8))
                    .is_some_and(|b| b >> (i % 8) & 1 == 1)
            })
    };
    let members = |id: Word| member(id).map(|m| (m.kind, m.key_data));
    let accepted = agreed.then_some(&acc as &Accepted);
    // paymentRequests(payee, family, token, seq, 1): the element's words (stride 4: the word `sig ‖ k ‖ kemVersion`, `aK`
    // in two, family 1 the first only, then `kemPkHash`), read above
    let record = PaymentRequestRecord {
        ua: *payee,
        family,
        chain_uid: *chain_uid,
        token: *token,
        seq,
        kem_version,
        kem_pk_hash: request_hash,
        k,
        a_k: a_k.clone(),
    };
    check_payment_kem_record_current(
        kind,
        &key_data,
        payee,
        family,
        kem_version,
        kem_pk,
        &kem_sig,
        &members,
        &msig_at,
        accepted,
    )
    .map_err(unverified)?;
    check_payment_request_record(
        kind, &key_data, &record, &req_sig, &members, &msig_at, accepted,
    )
    .map_err(unverified)?;
    Ok(PublishedStep::Done(Published {
        kem_version,
        k,
        a_k,
        kem_pk: kem_pk.to_vec(),
        key_hash,
        request_hash,
    }))
}
