// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A kept entry's sealed form and its open for a proving call (pqz-pool L3 Task 14; PQP-0112's Changes of 2026-12-09 and
//! 2026-12-14, controller call 11). Tasks 16 to 18 make the entries (a scan's, an import's, a recovery's head) and keep this
//! form; here one is opened as the source of the note a withdraw spends.
//!
//! ```text
//! key    = HKDF(the handle's own branch, ∅, "SCAAS-PQZ-POOL-BOX-V1" ‖ ua, 32)              (PQP-0090's box key row)
//! aad    = "pqz-pool-box" ‖ chainUid ‖ token
//! entry  = u8(kind | mark) ‖ be64(depositNo) ‖ be32(leafIndex) ‖ be64(kemVersion) ‖ be32(k) ‖ be64(v) ‖ u8(β) ‖ ρ ‖ seedLeg ‖ word
//! form   = {iv, ct}: AES-256-GCM, a fresh 12-byte IV of the OS generator per seal, base64url, of one length
//! ```
//!
//! `ρ` is 8 × be8 and `depositNo` the label's number. The key (P-4; Task 16): `kind` 0x80 keys a deposit's delivery by
//! `(pool, depositNo)`, its `leafIndex` 2^32 − 1 while the deposit is pending (never re-keyed when its step 2 lands: the scan
//! seals it again with its leaf index under the same key); `kind` 0 keys a withdraw's change by
//! `(pool, leafIndex)`, 2^32 − 1 included. `word` (8 × be8; Task 17): zero, but for `kind` 0x40 the address `a′` of the other owner
//! of a passed note (a creator's head), and for a head of unknown value keyed by its leaf the leaf word read at its position: that
//! head holds no value, flag or owner (all zero). One keyed by its deposit holds no value; its flag and its owner are its root's,
//! and the deposit record's commitment is what it is held to. The box key is the handle's own branch's (a full handle's box is not its spend
//! handle's). The identity and the mark are read inside the seal; the caller of the open rechecks the entry against the
//! canonical words at its position and the read's counts before any use. No call returns an entry's
//! plaintext. Every refusal is `Argument`. PQZ ≠ Zether. UNAUDITED.
use super::derive::{Branch, Derived, Elem, Line};
use super::request::PqzPoolToken;
use super::slot::Leased;
use super::wire::pool_set;
use crate::wallet::{aead_open, aead_seal, bounded, Alg, Error, Result};
use base64ct::{Base64UrlUnpadded, Encoding};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// An entry's marks: an opened delivery's (its record opens it again), a replacement opening's, a line's live state, and the
/// continuation of a line of unknown value, which no proving call takes.
pub const POOL_ENTRY_REOPENABLE: u8 = 1;
pub const POOL_ENTRY_IMPORTED: u8 = 2;
pub const POOL_ENTRY_HEAD: u8 = 3;
pub const POOL_ENTRY_HEAD_UNKNOWN: u8 = 4;
/// The mark byte's high bit: the entry is keyed by its deposit number, else by its leaf index.
const KIND_DEPOSIT: u8 = 0x80;
/// The next bit: the note is another owner's, whose address is the entry's `word`.
const KIND_OTHER: u8 = 0x40;

const PLAIN: usize = 1 + 8 + 4 + 8 + 4 + 8 + 1 + 64 + 32 + 64;
const fn b64(n: usize) -> usize {
    (4 * n).div_ceil(3)
}
/// A sealed entry's length: `{"ct":"…","iv":"…"}`.
pub const POOL_ENTRY_LEN: usize = 7 + b64(PLAIN + 16) + 8 + b64(12) + 2;

/// An opened entry (secret: `ρ`, `seedLeg`, another owner's address).
#[derive(Clone)]
pub(super) struct Entry {
    pub(super) mark: u8,
    /// keyed by `(pool, depositNo)` (a deposit's delivery), else by `(pool, leafIndex)`
    pub(super) by_deposit: bool,
    pub(super) deposit_no: u64,
    pub(super) leaf_index: u32,
    pub(super) version: u64,
    pub(super) k: u32,
    pub(super) v: u64,
    pub(super) beta: bool,
    pub(super) rho: Zeroizing<Elem>,
    pub(super) seed_leg: Zeroizing<[u8; 32]>,
    /// the note is another owner's, at the address `word`
    pub(super) other: bool,
    pub(super) word: Zeroizing<Elem>,
}

fn aad(t: &PqzPoolToken) -> Vec<u8> {
    [&b"pqz-pool-box"[..], &t.chain_uid, &t.token].concat()
}

impl Entry {
    /// The other owner's address of a passed note; `None`: this handle's own `(version, k)`.
    pub(super) fn owner(&self) -> Option<&Elem> {
        self.other.then_some(&self.word)
    }

    fn plain(&self) -> Zeroizing<Vec<u8>> {
        let deposit = if self.by_deposit { KIND_DEPOSIT } else { 0 };
        let kind = deposit | if self.other { KIND_OTHER } else { 0 };
        let mut p = Zeroizing::new(Vec::with_capacity(PLAIN));
        p.push(kind | self.mark);
        p.extend_from_slice(&self.deposit_no.to_be_bytes());
        p.extend_from_slice(&self.leaf_index.to_be_bytes());
        p.extend_from_slice(&self.version.to_be_bytes());
        p.extend_from_slice(&self.k.to_be_bytes());
        p.extend_from_slice(&self.v.to_be_bytes());
        p.push(u8::from(self.beta));
        self.rho
            .iter()
            .for_each(|w| p.extend_from_slice(&w.to_be_bytes()));
        p.extend_from_slice(&*self.seed_leg);
        self.word
            .iter()
            .for_each(|w| p.extend_from_slice(&w.to_be_bytes()));
        p
    }
}

/// The next `N` bytes of `r`.
fn take<const N: usize>(r: &mut &[u8]) -> Result<[u8; N]> {
    let (h, t) = r.split_first_chunk::<N>().ok_or(Error::Argument)?;
    *r = t;
    Ok(*h)
}

impl Leased<'_> {
    pub(super) fn box_key(&self, branch: Branch) -> Result<Zeroizing<[u8; 32]>> {
        let line = Line::BoxKey {
            branch,
            ua: self.ua(),
        };
        match self.derive(pool_set()?, &line)? {
            Derived::Bytes(b) => Ok(Zeroizing::new(
                b[..].try_into().map_err(|_| Error::Argument)?,
            )),
            Derived::W(_) => Err(Error::Argument),
        }
    }

    /// `e` sealed on its own in this handle's box for the pool of `t`: a fresh IV of the OS generator.
    pub(super) fn entry_seal(&self, t: &PqzPoolToken, e: &Entry) -> Result<String> {
        let mut iv = [0u8; 12];
        OsRng.try_fill_bytes(&mut iv).map_err(|_| Error::Rng)?;
        let ct = aead_seal(
            Alg::Aes256Gcm,
            &*self.box_key(self.held())?,
            &iv,
            &aad(t),
            &e.plain(),
        )?;
        Ok(json!({"iv": Base64UrlUnpadded::encode_string(&iv),
            "ct": Base64UrlUnpadded::encode_string(&ct)})
        .to_string())
    }

    /// The entry `s` of this handle's box for the pool of `t`. Its length was checked with the public inputs
    /// ([`entry_form`]).
    pub(super) fn entry_open(&self, t: &PqzPoolToken, s: &str) -> Result<Entry> {
        let (iv, ct) = entry_form(s)?;
        let p = aead_open(
            Alg::Aes256Gcm,
            &*self.box_key(self.held())?,
            &iv,
            &aad(t),
            &ct,
        )
        .map_err(|e| match e {
            Error::KeyRevoked => e,
            _ => Error::Argument,
        })?;
        if p.len() != PLAIN {
            return Err(Error::Argument);
        }
        let mut r = &p[..];
        let [byte] = take(&mut r)?;
        let (by_deposit, other) = (byte & KIND_DEPOSIT != 0, byte & KIND_OTHER != 0);
        let mark = byte & !(KIND_DEPOSIT | KIND_OTHER);
        let deposit_no = u64::from_be_bytes(take(&mut r)?);
        let leaf_index = u32::from_be_bytes(take(&mut r)?);
        let version = u64::from_be_bytes(take(&mut r)?);
        let k = u32::from_be_bytes(take(&mut r)?);
        let v = u64::from_be_bytes(take(&mut r)?);
        let [beta] = take(&mut r)?;
        let mut rho = Zeroizing::new([0u64; 8]);
        for w in rho.iter_mut() {
            *w = u64::from_be_bytes(take(&mut r)?);
        }
        let seed_leg = Zeroizing::new(take(&mut r)?);
        let mut word = Zeroizing::new([0u64; 8]);
        for w in word.iter_mut() {
            *w = u64::from_be_bytes(take(&mut r)?);
        }
        if !(POOL_ENTRY_REOPENABLE..=POOL_ENTRY_HEAD_UNKNOWN).contains(&mark) || beta > 1 {
            return Err(Error::Argument);
        }
        Ok(Entry {
            mark,
            by_deposit,
            deposit_no,
            leaf_index,
            version,
            k,
            v,
            beta: beta == 1,
            rho,
            seed_leg,
            other,
            word,
        })
    }
}

/// `(iv, ct)` of a sealed entry: `Argument` for another length, before any parse, and for another shape. No key used.
pub(super) fn entry_form(s: &str) -> Result<([u8; 12], Vec<u8>)> {
    if s.len() != POOL_ENTRY_LEN {
        return Err(Error::Argument);
    }
    let Value::Object(o) = bounded::json(s.as_bytes(), POOL_ENTRY_LEN, 1)? else {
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
    let iv = field("iv")?.try_into().map_err(|_| Error::Argument)?;
    Ok((iv, field("ct")?))
}

/// Test-only (feature `vectors`, never in a release build): an entry sealed from the fields given, as the scan seals one, and
/// an entry's fields.
#[cfg(feature = "vectors")]
mod vectors {
    use super::super::{PqzPoolFull, PqzPoolSpend};
    use super::*;

    /// An entry's fields.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PqzPoolEntry {
        pub mark: u8,
        /// keyed by `(pool, depositNo)`, else by `(pool, leafIndex)`
        pub by_deposit: bool,
        pub deposit_no: u64,
        pub leaf_index: u32,
        pub version: u64,
        pub k: u32,
        pub v: u64,
        pub beta: bool,
        pub rho: Elem,
        pub seed_leg: [u8; 32],
        /// another owner's note, at the address `word`
        pub other: bool,
        pub word: Elem,
    }

    fn fields(e: &Entry) -> PqzPoolEntry {
        PqzPoolEntry {
            mark: e.mark,
            by_deposit: e.by_deposit,
            deposit_no: e.deposit_no,
            leaf_index: e.leaf_index,
            version: e.version,
            k: e.k,
            v: e.v,
            beta: e.beta,
            rho: *e.rho,
            seed_leg: *e.seed_leg,
            other: e.other,
            word: *e.word,
        }
    }

    impl PqzPoolFull {
        pub fn vectors_entry_fields(&self, t: &PqzPoolToken, s: &str) -> Result<PqzPoolEntry> {
            self.0.leased(|l| Ok(fields(&l.entry_open(t, s)?)))
        }
    }

    impl PqzPoolSpend {
        pub fn vectors_keep_entry(&self, t: &PqzPoolToken, e: &PqzPoolEntry) -> Result<String> {
            let e = Entry {
                mark: e.mark,
                by_deposit: e.by_deposit,
                deposit_no: e.deposit_no,
                leaf_index: e.leaf_index,
                version: e.version,
                k: e.k,
                v: e.v,
                beta: e.beta,
                rho: Zeroizing::new(e.rho),
                seed_leg: Zeroizing::new(e.seed_leg),
                other: e.other,
                word: Zeroizing::new(e.word),
            };
            self.0.leased(|l| l.entry_seal(t, &e))
        }
        pub fn vectors_entry_fields(&self, t: &PqzPoolToken, s: &str) -> Result<PqzPoolEntry> {
            self.0.leased(|l| Ok(fields(&l.entry_open(t, s)?)))
        }
    }
}
#[cfg(feature = "vectors")]
pub use vectors::PqzPoolEntry;
