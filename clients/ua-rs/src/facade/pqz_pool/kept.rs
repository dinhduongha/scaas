// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A kept entry's sealed form and its open for a proving call (pqz-pool L3 Task 14; PQP-0112's Changes of 2026-12-09 and
//! 2026-12-14, controller call 11). Tasks 16 to 18 make the entries (a scan's, an import's, a recovery's head) and keep this
//! form; here one is opened as the source of the note a withdraw spends.
//!
//! ```text
//! key    = HKDF(the handle's own branch, ∅, "SCAAS-PQZ-POOL-BOX-V1" ‖ ua, 32)              (PQP-0090's box key row)
//! aad    = "pqz-pool-box" ‖ chainUid ‖ token
//! entry  = u8(mark) ‖ be64(depositNo) ‖ be32(leafIndex) ‖ be64(kemVersion) ‖ be32(k) ‖ be64(v) ‖ u8(β) ‖ ρ (8 × be8) ‖ seedLeg
//! form   = {iv, ct}: AES-256-GCM, a fresh 12-byte IV of the OS generator per seal, base64url, of one length
//! ```
//!
//! `depositNo` is the label's number. The identity and the mark are read inside the seal; the caller of the open rechecks the
//! entry against the canonical leaf at its position and the tree's leaf count before any use. No call returns an entry's
//! plaintext. Every refusal is `Argument`. PQZ ≠ Zether. UNAUDITED.
use super::derive::{Branch, Derived, Elem, Line};
use super::request::PqzPoolToken;
use super::slot::Leased;
use super::wire::pool_set;
use crate::wallet::{aead_open, bounded, Alg, Error, Result};
use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;
use zeroize::Zeroizing;

/// An entry's marks: an opened delivery's (its record opens it again), a replacement opening's, a line's live state, and the
/// continuation of a line of unknown value, which no proving call takes.
pub const POOL_ENTRY_REOPENABLE: u8 = 1;
pub const POOL_ENTRY_IMPORTED: u8 = 2;
pub const POOL_ENTRY_HEAD: u8 = 3;
pub const POOL_ENTRY_HEAD_UNKNOWN: u8 = 4;

const PLAIN: usize = 1 + 8 + 4 + 8 + 4 + 8 + 1 + 64 + 32;
const fn b64(n: usize) -> usize {
    (4 * n).div_ceil(3)
}
/// A sealed entry's length: `{"ct":"…","iv":"…"}`.
pub const POOL_ENTRY_LEN: usize = 7 + b64(PLAIN + 16) + 8 + b64(12) + 2;

/// An opened entry (secret: `ρ`, `seedLeg`).
pub(super) struct Entry {
    pub(super) mark: u8,
    pub(super) deposit_no: u64,
    pub(super) leaf_index: u32,
    pub(super) version: u64,
    pub(super) k: u32,
    pub(super) v: u64,
    pub(super) beta: bool,
    pub(super) rho: Zeroizing<Elem>,
    pub(super) seed_leg: Zeroizing<[u8; 32]>,
}

fn aad(t: &PqzPoolToken) -> Vec<u8> {
    [&b"pqz-pool-box"[..], &t.chain_uid, &t.token].concat()
}

/// The next `N` bytes of `r`.
fn take<const N: usize>(r: &mut &[u8]) -> Result<[u8; N]> {
    let (h, t) = r.split_first_chunk::<N>().ok_or(Error::Argument)?;
    *r = t;
    Ok(*h)
}

impl Leased<'_> {
    fn box_key(&self, branch: Branch) -> Result<Zeroizing<[u8; 32]>> {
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

    /// The entry `s` of the spend handle's box for the pool of `t`. Its length was checked with the public inputs
    /// ([`entry_form`]).
    pub(super) fn entry_open(&self, t: &PqzPoolToken, s: &str) -> Result<Entry> {
        let (iv, ct) = entry_form(s)?;
        let p = aead_open(
            Alg::Aes256Gcm,
            &*self.box_key(Branch::Pool)?,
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
        let [mark] = take(&mut r)?;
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
        if !(POOL_ENTRY_REOPENABLE..=POOL_ENTRY_HEAD_UNKNOWN).contains(&mark) || beta > 1 {
            return Err(Error::Argument);
        }
        Ok(Entry {
            mark,
            deposit_no,
            leaf_index,
            version,
            k,
            v,
            beta: beta == 1,
            rho,
            seed_leg,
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

/// Test-only (feature `vectors`, never in a release build): an entry sealed from the fields given, as Tasks 16 to 18 will.
#[cfg(feature = "vectors")]
mod vectors {
    use super::super::PqzPoolSpend;
    use super::*;
    use crate::wallet::aead_seal;
    use rand_core::{OsRng, RngCore};
    use serde_json::json;

    /// An entry's fields.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PqzPoolEntry {
        pub mark: u8,
        pub deposit_no: u64,
        pub leaf_index: u32,
        pub version: u64,
        pub k: u32,
        pub v: u64,
        pub beta: bool,
        pub rho: Elem,
        pub seed_leg: [u8; 32],
    }

    impl PqzPoolSpend {
        pub fn vectors_keep_entry(&self, t: &PqzPoolToken, e: &PqzPoolEntry) -> Result<String> {
            let mut iv = [0u8; 12];
            OsRng.try_fill_bytes(&mut iv).map_err(|_| Error::Rng)?;
            let rho: Vec<u8> = e.rho.iter().flat_map(|w| w.to_be_bytes()).collect();
            let p = [
                &[e.mark][..],
                &e.deposit_no.to_be_bytes(),
                &e.leaf_index.to_be_bytes(),
                &e.version.to_be_bytes(),
                &e.k.to_be_bytes(),
                &e.v.to_be_bytes(),
                &[u8::from(e.beta)],
                &rho,
                &e.seed_leg,
            ]
            .concat();
            let ct = self.0.leased(|l| {
                aead_seal(Alg::Aes256Gcm, &*l.box_key(Branch::Pool)?, &iv, &aad(t), &p)
            })?;
            Ok(json!({"iv": Base64UrlUnpadded::encode_string(&iv),
                "ct": Base64UrlUnpadded::encode_string(&ct)})
            .to_string())
        }
    }
}
#[cfg(feature = "vectors")]
pub use vectors::PqzPoolEntry;
