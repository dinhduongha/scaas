// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What both pool families seal for the caller's store, and the tag a payment is known again by (owner 2026-12-25;
//! OPL-0005): one implementation, the label and the key's branch the only difference.
//!
//! ```text
//! form  = {iv, ct}: AES-256-GCM, a fresh 12-byte IV of the OS generator per seal, base64url
//! index = form of at most INDEX_MAX bytes, under the family's record key and the associated data of its index type
//! name  = HKDF(branch, ∅, label ‖ chainUid ‖ token ‖ of, 16)
//! tag   = r ‖ HMAC-SHA256(HKDF(secret, ∅, label, 32), r ‖ data), r 16 fresh random bytes
//! ```
//!
//! The labels in use: `SCAAS-ZAP-STORE-NAME-V1`, `SCAAS-PQZ-POOL-STORE-NAME-V1`, `scaas/zether/v1/payment-tag`,
//! `scaas/pqz/v1/payment-tag`. None begins another label its secret is expanded under. UNAUDITED.
use super::aead::{aead_open, aead_seal, hkdf_sha256, Alg};
use super::{bounded, hmac_sha256, Error, Result};
use base64ct::{Base64UrlUnpadded, Encoding};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// `n` bytes in base64url, unpadded.
pub(crate) const fn b64(n: usize) -> usize {
    (4 * n).div_ceil(3)
}
/// The length of the form of `n` plaintext bytes: `{"ct":"…","iv":"…"}`.
pub(crate) const fn form_len(n: usize) -> usize {
    7 + b64(n + 16) + 8 + b64(12) + 2
}
/// The most bytes an index has: sealed, it fits one item of the SDK's store (16 MiB).
const INDEX_MAX: usize = 11 << 20;

pub(crate) fn fresh_iv() -> Result<[u8; 12]> {
    let mut iv = [0u8; 12];
    OsRng.try_fill_bytes(&mut iv).map_err(|_| Error::Rng)?;
    Ok(iv)
}

/// The form `{iv, ct}` of `plain`.
pub(crate) fn seal_form(key: &[u8; 32], aad: &[u8], plain: &[u8], iv: &[u8; 12]) -> Result<String> {
    let ct = aead_seal(Alg::Aes256Gcm, key, iv, aad, plain)?;
    Ok(json!({
        "iv": Base64UrlUnpadded::encode_string(iv),
        "ct": Base64UrlUnpadded::encode_string(&ct),
    })
    .to_string())
}

/// `(iv, ct)` of the form `s` (at most `max` bytes, refused before any parse); `Argument` for another shape.
pub(crate) fn read_form(s: &str, max: usize) -> Result<([u8; 12], Vec<u8>)> {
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
    Ok((iv, field("ct")?))
}

/// The plaintext of the form `s` (at most `max` bytes): `Argument` for another shape, `Aead` for a tag that does not
/// verify under `key` and `aad`.
pub(crate) fn open_form(
    key: &[u8; 32],
    aad: &[u8],
    s: &str,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let (iv, ct) = read_form(s, max)?;
    aead_open(Alg::Aes256Gcm, key, &iv, aad, &ct)
}

/// An index sealed under the record key `key` and the associated data of its type; `Argument` for one longer than
/// [`INDEX_MAX`].
pub(crate) fn seal_index(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<String> {
    if plain.len() > INDEX_MAX {
        return Err(Error::Argument);
    }
    seal_form(key, aad, plain, &fresh_iv()?)
}

/// The plaintext of an index [`seal_index`] sealed.
pub(crate) fn open_index(key: &[u8; 32], aad: &[u8], s: &str) -> Result<Zeroizing<Vec<u8>>> {
    open_form(key, aad, s, form_len(INDEX_MAX))
}

/// The name of an item of the caller's store that is found without an index, for the caller's `of`: it tells nothing of `of`
/// without the seed.
pub(crate) fn store_name(
    branch: &[u8],
    label: &[u8],
    chain_uid: &[u8; 32],
    token: &[u8; 20],
    of: &[u8],
) -> Result<[u8; 16]> {
    let n = hkdf_sha256(branch, &[], &[label, chain_uid, token, of].concat(), 16)?;
    n.as_slice().try_into().map_err(|_| Error::Argument)
}

fn tag(secret: &[u8], label: &[u8], r: &[u8; 16], data: &[u8]) -> Result<[u8; 48]> {
    let k = hkdf_sha256(secret, &[], label, 32)?;
    let mut out = [0u8; 48];
    let (a, b) = out.split_at_mut(16);
    a.copy_from_slice(r);
    // `data` has the payment's amounts: its copy is cleared as the caller's is
    b.copy_from_slice(&hmac_sha256(&k, &Zeroizing::new([&r[..], data].concat())));
    Ok(out)
}

/// A keyed tag of `data` under a fresh random prefix: to anyone without `secret` it is random, and two tags of one `data` show
/// no tie.
pub(crate) fn payment_tag(secret: &[u8], label: &[u8], data: &[u8]) -> Result<[u8; 48]> {
    let mut r = [0u8; 16];
    OsRng.try_fill_bytes(&mut r).map_err(|_| Error::Rng)?;
    tag(secret, label, &r, data)
}

/// Whether `t` is a [`payment_tag`] of `data` under `secret`, compared in constant time.
pub(crate) fn is_payment_tag(secret: &[u8], label: &[u8], t: &[u8], data: &[u8]) -> Result<bool> {
    let Some(r) = t.first_chunk::<16>() else {
        return Ok(false);
    };
    let own = tag(secret, label, r, data)?;
    let diff = own.iter().zip(t).fold(0, |d, (a, b)| d | (a ^ b));
    Ok(own.len() == t.len() && diff == 0)
}
