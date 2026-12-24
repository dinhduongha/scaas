// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0054's family-labelled delivery KDF and its AEAD, one rule for both pool designs (pqz-pool L3 Task 8, controller
//! call 6; the Zether pool's Task 10 wrote it for family 1). This file is compiled under either pool feature as
//! `wallet::delivery_kdf` (`wallet/mod.rs`); each pool's plaintext and record layout stay its own (ZAP-0055, PQP-0081).
//!
//! ```text
//! kemCt      = mlkemCt (1,568) ‖ x25519Eph (32)
//! key        = HKDF-SHA256(kemSecret, ∅, "SCAAS-POOL-DELIVERY-V1" ‖ u8(family) ‖ chainUid ‖ token ‖ anchor, 32)
//! sealedNote = AES-256-GCM-SIV(key, nonce 0, AAD u8(family) ‖ chainUid ‖ token ‖ anchor, plain)
//! ```
//!
//! `anchor` is the family's fixed-length anchor: 32 B for family 1 (`zether-pool`'s leaf), 64 B for family 2
//! (`pqz-pool`'s 8 × `be8` words), else `Argument`. The key is single-use: one fresh encapsulation per record. UNAUDITED.
use super::aead::{aead_open, aead_seal, hkdf_sha256, Alg};
use super::kem::encaps;
use super::{Error, Result};
use zeroize::Zeroizing;

const LABEL: &[u8] = b"SCAAS-POOL-DELIVERY-V1";
const NONCE: [u8; 12] = [0; 12];
const MLKEM_CT: usize = 1_568;

/// `Argument` unless `anchor` has the width of `family`'s anchor.
fn anchor_ok(family: u8, anchor: &[u8]) -> Result<()> {
    match (family, anchor.len()) {
        (1, 32) | (2, 64) => Ok(()),
        _ => Err(Error::Argument),
    }
}

/// `deliveryKey(family, kemSecret, chainUid, token, anchor)`.
pub(crate) fn delivery_key(
    family: u8,
    ss: &[u8],
    chain_uid: &[u8; 32],
    token: &[u8; 20],
    anchor: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    anchor_ok(family, anchor)?;
    let k = hkdf_sha256(
        ss,
        &[],
        &[LABEL, &[family], chain_uid, token, anchor].concat(),
        32,
    )?;
    Ok(Zeroizing::new(
        k.as_slice().try_into().map_err(|_| Error::Argument)?,
    ))
}

/// The delivery's associated data `u8(family) ‖ chainUid ‖ token ‖ anchor`.
pub(crate) fn delivery_aad(
    family: u8,
    chain_uid: &[u8; 32],
    token: &[u8; 20],
    anchor: &[u8],
) -> Vec<u8> {
    [&[family][..], chain_uid, token, anchor].concat()
}

/// `(kemCt, sealedNote)` of `plain` to `kem_pk` at the encapsulation's `m`, `e`: `KemCheck` for a key the encapsulation
/// refuses.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal(
    family: u8,
    kem_pk: &[u8],
    m: &[u8; 32],
    e: &[u8; 32],
    chain_uid: &[u8; 32],
    token: &[u8; 20],
    anchor: &[u8],
    plain: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (ct, eph, ss) = encaps(kem_pk, m, e)?;
    let key = delivery_key(family, &*ss, chain_uid, token, anchor)?;
    let sealed = aead_seal(
        Alg::Aes256GcmSiv,
        &key,
        &NONCE,
        &delivery_aad(family, chain_uid, token, anchor),
        plain,
    )?;
    Ok(([ct, eph.to_vec()].concat(), sealed))
}

/// The plaintext of a delivery, `decaps` the opener's key: `Argument` for a `kemCt` shorter than its ML-KEM part or an
/// X25519 part of other than 32 bytes, `Aead` when the tag does not verify.
pub(crate) fn open(
    family: u8,
    decaps: impl FnOnce(&[u8], &[u8; 32]) -> Result<Zeroizing<[u8; 32]>>,
    kem_ct: &[u8],
    sealed: &[u8],
    chain_uid: &[u8; 32],
    token: &[u8; 20],
    anchor: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let (mlkem_ct, eph) = kem_ct.split_at_checked(MLKEM_CT).ok_or(Error::Argument)?;
    let ss = decaps(mlkem_ct, eph.try_into().map_err(|_| Error::Argument)?)?;
    let key = delivery_key(family, &*ss, chain_uid, token, anchor)?;
    aead_open(
        Alg::Aes256GcmSiv,
        &key,
        &NONCE,
        &delivery_aad(family, chain_uid, token, anchor),
        sealed,
    )
}
