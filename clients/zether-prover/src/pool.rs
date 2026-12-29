// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's chain-bound constants, on this crate's curve and keccak code (plan 2026-12-02-zether-anonymity-l0,
//! controller call 5): the sink key `H_pool` (ZAP-0005), `poolId` (ZAP-0006) and the label (ZAP-0024). The pool prover
//! (`pool/`, arkworks 0.5) takes them as bytes: `H_pool` as a 128-byte EIP-2537 G1, the others as 32-byte words.
//! UNAUDITED.

use crate::curve::{encode_point, hash_to_g1_bls, keccak256, Bls12381, Fr, G};
use ark_ff::PrimeField;

/// ZAP-0005's DST, suite `BLS12381G1_XMD:SHA-256_SSWU_RO_`.
pub const H_POOL_DST: &[u8] = b"SCAAS-ZETHER-POOL-SINK-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_";

/// `H_pool = hash_to_curve(chainUid ‖ token, DST)`; nobody knows its discrete log.
pub fn h_pool(chain_uid: &[u8; 32], token: &[u8; 20]) -> G<Bls12381> {
    hash_to_g1_bls(
        &[chain_uid.as_slice(), token.as_slice()].concat(),
        H_POOL_DST,
    )
}

/// [`h_pool`] as EIP-2537's 128-byte G1 (`x ‖ y`, each 64 bytes big-endian).
pub fn h_pool_bytes(chain_uid: &[u8; 32], token: &[u8; 20]) -> [u8; 128] {
    encode_point::<Bls12381>(&h_pool(chain_uid, token))
        .try_into()
        .expect("128-byte G1")
}

fn addr_word(token: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(token);
    w
}

/// `poolId = uint256(keccak256(abi.encode(keccak256("SCAAS-ZETHER-POOL-ID-V1"), chainUid, token))) >> 34` (222 bits).
pub fn pool_id(chain_uid: &[u8; 32], token: &[u8; 20]) -> [u8; 32] {
    let h = keccak256(
        &[
            keccak256(b"SCAAS-ZETHER-POOL-ID-V1"),
            *chain_uid,
            addr_word(token),
        ]
        .concat(),
    );
    shr(&h, 34)
}

/// ZAP-0010's `DepositSource`: how a deposit entered the pool, ABI-encoded as its `uint8` word (Codex V-6, controller
/// call 160).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepositSource {
    Hidden = 1,
    Public = 2,
}

/// `label = uint256(keccak256(abi.encode(keccak256("SCAAS-ZETHER-POOL-LABEL-V1"), chainUid, token, depositor, source,
/// nonce))) mod r` (ZAP-0024), `source` the `uint8` word of [`DepositSource`].
pub fn label(
    chain_uid: &[u8; 32],
    token: &[u8; 20],
    depositor: &[u8; 32],
    source: DepositSource,
    nonce: u64,
) -> [u8; 32] {
    let mut n = [0u8; 32];
    n[24..].copy_from_slice(&nonce.to_be_bytes());
    let mut src = [0u8; 32];
    src[31] = source as u8;
    let h = keccak256(
        &[
            keccak256(b"SCAAS-ZETHER-POOL-LABEL-V1"),
            *chain_uid,
            addr_word(token),
            *depositor,
            src,
            n,
        ]
        .concat(),
    );
    crate::curve::encode_scalar::<Bls12381>(&Fr::<Bls12381>::from_be_bytes_mod_order(&h))
}

/// A 256-bit big-endian word shifted right by `n` bits (`0 < n < 256`).
fn shr(x: &[u8; 32], n: usize) -> [u8; 32] {
    let (bytes, bits) = (n / 8, n % 8);
    let mut out = [0u8; 32];
    for i in bytes..32 {
        let hi = x[i - bytes] as u16;
        let lo = if i > bytes {
            x[i - bytes - 1] as u16
        } else {
            0
        };
        out[i] = (((lo << 8) | hi) >> bits) as u8;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve::{decode_scalar, encode_point, hash_to_g1_bls, keccak256, Bls12381};

    /// The vectors' `chainUid` and token, then seven more pairs.
    fn cases() -> Vec<([u8; 32], [u8; 20])> {
        let mut v = vec![(
            hex::decode("24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464")
                .unwrap()
                .try_into()
                .unwrap(),
            hex::decode("5fbdb2315678afecb367f032d93f642f64180aa3")
                .unwrap()
                .try_into()
                .unwrap(),
        )];
        v.extend((1u8..8).map(|i| ([i; 32], [i.wrapping_mul(37); 20])));
        v
    }

    /// ZAP-0006: `poolId < 2^222`, so `index + 2^32·poolId < 2^254 < r` for every 32-bit index.
    #[test]
    fn pool_id_222_bits() {
        for (uid, token) in cases() {
            let id = pool_id(&uid, &token);
            assert_eq!(id[..4], [0u8; 4], "{}", hex::encode(id));
            assert!(id[4] < 0x40, "{}", hex::encode(id));
            assert_ne!(id, [0u8; 32]);
        }
    }

    /// ZAP-0005: `H_pool` is hash_to_curve under the pinned DST; another DST gives another point.
    #[test]
    fn h_pool_dst_pinned() {
        for (uid, token) in cases() {
            let msg = [uid.as_slice(), token.as_slice()].concat();
            let h = h_pool(&uid, &token);
            assert!(
                h == hash_to_g1_bls(
                    &msg,
                    b"SCAAS-ZETHER-POOL-SINK-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_"
                )
            );
            assert!(
                h != hash_to_g1_bls(
                    &msg,
                    b"SCAAS-ZETHER-POOL-SINK-V2_BLS12381G1_XMD:SHA-256_SSWU_RO_"
                )
            );
            assert!(
                h != hash_to_g1_bls(&msg, b"SCAAS-ZETHER-GEN-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_")
            );
            assert_eq!(
                h_pool_bytes(&uid, &token).to_vec(),
                encode_point::<Bls12381>(&h)
            );
        }
    }

    /// ZAP-0024: the label is `keccak256(abi.encode(...)) mod r`: below `r`, reduced when the hash is not.
    #[test]
    fn label_below_r() {
        let (uid, token) = cases()[0];
        let dep = [0xd1u8; 32];
        for (src, word) in [(DepositSource::Hidden, 1u8), (DepositSource::Public, 2)] {
            let mut reduced = 0;
            for nonce in 0u64..16 {
                let l = label(&uid, &token, &dep, src, nonce);
                assert!(decode_scalar::<Bls12381>(&l).is_ok(), "nonce {nonce}");
                let mut pre = keccak256(b"SCAAS-ZETHER-POOL-LABEL-V1").to_vec();
                pre.extend_from_slice(&uid);
                pre.extend_from_slice(&[0u8; 12]);
                pre.extend_from_slice(&token);
                pre.extend_from_slice(&dep);
                pre.extend_from_slice(&[0u8; 31]);
                pre.push(word);
                pre.extend_from_slice(&[0u8; 24]);
                pre.extend_from_slice(&nonce.to_be_bytes());
                if keccak256(&pre) != l {
                    reduced += 1;
                }
                assert_ne!(l, label(&uid, &token, &dep, src, nonce + 1));
            }
            assert!(reduced > 0, "no nonce in 0..16 needed the reduction");
        }
    }

    /// ZAP-0024's `abi.encode` preimage, built here word by word, `source` as its `uint8` word (ZAP-0010).
    fn label_expected(
        uid: &[u8; 32],
        token: &[u8; 20],
        dep: &[u8; 32],
        source: u8,
        nonce: u64,
    ) -> [u8; 32] {
        let mut pre = keccak256(b"SCAAS-ZETHER-POOL-LABEL-V1").to_vec();
        pre.extend_from_slice(uid);
        pre.extend_from_slice(&[0u8; 12]);
        pre.extend_from_slice(token);
        pre.extend_from_slice(dep);
        pre.extend_from_slice(&[0u8; 31]);
        pre.push(source);
        pre.extend_from_slice(&[0u8; 24]);
        pre.extend_from_slice(&nonce.to_be_bytes());
        crate::curve::encode_scalar::<Bls12381>(&Fr::<Bls12381>::from_be_bytes_mod_order(
            &keccak256(&pre),
        ))
    }

    /// ZAP-0024 with ZAP-0010's `DepositSource`: one hidden (word 1) and one public (word 2) label, each equal to the value
    /// computed here from the `abi.encode` preimage (the rows the Solidity label reproduces at L2); the two differ.
    #[test]
    fn label_rows_pinned() {
        let (uid, token) = cases()[0];
        let dep = [0xd1u8; 32];
        let hidden = label(&uid, &token, &dep, DepositSource::Hidden, 7);
        let public = label(&uid, &token, &dep, DepositSource::Public, 7);
        assert_eq!(hidden, label_expected(&uid, &token, &dep, 1, 7));
        assert_eq!(public, label_expected(&uid, &token, &dep, 2, 7));
        assert_ne!(hidden, public);
    }

    /// The pool rows add files; every existing transfer row regenerates byte for byte.
    #[cfg(not(feature = "bn254"))]
    #[test]
    fn existing_rows_byte_identical() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors");
        let mut n = 0;
        for (name, v) in crate::vectors::generate() {
            if !name.starts_with("transfer") {
                continue;
            }
            let disk: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{name}")).unwrap())
                    .unwrap();
            assert_eq!(disk, v, "{name}");
            n += 1;
        }
        assert_eq!(n, 4); // transfer, transfer_noaud, transfer_multi, transfer_multi_noaud
    }
}
