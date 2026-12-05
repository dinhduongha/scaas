// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-41, ZAP-42, ZAP-9: the update checks of a contribution, the deterministic key generator and the key digests'
//! preimages, over an INSECURE seeded test SRS (feature `test-hooks`; every row it gives is marked `test-insecure`).
//! UNAUDITED.
#![cfg(feature = "test-hooks")]

use ark_bls12_381::{Fr, G1Affine, G2Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{One, Zero};
use std::sync::OnceLock;
use zether_pool::circuit::withdraw::{self, Variant, WithdrawPublic};
use zether_pool::keys::{check_row, keys, preimage_plonk, rows_json, KeyRow, KEY_TAG_PLONK};
use zether_pool::setup::{contribute, verify_update, Powers, SetupError};

/// A small test string for the update checks (64 G1 and 8 G2 powers).
fn small() -> Powers {
    Powers::test_insecure(64, 8, 2)
}

/// The test string the keys are made from (the largest circuit's `n + 3` powers), made once.
fn big() -> &'static Powers {
    static P: OnceLock<Powers> = OnceLock::new();
    P.get_or_init(|| Powers::test_insecure(16_384 + 3, 2, 1))
}

fn rows() -> &'static Vec<KeyRow> {
    static R: OnceLock<Vec<KeyRow>> = OnceLock::new();
    R.get_or_init(|| keys(big()).unwrap())
}

/// A valid update accepted; a skipped power (in G1, in G2), a wrong `[s]_2`, `s = 0` and an identity point refused.
#[test]
fn update_checks() {
    let t = small();
    let u = contribute(&t, Fr::from(5u64)).unwrap();
    assert_eq!(
        verify_update(&t, &u.powers, &u.s2),
        Ok(()),
        "the valid update"
    );
    let mut g1 = u.powers.clone();
    g1.g1[10] = g1.g1[11];
    assert_eq!(
        verify_update(&t, &g1, &u.s2),
        Err(SetupError::G1Chain),
        "a skipped G1 power"
    );
    let mut g2 = u.powers.clone();
    g2.g2[4] = g2.g2[5];
    assert_eq!(
        verify_update(&t, &g2, &u.s2),
        Err(SetupError::G2Chain),
        "a skipped G2 power"
    );
    let wrong = (G2Affine::generator() * Fr::from(6u64)).into_affine();
    assert_eq!(
        verify_update(&t, &u.powers, &wrong),
        Err(SetupError::FirstPower),
        "a wrong [s]_2"
    );
    assert_eq!(
        contribute(&t, Fr::zero()).err(),
        Some(SetupError::ZeroSecret),
        "s = 0"
    );
    let mut id = u.powers.clone();
    id.g1[3] = G1Affine::zero();
    assert_eq!(
        verify_update(&t, &id, &u.s2),
        Err(SetupError::Identity),
        "an identity G1 power"
    );
    assert_eq!(
        verify_update(&t, &u.powers, &G2Affine::zero()),
        Err(SetupError::Identity),
        "an identity [s]_2"
    );
    // the contribution itself: power i times s^i
    let s = Fr::from(5u64);
    let mut si = Fr::one();
    for i in 0..8 {
        assert_eq!(u.powers.g1[i], (t.g1[i] * si).into_affine());
        si *= s;
    }
}

/// Two runs over one test SRS: byte-identical key rows.
#[test]
fn keys_deterministic() {
    let again = keys(big()).unwrap();
    assert_eq!(rows().len(), 19);
    assert_eq!(&again, rows());
    assert_eq!(rows_json(&again, big()), rows_json(rows(), big()));
}

/// Circuits 0 and 1 give other digests.
#[test]
fn digest_moves_with_circuit() {
    assert_eq!((rows()[0].circuit_id, rows()[1].circuit_id), (0, 1));
    assert_ne!(rows()[0].digest, rows()[1].digest);
    assert_ne!(rows()[0].preimage, rows()[1].preimage);
}

/// One `circuitId`, key, row and bases held fixed, one committed value's role varied: the preimage differs in that
/// `u8(role)` byte only, at ZAP-9's offset, and the digest differs.
#[test]
fn digest_moves_with_role() {
    let v = Variant {
        hidden: true,
        creator: false,
        association: false,
        link: false,
    };
    let (c, cm) = withdraw::build(v, &WithdrawPublic::default(), None).unwrap();
    let rows_j: Vec<u32> = cm.iter().map(|k| k.row).collect();
    let srs = big().srs();
    let (_, vk) = zether_pool::plonk::preprocess(&srs, &c, &rows_j).unwrap();
    let a = preimage_plonk(8, &vk, &cm);
    let mut other = cm.clone();
    other[0].role = 3;
    let b = preimage_plonk(8, &vk, &other);
    // tag ‖ u8(id) ‖ u64 domain ‖ u64 inputs ‖ u32 + 5 sigma ‖ u32 + 13 selector ‖ u32 + 5 k ‖ g ‖ h ‖ βh ‖ u32(n)
    let at = KEY_TAG_PLONK.len()
        + 1
        + 8
        + 8
        + (4 + 5 * 128)
        + (4 + 13 * 128)
        + (4 + 5 * 32)
        + 128
        + 256
        + 256
        + 4;
    assert_eq!(a[at], 2, "role w");
    assert_eq!(b[at], 3);
    let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
    assert_eq!(diff, [at], "only the role byte");
    assert_eq!(a, rows()[8].preimage, "the generator's preimage");
    use sha2::{Digest, Sha256};
    assert_ne!(Sha256::digest(&a)[..], Sha256::digest(&b)[..]);
}

/// A key row checked against another `circuitId` is refused; checked against its own, accepted.
#[test]
fn other_variant_key_refused() {
    let t = big();
    assert_eq!(check_row(t, &rows()[1]), Ok(()));
    let relabelled = KeyRow {
        circuit_id: 0,
        ..rows()[1].clone()
    };
    assert_eq!(check_row(t, &relabelled), Err(SetupError::KeyMismatch(0)));
}

/// Rows from the test SRS carry `"srs": "test-insecure"`.
#[test]
fn test_srs_marked() {
    let json = rows_json(rows(), big());
    assert_eq!(json.matches("\"srs\": \"test-insecure\"").count(), 19);
    assert!(!json.contains("\"srs\": \"release\""));
}

/// A-12 (Fable FZ-9): every selector commitment of every built key 0–18 is live.
#[test]
fn selector_commitments_live() {
    for r in rows() {
        // u64 domain ‖ u64 inputs ‖ u32 + 5 sigma, then u32(13) and the selectors
        let at = 8 + 8 + 4 + 5 * 128 + 4;
        for i in 0..13 {
            let q = &r.vk_bytes[at + 128 * i..at + 128 * (i + 1)];
            assert!(
                q.iter().any(|b| *b != 0),
                "circuit {}: selector {i} is the identity",
                r.circuit_id
            );
        }
    }
}
