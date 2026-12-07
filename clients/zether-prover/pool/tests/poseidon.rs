// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0027: Poseidon (t = 3, x^5, R_F = 8, R_P = 57) over BLS12-381 `Fr`, `hash2` and its tags.

use ark_bls12_381::Fr;
use zether_pool::poseidon::{fr_from_be32, hash2, perm, tag};

fn fr(h: &str) -> Fr {
    let b: [u8; 32] = hex::decode(h).unwrap().try_into().unwrap();
    fr_from_be32(&b).unwrap()
}

/// The reference KAT (`test_vectors.txt`, `poseidonperm_x5_255_3`, the spike's): input [0, 1, 2]; `hash2(0, 1, 2)` is
/// its word 1.
#[test]
fn kat_reference() {
    let out = perm([Fr::from(0u64), Fr::from(1u64), Fr::from(2u64)]);
    let want = [
        fr("28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78a"),
        fr("51f3e312c95343a896cfd8945ea82ba956c1118ce9b9859b6ea56637b4b1ddc4"),
        fr("3b2b69139b235626a0bfb56c9527ae66a7bf486ad8c11c14d1da0c69bbe0f79a"),
    ];
    assert_eq!(out, want);
    assert_eq!(hash2(0, Fr::from(1u64), Fr::from(2u64)), want[1]);
}

#[test]
fn hash2_tags_distinct() {
    let tags = [
        tag::OWNER,
        tag::PAIR,
        tag::LEAF,
        tag::NF,
        tag::NODE,
        tag::PASSED,
        tag::RHO,
        tag::ASSOC,
        tag::WMEMO,
        tag::AK,
        tag::IVK,
    ];
    assert_eq!(tags, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    let (x, y) = (Fr::from(7u64), Fr::from(11u64));
    let mut out: Vec<Fr> = tags.iter().map(|&t| hash2(t, x, y)).collect();
    out.sort();
    out.dedup();
    assert_eq!(out.len(), 11);
}

/// Every input word is `< r`: the decoding entry refuses `r` itself and accepts `r - 1`.
#[test]
fn refuses_non_canonical_input() {
    let r: [u8; 32] =
        hex::decode("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001")
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(fr_from_be32(&r), None);
    assert_eq!(fr_from_be32(&[0xff; 32]), None);
    let mut r1 = r;
    r1[31] = 0;
    assert_eq!(fr_from_be32(&r1), Some(-Fr::from(1u64)));
}
