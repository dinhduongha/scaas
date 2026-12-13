// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Review Z-26 (Fable X-5): the two crates exchange bytes only (plan controller call 1). The rows `zether-prover`
//! (arkworks 0.6) writes to `derive.json` decode here (arkworks 0.5): every `hPool` a valid G1 point by the product
//! decoder, every `poolId` and `label` a canonical field element, `poolId < 2^222`, and the 222-bit `poolId` enters a
//! nullifier position without wrapping (`index + 2^32·poolId < r`). UNAUDITED.

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};
use serde_json::Value;
use zether_pool::plonk::g1_from_bytes;
use zether_pool::poseidon::fr_from_be32;

fn bytes<const N: usize>(v: &Value) -> [u8; N] {
    let s = v.as_str().expect("a hex string");
    hex::decode(&s[2..])
        .expect("hex")
        .try_into()
        .expect("its length")
}

#[test]
fn derive_rows_decode_here() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../smartcontracts/vectors/zether-pool/derive.json"
    );
    let d: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let pools = d["pools"].as_array().unwrap();
    assert_eq!(pools.len(), 4);
    for p in pools {
        assert!(
            g1_from_bytes(&bytes::<128>(&p["hPool"])).is_ok(),
            "hPool: {p}"
        );
        let id = fr_from_be32(&bytes::<32>(&p["poolId"])).expect("a canonical poolId");
        let b = id.into_bigint();
        assert!(b.num_bits() <= 222, "poolId ≥ 2^222: {p}");
        // the largest position of this pool, built from its parts, is below r: no wrap
        let top = id * Fr::from(1u64 << 32) + Fr::from(u32::MAX);
        let mut want = b << 32;
        assert!(!want.add_with_carry(&ark_ff::BigInt::from(u32::MAX as u64)));
        assert_eq!(top.into_bigint(), want, "index + 2^32·poolId wrapped");
    }
    for l in d["labels"].as_array().unwrap() {
        assert!(
            fr_from_be32(&bytes::<32>(&l["label"])).is_some(),
            "label: {l}"
        );
        l["nonce"]
            .as_str()
            .expect("a decimal nonce")
            .parse::<u64>()
            .expect("a u64 nonce");
    }
}

/// Review R2-4 (Fable): the pool crate's `zether_ua` equals `zether-prover`'s `ua_of` on the keys `derive.json` pins
/// (CTR-UA-0022); a drift would refuse every honest hidden withdraw.
#[test]
fn zether_ua_equals_the_provers() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../smartcontracts/vectors/zether-pool/derive.json"
    );
    let d: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let rows = d["zetherUas"].as_array().expect("zetherUas rows");
    assert!(rows.len() >= 2);
    for r in rows {
        let y = g1_from_bytes(&bytes::<128>(&r["y"])).expect("Y");
        assert_eq!(
            zether_pool::sigma::zether_ua(&y),
            bytes::<32>(&r["ua"]),
            "UA differs from zether-prover's: {r}"
        );
    }
}
