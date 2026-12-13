// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! NET-ALL-0022: `chain_uid_raw` against every row of `smartcontracts/vectors/chainuid/chain_uid.json`, and the `u64` wrapper
//! `chain_uid` against every row whose chain id fits 64 bits. A positive row's word is its `chainUid`; a negative row's word
//! for its inputs is not the word of the named mistake. zether-prover's own copy of the derivation (it does not depend on ua-rs).
use serde_json::Value;
use zether_prover::zether::{chain_uid, chain_uid_raw};

fn b32(v: &Value) -> [u8; 32] {
    let s = v.as_str().unwrap();
    assert!(s.starts_with("0x") && s.len() == 66, "{s}");
    hex::decode(&s[2..]).unwrap().try_into().unwrap()
}

/// The chain id as a `u64` when its 32-byte big-endian word fits.
fn fits_u64(id: &[u8; 32]) -> Option<u64> {
    id[..24]
        .iter()
        .all(|b| *b == 0)
        .then(|| u64::from_be_bytes(id[24..].try_into().unwrap()))
}

#[test]
fn chain_uid_kat() {
    let p = format!(
        "{}/../../smartcontracts/vectors/chainuid/chain_uid.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let kat: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let (mut pos, mut neg, mut wrapped) = (0u64, 0u64, 0u64);
    for r in kat["rows"].as_array().unwrap() {
        let (g, id, want) = (
            b32(&r["genesisHash"]),
            b32(&r["chainId"]),
            b32(&r["chainUid"]),
        );
        assert_eq!(chain_uid_raw(&g, &id), want, "{}", r["name"]);
        if let Some(n) = fits_u64(&id) {
            assert_eq!(chain_uid(&g, n), want, "{} (u64)", r["name"]);
            wrapped += 1;
        }
        pos += 1;
    }
    for r in kat["negatives"].as_array().unwrap() {
        let (g, id, wrong) = (
            b32(&r["genesisHash"]),
            b32(&r["chainId"]),
            b32(&r["wrongChainUid"]),
        );
        assert_ne!(chain_uid_raw(&g, &id), wrong, "{}", r["mistake"]);
        if let Some(n) = fits_u64(&id) {
            assert_ne!(chain_uid(&g, n), wrong, "{} (u64)", r["mistake"]);
            wrapped += 1;
        }
        neg += 1;
    }
    assert_eq!(pos, kat["positive"].as_u64().unwrap());
    assert_eq!(neg, kat["negative"].as_u64().unwrap());
    assert_eq!((pos, neg, wrapped), (40, 13, 49));
    // the `family` section (NET-ALL-0022, non-EVM) is not this reader's: only its size, a literal (spec §9 "Rows")
    let f = &kat["family"];
    assert_eq!(
        f["rows"].as_array().unwrap().len() + f["negatives"].as_array().unwrap().len(),
        37
    );
}
