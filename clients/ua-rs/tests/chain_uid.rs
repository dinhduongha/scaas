// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! NET-ALL-22: `chain_uid_raw` against every row of `smartcontracts/vectors/chainuid/chain_uid.json`, and the `u64` wrapper
//! `chain_uid` against every row whose chain id fits 64 bits. A positive row's word is its `chainUid`; a negative row's word
//! for its inputs is not the word of the named mistake. The `family` section through `chain_uid_family` (NET-ALL-22,
//! non-EVM): a positive row's word for its label and identity is its `chainUid`, a negative row's is not its
//! `wrongChainUid`. Outside every feature: run with and without default features.
use scaas_ua::{chain_uid, chain_uid_family, chain_uid_raw};
use serde_json::Value;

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
}

#[test]
fn chain_uid_family_kat() {
    let p = format!(
        "{}/../../smartcontracts/vectors/chainuid/chain_uid.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let kat: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let f = &kat["family"];
    let id = |r: &Value| hex::decode(&r["identity"].as_str().unwrap()[2..]).unwrap();
    let (mut pos, mut neg) = (0u64, 0u64);
    for r in f["rows"].as_array().unwrap() {
        let label = r["family"].as_str().unwrap();
        assert_eq!(
            chain_uid_family(label, &id(r)),
            b32(&r["chainUid"]),
            "{}",
            r["name"]
        );
        pos += 1;
    }
    for r in f["negatives"].as_array().unwrap() {
        let label = r["family"].as_str().unwrap();
        assert_ne!(
            chain_uid_family(label, &id(r)),
            b32(&r["wrongChainUid"]),
            "{}",
            r["mistake"]
        );
        neg += 1;
    }
    assert_eq!(pos, f["positive"].as_u64().unwrap());
    assert_eq!(neg, f["negative"].as_u64().unwrap());
    assert_eq!((pos, neg), (29, 8));
    // NET-ICP-04's known answer, outside the file: the 96-byte root key 00 01 … 5f under `icp`
    assert_eq!(
        hex::encode(chain_uid_family("icp", &(0u8..96).collect::<Vec<_>>())),
        "43e80763a206b8099f4aed2013daba0e6345d3c5fabc463144198701e56c459f"
    );
}
