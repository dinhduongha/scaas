// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Task 17 Step 3 (reviews Z-13, Z-14): the committed release rows without the transcript. `keys-release.json` holds 19
//! key rows, circuits 0–18, each `"srs": "release"`, its digest the sha256 of its preimage and equal to
//! `keys::POOL_KEY_DIGESTS`; `proofs-release.json` holds one proof row per circuit 0–18 under them, made from the pinned
//! transcript (`setup::POOL_TRANSCRIPT_SHA256`). CI regenerates both from the pinned download (`zether-pool-setup keys
//! --check`, `zether-pool-vectors release --check`). UNAUDITED.

use serde_json::Value;
use sha2::{Digest, Sha256};
use zether_pool::keys::POOL_KEY_DIGESTS;
use zether_pool::setup::{label_of, POOL_TRANSCRIPT_SHA256};

fn read(n: &str) -> (Vec<u8>, Value) {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../smartcontracts/vectors/zether-pool/").to_string() + n;
    let b = std::fs::read(&p).unwrap();
    let v = serde_json::from_slice(&b).unwrap();
    (b, v)
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(&v.as_str().unwrap()[2..]).unwrap()
}

#[test]
fn release_rows_are_pinned() {
    let (kb, keys) = read("keys-release.json");
    let rows = keys.as_array().unwrap();
    assert_eq!(rows.len(), 19);
    for (i, r) in rows.iter().enumerate() {
        assert_eq!(r["circuitId"], i as u64);
        assert_eq!(r["srs"], "release");
        let d = bytes(&r["digest"]);
        assert_eq!(Sha256::digest(bytes(&r["preimage"])).to_vec(), d, "circuit {i}: digest");
        assert_eq!(d, POOL_KEY_DIGESTS[i], "circuit {i}: POOL_KEY_DIGESTS");
    }
    let (_, proofs) = read("proofs-release.json");
    assert_eq!(proofs["inputs"]["keys-release.json"], hex::encode(Sha256::digest(&kb)));
    assert_eq!(bytes(&proofs["transcriptSha256"]), POOL_TRANSCRIPT_SHA256);
    let ids: Vec<u64> = proofs["rows"].as_array().unwrap().iter().map(|r| r["circuitId"].as_u64().unwrap()).collect();
    assert_eq!(ids, (0..=18).collect::<Vec<_>>(), "one release proof per circuit");
    assert!(proofs["rows"].as_array().unwrap().iter().all(|r| r["srs"] == "release"));
}

/// Only the pinned transcript is labelled `"release"` (review Z-13); any other file by its own hash.
#[test]
fn release_label_only_for_the_pinned_hash() {
    assert_eq!(label_of(&POOL_TRANSCRIPT_SHA256), "release");
    let mut other = POOL_TRANSCRIPT_SHA256;
    other[31] ^= 1;
    assert_eq!(label_of(&other), format!("sha256:{}", hex::encode(other)));
}
