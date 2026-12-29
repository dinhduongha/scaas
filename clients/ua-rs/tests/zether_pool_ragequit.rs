// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 3 (ZAP-0074 `poolVerifyRagequit`, ZAP-0073's strict entry, ZAP-0036's fixtures): a ragequit's
//! public words and proof bytes, accepted or refused by the pool crate's strict entry of a product build. The release rows
//! of circuits 16 and 17 (`proofs-release.json`) under the release keys in the default cell; the test string's rows
//! (`proofs.json`, `forged.json`, `points.json`) under feature `vectors`. Circuits 16 and 17 only. UNAUDITED.
use scaas_ua::facade::zether_pool::keys::PoolKeys;
use scaas_ua::facade::zether_pool::ragequit::pool_verify_ragequit;
use scaas_ua::wallet::Error;
use serde_json::Value;
use std::sync::OnceLock;

fn file(n: &str) -> Vec<u8> {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/zether-pool/"
    )
    .to_string()
        + n;
    std::fs::read(p).unwrap()
}

fn json(n: &str) -> Value {
    serde_json::from_slice(&file(n)).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

/// A row's public words, concatenated, and its proof.
fn row(r: &Value) -> (Vec<u8>, Vec<u8>) {
    let public: Vec<u8> = r["public"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(bytes)
        .collect();
    (public, bytes(&r["proof"]))
}

fn id(r: &Value) -> u8 {
    r["circuitId"].as_u64().unwrap() as u8
}

fn release() -> &'static PoolKeys {
    static K: OnceLock<PoolKeys> = OnceLock::new();
    K.get_or_init(|| {
        PoolKeys::from_transcript(&file("srs/eip4844-2p15.json")).expect("the release transcript")
    })
}

/// Default cell, no test feature: the release proofs of circuits 16 and 17 accepted under the release keys.
#[test]
fn release_ragequits_accepted() {
    let rows = json("proofs-release.json");
    for c in [16u8, 17] {
        let r = &rows["rows"][c as usize];
        assert_eq!(id(r), c);
        let (public, proof) = row(r);
        assert_eq!(
            pool_verify_ragequit(release(), c, &public, &proof),
            Ok(()),
            "{c}"
        );
    }
}

/// A withdraw circuit's proof: refused as its own circuit (no ragequit), and as a ragequit (it is not one).
#[test]
fn withdraw_proof_refused() {
    let rows = json("proofs-release.json");
    let r = &rows["rows"][0];
    assert_eq!(id(r), 0);
    let (public, proof) = row(r);
    assert_eq!(
        pool_verify_ragequit(release(), 0, &public, &proof),
        Err(Error::PoolCircuit)
    );
    assert_eq!(
        pool_verify_ragequit(release(), 16, &public, &proof),
        Err(Error::PoolProof)
    );
    for other in [15u8, 18, 19, 20] {
        assert_eq!(
            pool_verify_ragequit(release(), other, &public, &proof),
            Err(Error::PoolCircuit),
            "{other}"
        );
    }
}

#[cfg(feature = "vectors")]
fn test_string() -> &'static PoolKeys {
    static K: OnceLock<PoolKeys> = OnceLock::new();
    K.get_or_init(PoolKeys::vectors_test_string)
}

/// The test string's honest rows 16 and 17 accepted (the positive control of every fixture below).
#[cfg(feature = "vectors")]
#[test]
fn test_string_ragequits_accepted() {
    let rows = json("proofs.json");
    for c in [16u8, 17] {
        let (public, proof) = row(&rows["rows"][c as usize]);
        assert_eq!(
            pool_verify_ragequit(test_string(), c, &public, &proof),
            Ok(())
        );
    }
}

/// ZAP-0036's `+ r` aliases of a ragequit (`aliasNullifier`, `aliasPermNext`: accepted by a verifier that reduces mod
/// `r`) refused by the canonical check.
#[cfg(feature = "vectors")]
#[test]
fn aliases_refused() {
    let rows = json("forged.json");
    let mut seen = vec![];
    for r in rows["rows"].as_array().unwrap() {
        if id(r) != 16 {
            continue;
        }
        let (public, proof) = row(r);
        let name = r["name"].as_str().unwrap();
        assert_eq!(
            pool_verify_ragequit(test_string(), 16, &public, &proof),
            Err(Error::PoolProof),
            "{name}"
        );
        seen.push(name.to_string());
    }
    assert_eq!(seen, ["aliasNullifier", "aliasPermNext"]);
}

/// ZAP-0036's per-element G1 fixtures (`points.json`) in place of a commitment and of an opening proof, and a proof a
/// byte short and a byte long (`proofs.json` `wrongLength`), each refused (the honest row above is the control).
#[cfg(feature = "vectors")]
#[test]
fn point_and_length_fixtures_refused() {
    let rows = json("proofs.json");
    let pts = json("points.json");
    for c in [16u8, 17] {
        let (public, proof) = row(&rows["rows"][c as usize]);
        for at in [0usize, 12] {
            for name in ["offCurve", "offSubgroup", "coordGeP", "identity"] {
                let mut b = proof.clone();
                b[at * 128..(at + 1) * 128].copy_from_slice(&bytes(&pts["g1"][name]));
                assert_eq!(
                    pool_verify_ragequit(test_string(), c, &public, &b),
                    Err(Error::PoolProof),
                    "{c}: point {at} {name}"
                );
            }
        }
        let mut lengths = vec![];
        for w in rows["wrongLength"].as_array().unwrap() {
            if id(w) != c {
                continue;
            }
            let mut b = proof.clone();
            match w["edit"].as_str().unwrap() {
                "dropLastByte" => {
                    b.pop();
                }
                "appendZeroByte" => b.push(0),
                e => panic!("{e}"),
            }
            assert_eq!(b.len() as u64, w["length"].as_u64().unwrap());
            assert_eq!(
                pool_verify_ragequit(test_string(), c, &public, &b),
                Err(Error::PoolProof),
                "{c}: {} bytes",
                b.len()
            );
            lengths.push(b.len());
        }
        assert_eq!(lengths, [1_983, 1_985]);
    }
}
