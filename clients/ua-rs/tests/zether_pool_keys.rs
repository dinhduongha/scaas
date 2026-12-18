// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 15 (ZAP-0074 "Proving keys", ZAP-0009; plan review U-13): the PLONK keys from the release's final
//! transcript `smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json`, a byte input of its own: its exact length first
//! (no hash computed otherwise), then its sha256 against `POOL_TRANSCRIPT_SHA256`, then the keys, each with its
//! `keys-release.json` digest. Circuit 19 (LegoGroth16, PLANNED) refused; the test string only under `vectors`. UNAUDITED.
use scaas_ua::facade::zether_pool::cmd::pool_keys_load;
use scaas_ua::facade::zether_pool::keys::{PoolKeys, POOL_TRANSCRIPT_LEN};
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

fn transcript() -> &'static [u8] {
    static T: OnceLock<Vec<u8>> = OnceLock::new();
    T.get_or_init(|| file("srs/eip4844-2p15.json"))
}

fn release() -> &'static PoolKeys {
    static K: OnceLock<PoolKeys> = OnceLock::new();
    K.get_or_init(|| PoolKeys::from_transcript(transcript()).expect("the release transcript"))
}

fn digests(rows: &Value) -> Vec<String> {
    rows.as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, r)| {
            assert_eq!(r["circuitId"], i as u64);
            r["digest"].as_str().unwrap().to_string()
        })
        .collect()
}

fn hx(d: [u8; 32]) -> String {
    format!("0x{}", hex::encode(d))
}

/// The sha256 computations of the transcript on this thread (feature `vectors`), else nothing to count.
fn hashes() -> usize {
    #[cfg(feature = "vectors")]
    return scaas_ua::facade::zether_pool::keys::vectors_transcript_hashes();
    #[cfg(not(feature = "vectors"))]
    0
}

#[test]
fn release_transcript_gives_the_release_keys() {
    let t = transcript();
    assert_eq!(t.len(), POOL_TRANSCRIPT_LEN);
    let rows: Value = serde_json::from_slice(&file("keys-release.json")).unwrap();
    let want = digests(&rows);
    assert_eq!(want.len(), 19);
    for (id, d) in want.iter().enumerate() {
        // review A-9: the build checks the transcript's key against the release digest; key_digest needs no build
        release().build(id as u8).expect("the release key");
        assert_eq!(
            hx(release().key_digest(id as u8).unwrap()),
            *d,
            "circuit {id}"
        );
    }
}

/// Review A-9: the free door's `poolKeyDigest` answers a release key's digest without building the key, and the ids
/// it refuses are the build's.
#[cfg(feature = "vectors")]
#[test]
fn release_digest_without_a_build() {
    let k = PoolKeys::from_transcript(transcript()).unwrap();
    let rows: Value = serde_json::from_slice(&file("keys-release.json")).unwrap();
    for (id, d) in digests(&rows).iter().enumerate() {
        assert_eq!(hx(k.key_digest(id as u8).unwrap()), *d, "circuit {id}");
    }
    assert_eq!(k.vectors_key_builds(), 0, "A-9: a digest built its key");
    assert_eq!(k.key_digest(19).err(), Some(Error::PoolCircuit));
    assert_eq!(k.key_digest(20).err(), Some(Error::Argument));
}

/// Review A-9: two threads asking one circuit build its key once.
#[cfg(feature = "vectors")]
#[test]
fn one_build_per_key_across_threads() {
    let k = PoolKeys::vectors_test_string();
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| k.build(0).unwrap());
        }
    });
    assert_eq!(
        k.vectors_key_builds(),
        1,
        "A-9: one key built more than once"
    );
}

/// One byte changed, the length kept and the JSON still well formed (a space as a tab): refused by its sha256.
#[test]
fn transcript_one_byte_off_refused() {
    let mut t = transcript().to_vec();
    let i = t
        .windows(15)
        .position(|w| w == b"\"numG1Powers\": ")
        .unwrap()
        + 14;
    assert_eq!(t[i], b' ');
    t[i] = b'\t';
    assert!(serde_json::from_slice::<Value>(&t).is_ok(), "still JSON");
    let before = hashes();
    assert_eq!(
        PoolKeys::from_transcript(&t).err(),
        Some(Error::PoolTranscript)
    );
    if cfg!(feature = "vectors") {
        assert_eq!(hashes(), before + 1, "refused by its hash");
    }
}

/// A byte short and a byte long: refused by the length, no hash computed.
#[test]
fn transcript_length_refused_before_the_hash() {
    let t = transcript();
    let mut long = t.to_vec();
    long.push(b'\n');
    for (name, b) in [("short", &t[..t.len() - 1]), ("long", &long[..])] {
        let before = hashes();
        assert_eq!(
            PoolKeys::from_transcript(b).err(),
            Some(Error::PoolTranscript),
            "{name}"
        );
        assert_eq!(hashes(), before, "{name}: a hash was computed");
    }
}

/// The transcript is no command field: the command reader's cap refuses it; the same reader with the cap at its length
/// reads it (the positive control: it is the cap that refuses).
#[test]
fn transcript_inside_a_command_refused_by_the_cap() {
    use scaas_ua::facade::zether::{CMD_DEPTH, CMD_MAX};
    use scaas_ua::wallet::bounded;
    let t = transcript();
    assert!(t.len() > CMD_MAX);
    assert_eq!(
        bounded::json(t, CMD_MAX, CMD_DEPTH).err(),
        Some(Error::Argument)
    );
    assert!(bounded::json(t, t.len(), CMD_DEPTH).is_ok());
}

/// Circuit 19 (LegoGroth16, ZAP-0043, PLANNED) refused with its own code; past it `Argument`; circuit 18 built.
#[test]
fn circuit_19_refused() {
    let k = release();
    assert_eq!(k.key_digest(19).err(), Some(Error::PoolCircuit));
    assert_eq!(k.key_digest(20).err(), Some(Error::Argument));
    assert!(k.key_digest(18).is_ok());
}

/// The test string's keys (feature `vectors` only) are `keys.json`'s, not the release's.
#[cfg(feature = "vectors")]
#[test]
fn test_string_keys_only_under_vectors() {
    let rows: Value = serde_json::from_slice(&file("keys.json")).unwrap();
    let want = digests(&rows["rows"]);
    let k = PoolKeys::vectors_test_string();
    for (id, d) in want.iter().enumerate() {
        assert_eq!(hx(k.key_digest(id as u8).unwrap()), *d, "circuit {id}");
    }
    assert_ne!(want[0], hx(release().key_digest(0).unwrap()));
}

/// Review A-8 (ZAP-0074 "Proving keys"): a second `pool_keys_load` is checked as the first (length, then sha256), so
/// other bytes are `PoolTranscript`, never `Ok` beside the keys loaded; the release's own bytes again are `Ok`.
#[test]
fn second_load_checks_its_bytes() {
    let t = transcript();
    pool_keys_load(t).unwrap();
    pool_keys_load(t).unwrap();
    let mut other = t.to_vec();
    other[100] ^= 1;
    assert_eq!(
        pool_keys_load(&other).err(),
        Some(Error::PoolTranscript),
        "A-8: a second load of other bytes"
    );
    assert_eq!(
        pool_keys_load(&t[1..]).err(),
        Some(Error::PoolTranscript),
        "A-8: a second load of another length"
    );
}
