// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 4, spec CTR-PQZ-0046: Aerie's three `HashToPoint` framing sites absorb `salt ‖ message`, the registry's
//! round-3 framing (`falcon-rs` round-3, `FnDsa.sol`), not FN-DSA's `salt ‖ hpk ‖ 0x00 0x00 ‖ message`; the public-record
//! digest keeps `hpk` (its value is upstream's); the transcript root and the per-record magic are the round-3 ones.
use aerie_falcon::protocol::public_records_binding::public_records_binding;
use aerie_falcon::protocol::wire::{peek_pcs_proof_header, HEADER_BYTES};
use aerie_falcon::{AggregationParams, Falcon512};
use aerie_falcon_native::preprocess::{
    hash_to_point_prehashed_batch_visit_of, hash_to_point_public_raw,
    hash_to_point_public_raw_batch, hashed_verifying_keys_batch, HashToPointInput,
    PrehashedHashToPointBatch,
};
use aerie_falcon_native::source::CanonicalPublicKeyBytes;
use falcon::round3::common::hash_to_point_vartime;
use falcon::round3::shake::{
    i_shake256_extract, i_shake256_flip, i_shake256_init, i_shake256_inject, InnerShake256Context,
};

const Q: i32 = 12289;
type Pk = CanonicalPublicKeyBytes<Falcon512>;

/// A deterministic byte stream (SHAKE256 of a label): the rows below are fixed.
struct Stream(InnerShake256Context);
impl Stream {
    fn new(label: &[u8]) -> Self {
        let mut sc = InnerShake256Context::new();
        i_shake256_init(&mut sc);
        i_shake256_inject(&mut sc, label);
        i_shake256_flip(&mut sc);
        Self(sc)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0; n];
        i_shake256_extract(&mut self.0, &mut v);
        v
    }
    fn salt(&mut self) -> [u8; 40] {
        self.bytes(40).try_into().unwrap()
    }
    /// A canonical key: `0x09 ‖` 512 coefficients `< q`, 14 bits each, big-endian bit order.
    fn key(&mut self) -> Pk {
        let mut out = vec![0x09u8];
        let (mut acc, mut bits) = (0u32, 0u32);
        for _ in 0..512 {
            let w = u16::from_be_bytes(self.bytes(2).try_into().unwrap()) as u32 % Q as u32;
            acc = (acc << 14) | w;
            bits += 14;
            while bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        Pk::parse(&out).expect("canonical key")
    }
}

/// The registry's round-3 target: SHAKE256(salt ‖ message), `falcon-rs` round-3.
fn round3_target(salt: &[u8; 40], message: &[u8]) -> Vec<u16> {
    let mut sc = InnerShake256Context::new();
    i_shake256_init(&mut sc);
    i_shake256_inject(&mut sc, salt);
    i_shake256_inject(&mut sc, message);
    i_shake256_flip(&mut sc);
    let mut x = vec![0u16; 512];
    hash_to_point_vartime(&mut sc, &mut x, 9);
    x
}

fn mod_q(t: &[i16]) -> Vec<u16> {
    t.iter()
        .map(|&c| i32::from(c).rem_euclid(Q) as u16)
        .collect()
}

/// (keys, salts, messages) of `n` records; message lengths 0, 1, 32, 33, 135, 136, 137, ... cross the SHAKE rate.
fn rows(label: &[u8], n: usize) -> (Vec<Pk>, Vec<[u8; 40]>, Vec<Vec<u8>>) {
    let mut s = Stream::new(label);
    let lens = [0usize, 1, 32, 33, 95, 96, 135, 136, 137, 200, 271, 272, 500];
    let keys = (0..n).map(|_| s.key()).collect();
    let salts = (0..n).map(|_| s.salt()).collect();
    let messages = (0..n).map(|i| s.bytes(lens[i % lens.len()])).collect();
    (keys, salts, messages)
}

/// The three sites over the same records: (scalar, batched lanes, streamed).
fn three_sites(keys: &[Pk], salts: &[[u8; 40]], messages: &[Vec<u8>]) -> [Vec<Vec<u16>>; 3] {
    let scalar = (0..keys.len())
        .map(|i| {
            mod_q(&hash_to_point_public_raw::<Falcon512>(
                &keys[i],
                &salts[i],
                &messages[i],
            ))
        })
        .collect();
    let inputs: Vec<_> = (0..keys.len())
        .map(|i| HashToPointInput::new(&keys[i], &salts[i], &messages[i]))
        .collect();
    let batched = hash_to_point_public_raw_batch::<Falcon512>(&inputs)
        .iter()
        .map(|t| mod_q(t))
        .collect();
    let hpks = hashed_verifying_keys_batch(keys);
    let batch = PrehashedHashToPointBatch::new(&hpks, salts, messages).unwrap();
    let mut streamed = vec![Vec::new(); keys.len()];
    hash_to_point_prehashed_batch_visit_of::<Falcon512, _>(batch, |i, t| streamed[i] = mod_q(t));
    [scalar, batched, streamed]
}

fn assert_round3(label: &str, keys: &[Pk], salts: &[[u8; 40]], messages: &[Vec<u8>]) {
    let sites = three_sites(keys, salts, messages);
    for (name, got) in ["scalar", "batched", "streamed"].iter().zip(&sites) {
        for i in 0..keys.len() {
            let want = round3_target(&salts[i], &messages[i]);
            assert!(
                got[i] == want,
                "{label}: {name} site, record {i}: not the round-3 target ({:?}... vs {:?}...)",
                &got[i][..4],
                &want[..4]
            );
        }
    }
}

#[test]
fn random_rows_take_the_round3_target_at_every_site() {
    // 37 records: full backend-width groups (4 / 8 lanes) and a partial tail
    let (keys, salts, messages) = rows(b"fndsa-multi/task4/random", 37);
    assert_round3("random", &keys, &salts, &messages);
}

#[test]
fn fndsa512_vector_rows_take_the_round3_target_at_every_site() {
    // smartcontracts/vectors/fndsa/verify.json: the fndsa512 wire rows FnDsa.sol accepts (pk ‖ sig ‖ msg)
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/fndsa/verify.json"
    );
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let (mut keys, mut salts, mut messages) = (Vec::new(), Vec::new(), Vec::new());
    for row in doc["wire"].as_array().unwrap() {
        if row["kind"] != "fndsa512" || row["expect"] != 1 {
            continue;
        }
        let hex = row["input"].as_str().unwrap().trim_start_matches("0x");
        let input: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let Ok(pk) = Pk::parse(&input[..897]) else {
            continue;
        };
        keys.push(pk);
        salts.push(input[898..938].try_into().unwrap());
        messages.push(input[897 + 666..].to_vec());
    }
    assert!(keys.len() >= 8, "fndsa512 accepted rows: {}", keys.len());
    assert_round3("verify.json", &keys, &salts, &messages);
}

#[test]
fn the_target_does_not_depend_on_the_key() {
    // round-3: the key is not hashed into the target; the same salt and message under two keys give one target
    let (keys, salts, messages) = rows(b"fndsa-multi/task4/keys", 2);
    let a = mod_q(&hash_to_point_public_raw::<Falcon512>(
        &keys[0],
        &salts[0],
        &messages[0],
    ));
    let b = mod_q(&hash_to_point_public_raw::<Falcon512>(
        &keys[1],
        &salts[0],
        &messages[0],
    ));
    assert!(a == b, "the target moved with the key");
}

/// Control: the public-record digest keeps `hpk`; its value is the one computed on the tree before Task 4's patch.
#[test]
fn record_digest_is_upstreams() {
    let (keys, salts, _) = rows(b"fndsa-multi/task4/digest", 9);
    let message = vec![vec![0x5au8; 32]; 9];
    let d = public_records_binding(&keys, &salts, &message).unwrap();
    assert_eq!(hex(&d), RECORD_DIGEST_BEFORE_TASK4);
    // the key enters the digest: another key at one record moves it
    let mut other = keys.clone();
    other[4] = rows(b"fndsa-multi/task4/other", 1).0.remove(0);
    assert_ne!(public_records_binding(&other, &salts, &message).unwrap(), d);
}

const RECORD_DIGEST_BEFORE_TASK4: &str =
    "332aefa156d14b2ced997553a5fc24e173db4d5dd23a0fffaedb048fb721a956";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn transcript_root_and_frame_magic_are_round3() {
    assert_eq!(aerie_falcon::PROTOCOL_DOMAIN, b"aerie/falcon/r3");
    assert_eq!(aerie_falcon::WIRE_VERSION, 1);
    let header = |magic: &[u8; 16], degree: u8| {
        let mut h = magic.to_vec();
        h.extend_from_slice(&1u16.to_le_bytes());
        h.push(degree);
        h.extend_from_slice(&8u64.to_le_bytes());
        assert_eq!(h.len(), HEADER_BYTES);
        h
    };
    let degree = <Falcon512 as AggregationParams>::DEGREE_ID;
    assert_eq!(
        peek_pcs_proof_header(degree, &header(b"aerie/falcon/r3p", 9))
            .unwrap()
            .1,
        8
    );
    assert!(peek_pcs_proof_header(degree, &header(b"aerie/falcon/v1p", 9)).is_err());
}
