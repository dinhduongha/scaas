// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test fixtures: round-3 Falcon-512 keys and padded signatures (`falcon-rs` round-3, the registry's signer) over one
//! 32-byte message, Aerie's per-record proof over them, and the precompile input of CTR-PQZ-0052. Deterministic: SHAKE256
//! streams of fixed labels. Test material only.
#![allow(dead_code)]

use std::sync::OnceLock;

use aerie_falcon::{
    AggregationRecord, AggregationStatement, CanonicalPublicKeyBytes, CanonicalSignatureBytes,
    Falcon512, SaltMode,
};
use aerie_prover::{prove_aggregate_with_mode, AggregationWitness, FalconAggregateSetup};
use falcon::round3::{falcon as r3, shake::InnerShake256Context};

pub const LOGN: u32 = 9;
/// Keys in the pool: every count up to 1,024, and spares that sign nothing in a proof.
pub const POOL: usize = 1_032;

/// A SHAKE256 stream of a label.
pub struct Stream(InnerShake256Context);
impl Stream {
    pub fn new(label: &[u8]) -> Self {
        let mut sc = InnerShake256Context::new();
        r3::shake256_init(&mut sc);
        r3::shake256_inject(&mut sc, label);
        r3::shake256_flip(&mut sc);
        Self(sc)
    }
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        r3::shake256_extract(&mut self.0, &mut out);
        out
    }
}

pub struct KeyPair {
    pub sk: Vec<u8>,
    pub pk: Vec<u8>,
}

pub fn keypair(seed: &[u8; 48]) -> KeyPair {
    let mut rng = InnerShake256Context::new();
    r3::shake256_init_prng_from_seed(&mut rng, seed);
    let mut sk = vec![0; r3::falcon_privkey_size(LOGN)];
    let mut pk = vec![0; r3::falcon_pubkey_size(LOGN)];
    let mut tmp = vec![0; r3::falcon_tmpsize_keygen(LOGN)];
    assert_eq!(
        r3::falcon_keygen_make(&mut rng, LOGN, &mut sk, Some(&mut pk), &mut tmp),
        0
    );
    KeyPair { sk, pk }
}

/// The 666-byte padded round-3 signature of `message` with `salt` and the sampler seed `seed`.
pub fn sign(sk: &[u8], message: &[u8], salt: &[u8; 40], seed: &[u8; 48]) -> Vec<u8> {
    let mut hash = InnerShake256Context::new();
    r3::shake256_init(&mut hash);
    r3::shake256_inject(&mut hash, salt);
    r3::shake256_inject(&mut hash, message);
    let mut rng = InnerShake256Context::new();
    r3::shake256_init_prng_from_seed(&mut rng, seed);
    let mut sig = vec![0; r3::falcon_sig_padded_size(LOGN)];
    let mut len = sig.len();
    let mut tmp = vec![0; r3::falcon_tmpsize_signdyn(LOGN)];
    let rc = r3::falcon_sign_dyn_finish(
        &mut rng,
        &mut sig,
        &mut len,
        r3::FALCON_SIG_PADDED,
        sk,
        &mut hash,
        salt,
        &mut tmp,
    );
    assert_eq!((rc, len), (0, sig.len()));
    sig
}

/// The pool's key pairs, made once per test process.
pub fn pool() -> &'static [KeyPair] {
    static POOL_KEYS: OnceLock<Vec<KeyPair>> = OnceLock::new();
    POOL_KEYS.get_or_init(|| {
        let mut s = Stream::new(b"fndsa-multi/test/keys");
        (0..POOL).map(|_| keypair(&s.bytes())).collect()
    })
}

/// One aggregate: the records `keys[i]` (indices into the pool), one message, the signatures, the proof.
pub struct Fixture {
    pub keys: Vec<Vec<u8>>,
    pub message: [u8; 32],
    pub signatures: Vec<Vec<u8>>,
    pub proof: Vec<u8>,
}

impl Fixture {
    /// The precompile input of CTR-PQZ-0052: `op ‖ BE16(count) ‖ message ‖ keys ‖ proof`.
    pub fn input(&self) -> Vec<u8> {
        input(
            1,
            self.keys.len() as u16,
            &self.message,
            &self.keys,
            &self.proof,
        )
    }
}

pub fn input(op: u8, count: u16, message: &[u8; 32], keys: &[Vec<u8>], proof: &[u8]) -> Vec<u8> {
    let mut v = vec![op];
    v.extend_from_slice(&count.to_be_bytes());
    v.extend_from_slice(message);
    for k in keys {
        v.extend_from_slice(k);
    }
    v.extend_from_slice(proof);
    v
}

/// Prove the records of pool keys `0..n` over the message of `label`; `common` signs every record with one salt and
/// makes the common-salt frame.
pub fn fixture(label: &[u8], n: usize, common: bool) -> Fixture {
    let pool = pool();
    let mut s = Stream::new(label);
    let message: [u8; 32] = s.bytes();
    let shared: [u8; 40] = s.bytes();
    let signatures: Vec<Vec<u8>> = pool[..n]
        .iter()
        .map(|kp| {
            let salt = if common { shared } else { s.bytes() };
            sign(&kp.sk, &message, &salt, &s.bytes())
        })
        .collect();
    let keys: Vec<Vec<u8>> = pool[..n].iter().map(|kp| kp.pk.clone()).collect();
    let proof = prove(
        &keys,
        &message,
        &signatures,
        if common {
            SaltMode::Common
        } else {
            SaltMode::PerRecord
        },
    );
    Fixture {
        keys,
        message,
        signatures,
        proof,
    }
}

pub fn statement(keys: &[Vec<u8>], message: &[u8]) -> AggregationStatement<Falcon512> {
    AggregationStatement::new(
        keys.iter()
            .map(|k| {
                AggregationRecord::new(CanonicalPublicKeyBytes::parse(k).unwrap(), message.to_vec())
                    .unwrap()
            })
            .collect(),
    )
    .unwrap()
}

pub fn prove(keys: &[Vec<u8>], message: &[u8], signatures: &[Vec<u8>], mode: SaltMode) -> Vec<u8> {
    let witness = AggregationWitness::<Falcon512>::new(
        signatures
            .iter()
            .map(|s| CanonicalSignatureBytes::parse(s).unwrap())
            .collect(),
    )
    .unwrap();
    let setup = FalconAggregateSetup::<Falcon512>::new(keys.len()).unwrap();
    prove_aggregate_with_mode(&setup, &statement(keys, message), &witness, mode).unwrap()
}
