// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 7 (CTR-PQZ-0050): `prove` takes one 32-byte message, the keys and one padded round-3 signature per key;
//! it checks every signature as `FnDsa.sol`'s `Falcon.verify` does and refuses the first bad one by index, and it
//! returns only a proof that `verify` accepts. Runs with the feature `test-hooks` (which turns on `prove`).
mod common;

use common::{pool, sign, Stream, LOGN};
use falcon::round3::{falcon as r3, shake::InnerShake256Context};
use fndsa_multi::{prove, prove_with_fault, verify, ProveRefusal, OP_VERIFY_512};

/// `n` records of pool keys `0..n`, signed over the message of `label`, each with its own salt.
fn records(label: &[u8], n: usize) -> ([u8; 32], Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut s = Stream::new(label);
    let message: [u8; 32] = s.bytes();
    let keys = pool()[..n].iter().map(|kp| kp.pk.clone()).collect();
    let signatures = pool()[..n]
        .iter()
        .map(|kp| sign(&kp.sk, &message, &s.bytes(), &s.bytes()))
        .collect();
    (message, keys, signatures)
}

fn refs(v: &[Vec<u8>]) -> Vec<&[u8]> {
    v.iter().map(Vec::as_slice).collect()
}

/// The verdict of `falcon-rs` round-3 on one padded signature (the reference `FnDsa.sol` follows).
fn round3_accepts(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let mut tmp = vec![0; r3::falcon_tmpsize_verify(LOGN)];
    r3::falcon_verify(signature, r3::FALCON_SIG_PADDED, key, message, &mut tmp) == 0
}

/// The input of CTR-PQZ-0052 for a proof.
fn input(message: &[u8; 32], keys: &[Vec<u8>], proof: &[u8]) -> Vec<u8> {
    common::input(OP_VERIFY_512, keys.len() as u16, message, keys, proof)
}

// The compressed body after the 41-byte head: per coefficient a sign bit, the 7 low bits of |v|, then |v| >> 7
// zeros and a one, most significant bit first (reference `comp_encode`).
const HEAD: usize = 41;

fn bit(bytes: &[u8], at: usize) -> u32 {
    u32::from(bytes[at / 8] >> (7 - at % 8) & 1)
}

/// (sign, |v|) of the 512 coefficients, and the bit after the last one.
fn decode(body: &[u8]) -> (Vec<(bool, u32)>, usize) {
    let mut at = 0;
    let coefficients = (0..512)
        .map(|_| {
            let sign = bit(body, at) == 1;
            let low = (1..8).fold(0, |m, i| m << 1 | bit(body, at + i));
            at += 8;
            let mut high = 0;
            while bit(body, at) == 0 {
                high += 1;
                at += 1;
            }
            at += 1;
            (sign, high << 7 | low)
        })
        .collect();
    (coefficients, at)
}

/// The padded signature of `head` (header and salt) over `coefficients`, as encoded with no check.
fn encode(head: &[u8], coefficients: &[(bool, u32)]) -> Vec<u8> {
    let mut bits = Vec::new();
    for &(sign, m) in coefficients {
        bits.push(sign);
        bits.extend((0..7).rev().map(|i| m >> i & 1 == 1));
        bits.extend(std::iter::repeat_n(false, (m >> 7) as usize));
        bits.push(true);
    }
    let mut sig = head.to_vec();
    sig.resize(666, 0);
    assert!(
        bits.len() <= 8 * (666 - HEAD),
        "the edit does not fit the padded size"
    );
    for (i, b) in bits.into_iter().enumerate() {
        sig[HEAD + i / 8] |= u8::from(b) << (7 - i % 8);
    }
    sig
}

/// `prove` refuses at `index` and `falcon-rs` round-3 refuses the same signature: one verdict.
fn refused_at(index: usize, message: &[u8; 32], keys: &[Vec<u8>], signatures: &[Vec<u8>]) {
    assert!(!round3_accepts(&keys[index], message, &signatures[index]));
    assert_eq!(
        prove(message, &refs(keys), &refs(signatures)),
        Err(ProveRefusal::BadSignature { index })
    );
}

#[test]
fn valid_signatures_are_proved_and_the_proof_verifies() {
    for n in [1, 3, 9] {
        let (message, keys, signatures) =
            records(format!("fndsa-multi/test/prove/{n}").as_bytes(), n);
        assert!(keys
            .iter()
            .zip(&signatures)
            .all(|(k, s)| round3_accepts(k, &message, s)));
        let proof = prove(&message, &refs(&keys), &refs(&signatures)).expect("valid records");
        assert_eq!(verify(&input(&message, &keys, &proof)), Ok(()), "N = {n}");
    }
}

#[test]
fn the_message_is_32_bytes() {
    let (message, keys, signatures) = records(b"fndsa-multi/test/prove/message", 2);
    for len in [0, 31, 33] {
        let other: Vec<u8> = message.iter().copied().cycle().take(len).collect();
        assert_eq!(
            prove(&other, &refs(&keys), &refs(&signatures)),
            Err(ProveRefusal::MessageLength),
            "{len} bytes"
        );
    }
    assert!(
        prove(&message, &refs(&keys), &refs(&signatures)).is_ok(),
        "control: 32 bytes"
    );
}

#[test]
fn counts_and_keys_are_checked() {
    let (message, mut keys, signatures) = records(b"fndsa-multi/test/prove/count", 3);
    assert_eq!(prove(&message, &[], &[]), Err(ProveRefusal::BadCount));
    assert_eq!(
        prove(&message, &refs(&keys), &refs(&signatures[..2])),
        Err(ProveRefusal::BadCount)
    );
    keys[1][0] = 0x0a;
    assert_eq!(
        prove(&message, &refs(&keys), &refs(&signatures)),
        Err(ProveRefusal::BadKey { index: 1 })
    );
}

/// Record 2's signature, by the same round-3 signer and key over the same message, under FN-DSA's framing
/// (`SHAKE256(salt ‖ hpk ‖ 0 ‖ 0 ‖ msg)`, `hpk = SHAKE256(pk)`, 64 bytes): valid under that framing, refused here and
/// by round-3.
#[test]
fn a_signature_valid_only_under_fn_dsa_framing_is_refused_by_index() {
    let (message, keys, mut signatures) = records(b"fndsa-multi/test/prove/fn-dsa", 4);
    let mut s = Stream::new(b"fndsa-multi/test/prove/fn-dsa/salt");
    let (salt, seed): ([u8; 40], [u8; 48]) = (s.bytes(), s.bytes());
    let hpk: [u8; 64] = {
        let mut h = InnerShake256Context::new();
        r3::shake256_init(&mut h);
        r3::shake256_inject(&mut h, &keys[2]);
        r3::shake256_flip(&mut h);
        let mut out = [0; 64];
        r3::shake256_extract(&mut h, &mut out);
        out
    };
    let framed = |h: &mut InnerShake256Context| {
        r3::shake256_inject(h, &hpk);
        r3::shake256_inject(h, &[0, 0]);
        r3::shake256_inject(h, &message);
    };

    let mut hash = InnerShake256Context::new();
    r3::shake256_init(&mut hash);
    r3::shake256_inject(&mut hash, &salt);
    framed(&mut hash);
    let mut rng = InnerShake256Context::new();
    r3::shake256_init_prng_from_seed(&mut rng, &seed);
    let mut other = vec![0; 666];
    let mut len = other.len();
    let mut tmp = vec![0; r3::falcon_tmpsize_signdyn(LOGN)];
    let rc = r3::falcon_sign_dyn_finish(
        &mut rng,
        &mut other,
        &mut len,
        r3::FALCON_SIG_PADDED,
        &pool()[2].sk,
        &mut hash,
        &salt,
        &mut tmp,
    );
    assert_eq!((rc, len, other[0]), (0, 666, 0x39));

    // control: valid under FN-DSA's framing (the verifier reads the salt from the signature, then the rest)
    let mut check = InnerShake256Context::new();
    assert_eq!(r3::falcon_verify_start(&mut check, &other), 0);
    framed(&mut check);
    let mut tmp = vec![0; r3::falcon_tmpsize_verify(LOGN)];
    assert_eq!(
        r3::falcon_verify_finish(
            &other,
            r3::FALCON_SIG_PADDED,
            &keys[2],
            &mut check,
            &mut tmp
        ),
        0
    );

    signatures[2] = other;
    refused_at(2, &message, &keys, &signatures);
}

/// The edge encodings of the spec's negatives table, each by itself on an otherwise valid signature: "−0", a
/// coefficient of 2,048, a non-zero tail.
#[test]
fn non_canonical_bodies_are_refused_by_index() {
    let (message, keys, signatures) = records(b"fndsa-multi/test/prove/encoding", 8);
    // the first record whose s2 has a zero coefficient (about one in 1.2 has one), for "−0"
    let (index, coefficients, end, zero) = (0..8)
        .find_map(|i| {
            let (coefficients, end) = decode(&signatures[i][HEAD..]);
            let zero = coefficients.iter().position(|&(_, m)| m == 0)?;
            Some((i, coefficients, end, zero))
        })
        .expect("a zero coefficient in one of 8 signatures");
    let head = &signatures[index][..HEAD];
    assert_eq!(
        encode(head, &coefficients),
        signatures[index],
        "control: the re-encoding"
    );

    let mut minus_zero = coefficients.clone();
    minus_zero[zero].0 = true;
    let mut large = coefficients.clone();
    large[0] = (false, 2048);
    let mut tail = signatures[index].clone();
    assert!(
        HEAD * 8 + end < 666 * 8,
        "padding after the last coefficient"
    );
    *tail.last_mut().unwrap() |= 1;

    for edited in [encode(head, &minus_zero), encode(head, &large), tail] {
        let mut s = signatures.clone();
        s[index] = edited;
        refused_at(index, &message, &keys, &s);
    }
}

/// The self-verify: a proof that `verify` refuses (one byte flipped after proving, by the test hook) is never
/// returned.
#[test]
fn a_proof_that_does_not_verify_is_never_returned() {
    let (message, keys, signatures) = records(b"fndsa-multi/test/prove/self-verify", 2);
    assert_eq!(
        prove_with_fault(&message, &refs(&keys), &refs(&signatures)),
        Err(ProveRefusal::Fault)
    );
    assert!(
        prove(&message, &refs(&keys), &refs(&signatures)).is_ok(),
        "control: no fault"
    );
}

/// Plan Task 8 Step 1: the same input proved twice gives the same bytes, so the generator's `--check` compares the
/// proofs too.
#[test]
fn proving_the_same_input_twice_gives_the_same_bytes() {
    for n in [1, 9] {
        let (message, keys, signatures) =
            records(format!("fndsa-multi/test/prove/twice/{n}").as_bytes(), n);
        let first = prove(&message, &refs(&keys), &refs(&signatures)).unwrap();
        let second = prove(&message, &refs(&keys), &refs(&signatures)).unwrap();
        assert!(first == second, "N = {n}: two proofs of one input differ");
    }
}
