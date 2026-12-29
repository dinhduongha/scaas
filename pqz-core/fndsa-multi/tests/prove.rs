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

/// The cap (revision 2026-12-15, CTR-PQZ-0045): 1,025 records are `BadCount`; the control, 1,024, proves and the proof
/// verifies.
#[test]
fn at_most_1024_records() {
    let (message, keys, signatures) = records(b"fndsa-multi/test/prove/1024", 1_024);
    let proof = prove(&message, &refs(&keys), &refs(&signatures)).expect("1,024 records prove");
    assert_eq!(verify(&input(&message, &keys, &proof)), Ok(()));
    let (mut keys, mut signatures) = (keys, signatures);
    keys.push(pool()[1_024].pk.clone());
    signatures.push(signatures[0].clone());
    assert_eq!(
        prove(&message, &refs(&keys), &refs(&signatures)),
        Err(ProveRefusal::BadCount)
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

/// Round-3's padded decoding as `falcon_verify` itself does it (`FALCON_SIG_PADDED` under `key`, the call `prove`'s
/// pre-check makes, review R1-6): `None` when it refuses the string's form (`FALCON_ERR_FORMAT`: the header's format
/// nibble, the length, `comp_decode`, a non-zero byte after the body); else the string was decoded (accepted, or
/// `FALCON_ERR_BADSIG` from the signature check after the decode) and the coefficients are those of the `comp_decode`
/// call it makes over the body. A header of another degree is `FALCON_ERR_BADSIG` before the decode: the callers give
/// such headers to `round3_accepts` instead.
fn round3_decode(key: &[u8], message: &[u8], signature: &[u8]) -> Option<Vec<i16>> {
    let mut tmp = vec![0; r3::falcon_tmpsize_verify(LOGN)];
    let rc = r3::falcon_verify(signature, r3::FALCON_SIG_PADDED, key, message, &mut tmp);
    if rc == r3::FALCON_ERR_FORMAT {
        return None;
    }
    assert!(
        rc == 0 || rc == r3::FALCON_ERR_BADSIG,
        "falcon_verify: {rc}"
    );
    let mut x = vec![0_i16; 512];
    assert_ne!(
        falcon::round3::codec::comp_decode(&mut x, LOGN, &signature[HEAD..]),
        0,
        "falcon_verify got past comp_decode"
    );
    Some(x)
}

/// Aerie's canonical signature parse (the witness `prove` hands Aerie): the 512 coefficients, or `None`.
fn aerie_decode(signature: &[u8]) -> Option<Vec<i16>> {
    aerie_falcon::CanonicalSignatureBytes::<aerie_falcon::Falcon512>::parse(signature)
        .ok()
        .map(|s| s.decode().s2().as_ref().to_vec())
}

/// One signature of the vectors: its key, its message, the padded signature.
struct Record {
    key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

/// Both decoders give the same answer on `signature` (a string made from `r`'s, under `r`'s key and message): where
/// both accept, the same coefficients. Whether both accepted.
fn same_decoding(r: &Record, signature: &[u8], what: &str) -> bool {
    let (x, y) = (
        round3_decode(&r.key, &r.message, signature),
        aerie_decode(signature),
    );
    let word = |ok: bool| if ok { "accepts" } else { "refuses" };
    assert_eq!(
        x.is_some(),
        y.is_some(),
        "{what}: round-3 {} / Aerie {}",
        word(x.is_some()),
        word(y.is_some())
    );
    if let (Some(x), Some(y)) = (&x, &y) {
        assert_eq!(x, y, "{what}: the coefficients");
    }
    x.is_some()
}

/// Review D-C1 (CTR-PQZ-0045, 0050): `prove`'s two signature decoders, `falcon-rs` round-3's `falcon_verify` (the
/// pre-check, as `FnDsa.sol`) and Aerie's canonical parse (the witness), give the same answer on the same strings: the
/// vectors' signatures; the edge encodings (−0, a coefficient of 2,048, a non-zero tail) at several indices; review
/// D-R1: 665 bytes, 667 bytes (a zero appended) and a wrong header byte, each refused by both; every body bit flipped of
/// three signatures; 5,000 random bodies. `FnDsa.sol` refuses the three edge encodings through the vectors' prove rows
/// (`FnDsaMultiVectors.t.sol`) and the two lengths through `FnDsaVectors.t.sol`.
#[test]
fn the_two_signature_decoders_agree() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/fndsa-multi/vectors.json"
    );
    let file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let hex = |v: &serde_json::Value| {
        let s = v.as_str().unwrap().strip_prefix("0x").unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let mut records = Vec::new();
    for row in file["kat"].as_array().unwrap() {
        let keys = row["keys"].as_array().unwrap();
        for (i, s) in row["signatures"].as_array().unwrap().iter().enumerate() {
            let r = Record {
                key: hex(&keys[i]),
                message: hex(&row["message"]),
                signature: hex(s),
            };
            let what = format!("{} #{i}", row["id"].as_str().unwrap());
            assert!(same_decoding(&r, &r.signature, &what), "{what}: accepted");
            assert!(
                round3_accepts(&r.key, &r.message, &r.signature),
                "{what}: the signature check"
            );
            records.push(r);
        }
    }
    assert_eq!(records.len(), 1 + 8 + 9 + 64 + 513);

    // the edge encodings, at more than one index, each refused by both
    let mut edges = 0;
    for r in records.iter().take(8) {
        let s = &r.signature;
        let (coefficients, end) = decode(&s[HEAD..]);
        assert_eq!(encode(&s[..HEAD], &coefficients), *s, "the re-encoding");
        for zero in coefficients
            .iter()
            .enumerate()
            .filter(|(_, &(_, m))| m == 0)
            .map(|(i, _)| i)
            .take(2)
        {
            let mut c = coefficients.clone();
            c[zero].0 = true;
            assert!(!same_decoding(
                r,
                &encode(&s[..HEAD], &c),
                &format!("minus zero at coefficient {zero}")
            ));
            edges += 1;
        }
        for at in [0, 255, 511] {
            let mut c = coefficients.clone();
            c[at] = (c[at].0, 2048);
            assert!(!same_decoding(
                r,
                &encode(&s[..HEAD], &c),
                &format!("2,048 at coefficient {at}")
            ));
            edges += 1;
        }
        for bit in [HEAD * 8 + end, 666 * 8 - 1] {
            let mut t = s.clone();
            t[bit / 8] |= 0x80 >> (bit % 8);
            assert!(!same_decoding(
                r,
                &t,
                &format!("a non-zero tail at bit {bit}")
            ));
            edges += 1;
        }
        // review D-R1: the length (the body ends before byte 665, so the last byte cut and a zero appended both still
        // decode as a prefix code) and the header byte
        assert!(end <= 624 * 8, "the body's end at bit {end}");
        assert!(!same_decoding(r, &s[..665], "665 bytes"));
        assert!(!same_decoding(
            r,
            &[s.as_slice(), &[0_u8][..]].concat(),
            "667 bytes, a zero appended"
        ));
        edges += 2;
        // a format nibble other than 3 (`FALCON_ERR_FORMAT`), and a degree other than 9, 0x00 among them
        // (`FALCON_ERR_BADSIG` before the decode)
        for header in [0x29, 0x59, 0xb9, 0x00, 0x38, 0x3a] {
            let mut t = s.clone();
            t[0] = header;
            let what = format!("header {header:#04x}");
            if header & 0x0f == 9 {
                assert!(!same_decoding(r, &t, &what));
            } else {
                assert!(
                    !round3_accepts(&r.key, &r.message, &t),
                    "{what}: round-3 accepts"
                );
                assert!(aerie_decode(&t).is_none(), "{what}: Aerie accepts");
            }
            edges += 1;
        }
    }
    assert!(
        edges >= 8 * (5 + 2 + 6) + 2,
        "edge encodings tried: {edges}"
    );

    // every body bit flipped, of three signatures
    for (i, r) in records.iter().take(3).enumerate() {
        for bit in HEAD * 8..666 * 8 {
            let mut t = r.signature.clone();
            t[bit / 8] ^= 0x80 >> (bit % 8);
            same_decoding(r, &t, &format!("signature {i}, bit {bit} flipped"));
        }
    }

    // random bodies from a fixed seed
    let mut stream = Stream::new(b"fndsa-multi/test/prove/decoders");
    for i in 0..5000 {
        let mut t = records[0].signature[..HEAD].to_vec();
        while t.len() < 666 {
            t.extend_from_slice(&stream.bytes::<25>());
        }
        same_decoding(&records[0], &t, &format!("random body {i}"));
    }
}
