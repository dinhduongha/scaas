// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! fndsa-multi-vectors (spec CTR-PQZ-0054; plan 2026-12-13-fndsa-multi-l01 Task 8): the one generator of
//! `smartcontracts/vectors/fndsa-multi/vectors.json`, and of the calibration corpus (generated, never committed).
//! Feature `prove`. UNAUDITED.
//!
//! Sections, one row per line, every byte string `0x`-hex:
//! - `kat`: the known answers N = 1, 8, 9, 64, 513 (`count`, `message`, `keys`, `signatures` = the 666-byte padded
//!   round-3 signatures, `proof`, `input` = the precompile input of CTR-PQZ-0052, `expect` = the word, 1).
//! - `negative`: one change to `kat-8` each (`control`, `change`, `refusal` = CTR-PQZ-0051's name, `keyIndex` for
//!   `BAD_KEY`, `expect` 0, `input`), the spec's table; the generator checks every refusal with the crate's `verify`.
//!   `neg-unpatched-pin` takes its proof from `fndsa-multi/unpatched.json` (made once from the pristine Aerie by
//!   `pqz-core/fndsa-multi/unpatched/make.sh`), over kat-8's keys and message with `fn-dsa` signatures.
//! - `prove`: the prover side over N = 4 (`count`, `message`, `keys`, `signatures`): the control, then one signature
//!   changed at `badIndex` 2 (valid only under FN-DSA framing; "−0"; a coefficient of 2,048; a non-zero tail), each
//!   checked against the crate's `prove` and `falcon-rs` round-3.
//!
//! Everything comes from SHAKE256 streams of fixed labels and proving is deterministic (Task 8 Step 1), so `--check`
//! regenerates the file and compares it byte for byte.
//!
//!   fndsa-multi-vectors [--dir DIR]                 write DIR/fndsa-multi/vectors.json (DIR: ../../smartcontracts/vectors)
//!   fndsa-multi-vectors --check [--dir DIR]         regenerate in memory, compare; exit 1 on a difference (first row by id)
//!   fndsa-multi-vectors --corpus OUT [--k K]       the calibration corpus: OUT/k<k>/<i>.bin, OUT/k<k>/long.bin (one k: --k)
//!   fndsa-multi-vectors --unpatched-request FILE    kat-8's message and key pairs for unpatched/make.sh (test keys)
//!   fndsa-multi-vectors --peak-input N DIR         DIR/records.bin (message, keys, signatures) and DIR/input.bin
//!   fndsa-multi-vectors --peak verify|prove DIR    that one operation over DIR's files (backends.sh peak, Task 9)
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aerie_falcon::{
    AggregationRecord, AggregationStatement, CanonicalPublicKeyBytes, CanonicalSignatureBytes,
    Falcon512, SaltMode,
};
use aerie_prover::{prove_aggregate_with_mode, AggregationWitness, FalconAggregateSetup};
use falcon::round3::{falcon as r3, shake::InnerShake256Context};
use fndsa_multi::{
    prove, verify, ProveRefusal, Refusal, FRAME_HEADER_BYTES, OP_VERIFY_512, SALT_BYTES,
};

const LOGN: u32 = 9;
const OUT: &str = "fndsa-multi/vectors.json";
const UNPATCHED: &str = "fndsa-multi/unpatched.json";
const KATS: [usize; 5] = [1, 8, 9, 64, 513];
/// the pool: every known answer's keys (one stream: the first 65 are the keys before N = 513 was added, Task 19)
const POOL: usize = 513;
/// a key that signs nothing in kat-8 (`neg-key-replaced`; kat-513 holds it)
const SPARE: usize = 64;
const PROVE_N: usize = 4;
const BAD: usize = 2;
/// the compressed body starts after the header byte and the salt
const HEAD: usize = 41;

struct Stream(InnerShake256Context);
impl Stream {
    fn new(label: &str) -> Self {
        let mut sc = InnerShake256Context::new();
        r3::shake256_init(&mut sc);
        r3::shake256_inject(&mut sc, label.as_bytes());
        r3::shake256_flip(&mut sc);
        Self(sc)
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        r3::shake256_extract(&mut self.0, &mut out);
        out
    }
}

struct KeyPair {
    sk: Vec<u8>,
    pk: Vec<u8>,
}

fn keypair(seed: &[u8; 48]) -> KeyPair {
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

fn hash_of(parts: &[&[u8]]) -> InnerShake256Context {
    let mut h = InnerShake256Context::new();
    r3::shake256_init(&mut h);
    parts.iter().for_each(|p| r3::shake256_inject(&mut h, p));
    h
}

/// The padded signature with salt `salt` over the hash input `parts` (round-3: `salt ‖ message`).
fn sign_framed(sk: &[u8], salt: &[u8; 40], parts: &[&[u8]], seed: &[u8; 48]) -> Vec<u8> {
    let mut hash = hash_of(parts);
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

fn sign(sk: &[u8], message: &[u8], salt: &[u8; 40], seed: &[u8; 48]) -> Vec<u8> {
    sign_framed(sk, salt, &[salt, message], seed)
}

fn round3_accepts(pk: &[u8], message: &[u8], sig: &[u8]) -> bool {
    let mut tmp = vec![0; r3::falcon_tmpsize_verify(LOGN)];
    r3::falcon_verify(sig, r3::FALCON_SIG_PADDED, pk, message, &mut tmp) == 0
}

fn pool() -> Vec<KeyPair> {
    let mut s = Stream::new("fndsa-multi/vectors/keys");
    (0..POOL).map(|_| keypair(&s.bytes())).collect()
}

fn input(count: u16, message: &[u8], keys: &[Vec<u8>], proof: &[u8]) -> Vec<u8> {
    let mut v = vec![OP_VERIFY_512];
    v.extend_from_slice(&count.to_be_bytes());
    v.extend_from_slice(message);
    keys.iter().for_each(|k| v.extend_from_slice(k));
    v.extend_from_slice(proof);
    v
}

fn refs(v: &[Vec<u8>]) -> Vec<&[u8]> {
    v.iter().map(Vec::as_slice).collect()
}

/// One known answer: its keys (pool `0..n`), message, signatures and proof.
struct Kat {
    n: usize,
    message: [u8; 32],
    keys: Vec<Vec<u8>>,
    signatures: Vec<Vec<u8>>,
    proof: Vec<u8>,
}

impl Kat {
    fn input(&self) -> Vec<u8> {
        input(self.n as u16, &self.message, &self.keys, &self.proof)
    }
}

fn kat(pool: &[KeyPair], n: usize) -> Kat {
    let mut s = Stream::new(&format!("fndsa-multi/vectors/kat/{n}"));
    let message: [u8; 32] = s.bytes();
    let signatures: Vec<Vec<u8>> = pool[..n]
        .iter()
        .map(|kp| sign(&kp.sk, &message, &s.bytes(), &s.bytes()))
        .collect();
    let keys: Vec<Vec<u8>> = pool[..n].iter().map(|kp| kp.pk.clone()).collect();
    let proof = prove(&message, &refs(&keys), &refs(&signatures)).expect("a known answer proves");
    Kat {
        n,
        message,
        keys,
        signatures,
        proof,
    }
}

/// The common-salt frame over kat-8's keys and message: one shared salt, Aerie's `SaltMode::Common`.
fn common_salt_proof(pool: &[KeyPair], k: &Kat) -> Vec<u8> {
    let mut s = Stream::new("fndsa-multi/vectors/common/8");
    let salt: [u8; 40] = s.bytes();
    let signatures: Vec<_> = pool[..k.n]
        .iter()
        .map(|kp| {
            CanonicalSignatureBytes::<Falcon512>::parse(&sign(
                &kp.sk,
                &k.message,
                &salt,
                &s.bytes(),
            ))
            .unwrap()
        })
        .collect();
    let records = k
        .keys
        .iter()
        .map(|key| {
            AggregationRecord::new(
                CanonicalPublicKeyBytes::parse(key).unwrap(),
                k.message.to_vec(),
            )
            .unwrap()
        })
        .collect();
    let setup = FalconAggregateSetup::<Falcon512>::new(k.n).unwrap();
    prove_aggregate_with_mode(
        &setup,
        &AggregationStatement::new(records).unwrap(),
        &AggregationWitness::new(signatures).unwrap(),
        SaltMode::Common,
    )
    .unwrap()
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    b.iter().for_each(|x| write!(s, "{x:02x}").unwrap());
    s
}

fn hex_list(v: &[Vec<u8>]) -> String {
    format!(
        "[{}]",
        v.iter()
            .map(|b| format!("\"{}\"", hex(b)))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").expect("0x-hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The string value of `"key": "…"` in a flat JSON object.
fn field<'a>(json: &'a str, key: &str) -> &'a str {
    let at = json
        .find(&format!("\"{key}\""))
        .unwrap_or_else(|| panic!("{UNPATCHED}: no {key}"));
    let rest = &json[at + key.len() + 2..];
    let start = rest.find('"').unwrap() + 1;
    let end = start + rest[start..].find('"').unwrap();
    &rest[start..end]
}

fn refusal_name(r: Refusal) -> (&'static str, Option<usize>) {
    match r {
        Refusal::BadOp => ("BAD_OP", None),
        Refusal::BadLength => ("BAD_LENGTH", None),
        Refusal::BadCount => ("BAD_COUNT", None),
        Refusal::BadKey { index } => ("BAD_KEY", Some(index)),
        Refusal::BadFrame => ("BAD_FRAME", None),
        Refusal::ProofTooLong => ("PROOF_TOO_LONG", None),
        Refusal::Rejected => ("REJECTED", None),
        Refusal::Fault => panic!("a fault is never a vector"),
    }
}

/// The negatives of the spec's table over kat-8, each `(id, change, refusal, input)`.
fn negatives(
    pool: &[KeyPair],
    k: &Kat,
    unpatched: &[u8],
) -> Vec<(&'static str, &'static str, Refusal, Vec<u8>)> {
    let base = k.input();
    let at = |i: usize| 35 + 897 * i;
    let proof_at = at(k.n);
    let salt = |i: usize| proof_at + FRAME_HEADER_BYTES + SALT_BYTES * i;
    let mut out = Vec::new();
    let mut edit = |id, change, refusal, f: &dyn Fn(&mut Vec<u8>)| {
        let mut v = base.clone();
        f(&mut v);
        out.push((id, change, refusal, v));
    };
    edit(
        "neg-message-bit",
        "one message bit",
        Refusal::Rejected,
        &|v| v[3] ^= 1,
    );
    edit(
        "neg-salt-bit",
        "one salt bit in the frame (record 0)",
        Refusal::Rejected,
        &|v| v[salt(0)] ^= 1,
    );
    edit(
        "neg-key-replaced",
        "key 3 replaced by another valid key",
        Refusal::Rejected,
        &|v| v[at(3)..at(4)].copy_from_slice(&pool[SPARE].pk),
    );
    edit(
        "neg-records-swapped",
        "records 1 and 6 swapped (keys and salts)",
        Refusal::Rejected,
        &|v| {
            let (k1, k6) = (v[at(1)..at(2)].to_vec(), v[at(6)..at(7)].to_vec());
            v[at(1)..at(2)].copy_from_slice(&k6);
            v[at(6)..at(7)].copy_from_slice(&k1);
            let (s1, s6) = (v[salt(1)..salt(2)].to_vec(), v[salt(6)..salt(7)].to_vec());
            v[salt(1)..salt(2)].copy_from_slice(&s6);
            v[salt(6)..salt(7)].copy_from_slice(&s1);
        },
    );
    edit(
        "neg-count-less",
        "count one less, the last key dropped",
        Refusal::BadFrame,
        &|v| {
            v[1..3].copy_from_slice(&7u16.to_be_bytes());
            v.drain(at(7)..at(8));
        },
    );
    edit(
        "neg-key-coefficient-q",
        "key 5's first coefficient = q",
        Refusal::BadKey { index: 5 },
        &|v| {
            // h_0 is the top 14 bits of bytes 1..3: q = 0b11_0000_0000_0001
            v[at(5) + 1] = 0xc0;
            v[at(5) + 2] = (v[at(5) + 2] & 0x03) | (1 << 2);
        },
    );
    edit(
        "neg-key-header-0a",
        "key 3's header 0x0A",
        Refusal::BadKey { index: 3 },
        &|v| v[at(3)] = 0x0a,
    );
    edit(
        "neg-magic-v1p",
        "upstream's magic aerie/falcon/v1p",
        Refusal::BadFrame,
        &|v| v[proof_at..proof_at + 16].copy_from_slice(b"aerie/falcon/v1p"),
    );
    let common = common_salt_proof(pool, k);
    edit(
        "neg-common-salt",
        "the common-salt frame (one shared salt)",
        Refusal::BadFrame,
        &|v| {
            v.truncate(proof_at);
            v.extend_from_slice(&common);
        },
    );
    edit(
        "neg-degree-10",
        "the degree byte 10",
        Refusal::BadFrame,
        &|v| v[proof_at + 18] = 10,
    );
    edit(
        "neg-trailing-byte",
        "one trailing byte",
        Refusal::BadFrame,
        &|v| v.push(0),
    );
    edit(
        "neg-body-cut",
        "the body cut by one byte",
        Refusal::BadFrame,
        &|v| {
            v.pop();
        },
    );
    edit("neg-count-0", "count 0", Refusal::BadCount, &|v| {
        v[1..3].copy_from_slice(&0u16.to_be_bytes())
    });
    edit("neg-count-1025", "count 1025", Refusal::BadCount, &|v| {
        v[1..3].copy_from_slice(&1_025u16.to_be_bytes())
    });
    edit(
        "neg-unpatched-pin",
        "a proof by the unpatched pin (fn-dsa signatures, FN-DSA framing, upstream's identifiers)",
        Refusal::BadFrame,
        &|v| {
            v.truncate(proof_at);
            v.extend_from_slice(unpatched);
        },
    );
    edit(
        "neg-unpatched-pin-our-magic",
        "the unpatched pin's proof with its magic rewritten to ours",
        Refusal::Rejected,
        &|v| {
            v.truncate(proof_at);
            v.extend_from_slice(unpatched);
            v[proof_at..proof_at + 16].copy_from_slice(b"aerie/falcon/r3p");
        },
    );
    out
}

/// (sign, |v|) of the 512 coefficients of a compressed body, and the bit after the last one.
fn decode(body: &[u8]) -> (Vec<(bool, u32)>, usize) {
    let bit = |at: usize| u32::from(body[at / 8] >> (7 - at % 8) & 1);
    let mut at = 0;
    let coefficients = (0..512)
        .map(|_| {
            let sign = bit(at) == 1;
            let low = (1..8).fold(0, |m, i| m << 1 | bit(at + i));
            at += 8;
            let mut high = 0;
            while bit(at) == 0 {
                high += 1;
                at += 1;
            }
            at += 1;
            (sign, high << 7 | low)
        })
        .collect();
    (coefficients, at)
}

/// The padded signature of `head` over `coefficients`, encoded with no check.
fn encode(head: &[u8], coefficients: &[(bool, u32)]) -> Vec<u8> {
    let mut bits = Vec::new();
    for &(sign, m) in coefficients {
        bits.push(sign);
        bits.extend((0..7).rev().map(|i| m >> i & 1 == 1));
        bits.extend(std::iter::repeat_n(false, (m >> 7) as usize));
        bits.push(true);
    }
    assert!(
        bits.len() <= 8 * (666 - HEAD),
        "the edit does not fit the padded size"
    );
    let mut sig = head.to_vec();
    sig.resize(666, 0);
    for (i, b) in bits.into_iter().enumerate() {
        sig[HEAD + i / 8] |= u8::from(b) << (7 - i % 8);
    }
    sig
}

/// The prover-side rows over N = 4: `(id, message, keys, signatures, badIndex)`.
type ProveRow = (
    &'static str,
    [u8; 32],
    Vec<Vec<u8>>,
    Vec<Vec<u8>>,
    Option<usize>,
);

fn prover_rows(pool: &[KeyPair]) -> Vec<ProveRow> {
    let mut s = Stream::new("fndsa-multi/vectors/prove");
    let message: [u8; 32] = s.bytes();
    let keys: Vec<Vec<u8>> = pool[..PROVE_N].iter().map(|kp| kp.pk.clone()).collect();
    let mut signatures: Vec<Vec<u8>> = pool[..PROVE_N]
        .iter()
        .map(|kp| sign(&kp.sk, &message, &s.bytes(), &s.bytes()))
        .collect();
    // record 2 signs again until its s2 holds a zero coefficient (for "−0"); each draw from the same stream
    let (coefficients, end, zero) = loop {
        let (coefficients, end) = decode(&signatures[BAD][HEAD..]);
        if let Some(zero) = coefficients.iter().position(|&(_, m)| m == 0) {
            break (coefficients, end, zero);
        }
        signatures[BAD] = sign(&pool[BAD].sk, &message, &s.bytes(), &s.bytes());
    };
    let head = signatures[BAD][..HEAD].to_vec();
    assert_eq!(
        encode(&head, &coefficients),
        signatures[BAD],
        "the re-encoding"
    );
    assert!(
        HEAD * 8 + end < 666 * 8,
        "padding after the last coefficient"
    );

    let hpk = {
        let mut h = hash_of(&[&keys[BAD]]);
        r3::shake256_flip(&mut h);
        let mut out = [0u8; 64];
        r3::shake256_extract(&mut h, &mut out);
        out
    };
    let salt: [u8; 40] = s.bytes();
    let fn_dsa = sign_framed(
        &pool[BAD].sk,
        &salt,
        &[&salt, &hpk, &[0, 0], &message],
        &s.bytes(),
    );
    let mut minus_zero = coefficients.clone();
    minus_zero[zero].0 = true;
    let mut large = coefficients;
    large[0] = (false, 2048);
    let mut tail = signatures[BAD].clone();
    *tail.last_mut().unwrap() |= 1;

    let mut rows: Vec<ProveRow> = vec![(
        "prove-control",
        message,
        keys.clone(),
        signatures.clone(),
        None,
    )];
    for (id, bad) in [
        ("prove-fn-dsa-framing", fn_dsa),
        ("prove-minus-zero", encode(&head, &minus_zero)),
        ("prove-coefficient-2048", encode(&head, &large)),
        ("prove-nonzero-tail", tail),
    ] {
        let mut sigs = signatures.clone();
        sigs[BAD] = bad;
        rows.push((id, message, keys.clone(), sigs, Some(BAD)));
    }
    rows
}

fn generate(dir: &Path) -> String {
    let unpatched_json = fs::read_to_string(dir.join(UNPATCHED)).unwrap_or_else(|e| {
        panic!("{UNPATCHED}: {e} (run pqz-core/fndsa-multi/unpatched/make.sh first)")
    });
    let pool = pool();
    let kats: Vec<Kat> = KATS.iter().map(|&n| kat(&pool, n)).collect();
    let k8 = &kats[1];
    assert_eq!(
        field(&unpatched_json, "message"),
        hex(&k8.message),
        "{UNPATCHED}: not kat-8's message"
    );
    assert_eq!(
        field(&unpatched_json, "keys"),
        hex(&k8.keys.concat()),
        "{UNPATCHED}: not kat-8's keys"
    );
    let unpatched = unhex(field(&unpatched_json, "proof"));

    let mut out = String::from("{\n\"kat\": [\n");
    for (i, k) in kats.iter().enumerate() {
        assert_eq!(verify(&k.input()), Ok(()), "kat-{}", k.n);
        let sep = if i + 1 < kats.len() { "," } else { "" };
        writeln!(
            out,
            "{{\"id\":\"kat-{}\",\"count\":{},\"message\":\"{}\",\"keys\":{},\"signatures\":{},\"proof\":\"{}\",\"input\":\"{}\",\"expect\":1}}{sep}",
            k.n,
            k.n,
            hex(&k.message),
            hex_list(&k.keys),
            hex_list(&k.signatures),
            hex(&k.proof),
            hex(&k.input())
        )
        .unwrap();
    }
    out.push_str("],\n\"negative\": [\n");
    let negs = negatives(&pool, k8, &unpatched);
    for (i, (id, change, refusal, input)) in negs.iter().enumerate() {
        assert_eq!(verify(input), Err(*refusal), "{id}");
        let (name, key) = refusal_name(*refusal);
        let key = key
            .map(|k| format!(",\"keyIndex\":{k}"))
            .unwrap_or_default();
        let sep = if i + 1 < negs.len() { "," } else { "" };
        writeln!(
            out,
            "{{\"id\":\"{id}\",\"control\":\"kat-8\",\"change\":\"{change}\",\"refusal\":\"{name}\"{key},\"expect\":0,\"input\":\"{}\"}}{sep}",
            hex(input)
        )
        .unwrap();
    }
    out.push_str("],\n\"prove\": [\n");
    let prs = prover_rows(&pool);
    for (i, (id, message, keys, signatures, bad)) in prs.iter().enumerate() {
        let got = prove(message, &refs(keys), &refs(signatures)).map(|_| ());
        match bad {
            Some(index) => {
                assert_eq!(
                    got,
                    Err(ProveRefusal::BadSignature { index: *index }),
                    "{id}"
                );
                assert!(
                    !round3_accepts(&keys[*index], message, &signatures[*index]),
                    "{id}: round-3 accepts"
                );
            }
            None => assert_eq!(got, Ok(()), "{id}"),
        }
        let bad = bad
            .map(|b| format!(",\"badIndex\":{b}"))
            .unwrap_or_default();
        let sep = if i + 1 < prs.len() { "," } else { "" };
        writeln!(
            out,
            "{{\"id\":\"{id}\",\"count\":{PROVE_N},\"message\":\"{}\",\"keys\":{},\"signatures\":{}{bad}}}{sep}",
            hex(message),
            hex_list(keys),
            hex_list(signatures)
        )
        .unwrap();
    }
    out.push_str("]\n}\n");
    out
}

/// The first row (by id) whose line differs, or the first differing line.
fn first_difference(want: &str, have: &str) -> String {
    for (i, (a, b)) in want.lines().zip(have.lines()).enumerate() {
        if a != b {
            let id = a.split('"').nth(3).unwrap_or("?");
            return format!("line {} ({id})", i + 1);
        }
    }
    format!(
        "line counts {} / {}",
        want.lines().count(),
        have.lines().count()
    )
}

/// The calibration corpus (CTR-PQZ-0054): for each k = 3 to 10, 33 valid inputs at N = 2^k, each with its own keys,
/// messages and salts; the one with the longest body is the long input, so its body is at least as long as each of
/// the other 32.
fn corpus(out: &Path, ks: std::ops::RangeInclusive<u32>) {
    for k in ks {
        let n = 1usize << k;
        let dir = out.join(format!("k{k}"));
        fs::create_dir_all(&dir).unwrap();
        let one = |label: String| -> Vec<u8> {
            let mut s = Stream::new(&label);
            let message: [u8; 32] = s.bytes();
            let pairs: Vec<KeyPair> = (0..n).map(|_| keypair(&s.bytes())).collect();
            let signatures: Vec<Vec<u8>> = pairs
                .iter()
                .map(|kp| sign(&kp.sk, &message, &s.bytes(), &s.bytes()))
                .collect();
            let keys: Vec<Vec<u8>> = pairs.iter().map(|kp| kp.pk.clone()).collect();
            let proof =
                prove(&message, &refs(&keys), &refs(&signatures)).expect("a corpus input proves");
            input(n as u16, &message, &keys, &proof)
        };
        let body =
            |input: &[u8]| input.len() - (35 + 897 * n) - FRAME_HEADER_BYTES - SALT_BYTES * n;
        // 33 independent draws: the longest body is the long input, the other 32 keep their order
        let mut inputs: Vec<Vec<u8>> = (0..33)
            .map(|i| one(format!("fndsa-multi/corpus/k{k}/{i}")))
            .collect();
        let at = (0..33)
            .max_by_key(|&i| (body(&inputs[i]), std::cmp::Reverse(i)))
            .unwrap();
        let long = inputs.remove(at);
        for (i, v) in inputs.iter().enumerate() {
            fs::write(dir.join(format!("{i:02}.bin")), v).unwrap();
        }
        println!(
            "corpus: k = {k}: 32 inputs, bodies {} to {} B; the long input (draw {at}) {} B",
            inputs.iter().map(|v| body(v)).min().unwrap(),
            inputs.iter().map(|v| body(v)).max().unwrap(),
            body(&long)
        );
        fs::write(dir.join("long.bin"), long).unwrap();
    }
}

/// One valid aggregate of N fresh test records (peak memory, Task 9): DIR/records.bin = message ‖ keys ‖ signatures,
/// DIR/input.bin = its precompile input.
fn peak_input(n: usize, dir: &Path) {
    let mut s = Stream::new(&format!("fndsa-multi/peak/{n}"));
    let message: [u8; 32] = s.bytes();
    let pairs: Vec<KeyPair> = (0..n).map(|_| keypair(&s.bytes())).collect();
    let signatures: Vec<Vec<u8>> = pairs
        .iter()
        .map(|kp| sign(&kp.sk, &message, &s.bytes(), &s.bytes()))
        .collect();
    let keys: Vec<Vec<u8>> = pairs.iter().map(|kp| kp.pk.clone()).collect();
    let proof = prove(&message, &refs(&keys), &refs(&signatures)).expect("a peak input proves");
    let mut records = message.to_vec();
    keys.iter()
        .chain(&signatures)
        .for_each(|v| records.extend_from_slice(v));
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("records.bin"), records).unwrap();
    fs::write(
        dir.join("input.bin"),
        input(n as u16, &message, &keys, &proof),
    )
    .unwrap();
}

/// One verify or one prove over [`peak_input`]'s files, nothing else.
fn peak(op: &str, dir: &Path) {
    match op {
        "verify" => verify(&fs::read(dir.join("input.bin")).unwrap()).expect("verifies"),
        "prove" => {
            let r = fs::read(dir.join("records.bin")).unwrap();
            let n = (r.len() - 32) / (897 + 666);
            let (keys, signatures) = r[32..].split_at(897 * n);
            let keys: Vec<&[u8]> = keys.chunks(897).collect();
            let signatures: Vec<&[u8]> = signatures.chunks(666).collect();
            prove(&r[..32], &keys, &signatures).expect("proves");
        }
        _ => panic!("--peak verify|prove DIR"),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .map(|i| args.get(i + 1).cloned())
    };
    let dir = match flag("--dir") {
        Some(Some(d)) => PathBuf::from(d),
        Some(None) => {
            eprintln!("--dir needs a path");
            return ExitCode::FAILURE;
        }
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../smartcontracts/vectors"),
    };
    if let Some(out) = flag("--corpus") {
        let ks = match flag("--k") {
            Some(k) => {
                let k: u32 = k
                    .and_then(|k| k.parse().ok())
                    .filter(|k| (3..=10).contains(k))
                    .expect("--k 3 to 10");
                k..=k
            }
            None => 3..=10,
        };
        corpus(Path::new(&out.expect("--corpus needs a path")), ks);
        return ExitCode::SUCCESS;
    }
    if let Some(n) = flag("--peak-input") {
        let n: usize = n.and_then(|n| n.parse().ok()).expect("--peak-input N DIR");
        let at = args.iter().position(|a| a == "--peak-input").unwrap();
        peak_input(n, Path::new(args.get(at + 2).expect("--peak-input N DIR")));
        return ExitCode::SUCCESS;
    }
    if let Some(op) = flag("--peak") {
        let at = args.iter().position(|a| a == "--peak").unwrap();
        peak(
            &op.expect("--peak verify|prove DIR"),
            Path::new(args.get(at + 2).expect("--peak verify|prove DIR")),
        );
        return ExitCode::SUCCESS;
    }
    if let Some(file) = flag("--unpatched-request") {
        let pool = pool();
        let k = kat(&pool, 8);
        let mut text = format!("{}\n", hex(&k.message));
        pool[..8]
            .iter()
            .for_each(|kp| writeln!(text, "{} {}", hex(&kp.sk), hex(&kp.pk)).unwrap());
        fs::write(file.expect("--unpatched-request needs a path"), text).unwrap();
        return ExitCode::SUCCESS;
    }
    let text = generate(&dir);
    let path = dir.join(OUT);
    if args.iter().any(|a| a == "--check") {
        let have = fs::read_to_string(&path).unwrap_or_default();
        if have == text {
            println!("fndsa-multi-vectors: --check ok ({} bytes)", text.len());
            return ExitCode::SUCCESS;
        }
        eprintln!(
            "fndsa-multi-vectors: {} differs at {}",
            path.display(),
            first_difference(&text, &have)
        );
        return ExitCode::FAILURE;
    }
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, &text).unwrap();
    println!(
        "fndsa-multi-vectors: wrote {} ({} bytes)",
        path.display(),
        text.len()
    );
    ExitCode::SUCCESS
}
