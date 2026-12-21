// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! fndsa-vectors (fndsa-precompile spec FP-7; the Merkle hash plan's Task 7a, controller call 7): the one Falcon vector
//! file `smartcontracts/vectors/fndsa/verify.json`, the single source of every Falcon reader (forge's `Falcon.verify`
//! adapter and `FndsaVerifier`, the Rust export, the C# shell and `FnDsaKat`, `script/pq_verifiers.py`).
//!
//! Sections, one row per line (`id`, `kind`, `class`, `expect` = the word, then the row's fields):
//! - `wire` (`input` = raw `pk ‖ sig ‖ msg`): the NIST round-3 KAT rows of `ua/pq_external.json` (`kat`), the empty and a
//!   4 KiB message (`empty-msg`, `long-msg`), the raw framing (`frame-*`: `L = 0`, `L = PK + SIG − 1`, one byte off at
//!   each split), the negatives one change from a positive (`pk-header-*`, `sig-header-*`, `pk-coeff-q` = `h_i + q`,
//!   `pk-coeff-q-exact` = a 0 coefficient written as q, from its own key's `m32q-valid`,
//!   `minus-zero`, `unused-bit`, `padding`, `salt`, `msg`), the decoder bounds and the norm bound end to end on synthetic
//!   keys (`dec-2047` accepted, `dec-2048` and `dec-minus-zero` refused at the decoder, `norm-eq` at `⌊β²⌋` accepted,
//!   `norm-over` at `⌊β²⌋ + 1` refused, `norm-wrap-i32` at 2^31 and `norm-wrap-u32` at 2^32 + `⌊β²⌋` refused (a norm
//!   kept in 32 bits reads them within the bound); `norm` = the computed `‖s1‖² + ‖s2‖²`, for the two decoder refusals
//!   as if the decoder took the encoding), and the timed rows (`timed-valid`, `timed-late` = a well-encoded signature over another
//!   message; `"timed":true`, `msgLen`, `words` = `⌈msgLen / 32⌉`, `draws` = hash-to-point's 16-bit draws), and the
//!   32-byte twins of the one-change classes the KAT rows hold at 33 bytes (`<kind>-m32-*`, one change from
//!   `<kind>-m32-valid`; spec 2026-12-21-pq-kind-path KP-22, read by `ua/gen_pq_edge.mjs`).
//! - `ua` (`keyData`, `msg` = the 32-byte `ua_msg`, `sig`, and `input` in the wire form): ua-rs's Falcon signatures of
//!   `ua/rs_signatures.json` `rows`; per kind the first is the probe positive (`"probe":"positive"`) and its twin
//!   (`"probe":"twin"`: the `ua_msg`'s last byte flipped).
//! - `typed`: the probe positive with `keyData` or `sig` one byte short or long, for `FndsaVerifier.verify`.
//!
//! Synthetic key (FP-7): fix salt and message, `c = HashToPoint(salt ‖ msg)`, `s2 = v` (a constant), `s1` centred with
//! the chosen norm, `h = (c − s1)·v⁻¹ mod q`, so `s1 = c − s2·h`. Keys and signatures from fixed seeds (falcon-rs
//! `round3` with `fpemu`: integer-only, the same bytes on every platform). Each row's word is checked against falcon-rs
//! here (a generation that disagrees refuses); `check.py` recomputes the norms independently. `"inputs"` holds the
//! sha256 of both files it reads. UNAUDITED.
//!
//!   fndsa-vectors [--dir DIR]          write DIR/fndsa/verify.json (DIR: ../../smartcontracts/vectors)
//!   fndsa-vectors --check [--dir DIR]  every input's sha256 equal to the file's "inputs" (else STALE_INPUT <file>),
//!                                      then the file regenerated in memory, byte for byte (else the first row that
//!                                      differs, by id); exit 1 on a problem
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use falcon::round3::falcon as r3;
use falcon::round3::shake::InnerShake256Context;
use sha2::{Digest, Sha256};

const Q: u32 = 12289;
const OUT: &str = "fndsa/verify.json";
const PQ_EXTERNAL: &str = "ua/pq_external.json";
const RS_SIGNATURES: &str = "ua/rs_signatures.json";
/// the files the generator reads; each one's sha256 is in "inputs"
const INPUTS: &[&str] = &[PQ_EXTERNAL, RS_SIGNATURES];
/// the timed rows' message lengths (FP-10): empty, 32, each side of the SHAKE256 rate boundaries for `40 + msg` (136,
/// 272), three of at least 1 KiB (32, 64, 128 words) and the long row of 65,536 B (2,048 words; revision 10, owner
/// 2026-12-09: a per-word cost above the charge shows in the price's maximum)
const TIMED: [usize; 10] = [0, 32, 95, 96, 231, 232, 1024, 2048, 4096, 65536];

#[derive(Clone, Copy)]
struct Kind {
    name: &'static str,
    logn: u32,
    pk: usize,
    sig: usize,
    bound: u64,
    /// pq_external.json's section
    kat: &'static str,
    /// the UA kind in rs_signatures.json
    ua: u32,
}

const KINDS: [Kind; 2] = [
    Kind {
        name: "fndsa512",
        logn: 9,
        pk: 897,
        sig: 666,
        bound: 34_034_726,
        kat: "falcon_kat",
        ua: 0x0132,
    },
    Kind {
        name: "fndsa1024",
        logn: 10,
        pk: 1793,
        sig: 1280,
        bound: 70_265_242,
        kat: "falcon1024_kat",
        ua: 0x0135,
    },
];

impl Kind {
    fn n(&self) -> usize {
        1 << self.logn
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn unhex(h: &str) -> Result<Vec<u8>, String> {
    let h = h.strip_prefix("0x").ok_or("hex without 0x")?;
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn sha256(b: &[u8]) -> String {
    hex(&Sha256::digest(b))[2..].to_string()
}

fn shake(parts: &[&[u8]]) -> InnerShake256Context {
    let mut sc = InnerShake256Context::new();
    r3::shake256_init(&mut sc);
    for p in parts {
        r3::shake256_inject(&mut sc, p);
    }
    r3::shake256_flip(&mut sc);
    sc
}

/// `len` bytes of SHAKE256 of the label: every fixed seed, salt and message of the file
fn expand(label: &str, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    r3::shake256_extract(
        &mut shake(&[b"scaas.fndsa-vectors.v1 ", label.as_bytes()]),
        &mut out,
    );
    out
}

/// `c = HashToPoint(salt ‖ msg)` (16-bit big-endian draws, `t < 61445` kept, `t mod q`) and the number of draws
fn hash_to_point(salt: &[u8], msg: &[u8], n: usize) -> (Vec<u32>, u64) {
    let mut sc = shake(&[salt, msg]);
    let (mut c, mut draws) = (Vec::with_capacity(n), 0u64);
    while c.len() < n {
        let mut b = [0u8; 2];
        r3::shake256_extract(&mut sc, &mut b);
        draws += 1;
        let t = u32::from(u16::from_be_bytes(b));
        if t < 61445 {
            c.push(t % Q);
        }
    }
    (c, draws)
}

fn keypair(k: Kind, label: &str) -> (Vec<u8>, Vec<u8>) {
    let mut rng = InnerShake256Context::new();
    r3::shake256_init_prng_from_seed(&mut rng, &expand(label, 48));
    let mut sk = vec![0u8; r3::falcon_privkey_size(k.logn)];
    let mut pk = vec![0u8; r3::falcon_pubkey_size(k.logn)];
    let mut tmp = vec![0u8; r3::falcon_tmpsize_keygen(k.logn)];
    let rc = r3::falcon_keygen_make(&mut rng, k.logn, &mut sk, Some(&mut pk), &mut tmp);
    assert_eq!(rc, 0, "{} keygen", k.name);
    (pk, sk)
}

/// the padded signature of `msg`, its nonce and the sampler's seed from the label
fn sign(k: Kind, sk: &[u8], msg: &[u8], label: &str) -> Vec<u8> {
    let rnd = expand(label, 88);
    let (nonce, seed) = rnd.split_at(40);
    let mut hash = InnerShake256Context::new();
    r3::shake256_init(&mut hash);
    r3::shake256_inject(&mut hash, nonce);
    r3::shake256_inject(&mut hash, msg);
    let mut rng = InnerShake256Context::new();
    r3::shake256_init_prng_from_seed(&mut rng, seed);
    let mut tmp = vec![0u8; r3::falcon_tmpsize_signdyn(k.logn)];
    let mut sig = vec![0u8; k.sig];
    let mut len = sig.len();
    let rc = r3::falcon_sign_dyn_finish(
        &mut rng,
        &mut sig,
        &mut len,
        r3::FALCON_SIG_PADDED,
        sk,
        &mut hash,
        nonce,
        &mut tmp,
    );
    assert!(rc == 0 && len == k.sig, "{} sign {label}", k.name);
    sig
}

/// falcon-rs's word on a raw frame split at the fixed lengths (a frame shorter than `PK + SIG` is 0)
fn falcon_word(k: Kind, input: &[u8]) -> u64 {
    if input.len() < k.pk + k.sig {
        return 0;
    }
    let (pk, rest) = input.split_at(k.pk);
    let (sig, msg) = rest.split_at(k.sig);
    let mut tmp = vec![0u8; r3::falcon_tmpsize_verify(k.logn)];
    u64::from(r3::falcon_verify(sig, r3::FALCON_SIG_PADDED, pk, msg, &mut tmp) == 0)
}

/// `h`'s n 14-bit big-endian coefficients
fn modq_encode(h: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(h.len() * 14 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &v in h {
        acc = (acc << 14) | v;
        bits += 14;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    assert_eq!(bits, 0);
    out
}

/// the reference compressed encoding of (sign, |v|) pairs (sign bit, 7 low bits, the high part in unary, stop bit 1),
/// zero-padded to `len` bytes; any magnitude and "−0" are written as given
fn comp_encode(s2: &[(bool, u32)], len: usize) -> Vec<u8> {
    let mut bits: Vec<bool> = Vec::new();
    for &(neg, m) in s2 {
        bits.push(neg);
        bits.extend((0..7).rev().map(|i| (m >> i) & 1 == 1));
        bits.extend(std::iter::repeat_n(false, (m >> 7) as usize));
        bits.push(true);
    }
    assert!(bits.len() <= 8 * len, "s2 does not fit");
    let mut out = vec![0u8; len];
    for (i, b) in bits.iter().enumerate() {
        if *b {
            out[i / 8] |= 0x80 >> (i % 8);
        }
    }
    out
}

/// the compressed s2 after the salt, walked: each coefficient's (sign, |v|, bit position of its sign bit), then the
/// bit position after the last coefficient (no bound checked: the negatives are built on it)
fn comp_walk(body: &[u8], n: usize) -> (Vec<(bool, u32, usize)>, usize) {
    let bit = |p: usize| (body[p / 8] >> (7 - p % 8)) & 1 == 1;
    let (mut out, mut p) = (Vec::with_capacity(n), 0usize);
    for _ in 0..n {
        let at = p;
        let neg = bit(p);
        let mut m = 0u32;
        for i in 1..8 {
            m = (m << 1) | u32::from(bit(p + i));
        }
        p += 8;
        while !bit(p) {
            m += 128;
            p += 1;
        }
        p += 1;
        out.push((neg, m, at));
    }
    (out, p)
}

fn inv(v: u32) -> u32 {
    let (mut r, mut b, mut e) = (1u64, u64::from(v % Q), Q - 2);
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % u64::from(Q);
        }
        b = b * b % u64::from(Q);
        e >>= 1;
    }
    r as u32
}

/// centred `s1` of `n` coefficients, `|s1_i| ≤ 6000 < q/2`, alternating signs, with `‖s1‖² = target`
fn s1_of(n: usize, target: u64) -> Vec<i64> {
    let mut s1 = vec![0i64; n];
    let mut r = target;
    for (i, x) in s1.iter_mut().enumerate() {
        if r == 0 {
            break;
        }
        let a = r.isqrt().min(6000);
        *x = if i % 2 == 0 { a as i64 } else { -(a as i64) };
        r -= a * a;
    }
    assert_eq!(r, 0, "‖s1‖² = {target} does not fit {n} coefficients");
    s1
}

/// a synthetic-key frame (FP-7): `s2` = the encoded pairs, whose value is the constant `v` (the other coefficients 0
/// or "−0"); `s1` = the chosen centred vector; `h = (c − s1)·v⁻¹ mod q`; returns the frame and `‖s1‖² + ‖s2‖²`
fn synthetic(k: Kind, label: &str, s1: &[i64], s2: &[(bool, u32)]) -> (Vec<u8>, u64) {
    let salt = expand(&format!("{} {label} salt", k.name), 40);
    let msg = expand(&format!("{} {label} msg", k.name), 32);
    let (c, _) = hash_to_point(&salt, &msg, k.n());
    let v = s2[0].1;
    let vi = inv(v);
    let h: Vec<u32> = c
        .iter()
        .zip(s1)
        .map(|(&ci, &s)| {
            let d = (i64::from(ci) - s).rem_euclid(i64::from(Q)) as u32;
            ((u64::from(d) * u64::from(vi)) % u64::from(Q)) as u32
        })
        .collect();
    let norm = s1.iter().map(|x| (x * x) as u64).sum::<u64>()
        + s2.iter().map(|&(_, m)| u64::from(m * m)).sum::<u64>();
    let mut frame = vec![k.logn as u8];
    frame.extend(modq_encode(&h));
    frame.push(0x30 + k.logn as u8);
    frame.extend(&salt);
    frame.extend(comp_encode(s2, k.sig - 41));
    frame.extend(&msg);
    (frame, norm)
}

/// s2 = the constant `v` over `n` coefficients
fn constant(n: usize, v: u32) -> Vec<(bool, u32)> {
    let mut s2 = vec![(false, 0u32); n];
    s2[0].1 = v;
    s2
}

/// the `"key": value` of one pretty-printed JSON line, quotes and the trailing comma dropped
fn kv(line: &str) -> Option<(&str, &str)> {
    let l = line.trim().trim_end_matches(',');
    let (k, v) = l.split_once("\": ")?;
    Some((k.strip_prefix('"')?, v.trim_matches('"')))
}

/// an input file's row: (its name in the id, the key, the message, the signature)
type Signed = (String, Vec<u8>, Vec<u8>, Vec<u8>);

/// pq_external.json's NIST KAT section of the kind: (count, pk, msg, sig) per case
fn kat_rows(ext: &str, k: Kind) -> Result<Vec<Signed>, String> {
    let head = format!(" \"{}\": {{", k.kat);
    let mut lines = ext.lines().skip_while(|l| *l != head);
    if lines.next().is_none() {
        return Err(format!("{PQ_EXTERNAL}: no section {}", k.kat));
    }
    let mut out = Vec::new();
    let (mut count, mut pk, mut msg, mut sig) = (String::new(), None, None, None);
    for l in lines.take_while(|l| !l.starts_with(" }")) {
        match kv(l) {
            Some(("count", v)) => count = v.to_string(),
            Some(("pk", v)) => pk = Some(unhex(v)?),
            Some(("msg", v)) => msg = Some(unhex(v)?),
            Some(("sig", v)) => sig = Some(unhex(v)?),
            Some(("valid", v)) if v != "true" => return Err(format!("{}: an invalid case", k.kat)),
            _ => {}
        }
        if let (Some(p), Some(m), Some(s)) = (&pk, &msg, &sig) {
            out.push((count.clone(), p.clone(), m.clone(), s.clone()));
            (pk, msg, sig) = (None, None, None);
        }
    }
    if out.len() != 10 {
        return Err(format!("{}: {} cases, want 10", k.kat, out.len()));
    }
    Ok(out)
}

/// rs_signatures.json `rows` of the kind: (purpose, keyData, uaMsg, signature)
fn ua_rows(rs: &str, k: Kind) -> Result<Vec<Signed>, String> {
    let mut out = Vec::new();
    let mut cur: Vec<(String, String)> = Vec::new();
    let mut lines = rs.lines().skip_while(|l| !l.contains("\"rows\": ["));
    lines.next().ok_or(format!("{RS_SIGNATURES}: no rows"))?;
    for l in lines.take_while(|l| !l.contains("\"appRows\"")) {
        if let Some((key, v)) = kv(l) {
            cur.push((key.to_string(), v.to_string()));
        } else if l.trim().starts_with('}') {
            let get = |key: &str| cur.iter().find(|(x, _)| x == key).map(|(_, v)| v.clone());
            if get("kind").as_deref() == Some(&k.ua.to_string()) {
                let f = |key: &str| get(key).ok_or(format!("{RS_SIGNATURES}: no {key}"));
                out.push((
                    f("purpose")?,
                    unhex(&f("keyData")?)?,
                    unhex(&f("uaMsg")?)?,
                    unhex(&f("signature")?)?,
                ));
            }
            cur.clear();
        }
    }
    if out.is_empty() {
        return Err(format!("{RS_SIGNATURES}: no {} row", k.name));
    }
    Ok(out)
}

/// one row: the head fields, then `extra` (already JSON), then the hex fields
fn row(
    id: &str,
    k: Kind,
    class: &str,
    expect: u64,
    extra: &str,
    hexes: &[(&str, &[u8])],
) -> String {
    let mut s = format!(
        "{{\"id\":\"{id}\",\"kind\":\"{}\",\"class\":\"{class}\",\"expect\":{expect}",
        k.name
    );
    s.push_str(extra);
    for (key, b) in hexes {
        s.push_str(&format!(",\"{key}\":\"{}\"", hex(b)));
    }
    s.push('}');
    s
}

struct Rows {
    wire: Vec<String>,
    ua: Vec<String>,
    typed: Vec<String>,
}

impl Rows {
    /// a wire row, its word checked against falcon-rs first
    fn wire(
        &mut self,
        k: Kind,
        id: &str,
        class: &str,
        expect: u64,
        extra: &str,
        input: &[u8],
    ) -> Result<(), String> {
        let got = falcon_word(k, input);
        if got != expect {
            return Err(format!(
                "{id}: falcon-rs answers {got}, the row says {expect}"
            ));
        }
        self.wire
            .push(row(id, k, class, expect, extra, &[("input", input)]));
        Ok(())
    }
}

fn frame(pk: &[u8], sig: &[u8], msg: &[u8]) -> Vec<u8> {
    [pk, sig, msg].concat()
}

fn kind_rows(rows: &mut Rows, k: Kind, ext: &str, rs: &str) -> Result<(), String> {
    let name = k.name;
    let (pkl, sigl, n) = (k.pk, k.sig, k.n());
    // the NIST KAT rows
    let kats = kat_rows(ext, k)?;
    for (count, pk, msg, sig) in &kats {
        rows.wire(
            k,
            &format!("{name}-kat-{count}"),
            "kat",
            1,
            "",
            &frame(pk, sig, msg),
        )?;
    }
    // the generated key: the empty and a 4 KiB message
    let (gpk, gsk) = keypair(k, &format!("{name} key"));
    let sig = sign(k, &gsk, b"", &format!("{name} empty-msg"));
    rows.wire(
        k,
        &format!("{name}-empty-msg"),
        "empty-msg",
        1,
        "",
        &frame(&gpk, &sig, b""),
    )?;
    let long = expand(&format!("{name} long-msg"), 4096);
    let sig = sign(k, &gsk, &long, &format!("{name} long-msg sig"));
    rows.wire(
        k,
        &format!("{name}-long-msg"),
        "long-msg",
        1,
        "",
        &frame(&gpk, &sig, &long),
    )?;
    // the raw framing, on KAT case 0
    let (_, pk0, msg0, sig0) = &kats[0];
    let f0 = frame(pk0, sig0, msg0);
    let framing: [(&str, Vec<u8>); 6] = [
        ("frame-empty", Vec::new()),
        ("frame-short", f0[..pkl + sigl - 1].to_vec()),
        ("frame-pk-minus-1", frame(&pk0[..pkl - 1], sig0, msg0)),
        (
            "frame-pk-plus-1",
            frame(&[&pk0[..], &[0u8][..]].concat(), sig0, msg0),
        ),
        ("frame-sig-minus-1", frame(pk0, &sig0[..sigl - 1], msg0)),
        (
            "frame-sig-plus-1",
            frame(pk0, &[&sig0[..], &[0u8][..]].concat(), msg0),
        ),
    ];
    for (c, input) in framing {
        rows.wire(k, &format!("{name}-{c}"), c, 0, "", &input)?;
    }
    // the negatives, each one change from a KAT positive
    let other = if k.logn == 9 { 10u8 } else { 9 };
    let mut one = |c: &str, base: &[u8], at: usize, v: u8| -> Result<(), String> {
        let mut b = base.to_vec();
        b[at] = v;
        rows.wire(k, &format!("{name}-{c}"), c, 0, "", &b)
    };
    one("pk-header-other", &f0, 0, other)?;
    one("pk-header-high", &f0, 0, 0x10 | k.logn as u8)?;
    one("sig-header-other", &f0, pkl, 0x30 + other)?;
    one("sig-header-unpadded", &f0, pkl, 0x20 + k.logn as u8)?;
    one("padding", &f0, pkl + sigl - 1, 0x01)?;
    one("salt", &f0, pkl + 1, f0[pkl + 1] ^ 0x01)?;
    one("msg", &f0, pkl + sigl, f0[pkl + sigl] ^ 0x01)?;
    // a coefficient of h congruent to a valid one but ≥ q: h_i + q at the first i with h_i < 2^14 − q
    let coeff = |b: &[u8], i: usize| -> u32 {
        let p = 8 + 14 * i;
        let w = u32::from_be_bytes([0, b[p / 8], b[p / 8 + 1], b[p / 8 + 2]]);
        (w >> (24 - 14 - p % 8)) & 0x3fff
    };
    let i = (0..n)
        .find(|&i| coeff(&f0, i) < 16384 - Q)
        .ok_or("no h_i < 2^14 − q")?;
    let mut b = f0.clone();
    let (p, v) = (8 + 14 * i, coeff(&f0, i) + Q);
    let w = u32::from_be_bytes([0, b[p / 8], b[p / 8 + 1], b[p / 8 + 2]]);
    let sh = 24 - 14 - p % 8;
    let w = (w & !(0x3fff << sh)) | (v << sh);
    b[p / 8..p / 8 + 3].copy_from_slice(&w.to_be_bytes()[1..]);
    rows.wire(k, &format!("{name}-pk-coeff-q"), "pk-coeff-q", 0, "", &b)?;
    // "−0": the sign bit of the first zero coefficient of the first KAT case that has one
    let walk = |(_, pk, msg, sig): &Signed| (frame(pk, sig, msg), comp_walk(&sig[41..], n));
    let (mut fz, (cs, _)) = kats
        .iter()
        .map(walk)
        .find(|(_, (cs, _))| cs.iter().any(|&(_, m, _)| m == 0))
        .ok_or("no KAT case with a zero coefficient")?;
    let at = cs.iter().find(|&&(_, m, _)| m == 0).unwrap().2;
    fz[pkl + 41 + at / 8] |= 0x80 >> (at % 8);
    rows.wire(k, &format!("{name}-minus-zero"), "minus-zero", 0, "", &fz)?;
    // a set bit after the last coefficient, in its last byte's unused bits
    let (mut fu, (_, end)) = kats
        .iter()
        .map(walk)
        .find(|(_, (_, end))| end % 8 != 0)
        .ok_or("no KAT case with unused bits")?;
    fu[pkl + 41 + end / 8] |= 0x80 >> (end % 8);
    rows.wire(k, &format!("{name}-unused-bit"), "unused-bit", 0, "", &fu)?;
    // the decoder bounds and the norm bound, end to end on synthetic keys
    let zero = vec![0i64; n];
    let (f, norm) = synthetic(k, "dec-2047", &zero, &constant(n, 2047));
    rows.wire(
        k,
        &format!("{name}-dec-2047"),
        "dec-2047",
        1,
        &format!(",\"norm\":{norm}"),
        &f,
    )?;
    let (f, norm) = synthetic(k, "dec-2048", &zero, &constant(n, 2048));
    rows.wire(
        k,
        &format!("{name}-dec-2048"),
        "dec-2048",
        0,
        &format!(",\"norm\":{norm}"),
        &f,
    )?;
    let s1 = s1_of(n, k.bound - 1);
    let (f, norm) = synthetic(k, "norm-eq", &s1, &constant(n, 1));
    assert_eq!(norm, k.bound);
    rows.wire(
        k,
        &format!("{name}-norm-eq"),
        "norm-eq",
        1,
        &format!(",\"norm\":{norm}"),
        &f,
    )?;
    // "−0" at coefficient 1 on the norm key (the decoder's refusal; the value is the equality row's)
    let mut mz = constant(n, 1);
    mz[1] = (true, 0);
    let (f, norm) = synthetic(k, "norm-eq", &s1, &mz);
    rows.wire(
        k,
        &format!("{name}-dec-minus-zero"),
        "dec-minus-zero",
        0,
        &format!(",\"norm\":{norm}"),
        &f,
    )?;
    let (f, norm) = synthetic(k, "norm-over", &s1_of(n, k.bound), &constant(n, 1));
    assert_eq!(norm, k.bound + 1);
    rows.wire(
        k,
        &format!("{name}-norm-over"),
        "norm-over",
        0,
        &format!(",\"norm\":{norm}"),
        &f,
    )?;
    // spec 2026-12-21-pq-kind-path KP-22 (review V-5): the norm kept in 32 bits, which the reference code saturates
    // against: `norm-wrap-i32` at 2^31 (a signed 32-bit accumulator reads it negative, so within the bound; an unsigned
    // one reads 2^31), `norm-wrap-u32` at 2^32 + ⌊β²⌋ (an unsigned 32-bit accumulator reads ⌊β²⌋, a signed one too); both
    // refused by a sound verifier, on synthetic keys (a real key's s2 = 0 reaches the second for fndsa1024 only)
    for (c, target) in [
        ("norm-wrap-i32", 1u64 << 31),
        ("norm-wrap-u32", (1u64 << 32) + k.bound),
    ] {
        let (f, norm) = synthetic(k, c, &s1_of(n, target - 1), &constant(n, 1));
        assert_eq!(norm, target);
        rows.wire(
            k,
            &format!("{name}-{c}"),
            c,
            0,
            &format!(",\"norm\":{norm}"),
            &f,
        )?;
    }
    // the timed rows: valid and late refusals at each length, on the generated key
    for (class, late) in [("timed-valid", false), ("timed-late", true)] {
        for len in TIMED {
            let label = format!("{name} {class} {len}");
            let msg = expand(&format!("{label} msg"), len);
            let signed = if late {
                expand(&format!("{label} other"), len.max(1))
            } else {
                msg.clone()
            };
            let sig = sign(k, &gsk, &signed, &format!("{label} sig"));
            let (_, draws) = hash_to_point(&sig[1..41], &msg, n);
            let extra = format!(
                ",\"timed\":true,\"msgLen\":{len},\"words\":{},\"draws\":{draws}",
                len.div_ceil(32)
            );
            let id = format!("{name}-{class}-{len:04}");
            rows.wire(
                k,
                &id,
                class,
                u64::from(!late),
                &extra,
                &frame(&gpk, &sig, &msg),
            )?;
        }
    }
    // spec 2026-12-21-pq-kind-path KP-22: the one-change classes above that the KAT rows hold at a 33-byte message, again
    // at a 32-byte message (`<kind>-m32-<class>`, the edge rows' Falcon base), each one change from `<kind>-m32-valid`:
    // the generated key's signature of a fixed 32-byte message, the first sampler label whose s2 holds a zero
    // coefficient and leaves unused bits in its last byte
    let m32 = expand(&format!("{name} m32 msg"), 32);
    let (f32, cs, end) = (0..64)
        .map(|i| {
            let f = frame(
                &gpk,
                &sign(k, &gsk, &m32, &format!("{name} m32 sig {i}")),
                &m32,
            );
            let (cs, end) = comp_walk(&f[pkl + 41..pkl + sigl], n);
            (f, cs, end)
        })
        .find(|(_, cs, end)| end % 8 != 0 && cs.iter().any(|&(_, m, _)| m == 0))
        .ok_or("no 32-byte signature with a zero coefficient and unused bits")?;
    rows.wire(k, &format!("{name}-m32-valid"), "m32-valid", 1, "", &f32)?;
    let mut one32 = |c: &str, b: Vec<u8>| rows.wire(k, &format!("{name}-m32-{c}"), c, 0, "", &b);
    let at = |i: usize, v: u8| {
        let mut b = f32.clone();
        b[i] = v;
        b
    };
    one32("pk-header-other", at(0, other))?;
    one32("pk-header-high", at(0, 0x10 | k.logn as u8))?;
    one32("sig-header-other", at(pkl, 0x30 + other))?;
    one32("sig-header-unpadded", at(pkl, 0x20 + k.logn as u8))?;
    one32("padding", at(pkl + sigl - 1, 0x01))?;
    one32("salt", at(pkl + 1, f32[pkl + 1] ^ 0x01))?;
    one32("msg", at(pkl + sigl, f32[pkl + sigl] ^ 0x01))?;
    let i = (0..n)
        .find(|&i| coeff(&f32, i) < 16384 - Q)
        .ok_or("no h_i < 2^14 − q")?;
    let (p, v) = (8 + 14 * i, coeff(&f32, i) + Q);
    let mut b = f32.clone();
    let w = u32::from_be_bytes([0, b[p / 8], b[p / 8 + 1], b[p / 8 + 2]]);
    let sh = 24 - 14 - p % 8;
    let w = (w & !(0x3fff << sh)) | (v << sh);
    b[p / 8..p / 8 + 3].copy_from_slice(&w.to_be_bytes()[1..]);
    one32("pk-coeff-q", b)?;
    let z = cs.iter().find(|&&(_, m, _)| m == 0).unwrap().2;
    one32(
        "minus-zero",
        at(pkl + 41 + z / 8, f32[pkl + 41 + z / 8] | (0x80 >> (z % 8))),
    )?;
    one32(
        "unused-bit",
        at(
            pkl + 41 + end / 8,
            f32[pkl + 41 + end / 8] | (0x80 >> (end % 8)),
        ),
    )?;
    // review F-2 (codex): a coefficient of h at exactly q (h_i = 0 written as q), with its valid twin: the first key of the
    // label `<kind> q-key <i>` whose h holds a 0, its signature of the same 32-byte message (`m32q-valid`), then that
    // coefficient set to q (`pk-coeff-q-exact`); a decoder that refuses only above q accepts it
    let (qpk, qsk, qi) = (0..512)
        .find_map(|i| {
            let (pk, sk) = keypair(k, &format!("{name} q-key {i}"));
            let pkx = [&pk[..], &[0u8; 2][..]].concat(); // coeff reads 3 bytes: the last coefficient's run past pk
            (0..n).find(|&j| coeff(&pkx, j) == 0).map(|j| (pk, sk, j))
        })
        .ok_or("no key with h_i = 0 within 512 labels")?;
    let fq = frame(
        &qpk,
        &sign(k, &qsk, &m32, &format!("{name} m32q sig")),
        &m32,
    );
    rows.wire(k, &format!("{name}-m32q-valid"), "m32q-valid", 1, "", &fq)?;
    let (p, mut b) = (8 + 14 * qi, fq.clone());
    let w = u32::from_be_bytes([0, b[p / 8], b[p / 8 + 1], b[p / 8 + 2]]);
    let sh = 24 - 14 - p % 8;
    let w = (w & !(0x3fff << sh)) | (Q << sh);
    b[p / 8..p / 8 + 3].copy_from_slice(&w.to_be_bytes()[1..]);
    rows.wire(
        k,
        &format!("{name}-m32-pk-coeff-q-exact"),
        "pk-coeff-q-exact",
        0,
        "",
        &b,
    )?;
    // the ua rows: ua-rs's signatures; the first is the probe positive, then its twin
    let uas = ua_rows(rs, k)?;
    for (i, (purpose, key, m, s)) in uas.iter().enumerate() {
        let input = frame(key, s, m);
        if falcon_word(k, &input) != 1 {
            return Err(format!(
                "{name}-ua-{purpose}: falcon-rs refuses ua-rs's signature"
            ));
        }
        let probe = if i == 0 {
            ",\"probe\":\"positive\""
        } else {
            ""
        };
        let hexes: [(&str, &[u8]); 4] =
            [("keyData", key), ("msg", m), ("sig", s), ("input", &input)];
        rows.ua.push(row(
            &format!("{name}-ua-{purpose}"),
            k,
            "ua",
            1,
            probe,
            &hexes,
        ));
    }
    let (_, key, m, s) = &uas[0];
    let mut twin = m.clone();
    twin[31] ^= 0x01;
    let input = frame(key, s, &twin);
    if falcon_word(k, &input) != 0 {
        return Err(format!("{name}-ua-probe-twin: falcon-rs accepts it"));
    }
    let hexes: [(&str, &[u8]); 4] = [
        ("keyData", key),
        ("msg", &twin),
        ("sig", s),
        ("input", &input),
    ];
    rows.ua.push(row(
        &format!("{name}-ua-probe-twin"),
        k,
        "ua",
        0,
        ",\"probe\":\"twin\"",
        &hexes,
    ));
    // the typed rows: the probe positive's fields one byte short or long
    let typed: [(&str, Vec<u8>, Vec<u8>); 4] = [
        ("key-short", key[..pkl - 1].to_vec(), s.clone()),
        ("key-long", [&key[..], &[0u8][..]].concat(), s.clone()),
        ("sig-short", key.clone(), s[..sigl - 1].to_vec()),
        ("sig-long", key.clone(), [&s[..], &[0u8][..]].concat()),
    ];
    for (c, kd, sg) in &typed {
        let hexes: [(&str, &[u8]); 3] = [("keyData", kd), ("msg", m), ("sig", sg)];
        rows.typed
            .push(row(&format!("{name}-typed-{c}"), k, c, 0, "", &hexes));
    }
    Ok(())
}

fn section(name: &str, rows: &[String]) -> String {
    format!("  \"{name}\": [\n    {}\n  ]", rows.join(",\n    "))
}

/// the whole file from the inputs under `dir`
fn generate(dir: &Path) -> Result<String, String> {
    let mut digests = Vec::new();
    for f in INPUTS {
        let b = fs::read(dir.join(f)).map_err(|e| format!("{f}: {e}"))?;
        digests.push(format!("\"{f}\":\"{}\"", sha256(&b)));
    }
    let ext =
        fs::read_to_string(dir.join(PQ_EXTERNAL)).map_err(|e| format!("{PQ_EXTERNAL}: {e}"))?;
    let rs =
        fs::read_to_string(dir.join(RS_SIGNATURES)).map_err(|e| format!("{RS_SIGNATURES}: {e}"))?;
    let mut rows = Rows {
        wire: Vec::new(),
        ua: Vec::new(),
        typed: Vec::new(),
    };
    for k in KINDS {
        kind_rows(&mut rows, k, &ext, &rs)?;
    }
    let kinds: Vec<String> = KINDS
        .iter()
        .map(|k| {
            format!(
                "\"{}\":{{\"logn\":{},\"pk\":{},\"sig\":{},\"bound\":{}}}",
                k.name, k.logn, k.pk, k.sig, k.bound
            )
        })
        .collect();
    let note = "Generated by pqz-core/ffi/src/bin/fndsa-vectors.rs (fndsa-vectors; --check), do not edit. The Falcon \
                vectors of the fndsa-precompile spec FP-7: wire rows (raw pk || sig || msg), ua rows (FndsaVerifier.verify \
                over ua-rs's signatures; the probe rows), typed rows (wrong field lengths). expect is the 32-byte word. \
                Checked independently by check.py. UNAUDITED.";
    let parts = [
        format!("  \"note\": \"{note}\""),
        format!("  \"inputs\": {{{}}}", digests.join(",")),
        format!("  \"kinds\": {{{}}}", kinds.join(",")),
        section("wire", &rows.wire),
        section("ua", &rows.ua),
        section("typed", &rows.typed),
    ];
    Ok(format!("{{\n{}\n}}\n", parts.join(",\n")))
}

/// the problems of `dir`'s file, [] if none (its inputs' sha256 first: STALE_INPUT)
fn check(dir: &Path) -> Vec<String> {
    let Ok(have) = fs::read_to_string(dir.join(OUT)) else {
        return vec![format!("MISSING {OUT}")];
    };
    let mut bad = Vec::new();
    for f in INPUTS {
        let k = format!("\"{f}\":\"");
        let want = have
            .find(&k)
            .map(|at| &have[at + k.len()..at + k.len() + 64])
            .unwrap_or("");
        match fs::read(dir.join(f)) {
            Ok(b) if sha256(&b) == want => {}
            _ => bad.push(format!("STALE_INPUT {f}")),
        }
    }
    if !bad.is_empty() {
        return bad;
    }
    match generate(dir) {
        Ok(s) if s == have => {}
        Ok(s) => {
            let at = s.lines().zip(have.lines()).find(|(a, b)| a != b);
            let at = at.map_or("its length".to_string(), |(a, _)| {
                let k = "\"id\":\"";
                a.find(k).map_or("a header line".to_string(), |i| {
                    let r = &a[i + k.len()..];
                    format!("row {}", &r[..r.find('"').unwrap_or(r.len())])
                })
            });
            bad.push(format!("{OUT} differs at {at}"));
        }
        Err(e) => bad.push(e),
    }
    bad
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = match args.iter().position(|a| a == "--dir") {
        Some(i) => PathBuf::from(&args[i + 1]),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../smartcontracts/vectors"),
    };
    if args.iter().any(|a| a == "--check") {
        let bad = check(&dir);
        if bad.is_empty() {
            println!("fndsa-vectors --check: {OUT} OK");
            return ExitCode::SUCCESS;
        }
        for b in bad {
            println!("fndsa-vectors --check: {b}");
        }
        return ExitCode::FAILURE;
    }
    match generate(&dir) {
        Ok(s) => {
            fs::create_dir_all(dir.join("fndsa")).expect("the fndsa directory");
            fs::write(dir.join(OUT), s).expect("write verify.json");
            println!("fndsa-vectors: wrote {OUT}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("fndsa-vectors: {e}");
            ExitCode::FAILURE
        }
    }
}
