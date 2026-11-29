// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! R1 measurements: per pool relation the rows, the proof bytes (proved and verified), the bound, the soundness, the
//! calldata and the regular gas of the note's section 6 formula; then (f) the smallest Ligero preset for R_NOTE_IN and
//! R_NOTE_OUT that keeps the crate preset's soundness for the same relation. No timing.
use pool_spike::cs::B;
use pool_spike::lig;
use pool_spike::rel::{self, fixture};
use pool_spike::run::roundtrip;
use pqzh_ligero::fft::smooth;
use pqzh_ligero::ligero::factor;
use pqzh_ligero::Params;

/// [cited] the R_REG PQZH precompile row (docs/contracts/pq-zero-knowledge.md section 9.3)
const PRECOMPILE: u64 = 3_322_000;
/// [measured] the worst depth-32 insert of runs/2026-11-30-h1-forge.txt, plus 100,000 for the nullifier and the rest [estimate]
const INSERT: u64 = 5_350_617 + 100_000;
/// [estimate] a proven insert: the frontier read (64 cold slots) and the root write instead of hashing
const PROVEN_INSERT: u64 = 64 * 2_100 + 100_000;
/// [estimate] step B / R_NOTE_OUT without an insert: c_w consumed, the credit written (its state gas apart)
const NO_INSERT: u64 = 200_000;
/// [estimate] calldata beyond the proof: a withdraw's typed struct (15 words, digests of 336 bits in 2 words) + selector
/// + the proof's offset and length
const W_FIELDS: usize = 4 + 15 * 32 + 64;
/// [cited] ML-DSA-65 signature (FIPS 204): the depositor UA's signature on step 2, + entryRef, leaf, offsets
const NOTE_IN_FIELDS: usize = 3_309 + 4 + 6 * 32 + 64;
/// u (2048 coefficients) and two v (16 each), 8 bytes each: the output ciphertext of step B
const CT_OUT: usize = 2048 * 8 + 2 * 16 * 8;
const CAP: u64 = 1 << 24;
const HEADROOM: u64 = 1_000_000;

fn gas(calldata: usize, exec: u64) -> u64 {
    let cd = calldata as u64;
    (15_000 + 16 * cd + PRECOMPILE + exec).max(15_000 + 64 * cd)
}

fn row(name: &str, b: &B, op: u8, stmt: &[u8], extra: usize, exec: u64, p: &Params) -> usize {
    assert_eq!(b.check(), Ok(()), "{name}");
    let len = roundtrip(b, op, stmt, p).unwrap_or_else(|w| panic!("{name}: {w:?}"));
    let cd = len + extra;
    let g = gas(cd, exec);
    println!(
        "{name} | {} | {} | {len} | {} | {:.2} | {cd} | {g} | {}",
        b.m(),
        b.triples.len(),
        lig::max_len(b.m(), p),
        lig::soundness_bits(b.m(), b.nweights(), p),
        if g + HEADROOM <= CAP {
            "yes"
        } else if g <= CAP {
            "edge (< 1 M headroom)"
        } else {
            "no"
        }
    );
    len
}

/// smooth divisors of the domain bound
fn smooth_sizes() -> Vec<usize> {
    let mut v: Vec<usize> = (1..=200_000).filter(|&n| smooth(n)).collect();
    v.sort();
    v
}

fn search(name: &str, build: &dyn Fn(usize) -> B, op: u8, stmt: &[u8], extra: usize, exec: u64) {
    let pre = Params::proven();
    let b0 = build(pre.ell);
    let target = lig::soundness_bits(b0.m(), b0.nweights(), &pre);
    let sizes = smooth_sizes();
    let mut best: Option<(usize, Params, usize)> = None;
    let mut all = vec![];
    println!(
        "(f) {name}: target soundness {target:.2} bits (the preset at {} rows)",
        b0.m()
    );
    for &k in &sizes {
        for &n in sizes.iter().filter(|&&n| n >= 4 * k && n <= 140_000) {
            let f = factor(n, k, true);
            let t = (112.0 / -f.log2()).ceil() as usize;
            if k <= t + 1 {
                continue;
            }
            let p = Params::new(n, k, true);
            let b = build(p.ell);
            let bits = lig::soundness_bits(b.m(), b.nweights(), &p);
            let len = lig::max_len(b.m(), &p);
            if bits >= target {
                all.push((len, p.n, p.k, p.t, b.m()));
                if best.as_ref().is_none_or(|x| len < x.0) {
                    best = Some((len, p, b.m()));
                }
            }
        }
    }
    all.sort();
    for (len, n, k, t, m) in all.iter().take(6) {
        println!("(f) {name} candidate: bound {len} at n {n} k {k} t {t} rows {m}");
    }
    let (bound, p, m) = best.expect("a preset");
    println!(
        "(f) {name}: best n {} k {} t {} l {} rows {m}, bound {bound}",
        p.n, p.k, p.t, p.ell
    );
    row(
        &format!("(f) {name} at n {} k {} t {}", p.n, p.k, p.t),
        &build(p.ell),
        op,
        stmt,
        extra,
        exec,
        &p,
    );
}

fn main() {
    let p = Params::proven();
    println!(
        "preset n {} k {} t {} l {}; precompile {PRECOMPILE}; cap 2^24 with {HEADROOM} headroom",
        p.n, p.k, p.t, p.ell
    );
    println!("relation | rows m | triples | proof bytes | bound | soundness bits | calldata | regular gas | fits");
    let (s, w) = fixture::withdraw(false, 0);
    row(
        "(a) withdraw, public amount, ALL",
        &rel::withdraw(&s, &w, p.ell, None),
        s.op(),
        &s.bytes(None),
        W_FIELDS,
        INSERT,
        &p,
    );
    let (s, w) = fixture::withdraw_insert();
    row(
        "(a) + proven insert",
        &rel::withdraw(&s, &w, p.ell, None),
        s.op(),
        &s.bytes(None),
        W_FIELDS,
        PROVEN_INSERT,
        &p,
    );
    let (s, w) = fixture::withdraw(true, 0);
    row(
        "(b) withdraw + association tree",
        &rel::withdraw(&s, &w, p.ell, None),
        s.op(),
        &s.bytes(None),
        W_FIELDS,
        INSERT,
        &p,
    );
    let (s, w) = fixture::withdraw(false, 1);
    let la = row(
        "(a') hidden withdraw step A (c_w)",
        &rel::withdraw(&s, &w, p.ell, None),
        s.op(),
        &s.bytes(None),
        W_FIELDS,
        INSERT,
        &p,
    );
    let (si, wi) = fixture::note_in();
    let li = row(
        "(c) R_NOTE_IN",
        &rel::note_in(&si, &wi, p.ell, None),
        rel::NoteIn::OP,
        &si.bytes(None),
        NOTE_IN_FIELDS,
        INSERT,
        &p,
    );
    let (so, wo) = fixture::note_out();
    let lo = row(
        "(d) R_NOTE_OUT (step B)",
        &rel::note_out(&so, &wo, p.ell, None),
        rel::NoteOut::OP,
        &so.bytes(None),
        CT_OUT + 4 + 4 * 32 + 64,
        NO_INSERT,
        &p,
    );
    let (s, w) = fixture::withdraw(false, 2);
    row(
        "(e) merged hidden withdraw (A + B, one circuit)",
        &rel::withdraw(&s, &w, p.ell, None),
        s.op(),
        &s.bytes(None),
        W_FIELDS + CT_OUT,
        INSERT,
        &p,
    );
    // (e) the merged deposit: op 1 (PQZL, measured 64,036 B calldata, 8.99 M regular at n2048-kmax1024,
    // pqz-core/params/sets/README.md: not floor-bound, so its execution beyond the standard calldata is
    // 8.99 M - 15,000 - 16 x 64,036, its PQZL precompile included) and step 2 in one transaction, one intrinsic
    let cd = (64_036 + li + NOTE_IN_FIELDS) as u64;
    let op1_exec = 8_990_000 - 15_000 - 16 * 64_036;
    let std = 15_000 + 16 * cd + op1_exec + PRECOMPILE + INSERT;
    let g = std.max(15_000 + 64 * cd);
    println!(
        "(e) merged deposit (op 1 + R_NOTE_IN, one transaction) [computed] | calldata {cd} | standard {std}, floor {} | regular gas {g} | fits {}",
        15_000 + 64 * cd,
        g + HEADROOM <= CAP
    );
    let two = gas(la + W_FIELDS, INSERT) + gas(lo + CT_OUT + 196, NO_INSERT);
    println!("hidden withdraw as two transactions (a') + (d) [computed]: regular gas {two}");
    let ell_in = |e: usize| rel::note_in(&si, &wi, e, None);
    search(
        "R_NOTE_IN",
        &ell_in,
        rel::NoteIn::OP,
        &si.bytes(None),
        NOTE_IN_FIELDS,
        INSERT,
    );
    let ell_out = |e: usize| rel::note_out(&so, &wo, e, None);
    search(
        "R_NOTE_OUT",
        &ell_out,
        rel::NoteOut::OP,
        &so.bytes(None),
        CT_OUT + 196,
        NO_INSERT,
    );
}
