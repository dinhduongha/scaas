// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! R1 measurements: per pool relation the rows, the proof bytes (proved and verified), the bound, the soundness, the
//! calldata and the regular gas of the note's section 6 formula; then (f) the smallest Ligero preset for R_NOTE_IN and
//! R_NOTE_OUT that keeps the crate preset's soundness for the same relation. No timing.
//! A-1: per relation also the verifier's dense work (rows with an own combination vector, and t x own x l, the
//! per-column products of the linear test, against the crate's R_REG and R_TX), the tolerance (floor - standard side:
//! how far the precompile price may rise before the standard side binds) and the precompile price up to which the
//! row fits with the headroom. The precompile price is the R_REG row, an [estimate] for the pool's circuits until
//! the calibration (`pool_calib`).
//! Layouts (ARCH-POS-0031 Change 2026-11-30, `cs::Layout`): the relations are measured in every layout, one table each,
//! with the calldata floor, the standard side at the R_REG price [estimate] and the side that binds; `--sis` and
//! `--search` run in the build's layout (`POOL_LAYOUT`, default L1).
use pool_spike::cs::{self, Layout, B};
use pool_spike::lig;
use pool_spike::rel::{fixture, Mode, Rel};
use pool_spike::run::{params, roundtrip};
use pqzh_ligero::fft::smooth;
use pqzh_ligero::fq::{Fq, F4};
use pqzh_ligero::ligero::factor;
use pqzh_ligero::Params;

/// [cited] the R_REG PQZH precompile row (docs/contracts/pq-zero-knowledge.md section 9.3), assumed for every pool op:
/// an [estimate] for these circuits (A-1) until the calibration
const PRECOMPILE: u64 = 3_322_000;
/// [measured] the worst depth-32 insert of the set's forge run (argument `--insert <gas>`, required: the shared
/// harness's figure at every set, A-5), plus 100,000 for the nullifier and the rest [estimate]
fn insert_gas() -> u64 {
    let a: Vec<String> = std::env::args().collect();
    let i = a
        .iter()
        .position(|x| x == "--insert")
        .expect("--insert <the set's worst measured insert>");
    a[i + 1].parse::<u64>().expect("--insert <gas>") + 100_000
}
/// [estimate] a ragequit: the nullifier written and the payout (a public transfer, or the hidden credit written)
const RQ_PUBLIC: u64 = 100_000;
/// [estimate] calldata beyond the proof of a ragequit: the depositor UA's ML-DSA-65 signature, 8 words, offsets
const RQ_FIELDS: usize = 3_309 + 4 + 8 * 32 + 64;
/// [estimate] step B / R_NOTE_OUT without an insert: c_w consumed, the credit written (its state gas apart)
const NO_INSERT: u64 = 200_000;
/// [estimate] calldata beyond the proof: a withdraw's typed struct (15 words, digests of 336 bits in 2 words) + selector
/// + the proof's offset and length
const W_FIELDS: usize = 4 + 15 * 32 + 64;
/// [cited] ML-DSA-65 signature (FIPS 204): the depositor UA's signature on step 2, + entryRef, leaf, offsets
const NOTE_IN_FIELDS: usize = 3_309 + 4 + 6 * 32 + 64;
/// u (N coefficients of the set) and two v (16 each), 8 bytes each: the output ciphertext of step B
const CT_OUT: usize = pqzh_ligero::ring::N * 8 + 2 * 16 * 8;
/// [measured] the set's relayed PQZL op 1 R_TX: calldata bytes, regular gas (pqz-core/params/sets/README.md, "One
/// transaction's gas per relation")
fn op1() -> (u64, u64) {
    match pool_spike::params::SET {
        "n2048-kmax1024" => (64_036, 8_990_000),
        "n2304-kmax4096" => (70_020, 9_170_000),
        "n2560-kmax16384" => (75_780, 9_350_000),
        s => panic!("no op 1 row for {s}"),
    }
}
const CAP: u64 = 1 << 24;
const HEADER: &str = "relation | rows m | own rows | t own l | / R_REG | / R_TX | proof bytes | bound | soundness bits | \
                      calldata | floor | standard [estimate] | binds | regular gas | fits | tolerance (floor - standard) | \
                      precompile price that still fits with headroom | headroom under 2^24 | price up to which the floor binds";
const HEADROOM: u64 = 1_000_000;

fn gas(calldata: usize, exec: u64) -> u64 {
    let cd = calldata as u64;
    (15_000 + 16 * cd + PRECOMPILE + exec).max(15_000 + 64 * cd)
}

/// rows with an own vector in the combination, and t x own x l (the verifier's per-column dense products)
fn dense(c: &pqzh_ligero::cs::Comb, p: &Params) -> (usize, usize) {
    let own = c.own.iter().filter(|x| x.is_some()).count();
    (own, p.t * own * p.ell)
}

fn rho() -> F4 {
    F4([Fq(3), Fq(5), Fq(7), Fq(11)])
}

/// the crate's R_REG and R_TX at the set's preset: rows, own rows, t x own x l (the reference of A-1)
fn reference(p: &Params) -> (usize, usize) {
    use pqzh_ligero::{client, cs, Form, OP_REGISTER, OP_TRANSFER};
    let st = client::setup();
    let mut r = vec![];
    for (f, op, name) in [
        (Form::Register, OP_REGISTER, "R_REG"),
        (Form::Transfer, OP_TRANSFER, "R_TX"),
    ] {
        let (stmt, _) = st.rel(f);
        let lay = cs::Layout::new(f, p.ell);
        let c = cs::comb(&lay, &cs::parse(op, stmt).unwrap(), rho())
            .ok()
            .unwrap();
        let (own, prod) = dense(&c, p);
        r.push(prod);
        println!(
            "reference {name} (crate) | rows {} | own rows {own} | t own l {prod}",
            lay.m
        );
    }
    (r[0], r[1])
}

fn row<R: Rel>(name: &str, s: &R, w: &R::W, extra: usize, exec: u64, p: &Params) -> usize {
    let b = s.build(w, p.ell, None);
    assert_eq!(b.check(), Ok(()), "{name}");
    let len = roundtrip(s, w, p, None).unwrap_or_else(|w| panic!("{name}: {w:?}"));
    let cd = len + extra;
    let g = gas(cd, exec);
    let (own, prod) = dense(&b.comb(rho()), p);
    let std = 15_000 + 16 * cd as u64 + PRECOMPILE + exec;
    let floor = 15_000 + 64 * cd as u64;
    let limit = (CAP - HEADROOM).saturating_sub(std - PRECOMPILE);
    let (reg, tx) = REF.with(|r| *r.borrow());
    println!(
        "{name} | {} | {own} | {prod} | {:.2} | {:.2} | {len} | {} | {:.2} | {cd} | {floor} | {std} | {} | {g} | {} | {} | {} | {} | {}",
        b.m(),
        prod as f64 / reg as f64,
        prod as f64 / tx as f64,
        lig::max_len(b.m(), p),
        lig::soundness_bits(b.m(), b.nweights(), p),
        if floor >= std { "floor" } else { "standard" },
        if g + HEADROOM <= CAP {
            "yes"
        } else if g <= CAP {
            "edge (< 1 M headroom)"
        } else {
            "no"
        },
        floor as i64 - std as i64,
        if floor + HEADROOM <= CAP { limit.to_string() } else { "none (the floor within 1 M of 2^24)".into() },
        CAP as i64 - g as i64,
        if floor >= std { (PRECOMPILE + floor - std).to_string() } else { "-".into() }
    );
    len
}

thread_local! {
    static REF: std::cell::RefCell<(usize, usize)> = const { std::cell::RefCell::new((1, 1)) };
}

/// smooth divisors of the domain bound
fn smooth_sizes() -> Vec<usize> {
    let mut v: Vec<usize> = (1..=200_000).filter(|&n| smooth(n)).collect();
    v.sort();
    v
}

fn search<R: Rel>(name: &str, s: &R, w: &R::W, extra: usize, exec: u64) {
    let build = |ell: usize| -> B { s.build(w, ell, None) };
    let pre = params();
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
        s,
        w,
        extra,
        exec,
        &p,
    );
}

/// extra (i): the SIS (Ajtai) tree path (pool_spike::sis) per depth: rows and the proof bound per depth, then proved
/// and verified at depth 32 and at the largest depth that fits 2^24 with the headroom. Execution: the precompile op
/// hashes the insert natively, [estimate] H2's scalar upper model at the set's bits (2 BITS ring products of 64 x 64
/// additions at 1 per ns, 0.359 M gas per ms: 135,283 per node at 46 bits; hash review F-11: the record used the 42-bit
/// 123,519), + 100,000; calldata: the proof, the root (64 words of 8 bytes), the depth, a selector and offsets
fn sis_measure(p: &Params) {
    use pool_spike::sis::{self, SisPath};
    let extra = 4 + 64 * 8 + 4 + 64;
    let node = (2 * sis::BITS as u64 * 64 * 64 * 359 + 500) / 1000;
    let exec = move |d: usize| d as u64 * node + 100_000;
    println!(
        "SIS path, n = 1 (64 coefficients of {} bits), A of {} ring elements",
        sis::BITS,
        2 * sis::BITS
    );
    println!("depth | rows m | bound | regular gas at the bound | fits");
    let (mut fit, mut fit_cap) = (0, 0);
    for d in 1..=32 {
        let s = SisPath {
            depth: d,
            root: [Fq::ZERO; 64],
        };
        let m = s.build(&s.dummy(), p.ell, None).m();
        let len = lig::max_len(m, p);
        let g = gas(len + extra, exec(d));
        if g + HEADROOM <= CAP {
            fit = d;
        }
        if g <= CAP {
            fit_cap = d;
        }
        if d <= 12 || d == 32 {
            println!("{d} | {m} | {len} | {g} | {}", g + HEADROOM <= CAP);
        }
    }
    println!("largest depth within 2^24 with 1 M headroom: {fit}; within 2^24: {fit_cap}");
    println!("{HEADER}");
    for d in [fit, 32] {
        let (s, w) = sis::fixture::path(d);
        row(&format!("SIS path, depth {d}"), &s, &w, extra, exec(d), p);
    }
}

fn main() {
    let insert = insert_gas();
    let pre = Params::proven();
    println!(
        "set {}; execution of an insert {insert}",
        pool_spike::params::SET
    );
    println!(
        "preset n {} k {} t {} l {}; precompile {PRECOMPILE} [estimate: the R_REG row]; cap 2^24 with {HEADROOM} headroom",
        pre.n, pre.k, pre.t, pre.ell
    );
    REF.with(|r| *r.borrow_mut() = reference(&pre));
    let one = ["--sis", "--search"]
        .iter()
        .any(|f| std::env::args().any(|a| a == *f));
    let layouts = if one {
        vec![cs::layout()]
    } else {
        Layout::ALL.to_vec()
    };
    for l in layouts {
        cs::set_layout(l);
        let p = params();
        println!("== layout {l:?}: l {}", p.ell);
        if std::env::args().any(|a| a == "--sis") {
            sis_measure(&p);
            return;
        }
        relations(insert, &p);
    }
}

fn relations(insert: u64, p: &Params) {
    let p = *p;
    println!("{HEADER}");
    let (s, w) = fixture::withdraw(false, 0);
    row(
        "(a) withdraw, public amount, ALL",
        &s,
        &w,
        W_FIELDS,
        insert,
        &p,
    );
    let (s, w) = fixture::withdraw(true, 0);
    row(
        "(b) withdraw + association tree",
        &s,
        &w,
        W_FIELDS,
        insert,
        &p,
    );
    let (s, w) = fixture::withdraw(false, 1);
    let la = row(
        "(a') hidden withdraw step A (c_w)",
        &s,
        &w,
        W_FIELDS,
        insert,
        &p,
    );
    let (si, wi) = fixture::note_in();
    let li = row("(c) R_NOTE_IN", &si, &wi, NOTE_IN_FIELDS, insert, &p);
    let (so, wo) = fixture::note_out();
    let lo = row(
        "(d) R_NOTE_OUT (step B)",
        &so,
        &wo,
        CT_OUT + 4 + 4 * 32 + 64,
        NO_INSERT,
        &p,
    );
    let (s, w) = fixture::withdraw(false, 2);
    row(
        "(e) merged hidden withdraw (A + B, one circuit)",
        &s,
        &w,
        W_FIELDS + CT_OUT,
        insert,
        &p,
    );
    for hidden in [false, true] {
        let (s, w) = fixture::ragequit(3, hidden, Mode::Lineage);
        row(
            if hidden {
                "(g) ragequit, hidden payout (Lineage)"
            } else {
                "(g) ragequit, public payout (Lineage)"
            },
            &s,
            &w,
            RQ_FIELDS + if hidden { CT_OUT } else { 0 },
            if hidden { NO_INSERT } else { RQ_PUBLIC },
            &p,
        );
    }
    // the option Creator (E-3): the nullifier H_nf(rho), no owner constraint
    let (s, w) = fixture::withdraw(false, 0);
    row(
        "(a) Creator",
        &fixture::as_creator(s, &w),
        &w,
        W_FIELDS,
        insert,
        &p,
    );
    let (s, w) = fixture::withdraw(false, 2);
    row(
        "(e) Creator",
        &fixture::as_creator(s, &w),
        &w,
        W_FIELDS + CT_OUT,
        insert,
        &p,
    );
    for hidden in [false, true] {
        let (s, w) = fixture::ragequit(3, hidden, Mode::Creator);
        row(
            if hidden {
                "(g) ragequit, hidden payout (Creator)"
            } else {
                "(g) ragequit, public payout (Creator)"
            },
            &s,
            &w,
            RQ_FIELDS + if hidden { CT_OUT } else { 0 },
            if hidden { NO_INSERT } else { RQ_PUBLIC },
            &p,
        );
    }
    // (e) the merged deposit: the set's op 1 (PQZL, measured, `op1()`: not floor-bound, so its execution beyond the
    // standard calldata is its regular gas - 15,000 - 16 x its calldata, its PQZL precompile included) and step 2 in one
    // transaction, one intrinsic
    let (op1_cd, op1_gas) = op1();
    let cd = op1_cd + (li + NOTE_IN_FIELDS) as u64;
    let op1_exec = op1_gas - 15_000 - 16 * op1_cd;
    let std = 15_000 + 16 * cd + op1_exec + PRECOMPILE + insert;
    let g = std.max(15_000 + 64 * cd);
    println!(
        "(e) merged deposit (op 1 + R_NOTE_IN, one transaction) [computed] | calldata {cd} | standard {std}, floor {} | regular gas {g} | fits {}",
        15_000 + 64 * cd,
        g + HEADROOM <= CAP
    );
    let two = gas(la + W_FIELDS, insert) + gas(lo + CT_OUT + 196, NO_INSERT);
    println!("hidden withdraw as two transactions (a') + (d) [computed]: regular gas {two}");
    if !std::env::args().any(|a| a == "--search") {
        return;
    }
    search("R_NOTE_IN", &si, &wi, NOTE_IN_FIELDS, insert);
    search("R_NOTE_OUT", &so, &wo, CT_OUT + 196, NO_INSERT);
}
