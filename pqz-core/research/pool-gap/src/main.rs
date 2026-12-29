// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Research (2026-12-07): where a pool verify's time goes, through pqz-ffi built as the image's library (no default
//! features, pqzl-rust + set-<set>, no prove, no test-hooks, the pool circuit cache's default provider, preload) and
//! pqzh-ligero's research feature `stage-clock` (the verify's stages timed per thread). Research code, UNAUDITED.
//!   pool-gap --dearest <pool corpus.jsonl> [n] [--dry]
//!       per op and matrix the dearest honest row (`corpus.py --pool`'s `dearest`: item 12's dearest variant, the largest
//!       statement then the most circuit rows): op 15 first (the node's start: the self-test builds the cache; op 13
//!       until the renumbering of 2026-12-08, now the Merkle hash), then per row n timed precompile calls after 3 warm
//!       ones (default 30), p50 / p99 ms of each stage: the precompile input's decode, the
//!       pool statement's decode, the cached circuit's lookup, the constants-only pass, the combination and its ring
//!       part, columns and Merkle (`verify_circuit` without the combination), and the whole call. --dry: each row once,
//!       its answer checked, no clock read reported. --form adds a corpus honest row by its form; --input adds a
//!       precompile input file (`prove-cost --emit`: a row the corpus has no proof of).
//!   pool-gap --shapes      every variant's circuit and the cache's memory
//!   pool-gap --consts <input>...  the constants-only pass's statement dependence (numbers for a lever, 2026-12-07):
//!       per precompile input, from its variant's zero statement each statement word set to 1 alone, the linear
//!       constraints whose right-hand side moves (the map `L` of `rhs = rhs0 + L s`), a scaling and an additivity check
//!       of the map, the input's own right-hand sides against `rhs0 + L s`, and the time of `rhs0 + L s` against a full
//!       build's
use std::time::Instant;

use pqzh_ligero::pool::{clock, rel};

fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(f64::total_cmp);
    v[((v.len() - 1) as f64 * p).round() as usize]
}

/// a string or number field of a flat JSON line
fn field<'a>(l: &'a str, k: &str) -> Option<&'a str> {
    let at = l.find(&format!("\"{k}\":"))? + k.len() + 3;
    let r = l[at..].trim_start();
    Some(match r.strip_prefix('"') {
        Some(q) => &q[..q.find('"')?],
        None => &r[..r.find([',', '}'])?],
    })
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// the right-hand sides of the linear constraints of the statement `b` (op `op`), and its ring blocks' data
fn rhs_of(op: u8, b: &[u8]) -> Option<(Vec<u64>, Vec<u64>)> {
    let s = pqz_stmt::pool::decode_pool(op, b).ok()?;
    let x = rel::build(&s, None, pqz_ffi::pqzh::PARAMS.ell)?;
    let ring = x
        .rings
        .iter()
        .flat_map(|r| {
            r.rhs
                .iter()
                .map(|c| c.0)
                .chain(r.mat.iter().flatten().flatten().map(|&c| c as u64))
        })
        .collect();
    Some((x.lin.iter().map(|(_, c)| c.0).collect(), ring))
}

fn consts(paths: &[String]) {
    use pqzh_ligero::fq::Fq;
    let ell = pqz_ffi::pqzh::PARAMS.ell;
    for p in paths {
        let inp = std::fs::read(p).expect("input file");
        let op = inp[0];
        let len = u32::from_be_bytes(inp[1..5].try_into().unwrap()) as usize;
        let st = &inp[5..5 + len];
        let s = pqz_stmt::pool::decode_pool(op, st).expect("a pool statement");
        let (n, f) = pqz_stmt::pool::from_op_tag(op, &s.header.op_tag).expect("variant");
        let m = rel::matrix(&s.header.psid).expect("matrix");
        let z = rel::zero_stmt(n, f, m);
        let mut zb = z.encode().expect("zero statement");
        zb[..192].copy_from_slice(&st[..192]);
        let (r0, g0) = rhs_of(op, &zb).expect("zero build");
        let words = (zb.len() - 192) / 8;
        // L: per word j, the constraints e with rhs moving, and the change at s_j = 1
        let mut cols: Vec<(usize, Vec<(usize, u64)>)> = vec![];
        let (mut rejected, mut ring_only, mut scale_bad) = (0, 0, 0);
        let set = |b: &mut Vec<u8>, j: usize, v: u64| {
            b[192 + 8 * j..200 + 8 * j].copy_from_slice(&v.to_be_bytes())
        };
        for j in 0..words {
            let mut b = zb.clone();
            set(&mut b, j, 1);
            let Some((r, g)) = rhs_of(op, &b) else {
                rejected += 1;
                continue;
            };
            let d: Vec<(usize, u64)> = r
                .iter()
                .zip(&r0)
                .enumerate()
                .filter(|(_, (a, b))| a != b)
                .map(|(e, (a, b))| (e, (Fq(*a) - Fq(*b)).0))
                .collect();
            if d.is_empty() {
                if g != g0 {
                    ring_only += 1;
                }
                continue;
            }
            // scaling: s_j = 2 moves each by twice
            set(&mut b, j, 2);
            if let Some((r2, _)) = rhs_of(op, &b) {
                let ok = d
                    .iter()
                    .all(|&(e, c)| Fq(r2[e]) - Fq(r0[e]) == Fq(c) + Fq(c))
                    && r2.iter().zip(&r0).filter(|(a, b)| a != b).count() == d.len();
                scale_bad += usize::from(!ok);
            }
            cols.push((j, d));
        }
        // additivity on the first two words of L together
        let add_ok = cols.len() < 2 || {
            let mut b = zb.clone();
            set(&mut b, cols[0].0, 1);
            set(&mut b, cols[1].0, 1);
            let (r, _) = rhs_of(op, &b).expect("build");
            let mut want: Vec<Fq> = r0.iter().map(|&x| Fq(x)).collect();
            for (_, d) in &cols[..2] {
                for &(e, c) in d {
                    want[e] += Fq(c);
                }
            }
            r.iter().zip(&want).all(|(a, b)| Fq(*a) == *b)
        };
        // the input's own rhs against rhs0 + L s (its words as field elements)
        let w = |j: usize| u64::from_be_bytes(st[192 + 8 * j..200 + 8 * j].try_into().unwrap());
        let predict = || {
            let mut r: Vec<Fq> = r0.iter().map(|&x| Fq(x)).collect();
            for (j, d) in &cols {
                let x = Fq(w(*j));
                for &(e, c) in d {
                    r[e] += x * Fq(c);
                }
            }
            r
        };
        let (real, _) = rhs_of(op, st).expect("input build");
        let pred_ok = predict().iter().zip(&real).all(|(a, b)| a.0 == *b);
        let nnz: usize = cols.iter().map(|c| c.1.len()).sum();
        let rows: std::collections::BTreeSet<usize> =
            cols.iter().flat_map(|c| c.1.iter().map(|x| x.0)).collect();
        let reps = 200;
        let t0 = Instant::now();
        for _ in 0..reps {
            std::hint::black_box(predict());
        }
        let tp = t0.elapsed().as_secs_f64() * 1e3 / reps as f64;
        let t0 = Instant::now();
        for _ in 0..reps {
            std::hint::black_box(rel::build(&s, None, ell));
        }
        let tb = t0.elapsed().as_secs_f64() * 1e3 / reps as f64;
        println!(
            "{n:?} {f:?} {m:?}: stmt words {words}, lin {}, words in L {} (rejected {rejected}, ring-only {ring_only}), \
             rows moved {}, nnz(L) {nnz}, scaling bad {scale_bad}, additive {add_ok}, input = rhs0 + L s {pred_ok}; \
             rhs0 + L s {tp:.3} ms, full build {tb:.3} ms",
            r0.len(),
            cols.len(),
            rows.len()
        );
        let wl: Vec<String> = cols
            .iter()
            .map(|(j, d)| format!("{j}:{}", d.len()))
            .collect();
        println!("  words (index: constraints moved): {}", wl.join(" "));
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.get(1).map(String::as_str) == Some("--consts") {
        consts(&a[2..]);
        return;
    }
    if a.get(1).map(String::as_str) == Some("--shapes") {
        return shapes();
    }
    assert_eq!(
        a.get(1).map(String::as_str),
        Some("--dearest"),
        "usage: pool-gap --dearest <corpus> [n] [--dry] [--form <relation flags matrix>]... [--input <file>]... | --shapes"
    );
    let dry = a.iter().any(|x| x == "--dry");
    let n: usize = a
        .get(3)
        .filter(|x| !x.starts_with("--"))
        .map_or(30, |s| s.parse().unwrap());
    // the extra rows: a corpus honest row by its form (the priced-dearest rows), or a precompile input file
    let opt = |k: &str| {
        a.windows(2)
            .filter(|w| w[0] == k)
            .map(|w| w[1].clone())
            .collect::<Vec<_>>()
    };
    let forms = opt("--form");
    let mut rows: Vec<(String, Vec<u8>)> = std::fs::read_to_string(&a[2])
        .expect("corpus")
        .lines()
        .filter(|l| {
            field(l, "kind") == Some("honest")
                && (field(l, "dearest") == Some("true")
                    || forms.iter().any(|f| field(l, "form") == Some(f)))
        })
        .map(|l| {
            (
                field(l, "form").unwrap().to_string(),
                unhex(field(l, "input").unwrap()),
            )
        })
        .collect();
    for p in opt("--input") {
        rows.push((p.clone(), std::fs::read(&p).expect("input file")));
    }
    assert!(!rows.is_empty(), "no dearest honest row");
    let t0 = Instant::now();
    pqz_ffi::precompile(&[15, 0, 0, 0, 0]).expect("op 15");
    let start = t0.elapsed().as_secs_f64() * 1e3;
    println!(
        "# pool-gap set {}: {} dearest rows; {}",
        pqz_stmt::SET,
        rows.len(),
        if dry {
            "dry: each verified once, no clock reported".to_string()
        } else {
            format!("op 15 at start {start:.0} ms; n {n} per row after 3 warm")
        }
    );
    if !dry {
        let names = ["decode input", "decode pool"]
            .iter()
            .chain(&clock::NAMES)
            .chain(&["columns + Merkle", "whole call"])
            .map(|x| format!("{x} p50 / p99"))
            .collect::<Vec<_>>();
        println!(
            "| op | variant | stmt B | proof B | {} |",
            names.join(" | ")
        );
        println!("|---|---|---|---|{}", "---|".repeat(names.len()));
    }
    let mut bad = 0;
    for (form, input) in &rows {
        let inp = pqz_ffi::decode(input).expect("decodes");
        let (op, stmt, proof) = (inp.op, inp.stmt_bytes, inp.proof);
        let ok = pqz_ffi::precompile(input) == Ok(pqz_ffi::VALID);
        bad += usize::from(!ok);
        if dry || !ok {
            println!(
                "op {op} {form}: stmt {} B, proof {} B, {}",
                stmt.len(),
                proof.len(),
                if ok { "valid" } else { "NOT VALID" }
            );
            continue;
        }
        let mut st: Vec<Vec<f64>> = vec![vec![]; 2 + clock::NAMES.len() + 2];
        for i in 0..n + 3 {
            let t = Instant::now();
            drop(std::hint::black_box(pqz_ffi::decode(input)));
            let d0 = t.elapsed().as_secs_f64() * 1e3;
            let t = Instant::now();
            drop(std::hint::black_box(pqz_stmt::pool::decode_pool(op, stmt)));
            let d1 = t.elapsed().as_secs_f64() * 1e3;
            clock::take();
            let t = Instant::now();
            assert_eq!(pqz_ffi::precompile(input), Ok(pqz_ffi::VALID));
            let whole = t.elapsed().as_secs_f64() * 1e3;
            let c = clock::take().map(|x| x as f64 / 1e6);
            if i < 3 {
                continue;
            }
            st[0].push(d0);
            st[1].push(d1);
            for (j, x) in c.iter().enumerate() {
                st[2 + j].push(*x);
            }
            st[2 + clock::NAMES.len()].push(c[4] - c[2]);
            st[3 + clock::NAMES.len()].push(whole);
        }
        let cells: Vec<String> = st
            .iter_mut()
            .map(|v| format!("{:.2} / {:.2}", pct(v, 0.5), pct(v, 0.99)))
            .collect();
        println!(
            "| {op} | {form} | {} | {} | {} |",
            stmt.len(),
            proof.len(),
            cells.join(" | ")
        );
    }
    println!("rows {}, not valid {bad}", rows.len());
    std::process::exit(i32::from(bad > 0));
}

/// every pool variant's circuit at this set (31 relations and flags x 2 matrices): rows, product triples, linear
/// constraints and their terms, ring blocks, and the one-time build time of all of them
fn shapes() {
    use pqzh_ligero::pool::hash::PoolMatrix;
    let p = pqz_ffi::pqzh::PARAMS;
    let (mut terms, mut lins, mut n) = (0usize, 0usize, 0usize);
    // the compaction measures (not built): the linear forms stored once if equal (exact), or equal up to a shift of
    // their slots (a gadget at another place of another variant), and the term sizes
    let mut exact = std::collections::HashSet::new();
    let mut shifted = std::collections::HashSet::new();
    let (mut max_slot, mut max_len) = (0usize, 0usize);
    let t0 = Instant::now();
    for &(name, f) in pqz_stmt::pool::OP_TAGS.iter() {
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            let s = rel::zero_stmt(name, f, m);
            let b = rel::build(&s, None, p.ell).expect("build");
            let t: usize = b.lin.iter().map(|(t, _)| t.len()).sum();
            // the variant alone (on-demand's cost of it): its references, triples and salt terms, and its distinct forms
            let k = pqzh_ligero::pool::circuit_cache::build_shape(name, f, m, p.ell);
            let kb = k.as_ref().map_or(0, |k| k.bytes() + k.form_bytes()) >> 10;
            // the terms the cached combination visits: the constraints' (virtual slots counted once each) and the
            // virtual slots' own (the path factoring)
            let ft: usize = k
                .as_ref()
                .map_or(0, |k| k.lin.iter().chain(&k.virt).map(|f| f.len()).sum());
            println!(
                "{name:?} {f:?} {m:?}: cached alone {kb} KiB, factored terms {ft}, m {} triples {} lin {} terms {} rings {} bigs {}",
                b.m(),
                b.triples.len(),
                b.lin.len(),
                t,
                b.rings.len(),
                b.bigs.len()
            );
            terms += t;
            for (f, _) in &b.lin {
                let v: Vec<(usize, u64)> = f.iter().map(|&(s, c)| (s, c.0)).collect();
                let lo = v.iter().map(|x| x.0).min().unwrap_or(0);
                max_slot = max_slot.max(v.iter().map(|x| x.0).max().unwrap_or(0));
                max_len = max_len.max(v.len());
                shifted.insert(v.iter().map(|&(s, c)| (s - lo, c)).collect::<Vec<_>>());
                exact.insert(v);
            }
            lins += b.lin.len();
            n += 1;
        }
    }
    println!(
        "{n} shapes, {lins} linear constraints, {terms} terms ({} MiB at 16 B per term), built in {:.1} ms",
        terms * 16 >> 20,
        t0.elapsed().as_secs_f64() * 1e3
    );
    let st = |h: &std::collections::HashSet<Vec<(usize, u64)>>| {
        (h.len(), h.iter().map(Vec::len).sum::<usize>())
    };
    let (ex, sh) = (st(&exact), st(&shifted));
    println!(
        "compaction: forms {lins}, terms {terms}; distinct forms {} ({} terms); distinct up to a slot shift {} ({} terms); largest slot {max_slot}, longest form {max_len}, q {}",
        ex.0, ex.1, sh.0, sh.1, pqzh_ligero::fq::Q
    );
    let t0 = Instant::now();
    let bytes = pqzh_ligero::pool::circuit_cache::init(p.ell).expect("cached circuits");
    println!(
        "circuit cache init: {} MiB cached (forms {} distinct, {} MiB), {:.1} ms, VmRSS {}",
        bytes >> 20,
        pqzh_ligero::pool::cs::interned().0,
        pqzh_ligero::pool::cs::interned().1 >> 20,
        t0.elapsed().as_secs_f64() * 1e3,
        std::fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .filter(|l| l.starts_with("VmRSS") || l.starts_with("VmHWM"))
            .collect::<Vec<_>>()
            .join(" ")
    );
}
