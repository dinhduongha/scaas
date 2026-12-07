// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Research (2026-12-07): where a pool verify's time goes, one input per run. Stages, each timed apart on the same
//! input: the precompile decode, the pool statement decode, the circuit build (`rel::build`, the verifier's own), its
//! `circuit()`, Ligero's `verify_circuit`, and the whole `pqz_ffi::precompile` (what the image's library runs per call).
//! Also the circuit's row count `m`, its product triples and the proof length. Research code, UNAUDITED.
//!   pool-gap <input.bin> [n]      one line per stage: name p50_ms p99_ms (n timed calls after 3 warm ones)
use std::time::Instant;

use pqzh_ligero::pool::rel;
use pqzh_ligero::transcript::Seed;

fn time(n: usize, mut f: impl FnMut()) -> (f64, f64) {
    for _ in 0..3 {
        f();
    }
    let mut v: Vec<f64> = (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1e3
        })
        .collect();
    v.sort_by(|a, b| a.total_cmp(b));
    let q = |p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
    (q(0.5), q(0.99))
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let input = std::fs::read(&a[1]).expect("input file");
    let n: usize = a.get(2).map_or(30, |s| s.parse().unwrap());
    let p = pqz_ffi::pqzh::PARAMS;
    let inp = pqz_ffi::decode(&input).expect("decodes");
    let (op, stmt, proof) = (inp.op, inp.stmt_bytes, inp.proof);
    println!(
        "input {} B, op {op}, stmtLen {}, proof {} B",
        input.len(),
        stmt.len(),
        proof.len()
    );
    let w = pqz_ffi::precompile(&input).expect("precompile");
    println!(
        "precompile answer {}",
        if w[31] == 1 { "valid" } else { "INVALID" }
    );
    let pr = |name: &str, (p50, p99): (f64, f64)| {
        println!("{name:<24} p50 {p50:9.3} ms  p99 {p99:9.3} ms")
    };

    if let pqz_stmt::Stmt::Pool(_) = inp.stmt {
        let s = pqz_stmt::pool::decode_pool(op, stmt).expect("pool decode");
        let b = rel::build(&s, None, p.ell).expect("build");
        let c = b.circuit();
        println!(
            "circuit m {} rows, {} product triples, ell {}, n {}, k {}, t {}",
            c.m,
            c.triples.len(),
            p.ell,
            p.n,
            p.k,
            p.t
        );
        drop(c);
        let terms: usize = b.lin.iter().map(|(t, _)| t.len()).sum();
        println!(
            "constraints: {} linear ({} terms), {} ring blocks, {} range/norm groups",
            b.lin.len(),
            terms,
            b.rings.len(),
            b.bigs.len()
        );
        pr(
            "decode_input",
            time(n, || drop(std::hint::black_box(pqz_ffi::decode(&input)))),
        );
        pr(
            "decode_pool",
            time(n, || {
                drop(std::hint::black_box(pqz_stmt::pool::decode_pool(op, stmt)))
            }),
        );
        pr(
            "build",
            time(n, || {
                drop(std::hint::black_box(rel::build(&s, None, p.ell)))
            }),
        );
        pr(
            "circuit()",
            time(n, || drop(std::hint::black_box(b.circuit()))),
        );
        let c = b.circuit();
        pr(
            "verify_circuit",
            time(n, || {
                let r = pqzh_ligero::ligero::verify_circuit(&c, Seed::Pool, op, stmt, proof, &p)
                    .expect("no oom");
                assert!(r.is_none());
            }),
        );
        pr(
            "comb(rho) alone",
            time(n, || {
                drop(std::hint::black_box((c.comb)(pqzh_ligero::fq::F4::ONE)))
            }),
        );
    }
    pr(
        "precompile (whole)",
        time(n, || {
            assert_eq!(pqz_ffi::precompile(&input).unwrap()[31], 1)
        }),
    );
}
