// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Research (2026-12-07): the ring combination's candidate forms and the column checks, on pool corpus rows.
//!   pool-ring-spike corpus <rows.tsv>            every row: the crate's verdict (pqz-ffi precompile) against the row's
//!                                                 expectation; every form's comb field-equal to the crate's at 3 random
//!                                                 rho; the copied verifier's verdict, per form and option, equal to the
//!                                                 crate's `verify_circuit`
//!   pool-ring-spike ops <rows.tsv> <n> <name>...  per row: build, comb today / without rings / C forms, the verifier's
//!                                                 stages (p50 / p99) today and with C and the verify options
//!   pool-ring-spike stats <rows.tsv> <name>       the linear constraints' sizes; the path32 model (F)
//!   pool-ring-spike time <rows.tsv> <name> [n]    one row: p50 / p99 of comb per form and of the verify per form and
//!                                                 option (n timed calls after 3 warm ones, single thread); stages
//! Rows: `expect \t op \t name \t input-hex` (the calibration's corpus-pool.jsonl, flattened). Research, UNAUDITED.
use std::time::Instant;

use pool_ring_spike::{comb, comb_csr, same, verify_circuit, Csr, Form, Opt, Stages, FORMS};
use pqzh_ligero::fq::{Fq, F4, Q};
use pqzh_ligero::ligero::{self, Circuit};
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

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn rows(path: &str) -> Vec<(bool, String, Vec<u8>)> {
    std::fs::read_to_string(path)
        .expect("rows file")
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.splitn(4, '\t').collect();
            (f[0] == "1", f[2].to_string(), hex(f[3]))
        })
        .collect()
}

fn rho_of(i: u64) -> F4 {
    let mut x = 0x5eed_0000 + i;
    F4(std::array::from_fn(|_| {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        Fq((x >> 11) % Q)
    }))
}

const ALL: Opt = Opt {
    eta_pow: true,
    sparse_own: false,
    fold_s: true,
    wino: true,
};
/// the options that measured faster (wino measured slower: RESULTS.md)
const BEST: Opt = Opt {
    eta_pow: true,
    sparse_own: true,
    fold_s: true,
    wino: false,
};
const OPTS: [Opt; 3] = [
    Opt {
        eta_pow: false,
        sparse_own: false,
        fold_s: false,
        wino: false,
    },
    Opt {
        eta_pow: true,
        sparse_own: true,
        fold_s: true,
        wino: false,
    },
    ALL,
];

fn corpus(path: &str) {
    let p = pqz_ffi::pqzh::PARAMS;
    let (mut n, mut bad, mut built, mut ringed) = (0, 0, 0, 0);
    let mut hist = std::collections::BTreeMap::<String, usize>::new();
    for (expect, name, input) in rows(path) {
        n += 1;
        let ffi = matches!(pqz_ffi::precompile(&input), Ok(w) if w[31] == 1);
        if ffi != expect {
            bad += 1;
            println!("MISMATCH ffi {ffi} expect {expect}: {name}");
        }
        let Ok(inp) = pqz_ffi::decode(&input) else {
            continue;
        };
        let (op, stmt, proof) = (inp.op, inp.stmt_bytes, inp.proof);
        let Ok(s) = pqz_stmt::pool::decode_pool(op, stmt) else {
            continue;
        };
        let Some(b) = rel::build(&s, None, p.ell) else {
            continue;
        };
        built += 1;
        if !b.rings.is_empty() {
            ringed += 1;
        }
        let csr = Csr::new(&b);
        for i in 0..3 {
            let rho = rho_of(i);
            let today = b.comb(rho).unwrap();
            if !same(&today, &comb_csr(&b, &csr, rho).unwrap()) {
                bad += 1;
                println!("COMB DIFFERS Csr rho #{i}: {name}");
            }
            for f in FORMS.iter().copied().filter(|f| *f != Form::Csr) {
                if !same(&today, &comb(&b, rho, f).unwrap()) {
                    bad += 1;
                    println!("COMB DIFFERS {f:?} rho #{i}: {name}");
                }
            }
        }
        let c = b.circuit();
        let crate_v = ligero::verify_circuit(&c, Seed::Pool, op, stmt, proof, &p).unwrap();
        *hist.entry(format!("{crate_v:?}")).or_default() += 1;
        if crate_v.is_none() != ffi {
            bad += 1;
            println!("VERIFY_CIRCUIT {crate_v:?} vs ffi {ffi}: {name}");
        }
        for f in FORMS {
            for o in OPTS {
                let bref = &b;
                let cf = Circuit {
                    m: b.m(),
                    triples: &b.triples,
                    comb: if f == Form::Csr {
                        Box::new(|rho| comb_csr(bref, &csr, rho))
                    } else {
                        Box::new(move |rho| comb(bref, rho, f))
                    },
                };
                let v = verify_circuit(
                    &cf,
                    Seed::Pool,
                    op,
                    stmt,
                    proof,
                    &p,
                    o,
                    &mut Stages::default(),
                )
                .unwrap();
                if v != crate_v {
                    bad += 1;
                    println!("VERDICT {f:?} {o:?}: {v:?} vs crate {crate_v:?}: {name}");
                }
            }
        }
        // the column checks' negatives (no corpus row reaches them: a forged proof fails the PoW or Merkle first): a
        // valid proof against a combination with one entry changed, the right-hand side kept; the crate's verifier and
        // the copy under every option must refuse it by the same check
        if crate_v.is_none() {
            type Edit = fn(&mut pqzh_ligero::cs::Comb);
            let edits: [(&str, Edit); 4] = [
                ("own entry + 1", |c| {
                    let r = c.own.iter_mut().flatten().next().unwrap();
                    r[0] += F4::ONE
                }),
                ("own zero entry = 1", |c| {
                    let r = c
                        .own
                        .iter_mut()
                        .flatten()
                        .find(|r| r.contains(&F4::ZERO))
                        .unwrap();
                    let i = r.iter().position(|x| *x == F4::ZERO).unwrap();
                    r[i] = F4::ONE
                }),
                ("beta entry + 1", |c| c.beta[0] += F4::ONE),
                ("ones entry + 1", |c| {
                    let i = c.ones.iter().position(|x| *x != F4::ZERO).unwrap_or(0);
                    c.ones[i] += F4::ONE
                }),
            ];
            for (what, e) in edits {
                let bref = &b;
                let cf = Circuit {
                    m: b.m(),
                    triples: &b.triples,
                    comb: Box::new(move |rho| {
                        let mut c = bref.comb(rho)?;
                        e(&mut c);
                        Ok(c)
                    }),
                };
                let want = ligero::verify_circuit(&cf, Seed::Pool, op, stmt, proof, &p).unwrap();
                *hist
                    .entry(format!("edited comb ({what}): {want:?}"))
                    .or_default() += 1;
                for o in OPTS {
                    let v = verify_circuit(
                        &cf,
                        Seed::Pool,
                        op,
                        stmt,
                        proof,
                        &p,
                        o,
                        &mut Stages::default(),
                    )
                    .unwrap();
                    if v != want || want.is_none() {
                        bad += 1;
                        println!("EDITED COMB ({what}) {o:?}: {v:?} vs crate {want:?}: {name}");
                    }
                }
            }
        }
    }
    println!(
        "corpus {path}: {n} rows, {built} built (verified through the copies), {ringed} with ring blocks; {bad} differences"
    );
    println!("  the crate's verify_circuit verdicts on the built rows: {hist:?}");
    assert_eq!(bad, 0);
}

fn timing(path: &str, want: &str, n: usize) {
    let p = pqz_ffi::pqzh::PARAMS;
    let (_, _, input) = rows(path)
        .into_iter()
        .find(|r| r.1 == want)
        .expect("row name");
    let inp = pqz_ffi::decode(&input).expect("decodes");
    let (op, stmt, proof) = (inp.op, inp.stmt_bytes, inp.proof);
    let s = pqz_stmt::pool::decode_pool(op, stmt).expect("pool");
    let b = rel::build(&s, None, p.ell).expect("build");
    let terms: usize = b.lin.iter().map(|(t, _)| t.len()).sum();
    println!(
        "row {want}: op {op}, stmtLen {}, proof {} B; m {}, ell {}, n {}, k {}, t {}; {} linear ({terms} terms), {} triples",
        stmt.len(),
        proof.len(),
        b.m(),
        p.ell,
        p.n,
        p.k,
        p.t,
        b.lin.len(),
        b.triples.len()
    );
    for r in &b.rings {
        let xt: usize = r.x.iter().map(|v| v.t.len()).sum();
        println!(
            "  ring block: {} x {} polynomials, kk {}, x terms {xt}; today's inner products {}",
            r.mat.len(),
            r.mat.first().map_or(0, |x| x.len()),
            r.kk,
            r.mat.len() * r.mat.first().map_or(0, |x| x.len()) * r.kk * 64
        );
    }
    let today = b.comb(rho_of(0)).unwrap();
    let own: Vec<&Vec<F4>> = today.own.iter().flatten().collect();
    let nz: usize = own
        .iter()
        .map(|v| v.iter().filter(|x| **x != F4::ZERO).count())
        .sum();
    println!(
        "  own vectors: {} of {} rows, {nz} nonzero of {} entries ({:.1} %)",
        own.len(),
        b.m(),
        own.len() * p.ell,
        100.0 * nz as f64 / (own.len() * p.ell).max(1) as f64
    );
    let pr =
        |name: String, (a, z): (f64, f64)| println!("{name:<44} p50 {a:8.3} ms  p99 {z:8.3} ms");
    pr(
        "build (rel::build)".into(),
        time(n, || {
            drop(std::hint::black_box(rel::build(&s, None, p.ell)))
        }),
    );
    pr(
        "comb: crate B::comb".into(),
        time(n, || drop(std::hint::black_box(b.comb(rho_of(1))))),
    );
    for f in FORMS
        .iter()
        .copied()
        .filter(|f| *f != Form::Csr)
        .chain([Form::NoRing])
    {
        pr(
            format!("comb: {f:?}"),
            time(n, || drop(std::hint::black_box(comb(&b, rho_of(1), f)))),
        );
    }
    pr(
        "Csr::new (once per circuit under B)".into(),
        time(n, || drop(std::hint::black_box(Csr::new(&b)))),
    );
    let csr = Csr::new(&b);
    pr(
        "comb: Csr".into(),
        time(n, || {
            drop(std::hint::black_box(comb_csr(&b, &csr, rho_of(1))))
        }),
    );
    let c = b.circuit();
    pr(
        "verify_circuit: crate".into(),
        time(n, || {
            assert!(ligero::verify_circuit(&c, Seed::Pool, op, stmt, proof, &p)
                .unwrap()
                .is_none())
        }),
    );
    let none = Opt::default();
    let one = |f: fn(&mut Opt)| {
        let mut o = Opt::default();
        f(&mut o);
        o
    };
    let runs: Vec<(Form, Opt, bool)> = vec![
        (Form::Base, none, true),
        (Form::Rec, none, true),
        (Form::RecSkip, none, false),
        (Form::Csr, none, false),
        (Form::RecSkip, one(|o| o.eta_pow = true), false),
        (Form::RecSkip, one(|o| o.sparse_own = true), false),
        (Form::RecSkip, one(|o| o.fold_s = true), false),
        (Form::RecSkip, one(|o| o.wino = true), false),
        (Form::RecSkip, BEST, true),
        (Form::Csr, BEST, true),
        (Form::Csr, ALL, false),
    ];
    for (f, o, stages) in runs {
        let bref = &b;
        let cf = Circuit {
            m: b.m(),
            triples: &b.triples,
            comb: if f == Form::Csr {
                Box::new(|rho| comb_csr(bref, &csr, rho))
            } else {
                Box::new(move |rho| comb(bref, rho, f))
            },
        };
        let mut st = Stages::default();
        let r = time(n, || {
            assert!(
                verify_circuit(&cf, Seed::Pool, op, stmt, proof, &p, o, &mut st)
                    .unwrap()
                    .is_none()
            )
        });
        pr(format!("verify copy: {f:?} {o:?}"), r);
        if stages {
            for (name, d) in st.rows() {
                println!(
                    "    {name:<42} mean {:8.3} ms",
                    d.as_secs_f64() * 1e3 / (n + 3) as f64
                );
            }
        }
    }
}

/// the linear constraints' sizes of one row's circuit, and F's path model: `gadgets::path32` as today and with each
/// level's output committed to 8 fresh slots (a different circuit: an estimate input, not a candidate of C)
fn stats(path: &str, want: &str) {
    use pqzh_ligero::pool::cs::{Layout, B, V};
    use pqzh_ligero::pool::gadgets::{compress, eq8, frees8, idx_bits, path32};
    use pqzh_ligero::pool::{PoolMatrix, DEPTH};
    let p = pqz_ffi::pqzh::PARAMS;
    let (_, _, input) = rows(path)
        .into_iter()
        .find(|r| r.1 == want)
        .expect("row name");
    let inp = pqz_ffi::decode(&input).expect("decodes");
    let s = pqz_stmt::pool::decode_pool(inp.op, inp.stmt_bytes).expect("pool");
    let b = rel::build(&s, None, p.ell).expect("build");
    let terms = |b: &B| b.lin.iter().map(|(t, _)| t.len()).sum::<usize>();
    println!(
        "row {want}: m {}, {} linear constraints, {} terms",
        b.m(),
        b.lin.len(),
        terms(&b)
    );
    let edges = [8, 16, 17, 32, 64, 128, 256, 512, usize::MAX];
    let mut h = vec![(0usize, 0usize); edges.len()];
    for (t, _) in &b.lin {
        let i = edges.iter().position(|&e| t.len() <= e).unwrap();
        h[i].0 += 1;
        h[i].1 += t.len();
    }
    let mut lo = 0;
    for (i, &e) in edges.iter().enumerate() {
        if h[i].0 > 0 {
            println!(
                "  terms {:>4}..={:<5} constraints {:>6}  terms {:>8}",
                lo,
                if e == usize::MAX {
                    "max".into()
                } else {
                    e.to_string()
                },
                h[i].0,
                h[i].1
            );
        }
        lo = e + 1;
    }
    println!(
        "  largest constraint: {} terms",
        b.lin.iter().map(|(t, _)| t.len()).max().unwrap_or(0)
    );
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        for recommit in [false, true] {
            let mut b = B::new(p.ell, Layout::L3);
            let leaf = frees8(&mut b, &[Fq(1); 8]);
            let bits = idx_bits(&mut b, 0x5a5a_5a5a);
            let sibs = [[Fq(7); 8]; DEPTH];
            let (m0, l0, t0) = (b.m(), b.lin.len(), terms(&b));
            if recommit {
                let mut cur = leaf.clone();
                for (bit, sib) in bits.iter().zip(&sibs) {
                    let sib = frees8(&mut b, sib);
                    let sel = b.free(bit.v);
                    b.eq(&sel, bit);
                    let pp: [V; 8] = std::array::from_fn(|j| b.mul(&sel, &sib[j].sub(&cur[j])));
                    let l: [V; 8] = std::array::from_fn(|j| cur[j].add(&pp[j]));
                    let r: [V; 8] = std::array::from_fn(|j| sib[j].sub(&pp[j]));
                    let out = compress(&mut b, m, &l, &r);
                    let v = frees8(&mut b, &std::array::from_fn(|j| out[j].v));
                    eq8(&mut b, &v, &out);
                    cur = v;
                }
            } else {
                path32(&mut b, m, &leaf, &bits, &sibs);
            }
            println!(
                "  path32 {m:?}{}: rows +{}, constraints +{}, terms +{}",
                if recommit {
                    ", each level's output committed"
                } else {
                    " (today)"
                },
                b.m() - m0,
                b.lin.len() - l0,
                terms(&b) - t0
            );
        }
        let mut b = B::new(p.ell, Layout::L3);
        let x: [V; 16] = std::array::from_fn(|i| b.free(Fq(i as u64)));
        let t0 = terms(&b);
        b.perm(m, x);
        println!(
            "  one permutation {m:?} on 16 fresh slots: rows {}, constraints {}, terms {}",
            b.m(),
            b.lin.len(),
            terms(&b) - t0
        );
    }
}

fn pct(mut v: Vec<f64>) -> (f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    let q = |p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
    (q(0.5), q(0.99))
}

/// per-call stage times of the copied verifier over `n` calls after 3 warm ones: p50 / p99 of head, Merkle, comb,
/// columns (domains + every per-column check) and the whole call
fn staged(
    n: usize,
    c: &Circuit,
    op: u8,
    stmt: &[u8],
    proof: &[u8],
    o: Opt,
) -> Vec<(&'static str, (f64, f64))> {
    let p = pqz_ffi::pqzh::PARAMS;
    let mut calls: Vec<[f64; 5]> = vec![];
    for i in 0..n + 3 {
        let mut st = Stages::default();
        let t = Instant::now();
        assert!(
            verify_circuit(c, Seed::Pool, op, stmt, proof, &p, o, &mut st)
                .unwrap()
                .is_none()
        );
        let all = t.elapsed().as_secs_f64() * 1e3;
        let ms = |d: std::time::Duration| d.as_secs_f64() * 1e3;
        let cols = ms(st.domains
            + st.powers_eval
            + st.proximity
            + st.lagrange
            + st.own
            + st.shared
            + st.quadratic);
        if i >= 3 {
            calls.push([ms(st.head), ms(st.merkle), ms(st.comb), cols, all]);
        }
    }
    ["head", "Merkle", "comb", "columns", "verify (whole)"]
        .iter()
        .enumerate()
        .map(|(k, name)| (*name, pct(calls.iter().map(|c| c[k]).collect())))
        .collect()
}

/// every pool op's dearest rows: the stage breakdown today (B: build apart), the C forms that apply, the best verify
fn ops(path: &str, names: &[String], n: usize) {
    let p = pqz_ffi::pqzh::PARAMS;
    let all = rows(path);
    for want in names {
        let (_, _, input) = all.iter().find(|r| &r.1 == want).expect("row name");
        let inp = pqz_ffi::decode(input).expect("decodes");
        let (op, stmt, proof) = (inp.op, inp.stmt_bytes, inp.proof);
        let s = pqz_stmt::pool::decode_pool(op, stmt).expect("pool");
        let b = rel::build(&s, None, p.ell).expect("build");
        let terms: usize = b.lin.iter().map(|(t, _)| t.len()).sum();
        let rings: Vec<String> = b
            .rings
            .iter()
            .map(|r| {
                format!(
                    "{}x{} kk {}",
                    r.mat.len(),
                    r.mat.first().map_or(0, |x| x.len()),
                    r.kk
                )
            })
            .collect();
        println!(
            "== op {op} {want}: stmtLen {}, proof {} B; m {}, {} linear ({terms} terms), {} triples; ring blocks [{}]",
            stmt.len(),
            proof.len(),
            b.m(),
            b.lin.len(),
            b.triples.len(),
            rings.join(", ")
        );
        let pr = |name: &str, (a, z): (f64, f64)| {
            println!("  {name:<40} p50 {a:8.3} ms  p99 {z:8.3} ms")
        };
        pr(
            "build (rel::build; gone under B)",
            time(n, || {
                drop(std::hint::black_box(rel::build(&s, None, p.ell)))
            }),
        );
        let today = time(n, || drop(std::hint::black_box(b.comb(rho_of(1)))));
        let noring = time(n, || {
            drop(std::hint::black_box(comb(&b, rho_of(1), Form::NoRing)))
        });
        pr("comb today (crate B::comb)", today);
        pr("comb without the ring blocks", noring);
        if !b.rings.is_empty() {
            for f in [Form::Hoist, Form::Rec, Form::RecSkip] {
                pr(
                    &format!("comb {f:?}"),
                    time(n, || drop(std::hint::black_box(comb(&b, rho_of(1), f)))),
                );
            }
        }
        let csr = Csr::new(&b);
        pr(
            "comb Csr",
            time(n, || {
                drop(std::hint::black_box(comb_csr(&b, &csr, rho_of(1))))
            }),
        );
        let c = b.circuit();
        pr(
            "verify_circuit today (crate)",
            time(n, || {
                assert!(ligero::verify_circuit(&c, Seed::Pool, op, stmt, proof, &p)
                    .unwrap()
                    .is_none())
            }),
        );
        let bref = &b;
        let today_c = Circuit {
            m: b.m(),
            triples: &b.triples,
            comb: Box::new(|rho| bref.comb(rho)),
        };
        let best_rs = Circuit {
            m: b.m(),
            triples: &b.triples,
            comb: Box::new(|rho| comb(bref, rho, Form::RecSkip)),
        };
        let best_csr = Circuit {
            m: b.m(),
            triples: &b.triples,
            comb: Box::new(|rho| comb_csr(bref, &csr, rho)),
        };
        let mut summary = vec![];
        for (label, cc, o) in [
            (
                "today (crate comb, copied verifier)",
                &today_c,
                Opt::default(),
            ),
            ("C: RecSkip comb", &best_rs, Opt::default()),
            ("C + verify options: RecSkip + BEST", &best_rs, BEST),
            ("C + verify options: Csr + BEST", &best_csr, BEST),
        ] {
            println!("  {label}");
            for (name, r) in staged(n, cc, op, stmt, proof, o) {
                pr(&format!("  {name}"), r);
                if name == "verify (whole)" {
                    summary.push(r.1);
                }
            }
        }
        println!(
            "SUMMARY op {op} {want} | verify p99 ms: today {:.2} | C {:.2} | C+RecSkip+BEST {:.2} | C+Csr+BEST {:.2}",
            summary[0], summary[1], summary[2], summary[3]
        );
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("corpus") => corpus(&a[2]),
        Some("stats") => stats(&a[2], &a[3]),
        Some("ops") => ops(&a[2], &a[4..], a[3].parse().unwrap()),
        Some("time") => timing(&a[2], &a[3], a.get(4).map_or(30, |s| s.parse().unwrap())),
        _ => eprintln!("usage: pool-ring-spike corpus <rows.tsv> | time <rows.tsv> <name> [n]"),
    }
}
