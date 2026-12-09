// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! research bench: p2-bench time <jsonl> <n> | verdicts <jsonl>...
use pqzh_ligero::pool::{circuit_cache, clock, rel};
use std::time::Instant;

const P: pqzh_ligero::Params = pqzh_ligero::Params::proven();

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
fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(f64::total_cmp);
    v[((v.len() - 1) as f64 * p).round() as usize]
}

/// the precompile's verdict path for one input (decode, then the pool verify or the PQZH verify)
fn verdict(input: &[u8]) -> String {
    let Ok(inp) = pqz_stmt::decode_input(input) else {
        return "decode-reject".into();
    };
    let pool = matches!(inp.stmt, pqz_stmt::Stmt::Pool(_));
    let r = std::panic::catch_unwind(|| {
        if pool {
            rel::try_verify(inp.op, inp.stmt_bytes, inp.proof, &P)
        } else {
            pqzh_ligero::verify_unwinding(inp.op, inp.stmt_bytes, inp.proof, &P)
        }
    });
    match r {
        Ok(Ok(true)) => "valid".into(),
        Ok(Ok(false)) => "invalid".into(),
        Ok(Err(_)) => "oom".into(),
        Err(_) => "panic".into(),
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    std::panic::set_hook(Box::new(|_| {}));
    let t0 = Instant::now();
    circuit_cache::init(P.ell).expect("cache");
    if std::env::var_os("BASE").is_some() {
        pqzh_ligero::pool::cs::PERM_GENERIC.store(true, std::sync::atomic::Ordering::Relaxed);
        pqzh_ligero::ligero::VC_ILP.store(false, std::sync::atomic::Ordering::Relaxed);
        eprintln!("# BASE: the branch's code paths (generic consts permutation, single chains)");
    }
    if std::env::var_os("NOILP").is_some() {
        pqzh_ligero::ligero::VC_ILP.store(false, std::sync::atomic::Ordering::Relaxed);
        eprintln!("# NOILP: P2 off");
    }
    if std::env::var_os("P1B").is_some() {
        pqzh_ligero::pool::cs::PERM_NO_VALUES.store(true, std::sync::atomic::Ordering::Relaxed);
        eprintln!("# P1b: consts pass without values");
    }
    eprintln!("# cache init {:.0} ms", t0.elapsed().as_secs_f64() * 1e3);
    let rows = |paths: &[String]| -> Vec<(String, String, Vec<u8>)> {
        paths
            .iter()
            .flat_map(|p| {
                std::fs::read_to_string(p)
                    .expect("jsonl")
                    .lines()
                    .map(String::from)
                    .collect::<Vec<_>>()
            })
            .map(|l| {
                (
                    field(&l, "name").unwrap_or("?").to_string(),
                    field(&l, "expect").unwrap_or("?").to_string(),
                    unhex(field(&l, "input").unwrap()),
                )
            })
            .collect()
    };
    match a.get(1).map(String::as_str) {
        Some("verdicts") => {
            let (mut n, mut wrong) = (0, 0);
            for (ix, (name, exp, input)) in rows(&a[2..]).into_iter().enumerate() {
                let v = verdict(&input);
                let e_ok = (exp == "1") == (v == "valid");
                wrong += usize::from(!e_ok && (exp == "1" || exp == "0"));
                n += 1;
                println!("{ix}\t{v}\texpect {exp}\t{name}");
            }
            eprintln!("# rows {n}, verdict != expect: {wrong}");
        }
        Some("diff") => {
            // the constants pass, generic permutation against the prototype's, per pool statement; then `fuzz` statements
            // with random field words (xorshift, seed fixed) per row
            use std::sync::atomic::Ordering::Relaxed;
            let fuzz: usize = a[2].parse().unwrap();
            let (mut n, mut same, mut bad, mut skipped) = (0, 0, 0, 0);
            let mut x = 0x9E37_79B9_7F4A_7C15u64;
            let mut seen = std::collections::HashSet::new();
            for (name, _, input) in rows(&a[3..]) {
                let Ok(inp) = pqz_stmt::decode_input(&input) else {
                    continue;
                };
                if !matches!(inp.stmt, pqz_stmt::Stmt::Pool(_)) {
                    continue;
                }
                let st = inp.stmt_bytes.to_vec();
                let reps = if seen.insert(st.clone()) { 1 + fuzz } else { 1 };
                for f in 0..reps {
                    let mut b = st.clone();
                    if f > 0 {
                        // random words after the 192-byte header, below q, at a random third of the positions
                        for w in (192..b.len().saturating_sub(7)).step_by(8) {
                            x ^= x << 13;
                            x ^= x >> 7;
                            x ^= x << 17;
                            if x % 3 == 0 {
                                let v = (x >> 3) % pqzh_ligero::fq::Q;
                                b[w..w + 8].copy_from_slice(&v.to_be_bytes());
                            }
                        }
                    }
                    // the reference: the generic permutation (values never hashed under P1b: the dump skips them)
                    pqzh_ligero::pool::cs::PERM_GENERIC.store(true, Relaxed);
                    let g =
                        std::panic::catch_unwind(|| rel::consts_pass_dump(inp.op, &b, P.ell)).ok();
                    pqzh_ligero::pool::cs::PERM_GENERIC.store(false, Relaxed);
                    let p =
                        std::panic::catch_unwind(|| rel::consts_pass_dump(inp.op, &b, P.ell)).ok();
                    n += 1;
                    match (&g, &p) {
                        (Some(None), Some(None)) | (None, None) => skipped += 1,
                        _ if g == p => same += 1,
                        _ => {
                            bad += 1;
                            println!("DIFF {name} fuzz {f}: {g:?} vs {p:?}");
                        }
                    }
                }
            }
            println!("# consts pass diff: statements {n}, equal {same}, no pass on both {skipped}, different {bad}");
        }
        Some("time") => {
            let n: usize = a[3].parse().unwrap();
            println!(
                "| row | proof B | {} | whole p50 / p99 |",
                clock::NAMES.map(|x| format!("{x} p50 / p99")).join(" | ")
            );
            for (name, _, input) in rows(&a[2..3]) {
                let inp = pqz_stmt::decode_input(&input).unwrap();
                let mut st: Vec<Vec<f64>> = vec![vec![]; clock::NAMES.len() + 1];
                for i in 0..n + 3 {
                    clock::take();
                    let t = Instant::now();
                    let ok = rel::try_verify(inp.op, inp.stmt_bytes, inp.proof, &P).unwrap();
                    let whole = t.elapsed().as_secs_f64() * 1e3;
                    let c = clock::take();
                    assert!(ok, "{name} not valid");
                    if i < 3 {
                        continue;
                    }
                    for (j, x) in c.iter().enumerate() {
                        st[j].push(*x as f64 / 1e6);
                    }
                    st[clock::NAMES.len()].push(whole);
                }
                let cells: Vec<String> = st
                    .iter_mut()
                    .map(|v| format!("{:.3} / {:.3}", pct(v, 0.5), pct(v, 0.99)))
                    .collect();
                println!("| {name} | {} | {} |", inp.proof.len(), cells.join(" | "));
            }
        }
        _ => panic!("usage"),
    }
}
