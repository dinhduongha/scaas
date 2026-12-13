// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Native prover cost per case (see lib.rs). `prove-cost --dry`: each case proved once and verified, no clock read.
//! `prove-cost [--n 30] [--from a] [--to b]`: per case `n` proofs after one warm-up, p50 / p99 ms, and the process' peak
//! resident memory over them (the absolute VmHWM after /proc/self/clear_refs 5; where that write is refused, the
//! peak is the process' so far: time one case per process, `--from i --to i`). Run alone under scripts/capped, only
//! on a quiet machine. `prove-cost --emit <case> <out>`: the case's precompile input (for research/pool-gap). UNAUDITED.

use std::time::Instant;

fn kb(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// 32 fresh bytes from the OS (the ops 1-7 prover's `rnd32`; the pool's native entry draws its own)
fn fresh(r: &mut [u8; 32]) -> Result<(), ()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(r))
        .map_err(|_| ())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |k: &str, d: usize| {
        a.iter()
            .position(|x| x == k)
            .map_or(d, |i| a[i + 1].parse().unwrap())
    };
    // --emit <case> <out>: case's precompile input (op ‖ u32 len ‖ statement ‖ proof), fresh randomness
    if let Some(i) = a.iter().position(|x| x == "--emit") {
        let c = prove_cost::case(a[i + 1].parse().unwrap()).expect("case");
        let p = prove_cost::prove(&c, fresh).expect("proves");
        assert!(prove_cost::verifies(&c, &p));
        let mut inp = vec![c.op];
        inp.extend((c.stmt.len() as u32).to_be_bytes());
        inp.extend(&c.stmt);
        inp.extend(&p);
        std::fs::write(&a[i + 2], &inp).expect("write");
        println!("{}: {} B written", c.name, inp.len());
        return;
    }
    let dry = a.iter().any(|x| x == "--dry");
    let n = arg("--n", 30);
    let total = prove_cost::count();
    let (from, to) = (arg("--from", 0), arg("--to", total - 1).min(total - 1));
    println!(
        "# prove-cost native set {} ({}); cases {from}..={to} of {total}; {}",
        pqz_stmt::SET,
        if dry {
            "dry: proved once and verified, no clock read"
        } else {
            "timed"
        },
        if dry {
            String::new()
        } else {
            format!("n {n} per case")
        }
    );
    println!("| case | name | stmt B | proof B | verifies | p50 ms | p99 ms | peak MiB |");
    println!("|---|---|---|---|---|---|---|---|");
    let mut bad = 0;
    for i in from..=to {
        let c = prove_cost::case(i).expect("case");
        let _ = std::fs::write("/proc/self/clear_refs", "5");
        let p = prove_cost::prove(&c, fresh);
        let ok = p.as_ref().is_ok_and(|p| prove_cost::verifies(&c, p));
        bad += usize::from(!ok);
        let (mut p50, mut p99) = (String::from("-"), String::from("-"));
        if !dry && ok {
            let mut t: Vec<f64> = (0..n)
                .map(|_| {
                    let t0 = Instant::now();
                    prove_cost::prove(&c, fresh).expect("proves");
                    t0.elapsed().as_secs_f64() * 1e3
                })
                .collect();
            t.sort_by(f64::total_cmp);
            let q = |x: f64| t[((t.len() - 1) as f64 * x).round() as usize];
            (p50, p99) = (format!("{:.1}", q(0.5)), format!("{:.1}", q(0.99)));
        }
        println!(
            "| {i} | {} | {} | {} | {} | {p50} | {p99} | {:.1} |",
            c.name,
            c.stmt.len(),
            p.as_ref().map_or(0, Vec::len),
            if ok { "yes" } else { "NO" },
            kb("VmHWM") as f64 / 1024.0
        );
    }
    println!("cases {}, not verified {bad}", to + 1 - from);
    std::process::exit(i32::from(bad > 0));
}
