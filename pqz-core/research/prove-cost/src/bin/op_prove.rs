// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! scripts/bench: `op_prove --groups` (two lines: the pool's case numbers, the token operations'), `op_prove <n> <dir> <case>`:
//! the case proved `n` times through pqz-ffi's product entries, one JSON line (time, the prover's heap peak in a process of its own, sizes)
//! and its precompile input to `<dir>/case<i>.bin` for `op_verify` (../../pool-gap), which times it in the node's build. UNAUDITED.
#[path = "../../../../../scripts/bench/meter.rs"]
mod meter;

fn fresh(r: &mut [u8; 32]) -> Result<(), ()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(r))
        .map_err(|_| ())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.get(1).map(String::as_str) == Some("--groups") {
        for g in prove_cost::groups() {
            println!("{}", g.iter().map(|i| format!("{i} ")).collect::<String>());
        }
        return;
    }
    let (n, dir, i) = (meter::count(1, 1), &a[2], &a[3]);
    let c = prove_cost::case(i.parse().expect("a case number")).expect("a case");
    let (s, proof) = meter::run(n, |_| prove_cost::prove(&c, fresh).expect("proves"));
    let input = prove_cost::input(&c, &proof);
    std::fs::write(format!("{dir}/case{i}.bin"), &input).expect("write");
    meter::line(
        &c.name,
        Some(&s),
        None,
        &[
            ("case", i.parse().unwrap()),
            ("code", c.op as usize),
            ("proof_bytes", proof.len()),
            ("stmt_bytes", c.stmt.len()),
        ],
    );
}
