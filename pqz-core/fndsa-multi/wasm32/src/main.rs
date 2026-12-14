// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The native side of run.sh and backends.sh:
//!   grid                          the entropy grid (Task 2)
//!   verify-report VECTORS.json    one line per `kat` / `negative` row (Task 9)
//!   prove-report VECTORS.json     one line per prover-side row and kat-8
//!   verify-input FILE             `verify` on one precompile input: the wasm32 prover's kat-8 proof, natively
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let read = |i: usize| std::fs::read(args.get(i).expect("a file")).expect("readable");
    match args.first().map(String::as_str) {
        None | Some("grid") => print!("{}", fndsa_multi_wasm32::grid()),
        Some("verify-report") => {
            let json = String::from_utf8(read(1)).expect("utf-8");
            print!("{}", fndsa_multi_wasm32::report_verify(&json));
        }
        Some("prove-report") => {
            let json = String::from_utf8(read(1)).expect("utf-8");
            print!("{}", fndsa_multi_wasm32::report_prove(&json).0);
        }
        Some("verify-input") => {
            let verdict = fndsa_multi::verify(&read(1));
            println!("{verdict:?}");
            if verdict.is_err() {
                return ExitCode::FAILURE;
            }
        }
        Some(other) => {
            eprintln!("unknown command {other}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
