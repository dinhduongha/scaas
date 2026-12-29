//! zether-cli — emit calldata / proofs / vectors for tests and e2e. UNAUDITED.
//!
//!   zether-cli vectors <dir>      write the deterministic vector files
//!   zether-cli pool-vectors <dir> write the pool rows (smartcontracts/vectors/zether-pool/, ZAP-0079)
//!   zether-cli pool-entries prepare|prove <dir>  the hidden deposit rows' transfers (entries-transfer.json, L2 Task 18)
//!   zether-cli auditor-pop <path> write smartcontracts/vectors/zether/auditor_pop.json (set-auditor A3)
//!   zether-cli tax-vectors <dir> [--check]  the taxed payment's rows of smartcontracts/vectors/zether/ (feature test-hooks);
//!                                 --check writes nothing and fails on a file that is not the generator's
//!   zether-cli aud2-vectors <dir> [--check]  the rows of the forms with a second auditor, in the same directory, the same way
//!   zether-cli <command>          JSON request on stdin, JSON result on stdout
//!
//! Commands: keygen, encrypt, decrypt, proveTransfer, verifyTransfer, proveTransferMulti, verifyTransferMulti,
//! proveBurn, verifyBurn, openMemo, recoverTransfer, pop, shieldCalldata, envelope, uaEnvelope, typedDigest, namedCall
//! (typed-signing C7, ua-mtx-merge T12; see `zether_prover::api`).
//! The commands of `api::HAZMAT` (decrypt, the provers, openMemo, recoverTransfer, ...) run only in a build with the test-only
//! feature `hazmat` (ARCH-POS-0013, ua-rs-sign T15c): `cargo build --release --features hazmat --bin zether-cli`.

use std::io::Read;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("vectors") => {
            let dir = std::path::Path::new(args.get(2).map(String::as_str).unwrap_or("vectors"));
            for (name, v) in zether_prover::vectors::generate() {
                let path = dir.join(&name);
                std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap() + "\n")
                    .expect("write vector");
                println!("{}", path.display());
            }
            ExitCode::SUCCESS
        }
        Some("pool-vectors") => {
            let dir = std::path::Path::new(args.get(2).map(String::as_str).unwrap_or("."));
            for (name, v) in zether_prover::vectors::pool() {
                let path = dir.join(&name);
                // a regular file or nothing at the name, never a link (review CX3 X-1)
                if std::fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_file()) {
                    eprintln!("NOT_A_FILE {}", path.display());
                    return ExitCode::FAILURE;
                }
                std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap() + "\n")
                    .expect("write vector");
                println!("{}", path.display());
            }
            ExitCode::SUCCESS
        }
        Some("pool-entries") => {
            // zether-pool L2 Task 18: `prepare` / `prove` <dir>, reading entries-fixture.json, writing entries-transfer.json
            let prove = match args.get(2).map(String::as_str) {
                Some("prepare") => false,
                Some("prove") => true,
                _ => {
                    eprintln!("usage: zether-cli pool-entries prepare|prove <dir>");
                    return ExitCode::FAILURE;
                }
            };
            let dir = std::path::Path::new(args.get(3).map(String::as_str).unwrap_or("."));
            let fixture: serde_json::Value = match std::fs::read(dir.join("entries-fixture.json"))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
            {
                Some(v) => v,
                None => {
                    eprintln!("MISSING entries-fixture.json");
                    return ExitCode::FAILURE;
                }
            };
            let path = dir.join("entries-transfer.json");
            if std::fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_file()) {
                eprintln!("NOT_A_FILE {}", path.display());
                return ExitCode::FAILURE;
            }
            match zether_prover::vectors::pool_entries(&fixture, prove) {
                Ok(v) => {
                    std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap() + "\n")
                        .expect("write vector");
                    println!("{}", path.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("auditor-pop") => {
            // set-auditor A3: smartcontracts/vectors/zether/auditor_pop.json (CTR-ZTH-0095)
            let path = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("auditor_pop.json");
            std::fs::write(
                path,
                serde_json::to_string_pretty(&zether_prover::vectors::auditor_pop()).unwrap()
                    + "\n",
            )
            .expect("write vector");
            println!("{path}");
            ExitCode::SUCCESS
        }
        #[cfg(feature = "test-hooks")]
        Some("tax-vectors") => write_or_check(&args[2..], zether_prover::vectors::tax),
        #[cfg(feature = "test-hooks")]
        Some("aud2-vectors") => write_or_check(&args[2..], zether_prover::aud2_fixtures::files),
        Some(cmd) => {
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input).expect("stdin");
            match zether_prover::api::call(cmd, &input) {
                Ok(out) => {
                    println!("{out}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        None => {
            eprintln!("usage: zether-cli vectors <dir> | zether-cli <command> < request.json");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "test-hooks")]
fn write_or_check(args: &[String], files: fn() -> Vec<(String, serde_json::Value)>) -> ExitCode {
    let (dir, check) = match args {
        [d] => (std::path::Path::new(d), false),
        [d, c] if c == "--check" => (std::path::Path::new(d), true),
        _ => {
            eprintln!("usage: zether-cli tax-vectors | aud2-vectors <dir> [--check]");
            return ExitCode::FAILURE;
        }
    };
    let mut rc = ExitCode::SUCCESS;
    for (name, v) in files() {
        let (path, text) = (
            dir.join(&name),
            serde_json::to_string_pretty(&v).unwrap() + "\n",
        );
        if !check {
            std::fs::write(&path, text).expect("write vector");
            println!("{}", path.display());
        } else if std::fs::read_to_string(&path).is_ok_and(|t| t == text) {
            println!("ok {name}");
        } else {
            eprintln!("STALE {name}: not what the generator writes");
            rc = ExitCode::FAILURE;
        }
    }
    rc
}
