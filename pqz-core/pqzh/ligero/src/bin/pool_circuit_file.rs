// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The circuit-cache-file provider's file of this build's set (the pool circuit cache, owner 2026-12-07; `src/pool/circuit_cache.rs`): every pool
//! variant's cached circuit in `circuit_cache::serialise`'s bytes, written to `<out>`, its keccak256 and size printed (the pin
//! `circuit_cache::FILE_DIGEST` takes). Generated, never committed (ARCH-POS-0027):
//!   cargo run --release --features set-<set> --bin pool_circuit_file -- <out>
//! UNAUDITED.

use pqzh_ligero::pool::circuit_cache;

fn main() {
    let out = std::env::args()
        .nth(1)
        .expect("usage: pool_circuit_file <out>");
    let ell = pqzh_ligero::ligero::Params::proven().ell;
    let all = circuit_cache::build_all(ell).expect("every variant's shape");
    let b = circuit_cache::serialise(&all, ell);
    // the file reads back to the same bytes before it is written
    assert_eq!(
        circuit_cache::serialise(
            &circuit_cache::deserialise(&b, ell).expect("reads back"),
            ell
        ),
        b
    );
    std::fs::write(&out, &b).expect("write");
    let d = circuit_cache::digest(&b);
    let hex: String = d.iter().map(|x| format!("{x:02x}")).collect();
    println!(
        "set {} ell {ell}: {} bytes, keccak256 {hex}",
        pqz_stmt::SET,
        b.len()
    );
}
