// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! scripts/bench: `op_verify <n> <case.bin>`: one precompile input (`op_prove`) verified `n` times by the off-chain verifier's
//! entry, `pqz_offchain::verify_offchain` (the precompile's verifiers, and an opening token's split ids), through pqz-ffi
//! built as the node's library: one JSON line, the verifier's heap peak in a process of its own, for a pool input with
//! the cached circuits, whose build (op 15, the node's start) is outside the clock. One warm call first. UNAUDITED.
#[path = "../../../../../scripts/bench/meter.rs"]
mod meter;

fn main() {
    let n = meter::count(1, 1);
    let path = std::env::args().nth(2).expect("a case file");
    let input = std::fs::read(&path).expect("reads");
    if pqz_stmt::pool::is_pool_op(input[0]) {
        pqz_offchain::pool_selftest_digest().expect("the cached circuits");
    }
    let check = || assert_eq!(pqz_offchain::verify_offchain(&input), Ok(true), "{path}");
    check();
    let (s, ()) = meter::run(n, |_| check());
    let mut bad = input.clone();
    let at = bad.len() - 1;
    bad[at] ^= 1;
    assert_ne!(
        pqz_offchain::verify_offchain(&bad),
        Ok(true),
        "{path}: a changed proof"
    );
    meter::line("", None, Some(&s), &[("code", input[0] as usize)]);
}
