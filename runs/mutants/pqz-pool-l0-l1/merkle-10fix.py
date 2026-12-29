# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 10 fix's mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=
merkle-10fix): verify_circuit's omega_n by fft::root, without a 64-bit division (gate.sh cth/wasm-div, early audit
PQH-2). The division's are killed by the gate's own wasm32 check at n2048-kmax1024 (the same commands as gate.sh's
cth/wasm-div); a wrong root by ffi/tests/verify_options.rs's verdict pass. runs/2026-12-02-pqz-pool-l0-l1-mutants.py
loads this directory."""

LIG = "pqz-core/pqzh/ligero/src/ligero.rs"
FFT = "pqz-core/pqzh/ligero/src/fft.rs"

WDIV = (
    "cd pqz-core/pqzh/ligero && W=target/wdiv-n2048-kmax1024 && CAPPED_MEM=3G ${CAPPED:-../../../scripts/capped} sh -c '"
    "CARGO_TARGET_DIR=$0 cargo clean -p pqzh-ligero --release --target wasm32-unknown-unknown &&"
    " CARGO_TARGET_DIR=$0 cargo rustc -j2 --release --offline --no-default-features --features set-n2048-kmax1024"
    " --lib --target wasm32-unknown-unknown -- --emit=asm' $W &&"
    " python3 -I runs/wasm_div.py $(find $W/wasm32-unknown-unknown -name 'pqzh_ligero-*.s' | head -n 1) --check"
)
V = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml --release"
    " --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks --test verify_options"
)

MUTANTS = [
    # the 64-bit division back in verify_circuit (5e0347ebe's line)
    (
        "wdiv-verify-division-back",
        [(LIG, "    let om = crate::fft::root(n);", "    let om = GEN.pow((crate::fq::Q - 1) / n as u64);")],
        WDIV,
        "1 outside the public list",
    ),
    # fft::root by the old expression, a run-time (q - 1) / n (`NMAX as u64 / n as u64` is no mutant: LLVM narrows it to
    # i32.div_u, both operands under 2^32)
    (
        "wdiv-root-64bit-division",
        [(FFT, "    GEN.pow((Q - 1) / NMAX as u64).pow((NMAX / n) as u64)", "    GEN.pow((Q - 1) / n as u64)")],
        WDIV,
        "1 outside the public list",
    ),
    # a wrong root: omega_n times omega_NMAX
    (
        "root-wrong-exponent",
        [(FFT, "    GEN.pow((Q - 1) / NMAX as u64).pow((NMAX / n) as u64)", "    GEN.pow((Q - 1) / NMAX as u64).pow((NMAX / n) as u64 + 1)")],
        V,
        "the honest proof",
    ),
]
