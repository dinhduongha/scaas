#!/bin/sh
# Builds the libFuzzer targets (P6e plan Task 10, D12) into pqz-core/build/fuzz/<target>, under scripts/capped:
#   scripts/capped pqz-core/fuzz/build.sh
#   PQZ_FUZZ_MODE=pqzl-diff scripts/capped pqz-core/fuzz/build.sh     -> pqz-core/build/fuzz/<target>-pqzl-diff
# (mode pqzl-diff: the C core too, compared with the Rust core on every input; src/lib.rs, README.md)
# Stable Rust (1.100.1), no nightly / cargo-fuzz: this crate (the oracles, src/lib.rs) with pqz-ffi, pqz-stmt and the
# Ligero crate and the Rust PQZL core instrumented by rustc's sanitizer-coverage pass (stable -C flags; overflow checks
# and debug assertions on, panics abort through the panic hook), in mode pqzl-diff the C core with ASan + UBSan +
# coverage (pqz-ffi features `fuzz`, `pqzl-c`), linked
# with targets/<target>.c by clang 18 (-fsanitize=fuzzer,address,undefined). --target keeps the flags off build scripts.
set -eu
cd "$(dirname "$0")"
B=$(cd .. && pwd)/build/fuzz${PQZ_BUILD_TAG:+-$PQZ_BUILD_TAG} # gate.sh: build/fuzz-<set> (concurrent gates)
TRIPLE=x86_64-unknown-linux-gnu
case ${PQZ_FUZZ_MODE:-} in
    "") S= F= ;;
    pqzl-diff) S=-pqzl-diff F="--features pqzl-diff" ;;
    *)
        echo "PQZ_FUZZ_MODE=$PQZ_FUZZ_MODE: unset or pqzl-diff" >&2
        exit 2
        ;;
esac
# PQZ_SET: the parameter set (default n2304-kmax4096, pqz-ffi's; run.sh / seeds.py take the same variable)
export PQZ_SET=${PQZ_SET:-n2304-kmax4096}
[ "$PQZ_SET" = n2304-kmax4096 ] || F="$F --no-default-features --features set-$PQZ_SET"
# op 13's reference oracle (src/lib.rs, the Merkle hash plan's Task 7) at every set with PQZH
grep -q '^pqzh = true' "../params/sets/$PQZ_SET/set.toml" && F="$F --features pool"
mkdir -p "$B"
export CC=clang-18 CARGO_TARGET_DIR="$B/target$S"
export RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=4 \
-C llvm-args=-sanitizer-coverage-inline-8bit-counters -C llvm-args=-sanitizer-coverage-pc-table \
-C llvm-args=-sanitizer-coverage-trace-compares"
cargo build --release --offline --target $TRIPLE $F
LIB=$CARGO_TARGET_DIR/$TRIPLE/release/libpqz_fuzz.a
# fndsa: the Falcon export pqz_fndsa_verify (fndsa-precompile FP-8, the Merkle hash plan's Task 7c), at every set
# fndsa_multi: the fndsa512-multi verifier (the crate's verify; plan 2026-12-13-fndsa-multi-l01 Task 10), at every set
for t in precompile mutate codec offchain pool_op8 pool_op9 pool_op10 pool_op11 pool_op12 pool_op14 pool_op15 pool_op17 pool_op20 pool_op21 pool_op22 tax_op16 aud2_op18 aud2_op19 pool_merkle fndsa fndsa_multi; do
    clang-18 -g -O1 -fsanitize=fuzzer,address,undefined -o "$B/$t$S" "targets/$t.c" "$LIB" -lpthread -ldl -lm -lrt -lgcc_s
done
ls -l "$B/precompile$S" "$B/mutate$S" "$B/codec$S" "$B/offchain$S" "$B/pool_op"*"$S" "$B/tax_op16$S" "$B/aud2_op"*"$S" "$B/pool_merkle$S" "$B/fndsa$S" "$B/fndsa_multi$S"
