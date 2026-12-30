#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Builds the libFuzzer binary of scaas-qr and runs it, under scripts/capped, foreground:
#   scripts/capped clients/scaas-qr/fuzz/run.sh <seconds> [label]
# corpus/ (in the tree: seeds.py's inputs from the vectors, and every crash input kept with its fix) is read, never written; the
# work corpus and a crash input land in ../target/fuzz. Log: ../target/fuzz/<label>.log. Leaves with libFuzzer's code: 0 is
# no crash. A long run is by hand, its summary recorded under runs/.
set -eu
cd "$(dirname "$0")"
S=$1 L=${2:-run}
B=$(cd .. && pwd)/target/fuzz
TRIPLE=x86_64-unknown-linux-gnu
mkdir -p "$B/work"
export CC=clang-18 CARGO_TARGET_DIR="$B/target"
export RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=4 \
-C llvm-args=-sanitizer-coverage-inline-8bit-counters -C llvm-args=-sanitizer-coverage-pc-table \
-C llvm-args=-sanitizer-coverage-trace-compares"
cargo build -j2 --release --locked --target $TRIPLE
clang-18 -g -O1 -fsanitize=fuzzer,address,undefined -o "$B/qr-fuzz" \
    "$CARGO_TARGET_DIR/$TRIPLE/release/libscaas_qr_fuzz.a" -lpthread -ldl -lm -lrt -lgcc_s
rc=0
ASAN_OPTIONS=detect_leaks=0 "$B/qr-fuzz" -max_total_time="$S" -max_len=16384 -rss_limit_mb=1024 -timeout=10 \
    -print_final_stats=1 -artifact_prefix="$B/crash-" "$B/work" corpus >"$B/$L.log" 2>&1 || rc=$?
echo "[fuzz rc=$rc]" >>"$B/$L.log"
grep -E "FINDING|^stat::number_of_executed_units|^stat::peak_rss|Done [0-9]+ runs|\[fuzz rc|ERROR|SUMMARY|deadly signal|panicked" "$B/$L.log"
exit $rc
