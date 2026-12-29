#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Constant-time check of pqz_ffi::pool::hash under valgrind memcheck (ctgrind; the PQZ L2 plan's Task 4b, review E-1 /
# E-2; the method of pqzh/ligero/runs/ct.sh). Run under scripts/capped from the repository root:
#   scripts/capped pqz-core/ffi/runs/ct-pool-hash.sh <label> [set]   -> pqz-core/ffi/target/ct/pool-hash-<label>.log
# and as pqz-core/gate.sh's step ct-pool (label gate-<label>, the gate's set; re-review R1-1).
# set: the build's parameter set (cargo feature set-<set>; default the default build, n2304-kmax4096). Every build carries
# the three pool sets, so one build checks all six instances (src/bin/ct-pool-hash.rs). Exit 0: no report and every
# verdict as expected. Limits (ct.sh's): only the paths the run takes, only the x86-64 code (not wasm32), only branches
# and addresses (not a cmov, which memcheck propagates, nor variable-latency instructions).
set -u
cd "$(dirname "$0")/.." # pqz-core/ffi
L=${1:?label}
mkdir -p target/ct
O=target/ct/pool-hash-$L.log
export CARGO_TARGET_DIR=$(pwd)/target/ct-${2:-default}
F=ctgrind
[ -n "${2:-}" ] && F="$F,set-$2" && NDF=--no-default-features || NDF=
VG="valgrind --tool=memcheck --error-limit=no --num-callers=12 --track-origins=no"
echo "# ct-pool-hash $L: HEAD $(git rev-parse HEAD), diff sha256 $(git diff HEAD -- . | sha256sum | cut -c1-16), $(valgrind --version), set ${2:-default}" >"$O"
cargo build -j2 --release --offline $NDF --features "$F" --bin ct-pool-hash >>"$O" 2>&1 || {
    tail -n 20 "$O"
    exit 1
}
rustc --version >>"$O"
$VG --log-file=target/ct/pool-hash-$L.vg "$CARGO_TARGET_DIR/release/ct-pool-hash" >>"$O" 2>&1
rc=$?
cat target/ct/pool-hash-$L.vg >>"$O"
n=$(grep -c "Conditional jump or move depends\|Use of uninitialised value\|Syscall param" target/ct/pool-hash-$L.vg)
grep '^ct-pool-hash:' "$O"
echo "ct-pool-hash $L: rc=$rc secret-dependent reports=$n" | tee -a "$O"
[ $rc = 0 ] && [ "$n" = 0 ]
