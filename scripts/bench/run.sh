#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# One command, every proof and key benchmark of the repository: it builds and calls the benches that exist, one heavy
# step at a time, and prints one table over every operation, then one per kind (scripts/bench/README.md).
#   scripts/bench/run.sh [--quick|--full|--smoke] [--set <PQZ set>] [--only <kind,kind...>] [--out <dir>]
#                        [--measure-gas] [label]
# Defaults: --quick, set n2304-kmax4096, every kind, a label of date and commit, results in scratchpad/bench/<label>/
# (git-ignored). The same label (or --out) again resumes: a step that passed is not run again. --smoke: one sample
# each, only to see that everything runs. --measure-gas: forge runs the gas tables' tests too. BENCH_CAPPED=1 / 0:
# each heavy step under scripts/capped / directly; unset: capped where systemd-run --user works. Exit 1 if a step failed.
set -u
cd "$(dirname "$0")/../.." || exit 2
root=$PWD
KINDS="pqz-ops pqz-pool pqz-wasm zether zether-pool wallet fndsa-multi pqzl pqz-tax pqzl-sv pqzh ffi"
usage() {
    sed -n '3,11s/^# \{0,1\}//p' scripts/bench/run.sh
    echo "kinds: $KINDS"
}
die() {
    echo "[bench] $*" >&2
    exit 2
}

mode=quick set=${PQZ_SET:-n2304-kmax4096} only=$KINDS label='' OUT='' gas=''
while [ $# -gt 0 ]; do
    case "$1" in
        --quick | --full | --smoke) mode=${1#--} ;;
        --set | --only | --out)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in --set) set=$2 ;; --only) only=${2//,/ } ;; --out) OUT=$2 ;; esac
            shift
            ;;
        --measure-gas) gas=1 ;;
        -h | --help) usage && exit 0 ;;
        -*) usage >&2 && die "unknown option $1" ;;
        *) [ -z "$label" ] && label=$1 || die "one label only" ;;
    esac
    shift
done
[[ $set =~ ^[a-z0-9-]+$ && -f pqz-core/params/sets/$set/set.toml ]] ||
    die "no such set: $set ($(cd pqz-core/params/sets && echo n*/))"
for k in $only; do
    [[ " $KINDS " = *" $k "* ]] || die "no such kind: $k (kinds: $KINDS)"
done
[ -z "$label" ] || [ -z "$OUT" ] || die "a label or --out, not both"
label=${label:-$(date +%Y%m%d-%H%M%S)-$(git rev-parse --short=9 HEAD)}
[[ $label =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ ]] || die "label: letters, digits, . _ - only"
command -v python3 >/dev/null || die "python3 not found"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "python3 3.11 or newer needed"

# proofs, verifies, of a slow prover, adversarial inputs, the C oracle's generic verifier, wallet items, wasm32 proofs and
# verifies, aggregates
case $mode in
    quick) NP=3 NV=20 NADV=5 NGEN=3 NWALLET=3 NWASM=3 NVWASM=5 NAGG=3 ;;
    full) NP=20 NV=200 NADV=40 NGEN=10 NWALLET=21 NWASM=10 NVWASM=20 NAGG=10 ;;
    # sv/bench.sh halves its verifies on wasm32
    smoke) NP=1 NV=1 NADV=1 NGEN=1 NWALLET=1 NWASM=1 NVWASM=1 NAGG=1 ;;
esac
OUT=${OUT:-scratchpad/bench/$label}
mkdir -p "$OUT/cases" scratchpad/bench && OUT=$(cd "$OUT" && pwd) || die "cannot write to $OUT"
# the crates' target directories hold one set at a time
if command -v flock >/dev/null; then
    exec 9>scratchpad/bench/.lock
    flock -n 9 || die "another scripts/bench/run.sh is running in this work tree"
fi

# scripts/capped needs a systemd user session; it is this repository's guard against a machine-wide out-of-memory kill
case "${BENCH_CAPPED:-}" in
    1) CAP=$root/scripts/capped ;;
    0) CAP=env why="BENCH_CAPPED=0" ;;
    "")
        if systemd-run --user --scope --quiet true 2>/dev/null; then
            CAP=$root/scripts/capped
        else
            CAP=env why="systemd-run --user does not work here"
        fi
        ;;
    *) die "BENCH_CAPPED is 0 or 1" ;;
esac
if [ "$CAP" = env ]; then
    how=direct
    echo "[bench] steps run directly, one at a time, without a memory cap ($why)"
else
    how=capped
    mkdir -p "$HOME/.cache/r3-locks"
    echo "[bench] steps run one at a time under scripts/capped (memory cap; BENCH_CAPPED=0 turns it off)"
fi
unset CARGO_TARGET_DIR

helper() { python3 -I scripts/bench/bench.py "$@"; }
helper meta "$OUT" "$mode" "$set" "$how" || exit 2

# every kind runs twice: a first pass that only counts its steps (M), then the real one
counting=1 M=0 N=0
step() { # <kind> <op> <directory> <command...>
    if [ $counting = 1 ]; then
        M=$((M + 1))
        return 0
    fi
    N=$((N + 1))
    helper step "$OUT" "$N/$M" "$@"
}
skip() { # <kind> <what> <reason>
    [ $counting = 1 ] || helper skip "$OUT" "$@"
}
BUILD=build
build() { # <kind> <crate directory> <cargo arguments...>; $BUILD names the step when a kind builds more than once
    local kind=$1 dir=$2
    shift 2
    step "$kind" "$BUILD" "$dir" "$CAP" env CARGO_INCREMENTAL=0 cargo build --release --locked -j2 "$@" ||
        { skip "$kind" all "its build failed ($BUILD)" && return 1; }
}
need() { # <kind> <tool...>
    local kind=$1 t
    shift
    for t in "$@"; do
        command -v "$t" >/dev/null || { skip "$kind" all "$t not found" && return 1; }
    done
}
wasm_target() { [ -d "$(rustc --print sysroot 2>/dev/null)/lib/rustlib/wasm32-unknown-unknown" ]; }
# why a wasm-bindgen package cannot be built and run here; nothing when it can. <crate directory>: its lock names the version
no_wasm() {
    local v
    v=$(sed -n '/^name = "wasm-bindgen"$/{n;s/version = "\(.*\)"/\1/p;}' "$1/Cargo.lock")
    if ! command -v node >/dev/null; then
        echo "node not found"
    elif [ "$("$WASM_BINDGEN" --version 2>/dev/null)" != "wasm-bindgen $v" ]; then
        echo "wasm-bindgen $v not found"
    elif ! wasm_target; then
        echo "rustup target wasm32-unknown-unknown not installed"
    fi
}
export WASM_BINDGEN=${WASM_BINDGEN:-$(command -v wasm-bindgen || echo "$HOME/.cargo/bin/wasm-bindgen")}
has_pqzh() { grep -q '^pqzh = true' "pqz-core/params/sets/$set/set.toml"; }
vendor_state=
vendored() { # <kind>: pqz-ffi, ua-rs and fndsa-multi read vendor/; the pinned sources are fetched once if they are missing
    [ $counting = 1 ] && return 0
    if [ -z "$vendor_state" ]; then
        vendor_state=ok
        scripts/vendor.sh check core >/dev/null 2>&1 || {
            echo "[bench] vendor/: fetching the pinned sources (scripts/vendor.sh install core)"
            scripts/vendor.sh install core >"$OUT/vendor.log" 2>&1 || vendor_state=missing
        }
    fi
    [ $vendor_state = ok ] || { skip "$1" all "vendor/ incomplete: scripts/vendor.sh install core" && return 1; }
}

# The cases of pqz-core/research/prove-cost at n2304-kmax4096: 0 to 61 the pool's variants (Cauchy matrix and P2 in turn),
# 62 to 91 the token's operations 1 to 7, 92 to 99 the taxed payment, 100 to 111 the pool's taxed payout. Another set has
# other numbers, so there every case runs.
POOL_QUICK="2 4 34 38 46 50 54 60 102 106 110" OPS_WASM_QUICK="62 64 66 67 68 71 78 80 82 93" POOL_WASM_QUICK="2 4 38 46 102"
PC=pqz-core/research/prove-cost PG=pqz-core/research/pool-gap
pqz_cases() { # <kind> <line of op_prove --groups> <quick cases, empty for all>
    local kind=$1 i cases
    has_pqzh || { skip "$kind" all "the harness has no build at $set" && return 0; }
    need "$kind" cargo && vendored "$kind" || return 0
    BUILD=build-prove build "$kind" $PC --no-default-features --features "set-$set" --target-dir target --bin op_prove || return 0
    BUILD=build-verify build "$kind" $PG --no-default-features --features "set-$set" --target-dir target --bin op_verify || return 0
    cases=$3
    if [ -z "$cases" ] || [ "$mode" = full ] || [ "$set" != n2304-kmax4096 ]; then
        # the counting pass may come before the first build: the default set's numbers then
        cases=$($PC/target/release/op_prove --groups 2>/dev/null | sed -n "$2p")
        [ -n "$cases" ] || { [ "$2" = 1 ] && cases="$(seq 0 61) $(seq 100 111)" || cases=$(seq 62 99); }
    fi
    for i in $cases; do
        # shellcheck disable=SC2016
        step "$kind" "case$i" . "$CAP" sh -c '"$1/op_prove" "$3" "$5" "$6" && "$2/op_verify" "$4" "$5/case$6.bin"' \
            sh $PC/target/release $PG/target/release $NP $NV "$OUT/cases" "$i"
    done
}
kind_pqz_ops() { pqz_cases pqz-ops 2 ""; }
kind_pqz_pool() { pqz_cases pqz-pool 1 "$POOL_QUICK"; }

kind_pqz_wasm() {
    local cases="$OPS_WASM_QUICK $POOL_WASM_QUICK"
    has_pqzh || { skip pqz-wasm all "the harness has no build at $set" && return 0; }
    need pqz-wasm cargo node && vendored pqz-wasm || return 0
    wasm_target || { skip pqz-wasm all "rustup target wasm32-unknown-unknown not installed" && return 0; }
    build pqz-wasm $PC --no-default-features --features "set-$set" --target-dir target --lib --target wasm32-unknown-unknown || return 0
    # no number: every case
    [ "$mode" != full ] && [ "$set" = n2304-kmax4096 ] || cases=
    # shellcheck disable=SC2086
    step pqz-wasm all $PC "$CAP" node op_bench.mjs target/wasm32-unknown-unknown/release/prove_cost.wasm $NWASM $NVWASM $cases
}

kind_zether() {
    local d=clients/zether-prover why
    need zether cargo || return 0
    build zether $d --target-dir target --example zether_bench || return 0
    step zether native $d "$CAP" target/release/examples/zether_bench $NP $NV
    why=$(no_wasm $d)
    [ -z "$why" ] || { skip zether wasm32 "$why" && return 0; }
    # the test-only `hazmat` build, in a target directory of its own: the shipped wasm refuses to prove (ARCH-POS-0013)
    BUILD=build-wasm32 build zether $d --features hazmat --target-dir target/bench-hazmat --lib --target wasm32-unknown-unknown ||
        return 0
    # shellcheck disable=SC2016
    step zether wasm32 $d "$CAP" sh -c '"$WASM_BINDGEN" --target nodejs --out-dir "$1" "$2" && node smoke/bench.cjs "$1/zether_prover.js" "$3" "$4"' \
        sh "$OUT/zether-pkg" target/bench-hazmat/wasm32-unknown-unknown/release/zether_prover.wasm $NP $NVWASM
}

kind_zether_pool() {
    local d=clients/zether-prover/pool ids="0 8 16 17 18" why smoke=
    [ "$mode" = full ] && ids=
    [ "$mode" = smoke ] && ids="0 18" smoke=1
    need zether-pool cargo || return 0
    why=$(no_wasm $d)
    if [ -z "$why" ]; then
        # bench.sh wraps its own steps, and refuses (exit 3) to time at a load of 6 or more
        # shellcheck disable=SC2086
        SKIP_RC="3:pool/bench.sh does not time at a 1-minute load of 6 or more" \
            step zether-pool all $d env BENCH_OUT="$OUT/zether-pool" CAPPED="$CAP" BENCH_SMOKE=$smoke ./bench.sh --n $NP $ids
        return 0
    fi
    skip zether-pool wasm32 "$why"
    build zether-pool $d --features test-hooks --target-dir target --bin zether-pool-bench || return 0
    # shellcheck disable=SC2086
    step zether-pool native $d "$CAP" target/release/zether-pool-bench --n $NP $ids
}

kind_wallet() {
    local d=clients/ua-rs sizes="8 64"
    [ "$mode" = full ] && sizes="8 64 256"
    need wallet cargo && vendored wallet || return 0
    BUILD=build-pqz build wallet $d --no-default-features --features "pqz,pqz-set-$set" --target-dir target --example ua_bench &&
        step wallet proofs-and-signatures $d "$CAP" target/release/examples/ua_bench $NWALLET $NWALLET
    BUILD=build-app build wallet $d --no-default-features --features app-core --target-dir target --example app_bench || return 0
    # shellcheck disable=SC2086
    step wallet app-keys $d "$CAP" target/release/examples/app_bench $NWALLET $sizes
}

kind_fndsa_multi() {
    local d=pqz-core/fndsa-multi n counts="1 16 128"
    [ "$mode" = full ] && counts="1 16 128 1024"
    [ "$mode" = smoke ] && counts="1 16"
    need fndsa-multi cargo && vendored fndsa-multi || return 0
    build fndsa-multi $d --features prove --target-dir target --example fndsa_multi_bench || return 0
    for n in $counts; do
        step fndsa-multi "n$n" $d "$CAP" target/release/examples/fndsa_multi_bench $NAGG $NV "$n"
    done
}

# the relations of pqz-core/pqzl/rust/src/bin/bench.rs, in the order of its bit mask
RELS=(R_REG R_TX R_BURN R_DS R_DR R_TX0 R_TXM1 R_TXM2 R_TXM4 R_TXM8 R_TXM1_0 R_TXM2_0 R_TXM4_0 R_TXM8_0 R_TXS R_TXS0
    R_TAX000 R_TAX001 R_TAX010 R_TAX011 R_TAX100 R_TAX101 R_TAX110 R_TAX111)
pqzl_rels() { # <kind> <first> <last>: one process per relation, so its peak memory is its own
    local i d=pqz-core/pqzl/rust
    need "$1" cargo || return 0
    build "$1" $d --no-default-features --features "sv,bench,set-$set" --target-dir target --bin bench || return 0
    for ((i = $2; i <= $3; i++)); do
        step "$1" "${RELS[i]}" $d "$CAP" env PQZ_VERIFY=fast target/release/bench $NP $NV $((1 << i))
    done
}
kind_pqzl() { pqzl_rels pqzl 0 15; }
kind_pqz_tax() { pqzl_rels pqz-tax 16 23; }

kind_pqzl_sv() { # calls scripts/capped itself; its label is a path from pqz-core/pqzl/sv/runs/
    local at
    need pqzl-sv clang wasm-ld-18 node || return 0
    at=$(python3 -c 'import os, sys; print(os.path.relpath(*sys.argv[1:]))' "$OUT/sv" pqz-core/pqzl/sv/runs)
    # it halves its verifies on wasm32
    step pqzl-sv all . env PQZ_SET="$set" CAPPED="$CAP" sh pqz-core/pqzl/sv/bench.sh "$at" $((NV > 1 ? NV : 2)) $NGEN
}

kind_pqzh() {
    local d=pqz-core/pqzh/ligero r
    has_pqzh || { skip pqzh all "the set $set has no PQZH" && return 0; }
    need pqzh cargo || return 0
    build pqzh $d --features "set-$set" --target-dir target --bin ligero_bench || return 0
    for r in all txm; do
        step pqzh $r $d "$CAP" target/release/ligero_bench --rel $r --np $NP --nv $NV --nadv $NADV
    done
}

kind_ffi() {
    local d=pqz-core/ffi
    need ffi cargo && vendored ffi || return 0
    build ffi $d --no-default-features --features "pqzl-rust,set-$set,prove,test-hooks" --target-dir target --example ffi_bench ||
        return 0
    step ffi all $d "$CAP" target/release/examples/ffi_bench $NV
    # the C oracle behind the same ABI: its arena, reserved and used; one sample, only the arena lines are read
    command -v clang >/dev/null || {
        skip ffi c-arena "clang not found"
        return 0
    }
    BUILD=build-c build ffi $d --no-default-features --features "pqzl-c,set-$set,prove,test-hooks" --target-dir target/bench-c \
        --example ffi_bench || return 0
    step ffi c-arena $d "$CAP" target/bench-c/release/examples/ffi_bench 1
}

# the gas tables' own tests (ci.yml's step "SDK gas pins"): a pass means forge measures what the tables hold
measure_gas() {
    [ "$set" = n2304-kmax4096 ] || { skip gas forge "the other sets' gas is measured on CI only" && return 0; }
    PATH=$PATH:$HOME/.foundry/bin # where Foundry's installer puts it
    need gas forge && vendored gas || return 0
    # shellcheck disable=SC2016
    step gas forge smartcontracts/evm "$CAP" sh -c 'rc=0
        forge test --match-path "{test/gas/*.t.sol,test/pqchat/PqChatSdkGas.t.sol}" || rc=1
        forge test --match-path "test/zether/pool/*.t.sol" --match-test test_sdkGas_ || rc=1
        forge test --match-path test/pqz/pool/PqzPoolGas.t.sol --match-test test_gas_ || rc=1
        exit $rc'
}

for counting in 1 0; do
    for k in $only; do "kind_${k//-/_}"; done
    [ -z "$gas" ] || measure_gas
done
helper report "$OUT"
