#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# One command, every proof benchmark of the repository: it builds and calls the benches that exist, one heavy step at a
# time under scripts/capped, and prints one table per kind (scripts/bench/README.md).
#   scripts/bench/run.sh [--quick|--full] [--set <PQZ set>] [--only <kind,kind...>] [label]
# Defaults: --quick, set n2304-kmax4096, every kind, a label of date and commit. Results: scratchpad/bench/<label>/
# (git-ignored). The same label again resumes: a step that passed is not run again. Exit 1 if a step failed.
set -u
cd "$(dirname "$0")/../.." || exit 2
root=$PWD
KINDS="pqzl pqz-tax pqzl-sv pqzh ffi wallet pqz-pool pqz-wasm zether-pool zether pqz-pool-tax fndsa-multi"
usage() {
    sed -n '3,7s/^# \{0,1\}//p' scripts/bench/run.sh
    echo "kinds: $KINDS"
}
die() {
    echo "[bench] $*" >&2
    exit 2
}

mode=quick set=${PQZ_SET:-n2304-kmax4096} only=$KINDS label=
while [ $# -gt 0 ]; do
    case "$1" in
        --quick | --full) mode=${1#--} ;;
        --set | --only)
            [ $# -ge 2 ] || die "$1 needs a value"
            [ "$1" = --set ] && set=$2 || only=${2//,/ }
            shift
            ;;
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
label=${label:-$(date +%Y%m%d-%H%M%S)-$(git rev-parse --short=9 HEAD)}
[[ $label =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ ]] || die "label: letters, digits, . _ - only"
command -v python3 >/dev/null || die "python3 not found"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "python3 3.11 or newer needed"

if [ "$mode" = quick ]; then
    NP=3 NV=20 NADV=5 NGEN=3 NWALLET=3 NWASM=3
else
    NP=20 NV=200 NADV=40 NGEN=10 NWALLET=21 NWASM=10
fi
OUT=scratchpad/bench/$label
mkdir -p "$OUT"
# the crates' target directories hold one set at a time
if command -v flock >/dev/null; then
    exec 9>scratchpad/bench/.lock
    flock -n 9 || die "another scripts/bench/run.sh is running in this work tree"
fi
helper() { python3 -I scripts/bench/bench.py "$@"; }
helper meta "$OUT" "$mode" "$set" || exit 2

if systemd-run --user --scope --quiet true 2>/dev/null; then
    CAP=$root/scripts/capped
    mkdir -p "$HOME/.cache/r3-locks"
else
    CAP="env"
    echo "[bench] no systemd user scope here: steps run without scripts/capped's memory cap"
fi
unset CARGO_TARGET_DIR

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
build() { # <kind> <crate directory> <cargo arguments...>
    local kind=$1 dir=$2
    shift 2
    step "$kind" build "$dir" "$CAP" env CARGO_INCREMENTAL=0 cargo build --release --locked -j2 --target-dir target "$@" ||
        { skip "$kind" all "its build failed" && return 1; }
}
need() { # <kind> <tool...>
    local kind=$1 t
    shift
    for t in "$@"; do
        command -v "$t" >/dev/null || { skip "$kind" all "$t not found" && return 1; }
    done
}
wasm_target() { [ -d "$(rustc --print sysroot 2>/dev/null)/lib/rustlib/wasm32-unknown-unknown" ]; }
has_pqzh() { grep -q '^pqzh = true' "pqz-core/params/sets/$set/set.toml"; }
vendor_state=
vendored() { # <kind>: pqz-ffi and ua-rs read vendor/; the pinned sources are fetched once if they are missing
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

# the relations of pqz-core/pqzl/rust/src/bin/bench.rs, in the order of its bit mask
RELS=(R_REG R_TX R_BURN R_DS R_DR R_TX0 R_TXM1 R_TXM2 R_TXM4 R_TXM8 R_TXM1_0 R_TXM2_0 R_TXM4_0 R_TXM8_0 R_TXS R_TXS0
    R_TAX000 R_TAX001 R_TAX010 R_TAX011 R_TAX100 R_TAX101 R_TAX110 R_TAX111)
pqzl_rels() { # <kind> <first> <last>: one process per relation, so its peak memory is its own
    local i d=pqz-core/pqzl/rust
    need "$1" cargo || return 0
    build "$1" $d --no-default-features --features "sv,bench,set-$set" --bin bench || return 0
    for ((i = $2; i <= $3; i++)); do
        step "$1" "${RELS[i]}" $d "$CAP" env PQZ_VERIFY=fast target/release/bench $NP $NV $((1 << i))
    done
}
kind_pqzl() { pqzl_rels pqzl 0 15; }
kind_pqz_tax() { pqzl_rels pqz-tax 16 23; }

kind_pqzl_sv() { # calls scripts/capped itself; its label is a path from pqz-core/pqzl/sv/runs/
    need pqzl-sv clang wasm-ld-18 node || return 0
    step pqzl-sv all . env PQZ_SET="$set" CAPPED="$CAP" sh pqz-core/pqzl/sv/bench.sh "../../../../$OUT/sv" $NV $NGEN
}

kind_pqzh() {
    local d=pqz-core/pqzh/ligero r
    has_pqzh || { skip pqzh all "the set $set has no PQZH" && return 0; }
    need pqzh cargo || return 0
    build pqzh $d --features "set-$set" --bin ligero_bench || return 0
    for r in all txm; do
        step pqzh $r $d "$CAP" target/release/ligero_bench --rel $r --np $NP --nv $NV --nadv $NADV
    done
}

kind_ffi() {
    local d=pqz-core/ffi
    need ffi cargo && vendored ffi || return 0
    build ffi $d --no-default-features --features "pqzl-rust,set-$set,prove,test-hooks" --example ffi_bench || return 0
    step ffi all $d "$CAP" target/release/examples/ffi_bench $NV
}

kind_wallet() {
    local d=clients/ua-rs
    need wallet cargo && vendored wallet || return 0
    build wallet $d --no-default-features --features "pqz,pqz-set-$set" --example ua_bench || return 0
    step wallet all $d "$CAP" target/release/examples/ua_bench $NWALLET $NWALLET
}

# cases of pqz-core/research/prove-cost: 0 .. 61 the pool variants (MDS and P2 in turn), then every op 1-7 form
POOL_QUICK="2 4 34 42 46 50 54 60"
kind_pqz_pool() {
    local d=pqz-core/research/prove-cost i cases inputs=()
    has_pqzh || { skip pqz-pool all "the set $set has no pool" && return 0; }
    need pqz-pool cargo && vendored pqz-pool || return 0
    build pqz-pool $d --no-default-features --features "set-$set" --bin prove-cost || return 0
    mkdir -p "$OUT/pool"
    [ "$mode" = quick ] && cases=$POOL_QUICK || cases=$(seq 0 61)
    for i in $cases; do
        # shellcheck disable=SC2016
        step pqz-pool "case$i" $d "$CAP" sh -c \
            'target/release/prove-cost --emit "$1" "$2" >/dev/null && target/release/prove-cost --n "$3" --from "$1" --to "$1"' \
            sh "$i" "$root/$OUT/pool/case$i.bin" $NP
        [ -s "$OUT/pool/case$i.bin" ] && inputs+=(--input "$root/$OUT/pool/case$i.bin")
    done
    d=pqz-core/research/pool-gap
    build pqz-pool $d --no-default-features --features "set-$set" || return 0
    step pqz-pool verify $d "$CAP" target/release/pool-gap --dearest /dev/null $NV "${inputs[@]}"
}

kind_pqz_wasm() {
    local d=pqz-core/research/prove-cost w=target/wasm32-unknown-unknown/release/prove_cost.wasm
    has_pqzh || { skip pqz-wasm all "the harness has no build at $set" && return 0; }
    need pqz-wasm cargo node && vendored pqz-wasm || return 0
    wasm_target || { skip pqz-wasm all "rustup target wasm32-unknown-unknown not installed" && return 0; }
    build pqz-wasm $d --no-default-features --features "set-$set" --lib --target wasm32-unknown-unknown || return 0
    step pqz-wasm pool $d "$CAP" node run_wasm.mjs $w --n $NWASM --cases "${POOL_QUICK// /,}"
    # 62 PQZL Transfer, 78 PQZH Transfer
    [ "$mode" = quick ] && set -- --cases 62,78 || set -- --from 62
    step pqz-wasm ops $d "$CAP" node run_wasm.mjs $w --n $NWASM "$@"
}

kind_zether_pool() {
    local d=clients/zether-prover/pool ids="0 15 16 17 18" v why=
    [ "$mode" = quick ] || ids=
    need zether-pool cargo || return 0
    v=$(sed -n '/^name = "wasm-bindgen"$/{n;s/version = "\(.*\)"/\1/p;}' $d/Cargo.lock)
    export WASM_BINDGEN=${WASM_BINDGEN:-$(command -v wasm-bindgen || echo "$HOME/.cargo/bin/wasm-bindgen")}
    command -v node >/dev/null || why="node not found"
    [ "$("$WASM_BINDGEN" --version 2>/dev/null)" = "wasm-bindgen $v" ] || why="wasm-bindgen $v not found"
    wasm_target || why="rustup target wasm32-unknown-unknown not installed"
    [ "$CAP" != env ] || why="pool/bench.sh needs scripts/capped (systemd)"
    if [ -z "$why" ]; then
        # bench.sh calls scripts/capped itself, and refuses (exit 3) to time at a load of 6 or more
        # shellcheck disable=SC2086
        SKIP_RC="3:pool/bench.sh does not time at a 1-minute load of 6 or more" \
            step zether-pool all $d env BENCH_OUT="$root/$OUT/zether-pool" ./bench.sh --n $NP $ids
        return 0
    fi
    skip zether-pool wasm32 "$why"
    build zether-pool $d --features test-hooks --bin zether-pool-bench || return 0
    # shellcheck disable=SC2086
    step zether-pool native $d "$CAP" target/release/zether-pool-bench --n $NP $ids
}

kind_zether() { skip zether all "no bench in the repository: classical Zether (clients/zether-prover)"; }
kind_pqz_pool_tax() { skip pqz-pool-tax all "no bench in the repository: the pool's taxed payout, op 17"; }
kind_fndsa_multi() { skip fndsa-multi all "no bench in the repository: pqz-core/fndsa-multi"; }

for counting in 1 0; do
    for k in $only; do "kind_${k//-/_}"; done
done
helper report "$OUT"
