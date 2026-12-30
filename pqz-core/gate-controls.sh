#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Negative controls of the gate's own scripts (review 3w u3-1, u5-1): each script must exit non-zero when one of its
# checks fails, and 0 when all pass. ffi/run.sh and fuzz/run.sh run against stub tools (cargo, node, strings, clang,
# the fuzz binary) in a temporary directory, so nothing is built; pqz_kat.py's file list runs on a temporary file;
# params/sets/test_gen_set.py: the set generator's and make.sh's controls on temporary copies (core-l0 T1b; about a
# minute; needs the vendor/ groups kat and research).
#   sh pqz-core/gate-controls.sh          -> one line per control; exit 1 if any control gives the wrong status
# CTL_FFI / CTL_FUZZ: another copy of ffi/run.sh / fuzz/run.sh in the same directory (the mutant run: the scripts
# before the fix must give BAD lines)
# Seconds, no build: no scripts/capped needed.
set -u
cd "$(dirname "$0")"
NODE=$(command -v node) # the real one (the controls' PATH has a stub node first)
T=$(mktemp -d)
trap 'rm -rf "$T" ffi/target/ctl ffi/target/ctl-wasm build/fuzz-ctl; rm -f ffi/runs/ctl-* fuzz/runs/ctl-*' EXIT
mkdir -p "$T/bin"
# cargo: `build` makes the cdylib and the wasm32 module, `test` with PQZ_FFI_DIGESTS writes the native digests, `tree` names the backend
# and falcon-rs's resolved features, the signer's (CTL_FALCON_STD=1: `std` on 0.4.0); CTL_CARGO_FAIL=<subcommand> makes that one exit 1
cat >"$T/bin/cargo" <<'EOF'
#!/bin/sh
for a; do case $a in build | test | tree | clippy | run) c=$a; break ;; esac; done
case $c in
  build) W=$CARGO_TARGET_DIR/wasm32-unknown-unknown/release
    mkdir -p "$CARGO_TARGET_DIR/release" "$W" && : > "$CARGO_TARGET_DIR/release/libpqz_ffi.so" && : > "$W/pqz_ffi_wasm.wasm" ;;
  test) [ -n "${PQZ_FFI_DIGESTS:-}" ] && echo '{"d": 1}' > "$PQZ_FFI_DIGESTS" ;;
  tree) echo 'pqz-ffi feature "pqzl-rust"'
    echo 'falcon-rs v0.3.1 (vendor)|fpemu'
    [ "${CTL_FALCON_STD:-0}" = 1 ] && echo 'falcon-rs v0.4.0 (vendor)|fpemu,round3,std' || echo 'falcon-rs v0.4.0 (vendor)|fpemu,round3' ;;
esac
[ "${CTL_CARGO_FAIL:-}" != "$c" ]
EOF
# node: the wasm32 digests (CTL_WASM_DIFF=1: another line)
printf '#!/bin/sh\n[ "${CTL_WASM_DIFF:-0}" = 1 ] && echo %s || echo %s\n' "'{\"d\": 2}'" "'{\"d\": 1}'" >"$T/bin/node"
# strings: the library's strings (CTL_HOOKS=1: a test hook name in the production cdylib)
printf '#!/bin/sh\n[ "${CTL_HOOKS:-0}" = 1 ] && echo TEST_ARENA_MB\nexit 0\n' >"$T/bin/strings"
# clang: an executable that exits 0
printf '#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\nprintf "#!/bin/sh\\nexit 0\\n" > "$2" && chmod +x "$2"\n' >"$T/bin/clang"
for t in readelf llvm-nm-18; do printf '#!/bin/sh\nexit 0\n' >"$T/bin/$t"; done
# nm: the cdylib's C ABI exports, pqz_ffi.h's seven (CTL_SYMS=1: pqz_pool_rows missing)
cat >"$T/bin/nm" <<'EOF'
#!/bin/sh
case "$*" in *--defined-only*)
  echo "0000000000000d00 T pqz_fndsa_multi"
  echo "0000000000000e00 T pqz_fndsa_multi_max_input"
  echo "0000000000000f00 T pqz_fndsa_verify"
  echo "0000000000001000 T pqz_max_input"
  [ "${CTL_SYMS:-0}" = 1 ] || echo "0000000000001100 T pqz_pool_rows"
  echo "0000000000001200 T pqz_precompile"
  echo "0000000000001300 T pqz_precompile_bytes" ;;
esac
exit 0
EOF
chmod +x "$T/bin"/*
P=$T/bin:$PATH
bad=0
ctl() { # ctl <expected status 0|1> <label> [VAR=value…] <cmd…>
    want=$1 lab=$2
    shift 2
    env PATH="$P" PQZ_BUILD_TAG=ctl "$@" >"$T/out" 2>&1
    got=$?
    [ $got != 0 ] && got=1
    if [ $got = "$want" ]; then echo "ok   $lab (exit $got)"; else
        echo "BAD  $lab: exit $got, want $want"
        tail -5 "$T/out"
        bad=1
    fi
}
F=${CTL_FFI:-ffi/run.sh}
ctl 0 "ffi/run.sh, every check passes" sh $F ctl
ctl 1 "ffi/run.sh, cargo test fails (part ffi/test)" CTL_CARGO_FAIL=test sh $F ctl
ctl 1 "ffi/run.sh, cargo build fails (part ffi/native)" CTL_CARGO_FAIL=build sh $F ctl
ctl 1 "ffi/run.sh, clippy fails (part ffi/native)" CTL_CARGO_FAIL=clippy sh $F ctl
ctl 1 "ffi/run.sh, test hooks in the production cdylib" CTL_HOOKS=1 sh $F ctl
ctl 1 "ffi/run.sh, native != wasm32" CTL_WASM_DIFF=1 sh $F ctl
ctl 1 "ffi/run.sh, a C ABI export missing (part ffi/native)" CTL_SYMS=1 sh $F ctl
ctl 1 "ffi/run.sh, falcon-rs features not the signer's (part ffi/native)" CTL_FALCON_STD=1 sh $F ctl
ctl 1 "ffi/run.sh, the bench fails (part ffi/bench)" CTL_CARGO_FAIL=run sh $F ctl
# fuzz/run.sh: a stub fuzz binary (CTL_FUZZ_RC: its status; CTL_FINDING=1: an oracle's FINDING line) and seeds.py's
# honest input file
B=build/fuzz-ctl
mkdir -p $B
# the same stub under every target name that run.sh takes (pqz-pool L1 Task 25: one per pool op, 8 ... 12 and 14, and
# the pool self-test's pool_op15, op 13 until the owner's numbering of 2026-12-08; the Merkle hash plan's Task 8: op 13's
# pool_merkle and the Falcon export's fndsa, Tasks 7 and 7c; the taxed payment's pool_op17 and tax_op16; the
# second auditor's aud2_op18, aud2_op19 and pool_op20 ... pool_op22; fndsa_multi). With PQZ_FUZZ_OBSERVE (run.sh's
# pool_op15_seed_digest replay) the stub reports what the real callback would: the input 0f00000000, two PQZ_FFI_OK
# statuses and two copies of the design set's digest (CTL_NO_OBS=1: it exits 0 and reports nothing)
TARGETS="pool_op8 pool_op9 pool_op10 pool_op11 pool_op12 pool_op14 pool_op15 pool_op17 pool_op20 pool_op21 pool_op22 tax_op16 aud2_op18 aud2_op19 pool_merkle fndsa fndsa_multi"
D=$(python3 -I -c "import json, sys; print(json.load(open(sys.argv[1]))['digest'][2:])" ../smartcontracts/vectors/pqz-pool/n2304-kmax4096/selftest.json)
for t in precompile $TARGETS; do
    cat >$B/$t <<EOF
#!/bin/sh
[ "\${CTL_FINDING:-0}" = 1 ] && echo "pqz-fuzz FINDING ($t): control" >&2
[ -n "\${PQZ_FUZZ_OBSERVE:-}" ] && [ "\${CTL_NO_OBS:-0}" != 1 ] && echo "0f00000000 0 0 $D $D" >>"\$PQZ_FUZZ_OBSERVE"
exit \${CTL_FUZZ_RC:-0}
EOF
    chmod +x $B/$t
done
# seeds.py's stub: the honest input files and pool_op15's four-zero-byte seed
cat >"$T/bin/python3" <<EOF
#!/bin/sh
case "\$*" in *seeds.py*) : > "$(pwd)/$B/honest.bin"; : > "$(pwd)/$B/pool_honest.bin"
  mkdir -p "$(pwd)/$B/seeds/pool_op15" && printf '\\000\\000\\000\\000' > "$(pwd)/$B/seeds/pool_op15/vec-000"; exit 0 ;; esac
exec $(command -v python3) "\$@"
EOF
chmod +x "$T/bin/python3"
ctl 0 "fuzz/run.sh, a clean run" sh ${CTL_FUZZ:-fuzz/run.sh} precompile 1 ctl
ctl 1 "fuzz/run.sh, the fuzz binary exits 77" CTL_FUZZ_RC=77 sh ${CTL_FUZZ:-fuzz/run.sh} precompile 1 ctl
ctl 1 "fuzz/run.sh, a pqz-fuzz FINDING line" CTL_FINDING=1 sh ${CTL_FUZZ:-fuzz/run.sh} precompile 1 ctl
for t in $TARGETS; do
    ctl 0 "fuzz/run.sh $t, a clean run" sh ${CTL_FUZZ:-fuzz/run.sh} $t 1 ctl
    ctl 1 "fuzz/run.sh $t, a pqz-fuzz FINDING line" CTL_FINDING=1 sh ${CTL_FUZZ:-fuzz/run.sh} $t 1 ctl
    ctl 1 "fuzz/run.sh $t, the fuzz binary exits 77" CTL_FUZZ_RC=77 sh ${CTL_FUZZ:-fuzz/run.sh} $t 1 ctl
done
# pool_op15_seed_digest (pqz-pool Merkle hash plan Task 0): the same seed, the binary exits 0, no observation
ctl 1 "fuzz/run.sh pool_op15, the replay's observation suppressed" CTL_NO_OBS=1 sh ${CTL_FUZZ:-fuzz/run.sh} pool_op15 1 ctl
# pqz_kat.py: another writer's file passes as such, an unknown file still fails
V=../smartcontracts/vectors/pqz
echo '{}' >"$T/verdict.json"
echo '{}' >"$T/unknown.json"
ctl 0 "pqz_kat.py, verdict.json (another writer's)" python3 -I -c "import importlib.util as u, sys
s = u.spec_from_file_location('k', '$V/pqz_kat.py'); k = u.module_from_spec(s); s.loader.exec_module(k)
sys.exit(1 if k.check_files(['$T/verdict.json'], print) else 0)"
ctl 1 "pqz_kat.py, an unknown extra file" python3 -I -c "import importlib.util as u, sys
s = u.spec_from_file_location('k', '$V/pqz_kat.py'); k = u.module_from_spec(s); s.loader.exec_module(k)
sys.exit(1 if k.check_files(['$T/unknown.json'], print) else 0)"
# replay_wasm.mjs (cx A-7): a vector directory without negative.json, or with no / empty split_rows, is refused by name
# before any replay (the module path is never read)
for v in none nofield empty; do
    mkdir -p "$T/vec-$v"
    case $v in nofield) echo '{"rows": []}' >"$T/vec-$v/negative.json" ;; empty) echo '{"split_rows": []}' >"$T/vec-$v/negative.json" ;; esac
    ctl 1 "replay_wasm.mjs, split negatives: $v" sh -c "'$NODE' ffi/vectors/replay_wasm.mjs '$T/no.wasm' '$T/vec-$v' 2>&1 | grep 'no split_rows' >&2 && exit 1; exit 0"
done
# wallet-wasm/strip-exports.mjs (cx A-10): the build line names the stripped module's sha256, the digest an application
# pins; a hand-built module with the wallet's exports and one more (stripped)
"$NODE" -e '
const fs = require("node:fs");
const names = ["input_ptr", "input_cap", "out_ptr", "pk_bytes", "check_recipient", "check_auditor", "public_key", "pqz_precompile"];
const s = (id, b) => [id, b.length, ...b];
const str = (x) => [x.length, ...Buffer.from(x)];
const ex = [names.length + 1, ...str("memory"), 2, 0, ...names.flatMap((n, i) => [...str(n), 0, i])];
const code = [names.length, ...names.flatMap(() => [2, 0, 0x0b])];
fs.writeFileSync(process.argv[1], Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, ...s(1, [1, 0x60, 0, 0]),
  ...s(3, [names.length, ...names.map(() => 0)]), ...s(5, [1, 0, 1]), ...s(7, ex), ...s(10, code)]));
' "$T/wallet-in.wasm"
ctl 0 "strip-exports.mjs, the build line names the module's sha256" sh -c "'$NODE' ffi/wallet-wasm/strip-exports.mjs '$T/wallet-in.wasm' '$T/wallet.wasm' > '$T/strip.out' && cat '$T/strip.out' && grep -qF \"sha256 \$(sha256sum < '$T/wallet.wasm' | cut -c1-64)\" '$T/strip.out'"
# the set generator, ks_check.py and make.sh (codegen with a docker stub): one line per control inside
ctl 0 "params/sets/test_gen_set.py, every control sees its failure" python3 -I params/sets/test_gen_set.py
echo "gate-controls: $([ $bad = 0 ] && echo ok || echo FAIL)"
exit $bad
