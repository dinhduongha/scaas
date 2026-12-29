#!/bin/sh
# One driver for every parameter set (owner 2026-10-21: one input file per set, one generic generator / driver):
#   pqz-core/params/sets/make.sh <set> <step> [step ...]     or     make.sh <set> all
# Steps (each runnable alone; `all` runs them in this order and stops at the first failing step, printing its name and
# log; a step the set does not have is printed as "skipped (reason)"):
#   specs   gen_set.py <set>: the 42 LaZer codegen specs, pqz_set.h, rust/set.rs, set.json, PqzSet.sol, the crates'
#           per-set feature lists                                                       (stdlib, seconds)
#   e_s1    lattice-estimator check of every spec (pqzl/params/n-study/e_s1_n.sage, pinned Sage image): MSIS beta,
#           hiding MLWE uSVP and dual_hybrid >= 450 -> <set>/e-s1.txt (only a complete run whose check passes replaces
#           it); every spec's pqz_delta / kmlwe_min must be set.toml's: if not (or missing), stop and print the values to
#           put into set.toml                                                                      (heavy, capped)
#   codegen LaZer 3330e48 codegen of the 42 specs into <set>/.codegen/, moved to <set>/pqz_<rel>_params.h and
#           <set>/codegen.txt only when all 42 succeed and ks_check.py passes on the new headers (a failure leaves the
#           committed headers untouched); a set with
#           `frozen = true` (none since 2026-10-25; was n2048-kmax1024) is compared byte for byte instead -> <set>/codegen-check.txt (capped)
#   rust    pqzl/params/to_rust.py <set>: the headers' Rust form <set>/rust/<rel>.rs and the crate's params/mod.rs
#   e_s0    e_s0_set.py: the set's budget checks, exactness of the norm proofs per relation, FS rounds -> <set>/e-s0.txt
#   kat     the upstream LaZer golden arithmetic KAT at the set's q (pqzl/kat/build-lazer-dump.sh, docker, x86-64-v3)
#           -> <set>/lazer-3330e48-kat.json (+ -build.txt), then pqz-core = upstream (pqzl/kat/check.py)
#   fixtures the cheating fixtures the Rust suite reads (pqzl/rust/tests/fixtures/cheating/export.sh -> <set>/)  (capped)
#   vectors pqz-ffi/vectors/run.sh write (PQZ_SET=<set>): smartcontracts/vectors/pqz[/<set>]   (not for core_only)
#   sol     forge build of <set>/PqzSet.sol in a scratch project <set>/.solcheck (the contracts' file is untouched);
#           PQZ_SOL_INSTALL=1 also copies it to smartcontracts/evm/src/pqz/PqzSet.sol, the contracts' set (gen_set.py
#           --check wants n2304-kmax4096's committed there; another set's contracts: smartcontracts/evm/script/pqz/
#           at-set.sh <set>). Run after `vectors`: PqzSet.sol carries the self-test / probe hashes of the set's
#           vectors (`specs` again first)                                                      (not for core_only)
#   gate    PQZ_SET=<set> pqz-core/gate.sh (run alone; label = the set, an interrupted gate resumes)
# Environment: PQZ_PARTS = relation names: e_s1 and codegen make and keep only these specs' parts (<set>/.e-s1/, <set>/.codegen/)
# and write no record; a later run without it makes the rest and assembles the whole set. PQZ_TOOLS = a directory with the pinned checkouts lk (leaky-LWE-Estimator 0a9caf8), le
# (lattice-estimator 53da598), lz (LaZer 3330e48) (e_s1, codegen); unset: the vendor/ packages of the same commits
# (ARCH-POS-0024: scripts/vendor.sh install kat research). Either way each must be a clean checkout at its pin or the step is
# refused (the records name the pins; the step prints which checkout it used); PQZ_WORK = a work directory for the KAT build
# (LaZer / HEXL clones, the static lazer_dump; never committed). Heavy steps run under scripts/capped (never wrap
# this script in timeout); docker containers carry their own --memory / --cpus. No timing is measured here.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
CORE=$(cd "$HERE/../.." && pwd)
REPO=$(cd "$CORE/.." && pwd)
CAP="$REPO/scripts/capped"
[ -z "${CAPPED_SCOPE:-}" ] || CAP=env # already inside capped: the steps run in its slot, a second one would wait for it
IMG=sagemath/sagemath@sha256:4f5589eb6c565949a006f8665de2876b8414410daf5ac554f4434a15d4f3d528 # tag 10.7
[ $# -ge 2 ] || {
    sed -n '2,27p' "$0"
    exit 2
}
S=$1
shift
D=$HERE/$S
[ -f "$D/set.toml" ] || {
    echo "make.sh: no $D/set.toml" >&2
    exit 2
}
RELS="reg tx tx0 txs txs0 burn ds dr txm2 txm20 txm4 txm40 txm8 txm80 txm16 txm160 tax000 tax001 tax010 tax011 tax100 tax101 tax110 tax111"
RELS="$RELS aud2m10 aud2m11 aud2m20 aud2m21 aud2m40 aud2m41 aud2m80 aud2m81 aud2s0 aud2s1 aud2t000 aud2t001 aud2t010 aud2t011 aud2t100 aud2t101 aud2t110 aud2t111" # the second auditor's
tomlget() { python3 -I -c "import tomllib, sys; t = tomllib.load(open(sys.argv[1], 'rb')); print(t.get(sys.argv[2], ''))" "$D/set.toml" "$1"; }
CORE_ONLY=$(tomlget core_only)
FROZEN=$(tomlget frozen)
# tool lk|le|lz: its checkout, PQZ_TOOLS/<name> or the vendor/ package
tool() {
    if [ -n "${PQZ_TOOLS:-}" ]; then
        echo "$(cd "$PQZ_TOOLS" && pwd)/$1"
        return
    fi
    case $1 in
        lk) echo "$REPO/vendor/leaky-LWE-Estimator-0a9caf8" ;;
        le) echo "$REPO/vendor/lattice-estimator-53da598" ;;
        lz) echo "$REPO/vendor/lazer-3330e48" ;;
    esac
}
# the pinned commit of each tool (the records name these: LE_COMMIT / LK_COMMIT of e_s1, codegen.txt's LaZer line)
pin() { case $1 in lk) echo 0a9caf8bf0f80097724e0c6147194c52c6b90f86 ;; le) echo 53da5982597709ba0fdf94ea37a84d822310fd84 ;;
lz) echo 3330e487228f633eceb322807b13a596b516770f ;; esac }
# the tool's checkout, PQZ_TOOLS or vendor/ (core-l0 PQP-0005; Fable A-4, cx A-5: the vendor/ packages too, which carry their
# one-commit .git): at its pin and clean, else refused, and so is a checkout git cannot read, so a record never names a pin
# its run did not use; the step's output names the checkout (path-free: its source, the tool and its commit)
tools() {
    src=${PQZ_TOOLS:+PQZ_TOOLS}
    src=${src:-vendor}
    [ -d "$(tool "$1")" ] || {
        echo "no $1 checkout at $(tool "$1") (see the header)" >&2
        return 1
    }
    if ! c=$(git -C "$(tool "$1")" rev-parse HEAD 2>/dev/null) || ! st=$(git -C "$(tool "$1")" status --porcelain 2>/dev/null); then
        echo "$src $1: git cannot read the checkout: refused" >&2
        return 1
    fi
    if [ "$c" != "$(pin "$1")" ] || [ -n "$st" ]; then
        echo "$src $1: commit ${c:-none} (or local changes), not the pin $(pin "$1"): refused" >&2
        return 1
    fi
    echo "$src $1: $(echo "$c" | cut -c1-7), clean (the pin)"
}

step_specs() { python3 -I "$HERE/gen_set.py" "$S"; }

# `part_key <spec> <file>...`: what a kept per-spec result stands for: the image, the tools' pins, the spec and the scripts
part_key() { { echo "$IMG" && pin lk && pin le && pin lz && cat "$@"; } | sha256sum | cut -c1-64; }

# e_s1: every spec through e_s1_n.sage, one container a spec, then the agreement with set.toml. A finished spec is kept in
# <set>/.e-s1/ under its key and not run again (a stopped run resumes); the record is the parts in order, their SUMMARY last
step_e_s1() {
    tools lk && tools le && tools lz || return 1
    E=$D/.e-s1
    mkdir -p "$E"
    for r in ${PQZ_PARTS:-$RELS}; do
        key=$(part_key "$D/${r}_params.sage" "$CORE"/pqzl/params/n-study/e_s1_n.sage "$CORE"/pqzl/params/codegen/*.sage)
        [ -f "$E/$r.key" ] && [ "$(cat "$E/$r.key")" = "$key" ] && continue
        "$CAP" docker run --rm --tmpfs /w --network none --memory 5g --cpus 2 -e PYTHONPATH=/le -e LE_COMMIT=53da5982597709ba0fdf94ea37a84d822310fd84 \
            -e LK_COMMIT=0a9caf8bf0f80097724e0c6147194c52c6b90f86 -e PYTHONUNBUFFERED=1 -v "$(tool le)":/le:ro -v "$(tool lz)/third_party":/lz/third_party:ro \
            -v "$CORE/pqzl/params/n-study":/p:ro -v "$CORE/pqzl/params":/params:ro -v "$D":/set:ro --entrypoint /bin/sh "$IMG" -c \
            "cp -r /params/codegen /w/ && ln -s /lz/third_party /w/third_party && cp /p/*.sage /w/ &&
     cd /w/codegen && sage /w/e_s1_n.sage /set/${r}_params.sage" >"$E/$r.txt" 2>"$E/$r.err" || return 1
        rm -f "$E/$r.err" # the estimator's stderr (kept only when the run fails)
        echo "$key" >"$E/$r.key"
        echo "$(date +%H:%M) e_s1 $S $r: $(grep '^=>' "$E/$r.txt" | cut -d: -f2-)"
    done
    [ -z "${PQZ_PARTS:-}" ] || return 0
    { for r in $RELS; do sed '/^SUMMARY$/,$d' "$E/$r.txt" | sed '$d'; done && printf '\nSUMMARY\n' &&
        for r in $RELS; do sed '1,/^SUMMARY$/d' "$E/$r.txt"; done; } >"$D/.e-s1.txt.new"
    # the committed e-s1.txt is replaced only by a complete run that passes the check (review R2-C8)
    python3 -I - "$D" "$(echo $RELS | wc -w)" <<'EOF' && mv "$D/.e-s1.txt.new" "$D/e-s1.txt"
import os, re, sys, tomllib
d = sys.argv[1]
t = tomllib.load(open(os.path.join(d, "set.toml"), "rb"))
got = re.findall(r"^=> \S*?(\w+)_params\.sage: pqz_delta = ([\d.]+), kmlwe_min = (\d+)", open(os.path.join(d, ".e-s1.txt.new")).read(), re.M)
deltas, kmlwes = {float(x[1]) for x in got}, {int(x[2]) for x in got}
if len(got) != int(sys.argv[2]):
    sys.exit(f"e_s1: {len(got)} of {sys.argv[2]} specs have a result line (see .e-s1.txt.new)")
want = (min(deltas), max(kmlwes))  # one set-wide value: the smallest pqz_delta and the largest rank any spec needs
if (t.get("pqz_delta"), t.get("kmlwe_min")) != want:
    sys.exit(f"e_s1: set.toml must say pqz_delta = {want[0]}, kmlwe_min = {want[1]} (per spec: {got}); "
             "edit set.toml, then rerun from specs")
print(f"e_s1: every spec meets beta >= 450 at set.toml's pqz_delta {want[0]}, kmlwe_min {want[1]}")
EOF
}

# codegen: LaZer's codegen per spec (as the earlier per-set regen.sh, now set-generic)
step_codegen() {
    tools lz || return 1
    LZ=$(cd "$(tool lz)" && pwd)
    [ "$(git -C "$LZ" rev-parse HEAD)" = 3330e487228f633eceb322807b13a596b516770f ] || {
        echo "LaZer must be at 3330e48" >&2
        return 1
    }
    # a finished header is kept in <set>/.codegen/ under its key and not made again (a stopped run resumes)
    O=$D/.codegen
    mkdir -p "$O"
    rc=0
    {
        echo "LaZer $(git -C "$LZ" rev-parse HEAD); image $IMG; set $S"
        for r in ${PQZ_PARTS:-$RELS}; do
            key=$(part_key "$D/${r}_params.sage" "$CORE"/pqzl/params/codegen/*.sage)
            [ -f "$O/$r.key" ] && [ "$(cat "$O/$r.key")" = "$key" ] ||
                {
                    rm -f "$O/$r.key"
                    "$CAP" docker run --rm --tmpfs /w --network none --memory 2g --cpus 1 -v "$LZ/third_party":/lz/third_party:ro \
                        -v "$CORE/pqzl/params/codegen":/lz/codegen:ro -v "$D/${r}_params.sage":/lz/params.sage:ro --entrypoint /bin/sh "$IMG" -c \
                        'cp -r /lz/codegen /w/ && ln -s /lz/third_party /w/third_party && cd /w/codegen && sage lnp-tbox-codegen.sage /lz/params.sage' \
                        >"$O/pqz_${r}_params.h" 2>"$O/$r.err" && echo "$key" >"$O/$r.key"
                } || rc=1
            : >>"$O/$r.err" # (none for a kept header)
            echo "== $r: $(wc -c <"$O/pqz_${r}_params.h") B, sha256 $(sha256sum <"$O/pqz_${r}_params.h" | cut -c1-16)"
            sed -n -e '3,5p' -e '/^\/\/ Proof size/{n;p}' "$O/pqz_${r}_params.h" | sed 's/^/   /'
            grep -v -e 'rop: ' -e '^\[capped\]' "$O/$r.err" | sed 's/^/   stderr: /' | head -20 # (capped's slot line is not the tool's)
            rm -f "$O/$r.err"
            if [ "$FROZEN" = True ]; then
                if cmp -s "$O/pqz_${r}_params.h" "$D/pqz_${r}_params.h"; then echo "   identical to the frozen header"; else
                    echo "   DIFFERENT from the frozen header"
                    rc=1
                fi
            fi
        done
        echo "codegen rc=$rc"
    } >"$O/codegen.txt" 2>&1
    [ -z "${PQZ_PARTS:-}" ] || return $rc
    if [ "$FROZEN" = True ]; then
        cp "$O/codegen.txt" "$D/codegen-check.txt"
        rm -rf "$O"
    elif [ $rc = 0 ]; then
        # the new headers' knowledge-soundness side conditions before they replace the committed ones (core-l0 F-PQP-1);
        # a failing move fails the step (core-l0 PQP-0009)
        if ! python3 -I "$HERE/ks_check.py" "$O" >"$O/ks_check.txt" 2>&1; then
            cat "$O/ks_check.txt" >&2
            echo "codegen: ks_check fails on the new headers: the committed headers are unchanged; outputs in $O" >&2
            rc=1
        elif ! install_codegen; then
            rc=1
        fi
    else
        echo "codegen failed: the committed headers are unchanged; outputs in $O (codegen.txt)" >&2
    fi
    return $rc
}

# the new headers and codegen.txt into the set as one unit (cx A-6): the committed ones copied aside first; a move that
# fails part way puts every one of them back, so the set never mixes two runs
install_codegen() {
    PREV=$D/.codegen-prev
    rm -rf "$PREV" && mkdir "$PREV" && cp -p "$D"/pqz_*_params.h "$D/codegen.txt" "$PREV/" || {
        echo "codegen: setting the committed headers aside failed: nothing installed; outputs in $O" >&2
        rm -rf "$PREV"
        return 1
    }
    if mv "$O"/pqz_*_params.h "$O/codegen.txt" "$D/"; then
        rm -rf "$PREV" "$O"
        return 0
    fi
    if cp -p "$PREV"/* "$D/"; then
        rm -rf "$PREV"
        echo "codegen: moving the new headers into $D failed: the committed headers and codegen.txt restored" >&2
    else
        echo "codegen: moving the new headers into $D failed and the restore failed: the committed set is in $PREV" >&2
    fi
    return 1
}

step_rust() { python3 -I "$CORE/pqzl/params/to_rust.py" "$S"; }

# (written beside, moved over the committed e-s0.txt only when the gate line says MET: review R2-C8)
step_e_s0() { SET=$S "$CAP" "$HERE/run_e_s0_set.sh" >"$D/.e-s0.txt.new" && grep -q "GATE .*: MET" "$D/.e-s0.txt.new" &&
    mv "$D/.e-s0.txt.new" "$D/e-s0.txt"; }

step_kat() {
    [ -n "${PQZ_WORK:-}" ] || {
        echo "PQZ_WORK: a work directory for the KAT build" >&2
        return 1
    }
    W=$PQZ_WORK/lazer-kat-$S
    PQZ_SET=$S "$CAP" "$CORE/pqzl/kat/build-lazer-dump.sh" "$W" v3 >"$W.log" 2>&1 || {
        echo "see $W.log" >&2
        return 1
    }
    "$W/lazer_dump-v3" >"$D/lazer-3330e48-kat.json" && cp "$W/build-info-v3.txt" "$D/lazer-3330e48-kat-build.txt" &&
        (cd "$CORE/pqzl" && export B="${B:-build${PQZ_BUILD_TAG:+/$PQZ_BUILD_TAG}}" && # build.sh's directory rule (8b re-review N2)
            PQZ_SET=$S "$CAP" sh -c './build.sh native && "$B/native/kat_dump" > "$B/native/kat-pqz.json"' &&
            python3 -I kat/check.py "$D/lazer-3330e48-kat.json" "$B/native/kat-pqz.json")
}

step_fixtures() { PQZ_SET=$S "$CAP" "$CORE/pqzl/rust/tests/fixtures/cheating/export.sh"; }

step_vectors() {
    [ "$CORE_ONLY" = True ] && {
        echo "skipped (core_only set: no pqz-stmt / precompile vectors)"
        return 0
    }
    PQZ_SET=$S "$CAP" "$CORE/ffi/vectors/run.sh" "$S-$(date -u +%Y%m%d)" write
}

step_sol() {
    [ "$CORE_ONLY" = True ] && {
        echo "skipped (core_only set: no contracts)"
        return 0
    }
    T=$D/.solcheck
    V=$(sed -n 's/^solc_version = "\(.*\)"$/\1/p' "$REPO/smartcontracts/evm/foundry.toml" | head -1)
    rm -rf "$T" && mkdir -p "$T/src" && cp "$D/PqzSet.sol" "$T/src/" &&
        (cd "$T" && "$CAP" forge build --root "$T" --offline --use "$V")
    rc=$?
    rm -rf "$T"
    [ $rc = 0 ] || return 1
    if [ "${PQZ_SOL_INSTALL:-0}" = 1 ]; then
        cp "$D/PqzSet.sol" "$REPO/smartcontracts/evm/src/pqz/PqzSet.sol" && echo "installed as smartcontracts/evm/src/pqz/PqzSet.sol" &&
            # the set's pool hash libraries with it, as lanes.sh installs them (PQP-0010; L0+L1 review cx V-2)
            for f in PqzPoolPermMds.sol PqzPoolPermP2.sol; do
                cp "$D/$f" "$REPO/smartcontracts/evm/src/pqz/pool/$f" && echo "installed as smartcontracts/evm/src/pqz/pool/$f" || return 1
            done
    else
        echo "compiled; smartcontracts/evm/src/pqz/PqzSet.sol unchanged (PQZ_SOL_INSTALL=1 installs it)"
    fi
}

step_gate() { PQZ_SET=$S "$CAP" "$CORE/gate.sh"; }

# specs again after vectors: PqzSet.sol takes the self-test / probe hashes of the new vectors (M29)
[ "$1" = all ] && set -- specs e_s1 codegen rust e_s0 kat fixtures vectors specs sol gate
for st in "$@"; do
    case $st in specs | e_s1 | codegen | rust | e_s0 | kat | fixtures | vectors | sol | gate) ;; *)
        echo "make.sh: unknown step $st" >&2
        exit 2
        ;;
    esac
    echo "== $S: $st"
    if ! "step_$st"; then
        echo "make.sh $S: step $st FAILED (logs: $D/, pqz-core/runs/gate/, pqz-core/ffi/vectors/runs/)"
        exit 1
    fi
done
echo "make.sh $S: $* done"
