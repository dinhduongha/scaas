#!/bin/sh
# P6f Task 5 (D13, R1): build scaas/nethermind-pqz:2.2.0-<label> locally (never pushed) and check it.
#   scripts/capped pqz-core/nethermind/build-image.sh pqz1        -> runs/<date>-image-<label>.txt
#   CALIB=1 ...                                                   also the calib target (Task 6): ...-<label>-calib
#   FFI_REV=<commit> ...                                          the library from that commit (the reviewed one)
#   BUILD_MEM=3g ...                                              BuildKit's memory cap (default 4g)
#   FNDSA_MULTI=0 CALIB=1 ...                                     a calib image of the PQZ rows only: the FNDSA_MULTI corpus
#                                                                 (25 minutes of proving) left out
#   PQZ_SET=<set> ...                                             another parameter set (default n2304-kmax4096): library,
#                                                                 plugin (-p:PqzSet), corpus and the reviewed hash of that set
set -eu
L=${1:?label, e.g. pqz1}
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
SET=${PQZ_SET:-n2304-kmax4096}
export PQZ_SET=$SET
TAG=scaas/nethermind-pqz:2.2.0-$L
OUT=runs/$(date +%F)-image-$L.txt
mkdir -p runs bin
exec >"$OUT" 2>&1
run() {
    echo "\$ $*"
    "$@"
    echo "[rc=$?]"
    echo
}
echo "# P6f image $TAG, $(date -u +%Y-%m-%dT%H:%MZ), commit $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- "$ROOT/pqz-core" ':(top,exclude)pqz-core/nethermind/runs' || echo ' (dirty)')"
COMMIT=$(git rev-parse HEAD)$(git diff --quiet HEAD -- "$ROOT/pqz-core" ':(top,exclude)pqz-core/nethermind/runs' || echo -dirty)
# the reviewed library hash of the set (review W-G, 2026-10-19; per set since the R0 review fix part b), compiled into
# the plugin as well
EXP=$(sed -n 's/.*Set = "'"$SET"'",.*ExpectedLibrarySha256 = "\([0-9a-f]\{64\}\)";.*/\1/p' Nethermind.Pqz/SelfTest.cs)
[ ${#EXP} = 64 ] || {
    echo "FAIL no ExpectedLibrarySha256 for $SET in Nethermind.Pqz/SelfTest.cs"
    exit 1
}
# the set's OP_SELFTEST hash for the image label scaas.pqz.selftest (plan 5h Task 8d part 2b; was a Dockerfile literal)
SELF=$(sed -n 's/.*Set = "'"$SET"'", ExpectedHash = "\([0-9a-f]\{64\}\)".*/\1/p' Nethermind.Pqz/SelfTest.cs)
[ ${#SELF} = 64 ] || {
    echo "FAIL no ExpectedHash for $SET in Nethermind.Pqz/SelfTest.cs"
    exit 1
}
echo "set $SET"
# FFI_REV=<commit>: libpqz_ffi.so from that commit's tree (the reviewed library), the plugin from the work tree
CTX=
if [ -n "${FFI_REV:-}" ]; then
    rm -rf bin/ffi-src && mkdir -p bin/ffi-src
    # op 15's pairs (ffi/build.rs, PQP-0051): each pool set's selftest.json and its RAGEQUIT-PUB proofs, none at a commit
    # before the pool (L0 review V-1)
    POOL_ST=$(git -C "$ROOT" ls-tree -r --name-only "$FFI_REV" -- smartcontracts/vectors/pqz-pool |
        grep -E '/(selftest\.json|proofs/RAGEQUIT-PUB-A0C0L0U0-[a-z0-9]+\.bin\.json)$' || true)
    # falcon-rs (fndsa-precompile FP-15): the archive holds no vendor/ tree; scripts/vendor.sh comes with it and installs
    # the core group into it, checked, before any build (the Dockerfile's rust stage checks it again before cargo)
    # shellcheck disable=SC2086 # one path per word: the repository paths hold no space
    git -C "$ROOT" archive "$FFI_REV" LICENSE pqz-core smartcontracts/vectors/pqz $POOL_ST \
        $(git -C "$ROOT" ls-tree -r --name-only "$FFI_REV" -- scripts/vendor.sh vendor smartcontracts/vectors/fndsa/verify.json \
            smartcontracts/vectors/fndsa-multi/vectors.json) |
        tar -x -C bin/ffi-src
    if [ -f bin/ffi-src/scripts/vendor.sh ]; then
        run sh bin/ffi-src/scripts/vendor.sh install core
        sh bin/ffi-src/scripts/vendor.sh check core || {
            echo "FAIL the archive's vendor core group fails its check (scripts/vendor.sh check core)"
            exit 1
        }
    fi
    # the Dockerfile copies this directory: present, empty, at a commit before the pool (L0+L1 review cx V-4)
    mkdir -p bin/ffi-src/smartcontracts/vectors/pqz-pool
    CTX="--build-context ffisrc=bin/ffi-src"
    COMMIT="$COMMIT+ffi@$(git -C "$ROOT" rev-parse "$FFI_REV")"
    echo "library sources: $FFI_REV = $(git -C "$ROOT" rev-parse "$FFI_REV")"
elif [ -n "$(find "$ROOT/vendor" -maxdepth 1 -type l)" ]; then
    # a worktree whose vendor/ holds links into another checkout (scripts/vendor.sh link), which no build stage can follow
    # (final L0 + L1 review C-6): the library's sources as they stand here, uncommitted ones included, with each package
    # copied; install writes the forge links inside the copy and fetches nothing that passes its pin
    rm -rf bin/ffi-src && mkdir -p bin/ffi-src/vendor
    (cd "$ROOT" && git ls-files -coz --exclude-standard -- LICENSE scripts/vendor.sh pqz-core smartcontracts/vectors/pqz \
        smartcontracts/vectors/pqz-pool smartcontracts/vectors/fndsa/verify.json smartcontracts/vectors/fndsa-multi/vectors.json \
        ':(exclude)pqz-core/nethermind/runs' \
        ':(exclude)pqz-core/research' | tar -c --null -T -) | tar -x -C bin/ffi-src
    for P in $(sed -n 's/^core|\([^|]*\)|.*/\1/p' "$ROOT/scripts/vendor.sh"); do
        cp -RL "$ROOT/vendor/$P" bin/ffi-src/vendor/
    done
    run sh bin/ffi-src/scripts/vendor.sh install core
    sh bin/ffi-src/scripts/vendor.sh check core || {
        echo "FAIL the copied vendor core group fails its check (scripts/vendor.sh check core)"
        exit 1
    }
    CTX="--build-context ffisrc=bin/ffi-src"
    echo "library sources: the work tree, its vendor links copied"
fi
run ./ref.sh
# the set's corpus
C=bin/corpus.jsonl
[ "$SET" = n2304-kmax4096 ] || C=bin/corpus-$SET.jsonl
run python3 -I corpus.py "$C"
# the calib target's inputs at the set (L1 plan Task 29 / 30): bin/calib-<set>/ corpus.jsonl and corpus-pool.jsonl; a set
# without a pool (no smartcontracts/vectors/pqz-pool/<set>/, e.g. n2816-kmax65536) gets the target calib-nopool: no pool
# input, the pool ops absent (owner 2026-12-09); a set with the directory and incomplete vectors is still refused
CT=calib
if [ "${CALIB:-0}" = 1 ]; then
    rm -rf "bin/calib-$SET" && mkdir -p "bin/calib-$SET"
    cp "$C" "bin/calib-$SET/corpus.jsonl"
    # FNDSA_MULTI's calibration corpus (plan 2026-12-13-fndsa-multi-l01 Task 14, CTR-PQZ-0054): the crate's generator,
    # deterministic, the same at every set; Calibrate --fndsa-multi refuses an image without it
    if [ "${FNDSA_MULTI:-1}" = 0 ]; then
        mkdir "bin/calib-$SET/fndsa-multi"
        echo "FNDSA_MULTI=0: no FNDSA_MULTI corpus, Calibrate --fndsa-multi refuses this image"
    else
        run sh -c "cd ../fndsa-multi && cargo run --release --locked --features prove --bin fndsa-multi-vectors -- --corpus '$(pwd)/bin/calib-$SET/fndsa-multi'"
    fi
    if [ -d "$ROOT/smartcontracts/vectors/pqz-pool/$SET" ]; then
        run python3 -I corpus.py --pool "bin/calib-$SET/corpus-pool.jsonl"
    else
        CT=calib-nopool
        echo "no pool at $SET: the calib image without pool inputs (target $CT)"
    fi
fi
export DOCKER_BUILDKIT=1
B="docker build -f Dockerfile --progress plain --resource memory=${BUILD_MEM:-4g} --build-arg PQZ_SET=$SET" # BuildKit runs outside scripts/capped: cap it (oomd)
rm -rf bin/ffi-out
run $B $CTX --target ffi-export -o bin/ffi-out "$ROOT"
FFI=$(sha256sum bin/ffi-out/libpqz_ffi.so | cut -d' ' -f1)
echo "libpqz_ffi.so sha256 $FFI, reviewed $EXP"
# review W-G: the image carries only the reviewed library (the Dockerfile checks FFI_SHA256 again, the plugin at start-up)
[ "$FFI" = "$EXP" ] || {
    echo "FAIL the built library is not the reviewed one: review the build, set $SET's ExpectedLibrarySha256 = \"$FFI\" in Nethermind.Pqz/SelfTest.cs, commit, rebuild"
    exit 1
}
run $B $CTX --target node --build-arg COMMIT="$COMMIT" --build-arg FFI_SHA256="$EXP" --build-arg SELFTEST="$SELF" -t "$TAG" "$ROOT"
if [ "${CALIB:-0}" = 1 ]; then
    run $B $CTX --target "$CT" --build-arg COMMIT="$COMMIT" --build-arg FFI_SHA256="$EXP" --build-arg SELFTEST="$SELF" -t "$TAG-calib" "$ROOT"
fi

echo "## checks"
run docker image inspect "$TAG" --format 'id {{.Id}} created {{.Created}} size {{.Size}}'
run docker image inspect "$TAG" --format '{{range $k, $v := .Config.Labels}}{{if or (eq (slice $k 0 5) "scaas") (eq $k "org.opencontainers.image.title")}}{{$k}}={{$v}}{{"\n"}}{{end}}{{end}}'
echo "RepoDigests (empty = never pushed): $(docker image inspect "$TAG" --format '{{json .RepoDigests}}')"
X=bin/image-check
rm -rf $X && mkdir -p $X
C=$(docker create "$TAG")
docker cp -q "$C":/nethermind/plugins/. $X/
docker rm "$C" >/dev/null
run ls -la $X
SO=$X/libpqz_ffi.so
LABEL=$(docker image inspect "$TAG" --format '{{index .Config.Labels "scaas.pqz.ffi.sha256"}}')
GOT=$(sha256sum $SO | cut -d' ' -f1)
[ "$GOT" = "$LABEL" ] && echo "ffi sha256 in the image = label: $GOT" || {
    echo "FAIL ffi sha256 $GOT != label $LABEL"
    exit 1
}
ST=$(docker image inspect "$TAG" --format '{{index .Config.Labels "scaas.pqz.selftest"}}')
[ "$ST" = "$SELF" ] && echo "selftest label = $SET's ExpectedHash: $ST" || {
    echo "FAIL selftest label $ST != $SET's ExpectedHash $SELF"
    exit 1
}
echo "test-hook names in the image's library (must be 0): $(nm -D $SO | grep -ciE 'test_|pqz_test|TEST_ARENA|TEST_FAIL') / strings $(strings -a $SO | grep -cE 'TEST_ARENA|TEST_FAIL_WORKER|TEST_PANIC|pqz_test_fail_worker|pqz_test_panic')"
echo "GMP / MPFR / HEXL (glic/absence.sh's pattern /gmp|mpfr|hexl/i): symbols $(nm -A $SO 2>/dev/null | grep -ciE 'gmp|mpfr|hexl'), dynamic $(nm -D $SO | grep -ciE 'gmp|mpfr|hexl'), strings $(strings -a $SO | grep -ciE 'gmp|mpfr|hexl')"
echo "\$ readelf -d $SO | grep NEEDED"
readelf -d $SO | grep NEEDED
echo "\$ nm -D --defined-only $SO | grep ' T '"
nm -D --defined-only $SO | grep ' T '
# the image check (fndsa-precompile FP-15): the licence notices and the library at the pin, in the node image and (CALIB=1)
# the calib image; then the node image's PQZ-START line carries FnDsaKat's pinned digest (below).
for I in "$TAG" $([ "${CALIB:-0}" = 1 ] && echo "$TAG-calib"); do
    Y=bin/image-check-files
    rm -rf $Y && mkdir -p $Y
    C=$(docker create "$I")
    docker cp -q "$C":/nethermind/plugins/. $Y/
    docker rm "$C" >/dev/null
    for n in NOTICE-pqz.txt NOTICE-pqz-core.txt LICENSE-lazer.txt LICENSE-falcon-rs.txt; do
        [ -s "$Y/$n" ] || {
            echo "FAIL $I: no /nethermind/plugins/$n"
            exit 1
        }
    done
    cmp -s "$Y/LICENSE-falcon-rs.txt" "$ROOT/vendor/falcon-rs-0.4.0/LICENSE" || {
        echo "FAIL $I: LICENSE-falcon-rs.txt is not vendor/falcon-rs-0.4.0/LICENSE"
        exit 1
    }
    # Aerie and Akita, linked into the library (plan 2026-12-13-fndsa-multi-l01 Task 16, review B-4): both licences of
    # each, as the vendored trees hold them
    for v in aerie-49b6c21 akita-e023b6a; do
        for l in MIT APACHE; do
            cmp -s "$Y/LICENSE-${v%-*}-$l.txt" "$ROOT/vendor/$v/LICENSE-$l" || {
                echo "FAIL $I: no /nethermind/plugins/LICENSE-${v%-*}-$l.txt equal to vendor/$v/LICENSE-$l"
                exit 1
            }
        done
    done
    G=$(sha256sum $Y/libpqz_ffi.so | cut -d' ' -f1)
    [ "$G" = "$EXP" ] || {
        echo "FAIL $I: libpqz_ffi.so sha256 $G, pin $EXP"
        exit 1
    }
    echo "image check $I: notices NOTICE-pqz.txt NOTICE-pqz-core.txt LICENSE-lazer.txt LICENSE-falcon-rs.txt LICENSE-{aerie,akita}-{MIT,APACHE}.txt, library = pin $EXP"
done
# FnDsaKat's pinned digest in the node image's PQZ-START line (fndsa-precompile FP-5, FP-15; the Merkle hash plan's Task
# 9a): a throwaway node (no network; the test chainspec with the set's provisional schedule from genesis) up to its
# start-up checks, then removed (the container goes once the line is read, which ends the log stream; at most 300 s)
FK=$(sed -n 's/.*ExpectedHash = "\([0-9a-f]\{64\}\)";.*/\1/p' Nethermind.Pqz/FnDsaKat.cs)
S=bin/image-start
rm -rf $S && mkdir -p $S
run python3 -I chain/patch-chainspec.py Nethermind.Pqz.Test/chainspecs/genesis-scaas-testnet.json "chain/engine-pqz-provisional-${SET%%-*}.json" 0 $S/genesis.json --testnet-reset
N=pqz-image-start-$$
docker run -d --name "$N" --memory 2g --cpus 2 --network none -v "$(pwd)/$S:/c:ro" "$TAG" --config none \
    --Init.ChainSpecPath /c/genesis.json --data-dir /nethermind/image-start-data >/dev/null
LINE=$(timeout 300 docker logs -f "$N" 2>&1 | {
    grep -m1 -E '^PQZ-(START|REFUSE)'
    docker rm -f "$N" >/dev/null
}) || :
echo "$LINE"
case "$LINE" in
    "PQZ-START "*" fndsa_kat=$FK "*) echo "image check $TAG: PQZ-START carries FnDsaKat's digest $FK" ;;
    *)
        echo "FAIL $TAG: no PQZ-START line with fndsa_kat=$FK"
        exit 1
        ;;
esac
run docker run --rm "$TAG" --version
echo "build-image: ok"
