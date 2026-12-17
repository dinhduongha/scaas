#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The bundle's images, built locally and never pushed (ARCH-POS-0045, ARCH-POS-0027; plan
# docs/superpowers/plans/2026-12-16-node-verifier-docker.md). From the repository root, in the foreground, never inside
# scripts/capped or timeout (Docker runs outside both: this script caps the build itself):
#   docker/build.sh node                          scaas/scaas-node:local
#   PQZ_SET=<set> docker/build.sh verifier        scaas/scaas-pqz-verifier:<set> (no default set)
#   docker/build.sh context <image> <dir>         write the build context of scaas-node or scaas-pqz-verifier into <dir>
#                                                 (empty, made by the caller) and print the context path to use
#   docker/build.sh commit <image>                print the commit label of that image (`-dirty` as below)
# The verifier: the set's reviewed library hash and self-test hash are read from Nethermind.Pqz/SelfTest.cs (the one
# pin, as pqz-core/nethermind/build-image.sh reads them); pqz-core/nethermind/Dockerfile's ffi-export target builds the
# library from the same context and must give that hash (this script's compare), then the verifier Dockerfile builds it
# again from the tree the service builds from and requires it too (the Dockerfile's compare, owner ruling 1).
# Docker bypasses scripts/capped: every build gets a memory cap (MEM, scripts/capped's 3 GB) and the Dockerfiles cap
# cargo at 2 jobs; one build at a time on this machine (a lock). Short lines on stdout (a heartbeat every 30 s); the
# full output in docker/runs/<date>-build-<tag>.log (git-ignored), the checks in docker/runs/build-<tag>.txt.
set -eu
cd "$(dirname "$0")/.."
MEM=3g
SELFTEST_CS=pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs
say() { echo "[build] $*"; }
# on stderr: a FAIL inside a command substitution (`CTX=$(context ...)`) still reaches the terminal (review E-8)
fail() {
    say "FAIL $*" >&2
    exit 1
}

# the paths image $1's context admits: its ignore file's `!` rows, the vendor packages and the forge links aside (their
# check is `scripts/vendor.sh check core`, in the copy and in the stage)
admitted() {
    ig=docker/$1/Dockerfile.dockerignore
    [ -f "$ig" ] || fail "no image $1"
    sed -n 's/^!//p' "$ig" | grep -v -e '^vendor/' -e '^smartcontracts/evm/lib'
}

# the files image $1's build reads from the work tree outside its context: the verifier's library build's Dockerfile and
# its ignore file (review R1 A-2)
outside() {
    [ "$1" != scaas-pqz-verifier ] || echo pqz-core/nethermind/Dockerfile pqz-core/nethermind/Dockerfile.dockerignore
}

# the commit, `-dirty` when docker/, a path image $1's context admits or a file its build reads outside it differs from
# it (untracked files included whatever status.showUntrackedFiles says, review R1 E-1; the run records under */runs/,
# which no image holds and which this script itself writes, excluded; review A-2 / E-1)
label() {
    # shellcheck disable=SC2046 # one pattern per word: the admitted paths hold no space
    echo "$(git rev-parse HEAD)$([ -z "$(git status --porcelain --untracked-files=all -- docker $(admitted "$1") $(outside "$1") ':(glob,exclude)**/runs/**')" ] || echo -dirty)"
}

# the context of image $1 into the empty directory $2, always a copy (review A-4: one mode, whatever vendor/ holds): the
# tracked files (the index: a new file is `git add`ed first) under the paths the image's ignore file admits, in their
# work-tree state; an untracked file, git-ignored or not (a .env, *.secret, seed.words or keystore under an admitted
# directory), never reaches a build stage (review R1 E-3); an indexed path that is not a file or a link in the work tree
# (a tracked file replaced by a directory holding untracked files, or deleted) refuses the context, tar never recurses
# and each step's error fails the build (review R2 E-3); the vendor packages copied (links followed, F10), the core
# group installed and checked. Prints the context path.
context() {
    paths=$(admitted "$1")
    c=$2/ctx
    mkdir -p "$c/vendor"
    # shellcheck disable=SC2086 # one pattern per word: the admitted paths hold no space
    git ls-files -cz -- $paths >"$2/files" || fail "git ls-files of the admitted paths"
    # shellcheck disable=SC2016 # $f expands in the inner sh
    bad=$(xargs -0r sh -c 'for f; do [ -L "$f" ] || [ -f "$f" ] || printf "%s " "$f"; done' sh <"$2/files")
    [ -z "$bad" ] || fail "not a file in the work tree at an indexed path (a directory or deleted): $bad"
    tar -c --null --no-recursion -T "$2/files" -f "$2/ctx.tar" || fail "the context archive ($2/ctx.tar)"
    tar -x -C "$c" -f "$2/ctx.tar" || fail "the context extraction ($2/ctx.tar)"
    rm -f "$2/ctx.tar"
    sed -n 's/^!vendor\/\([^/]*\)$/\1/p' "docker/$1/Dockerfile.dockerignore" | while read -r P; do
        cp -RL "vendor/$P" "$c/vendor/"
    done
    mkdir -p "$c/scripts" && cp -p scripts/vendor.sh "$c/scripts/vendor.sh"
    { sh "$c/scripts/vendor.sh" install core && sh "$c/scripts/vendor.sh" check core; } >"$2/vendor.log" 2>&1 ||
        fail "the copied vendor core group fails its check (scripts/vendor.sh check core; $2/vendor.log)"
    echo "$c"
}

what=${1:?node, verifier or context}
if [ "$what" = context ]; then
    context "${2:?image}" "${3:?directory}"
    exit 0
fi
if [ "$what" = commit ]; then
    label "${2:?image}"
    exit 0
fi

# never inside scripts/capped (its scope would hold a slot for a build that runs in the Docker daemon) or timeout
[ -z "${CAPPED_SCOPE:-}" ] || fail "inside scripts/capped: run docker/build.sh directly (it caps the build itself)"
p=$$
while [ "${p:-1}" -gt 1 ]; do
    [ "$(cat "/proc/$p/comm" 2>/dev/null)" != timeout ] || fail "inside timeout: run it in the foreground"
    p=$(sed -n 's/^.*) [A-Za-z] \([0-9]*\) .*/\1/p' "/proc/$p/stat" 2>/dev/null)
done
ARGS=
case $what in
    node) NAME=scaas-node TAG=scaas/scaas-node:local REF=scaas-node ;;
    verifier)
        SET=${PQZ_SET:?PQZ_SET: the parameter set of the verifier image (no default)}
        NAME=scaas-pqz-verifier TAG=scaas/scaas-pqz-verifier:$SET REF=scaas-pqz-verifier-$SET
        EXP=$(sed -n 's/.*Set = "'"$SET"'",.*ExpectedLibrarySha256 = "\([0-9a-f]\{64\}\)";.*/\1/p' $SELFTEST_CS)
        SELF=$(sed -n 's/.*Set = "'"$SET"'", ExpectedHash = "\([0-9a-f]\{64\}\)".*/\1/p' $SELFTEST_CS)
        [ ${#EXP} = 64 ] && [ ${#SELF} = 64 ] || fail "no ExpectedLibrarySha256 / ExpectedHash for set $SET in $SELFTEST_CS"
        ARGS="--build-arg PQZ_SET=$SET --build-arg FFI_SHA256=$EXP --build-arg SELFTEST=$SELF"
        ;;
    *) fail "unknown image $what (node, verifier)" ;;
esac
mkdir -p docker/runs
LOG=docker/runs/$(date +%F)-build-$REF.log
REC=docker/runs/build-$REF.txt
# one build at a time on this machine
LOCK=${XDG_CACHE_HOME:-$HOME/.cache}/scaas-docker-build.lock
mkdir -p "$(dirname "$LOCK")"
exec 9>"$LOCK"
flock -n 9 || {
    say "another docker/build.sh holds the lock: waiting"
    flock 9
}
# the log emptied only once the lock is held (review A-7: a waiting build never empties the running one's)
: >"$LOG"
COMMIT=$(label "$NAME")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT INT TERM
CTX=$(context "$NAME" "$T")
say "context: a copy of the admitted paths, the vendor core group checked"
B="docker build --progress plain --resource memory=$MEM"
# BuildKit's plain lines are '#<step> <seconds> <text>': one heartbeat line per step and 30 s; rc kept by a marker
build() {
    { $B "$@" 2>&1 || echo "[build] rc=$?"; } | tee -a "$LOG" |
        awk '/^#[0-9]+ [0-9.]+ / { s = int($2 / 30); if (s > seen[$1]) { seen[$1] = s; print "[build] ... " $1 " " int($2) " s" } }
            /^\[build\] rc=/ { bad = 1 } END { exit bad }'
}
t0=$(date +%s)
if [ "$what" = verifier ]; then
    say "libpqz_ffi.so of $SET: pqz-core/nethermind/Dockerfile ffi-export from this context (memory cap $MEM, cargo -j 2)"
    build -f pqz-core/nethermind/Dockerfile --build-arg PQZ_SET="$SET" --target ffi-export -o "$T/ffi" "$CTX" ||
        fail "the library build failed ($LOG)"
    GOT=$(sha256sum "$T/ffi/libpqz_ffi.so" | cut -d' ' -f1)
    [ "$GOT" = "$EXP" ] || fail "libpqz_ffi.so of $SET is $GOT, the reviewed one $EXP (no image built)"
    say "libpqz_ffi.so of $SET = the reviewed $EXP"
fi
say "$TAG: building (memory cap $MEM, cargo -j 2, commit $COMMIT)"
# shellcheck disable=SC2086 # ARGS: build arguments, one per word
build -f "docker/$NAME/Dockerfile" $ARGS --build-arg COMMIT="$COMMIT" -t "$TAG" "$CTX" || fail "$TAG: the image's build failed ($LOG)"
say "$TAG: built in $(($(date +%s) - t0)) s"
# the checks after the build (P5, P9, P15, the labels); the record
{
    echo "# docker/build.sh $what: $TAG, $(date -u +%FT%TZ), commit $COMMIT, memory cap $MEM, cargo -j 2"
    [ "$what" = node ] || echo "set $SET: libpqz_ffi.so built from this context $GOT = SelfTest.cs ExpectedLibrarySha256 $EXP"
    docker image inspect "$TAG" --format 'id {{.Id}} size {{.Size}} user {{.Config.User}} RepoDigests {{json .RepoDigests}}'
    docker image inspect "$TAG" --format '{{range $k, $v := .Config.Labels}}{{$k}}={{$v}}{{"\n"}}{{end}}' |
        grep -E '^(scaas|org\.opencontainers\.image\.revision)'
    echo "## ldd of the binary in the image"
    docker run --rm --network none --memory 256m --cpus 1 --entrypoint ldd "$TAG" "/usr/local/bin/$NAME"
} >"$REC" 2>&1 || fail "$TAG: inspect ($REC)"
U=$(docker image inspect "$TAG" --format '{{.Config.User}}')
case $U in
    0 | 0:* | root* | "") fail "$TAG: user '$U' (P5: a fixed non-zero uid)" ;;
esac
[ "$(docker image inspect "$TAG" --format '{{json .RepoDigests}}')" = "[]" ] || fail "$TAG: RepoDigests not empty (P15)"
if [ "$what" = verifier ]; then
    L=$(docker image inspect "$TAG" --format '{{index .Config.Labels "scaas.pqz.set"}} {{index .Config.Labels "scaas.pqz.ffi.sha256"}} {{index .Config.Labels "scaas.pqz.selftest"}}')
    [ "$L" = "$SET $EXP $SELF" ] || fail "$TAG: labels '$L', want '$SET $EXP $SELF' (P9)"
fi
OUT=$(docker run --rm --network none --memory 256m --cpus 1 "$TAG" 2>&1 || :)
case $OUT in
    *"/etc/$NAME/"*) echo "binary runs: its own refusal without a configuration" >>"$REC" ;;
    *) fail "$TAG: the binary did not print its refusal: $(echo "$OUT" | tail -n 1)" ;;
esac
say "$TAG: ok (user $U, never pushed, record $REC)"
