#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# A test session for mutant runs (owner 2026-12-16 "D"; the rules of ARCH-POS-0023 / 0032 unchanged): one long-lived
# container of run-tests.sh's image, mounts, --memory and environment for a whole run of many filtered suites, so each
# run is a `docker exec` with an incremental build (the compiler server kept alive between runs, the restore done once
# at the start, then --no-restore), and the whole session holds ONE capped slot. run-tests.sh stays the one-shot runner.
#   scripts/capped pqz-core/nethermind/test-session.sh run CMD...   start the container, run CMD (from the caller's
#                                                                    directory) with PQZ_TEST_SESSION set, remove the container on every way out
#   pqz-core/nethermind/test-session.sh test                         (inside CMD) one run of the suite in the session,
#                                                                    run-tests.sh's variables, output and exit status
# A mutant runner under a session runs no `scripts/capped` command (the slot is held: runs/mutants_lib.py refuses one).
# PQZ_DOCKER_NETWORK=<network> (e.g. host) puts the container on that network; the default is run-tests.sh's (the
# default bridge). The network serves the start-up restore only: the packages come from the ~/.nuget/packages mount.
# The container ends by itself after PQZ_SESSION_MAX seconds (default 43,200) if a SIGKILL skipped the removal.
set -eu
CALLER=$(pwd)
cd "$(dirname "$0")"
HERE=$(pwd)
ROOT=$(cd ../.. && pwd)
SDK=mcr.microsoft.com/dotnet/sdk:10.0.404-resolute@sha256:2d64f50ba64d62b05c0154d81a219f18f0dc5e71cb6c852199d4022edf4daec9
PROJ=Nethermind.Pqz.Test/Nethermind.Pqz.Test.csproj
PQZ_SET=${PQZ_SET:-n2304-kmax4096}

# review CX-5: the test inside the session's container, stopped and killed with every descendant (each stopped before its
# children are read, so none forks after), then waited for (at most 3 s, inside the guard's 5 s); its shell's pid is in $HOME/pqz-session-test.pid
# (the container's HOME, removed when the test ends). A signal to this script's process group reaches `docker exec`, never
# the container's process. Review RR1-3: a stop not confirmed (no pid file yet, a process left after the wait, the exec
# failed) removes the whole session and prints `[mutants] ABORT` (runs/mutants_lib.py stops the run there); a `test` in a
# session that is gone is refused the same way, never read as a failing test.
ABORT="[mutants] ABORT"
stop_test() {
    docker exec "$PQZ_TEST_SESSION" sh -c '
    f=$HOME/pqz-session-test.pid
    [ -s "$f" ] || exit 1
    all=
    walk() {
        kill -STOP "$1" 2>/dev/null || return 0
        all="$all $1"
        for c in $(cat /proc/"$1"/task/*/children 2>/dev/null); do walk "$c"; done
    }
    root=$(cat "$f")
    walk "$root"
    kill -KILL $all 2>/dev/null
    alive() { [ -e /proc/"$1" ] && ! grep -q "^State:[[:space:]]*Z" /proc/"$1"/status 2>/dev/null; }
    i=0
    for p in $root $all; do
        while alive "$p" && [ "$i" -lt 30 ]; do
            sleep 0.1
            i=$((i + 1))
        done
        alive "$p" && exit 1
    done
    rm -f "$f"
    echo "[session] the test stopped (pids$all)" >&2' >&2 && return 0
    echo "$ABORT: the test in $PQZ_TEST_SESSION not confirmed stopped; the session is removed" >&2
    docker rm -f "$PQZ_TEST_SESSION" >/dev/null 2>&1 || :
}

case "${1:-}" in
    run)
        shift
        [ $# -gt 0 ] || {
            echo "test-session.sh run: no command" >&2
            exit 2
        }
        # the session's slot: refused outside scripts/capped (its scope sets CAPPED_SCOPE)
        [ "${CAPPED_SCOPE:-}" = 1 ] || {
            echo "test-session.sh run: FAIL not under scripts/capped (the session holds one slot)" >&2
            exit 2
        }
        NAME=pqz-test-session-$$-$(date +%s)
        trap 'docker rm -f "$NAME" >/dev/null 2>&1 || :' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        trap 'exit 129' HUP
        docker run -d --rm --init --name "$NAME" ${PQZ_DOCKER_NETWORK:+--network "$PQZ_DOCKER_NETWORK"} --memory 4g --cpus 4 \
            -u "$(id -u):$(id -g)" -e HOME=/tmp -e DOTNET_CLI_HOME=/tmp -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
            -e NUGET_PACKAGES="$HOME/.nuget/packages" -v "$HOME/.nuget/packages:$HOME/.nuget/packages" \
            -v "$ROOT:$ROOT" -w "$HERE" "$SDK" sleep "${PQZ_SESSION_MAX:-43200}" >/dev/null
        echo "[session] $NAME started; restore (once)" >&2
        docker exec "$NAME" dotnet restore "$PROJ" -p:PqzSet="$PQZ_SET" -v q >&2
        echo "[session] restored; running: $*" >&2
        rc=0
        (cd "$CALLER" && PQZ_TEST_SESSION=$NAME PQZ_SET=$PQZ_SET exec "$@") || rc=$?
        echo "[session] $NAME: command exit $rc; removing the container" >&2
        exit "$rc"
        ;;
    test)
        [ -n "${PQZ_TEST_SESSION:-}" ] || {
            echo "test-session.sh test: no session (run it under test-session.sh run)" >&2
            exit 2
        }
        docker exec "$PQZ_TEST_SESSION" true >/dev/null 2>&1 || {
            echo "$ABORT: the session $PQZ_TEST_SESSION is gone"
            exit 2
        }
        OUT=runs/$(date +%F)-session-test-$PQZ_SET${PQZ_TEST_FILTER:+-filtered}.log
        docker exec -e PQZ_SET="$PQZ_SET" ${PQZ_FFI_DIR:+-e PQZ_FFI_DIR="$PQZ_FFI_DIR"} ${PQZ_CORPUS:+-e PQZ_CORPUS="$PQZ_CORPUS"} \
            ${PQZ_POOL_CORPUS:+-e PQZ_POOL_CORPUS="$PQZ_POOL_CORPUS"} ${PQZ_HOOKS_DIR:+-e PQZ_HOOKS_DIR="$PQZ_HOOKS_DIR"} \
            -e PQZ_TEST_FILTER="${PQZ_TEST_FILTER:-}" -e PQZ_EXPECT_PINNED="${PQZ_EXPECT_PINNED:-}" -w "$HERE" "$PQZ_TEST_SESSION" sh -c '
        echo $$ >"$HOME/pqz-session-test.pid"
        echo "# P6f tests (session) in $(. /etc/os-release; echo $PRETTY_NAME), $(openssl version), SDK $(dotnet --version), $(date -u +%FT%TZ)"
        dotnet test '"$PROJ"' -c Release -m:2 --no-restore -p:PqzSet="$PQZ_SET" ${PQZ_TEST_FILTER:+--filter "$PQZ_TEST_FILTER"} --logger "console;verbosity=normal"
        rc=$?
        echo "rc=$rc"
        rm -f "$HOME/pqz-session-test.pid"
        exit $rc' >"$OUT" 2>&1 &
        tp=$!
        trap 'stop_test; exit 143' TERM
        trap 'stop_test; exit 130' INT
        trap 'stop_test; exit 129' HUP
        wait "$tp" && rc=0 || rc=$?
        trap - TERM INT HUP
        # from here as run-tests.sh: the summary lines, the failed tests, a run of no test refused
        grep -E "^# P6f|sha256 loaded|Passed!|Failed!|Total tests|Passed:|Failed:|rc=" "$OUT" || :
        grep -E "^  Failed |error [A-Z]+[0-9]+:" "$OUT" || :
        n=$(sed -n 's/^Total tests: *\([0-9][0-9]*\).*/\1/p' "$OUT" | tail -n 1)
        if [ "$rc" = 0 ] && [ "${n:-0}" = 0 ]; then
            echo "test-session.sh: no test executed: FAILED"
            rc=1
        fi
        echo "test-session.sh: exit $rc ($OUT)"
        exit "$rc"
        ;;
    *)
        echo "usage: scripts/capped pqz-core/nethermind/test-session.sh run CMD... | test-session.sh test (inside a session)" >&2
        exit 2
        ;;
esac
