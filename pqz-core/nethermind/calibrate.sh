#!/bin/sh
# P6f Task 6 (D7): one calibration pass inside the calib image (build-image.sh with CALIB=1), on the chain host.
#   PASS=1 scripts/capped pqz-core/nethermind/calibrate.sh pqz1   -> runs/<date>-calib-pqz1-pass1.txt, ...-engine-pqz.json,
#                                                                    ...-pq.json (the Falcon and ML-DSA rows: every pass to pq_price.py)
#   PASS=2 ... calibrate.sh pqz1 --ops 7                           only the op 7 rows (P6-ANON S8)
#   PASS=1 calibrate.sh <label> --print-label                      prints the output label and runs nothing
#   PASS=3 ... calibrate.sh pqz1 --fndsa-multi                     only the FNDSA_MULTI rows (plan 2026-12-13-fndsa-multi-l01
#                                                                    Task 14): ...-fndsa-multi-engine-pqz.json holds the seven
#                                                                    rows and fndsaMultiSelftestGas, for add-schedule.py --fndsa-multi
#   PASS=1 STEP=op16 [RUNS=<dir>] ... calibrate.sh <label> <args>  a named part of a pass: ...-pass1-op16*, in <dir> (default runs)
# A pass writes only its run directory (fndsa-precompile FP-10): chain/engine-pqz.json changes only through the reset step
# or add-schedule.py, never by a copy of a pass's output. PASS (a number) is the pass id in every output's name; a pass
# is never overwritten on the same day. The output label holds the image label (the Merkle hash plan's Task 11,
# provenance): each set's image has its own label, so two sets run on one day write different files.
set -eu
cd "$(dirname "$0")"
L=${1:?label, e.g. pqz1}
P=${PASS:?PASS=<n>: the pass id (fndsa-precompile FP-10)}
case $P in '' | *[!0-9]*)
    echo "PASS=$P: the pass id is a number" >&2
    exit 2
    ;;
esac
TAG=scaas/nethermind-pqz:2.2.0-$L-calib
shift
if [ "${1:-}" = --print-label ]; then
    echo "$(date +%F)-calib-$L-pass$P"
    exit 0
fi
case " $* " in
    *" --fndsa-multi "*) SEL=-fndsa-multi ;;
    *) SEL=${1:+-ops$(echo "$*" | tr -cd 0-9)} ;;
esac
[ -z "${STEP:-}" ] || SEL=-$STEP
D=$(date +%F)-calib-$L-pass$P$SEL
R=${RUNS:-runs}
mkdir -p "$R"
R=$(cd "$R" && pwd)
for f in "$R/$D.txt" "$R/$D-pq.json" "$R/$D-engine-pqz.json"; do
    if [ -e "$f" ]; then
        echo "$f exists: a pass is never overwritten on the same day (another PASS)" >&2
        exit 2
    fi
done
PRE="load before: $(cut -d" " -f1-3 /proc/loadavg)"
docker run --rm --memory 4g --cpus 4 -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$R:/out" "$TAG" \
    run /opt/pqz-calibrate/data/corpus.jsonl /opt/pqz-calibrate/data/fresh.jsonl /opt/pqz-calibrate/data/ua /out --label "$D" "$@"
echo "# image $TAG $(docker image inspect "$TAG" --format '{{.Id}}'); host $PRE, after: $(cut -d" " -f1-3 /proc/loadavg)" >>"$R/$D.txt"
tail -1 "$R/$D.txt"
