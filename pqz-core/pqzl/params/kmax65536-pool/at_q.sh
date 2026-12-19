#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Research (docs/research/2026-12-14-kmax65536-pool-set.md §10): the estimator records of n2816-kmax65536 at another q,
# before set.toml changes. A temporary copy of the set's set.toml, pqz_set.h and 16 codegen specs with q (and Delta =
# floor(q / 2^22)) replaced, everything else as committed; then one of
#   hints        the hint study (pqzl/params/anon/run_hints.sh, SCRIPT=hints_s.sage, SET=n2816-kmax65536)
#   e_s1 <kmlwe> make.sh's e_s1 (n-study/e_s1_n.sage over the 16 specs, same image, mounts and caps) with the specs'
#                kmlwe_min set to <kmlwe> (the loop raises it until every beta >= 450)
# on stdout. The tools are the vendor/ packages (scripts/vendor.sh install research kat).
#   CAPPED_MEM=4G MEM=4g scripts/capped pqz-core/pqzl/params/kmax65536-pool/at_q.sh <q> hints > <log>
#   scripts/capped pqz-core/pqzl/params/kmax65536-pool/at_q.sh <q> e_s1 42 > <log>
set -eu
Q=$1
STEP=$2
HERE=$(cd "$(dirname "$0")" && pwd)
CORE=$(cd "$HERE/../../.." && pwd)
REPO=$(cd "$CORE/.." && pwd)
S=n2816-kmax65536
SRC=$CORE/params/sets/$S
OLD=$(sed -n 's/^#define PQZ_Q \([0-9]*\)ULL.*/\1/p' "$SRC/pqz_set.h")
OLDD=$(python3 -I -c "print($OLD // 2**22)")
NEWD=$(python3 -I -c "print($Q // 2**22)")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/$S"
for f in "$SRC/set.toml" "$SRC/pqz_set.h" "$SRC"/*_params.sage; do
    sed -e "s/$OLD/$Q/g" -e "s/Delta = $OLDD/Delta = $NEWD/" -e "s/PQZ_DELTA ((int64_t)$OLDD)/PQZ_DELTA ((int64_t)$NEWD)/" "$f" >"$T/$S/$(basename "$f")"
done
if ! grep -q "$Q" "$T/$S/pqz_set.h" || grep -rq "$OLD" "$T/$S"; then
    echo "at_q.sh: q not replaced everywhere" >&2
    exit 1
fi
# each tool checkout at its pin and clean, as params/sets/make.sh's tools(): a record never names a commit its run did
# not use (review of 2026-12-14, A-2)
pinned() {
    c=$(git -C "$1" rev-parse HEAD 2>/dev/null) && st=$(git -C "$1" status --porcelain 2>/dev/null) || c=
    if [ "$c" != "$2" ] || [ -n "$st" ]; then
        echo "at_q.sh: $1 is not at $2 and clean: refused" >&2
        exit 1
    fi
}
pinned "$REPO/vendor/leaky-LWE-Estimator-0a9caf8" 0a9caf8bf0f80097724e0c6147194c52c6b90f86
pinned "$REPO/vendor/lattice-estimator-53da598" 53da5982597709ba0fdf94ea37a84d822310fd84
pinned "$REPO/vendor/lazer-3330e48" 3330e487228f633eceb322807b13a596b516770f
echo "[at_q] $S at q = $Q (was $OLD), Delta $NEWD, step $STEP" >&2
case $STEP in
    hints)
        SETS_DIR=$T SET=$S SCRIPT=hints_s.sage "$CORE/pqzl/params/anon/run_hints.sh" \
            "$REPO/vendor/leaky-LWE-Estimator-0a9caf8" "$REPO/vendor/lattice-estimator-53da598"
        ;;
    e_s1)
        K=$3
        for f in "$T/$S"/*_params.sage; do sed -i "s/^kmlwe_min = .*/kmlwe_min = $K/" "$f"; done
        specs=$(for r in reg tx tx0 txs txs0 burn ds dr txm2 txm20 txm4 txm40 txm8 txm80 txm16 txm160; do printf '/set/%s_params.sage ' "$r"; done)
        docker run --rm --tmpfs /w --network none --memory 5g --cpus 2 -e PYTHONPATH=/le \
            -e LE_COMMIT=53da5982597709ba0fdf94ea37a84d822310fd84 -e LK_COMMIT=0a9caf8bf0f80097724e0c6147194c52c6b90f86 \
            -e PYTHONUNBUFFERED=1 -v "$REPO/vendor/lattice-estimator-53da598":/le:ro \
            -v "$REPO/vendor/lazer-3330e48/third_party":/lz/third_party:ro -v "$CORE/pqzl/params/n-study":/p:ro \
            -v "$CORE/pqzl/params":/params:ro -v "$T/$S":/set:ro --entrypoint /bin/sh \
            sagemath/sagemath@sha256:4f5589eb6c565949a006f8665de2876b8414410daf5ac554f4434a15d4f3d528 -c \
            "cp -r /params/codegen /w/ && ln -s /lz/third_party /w/third_party && cp /p/*.sage /w/ &&
             cd /w/codegen && sage /w/e_s1_n.sage $specs"
        ;;
    *)
        echo "at_q.sh: step hints | e_s1 <kmlwe>" >&2
        exit 2
        ;;
esac
