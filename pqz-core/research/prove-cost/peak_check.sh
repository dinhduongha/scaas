#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# peak_check.sh <prove_cost.wasm> <peaks.json> <case> [<margin MiB>, default 0]: run_wasm.mjs --expect passes on the recorded
# figures, each within the margin, and fails when they are wrong (each + 0.1 MiB more than twice the margin, so out of it wherever
# in the margin the peak is), on one case (owner 2026-12-09, PQP-0052's wasm32 peak). UNAUDITED research.
set -eu
cd "$(dirname "$0")"
W=$1 J=$2 C=$3 M=${4:-0}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
node run_wasm.mjs "$W" --dry --cases "$C" --expect "$J" --margin "$M" >"$T/right.txt" || {
    cat "$T/right.txt"
    echo "FAIL the recorded figure of case $C"
    exit 1
}
node -e 'const fs = require("fs"), j = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
for (const k in j) j[k] = (Number(j[k]) + 2 * Number(process.argv[3]) + 0.1).toFixed(1);
fs.writeFileSync(process.argv[2], JSON.stringify(j));' "$J" "$T/wrong.json" "$M"
if node run_wasm.mjs "$W" --dry --cases "$C" --expect "$T/wrong.json" --margin "$M" >"$T/wrong.txt"; then
    cat "$T/wrong.txt"
    echo "FAIL a wrong figure passed on case $C"
    exit 1
fi
grep '^FIGURE' "$T/wrong.txt"
echo "peak_check: case $C right figure passes, wrong figure fails"
