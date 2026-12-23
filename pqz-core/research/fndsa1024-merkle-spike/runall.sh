#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# One capped slot per spike run: a smoke case, then the cases of one mode.
# Usage: scripts/capped sh runall.sh <label> keys|agg
set -e
cd "$(dirname "$0")"
echo "[runall] smoke keys 8 8 1"
./target/release/fndsa1024-merkle-spike keys 8 8 1
python3 run.py "$1" "$2"
echo "[runall] done $2"
