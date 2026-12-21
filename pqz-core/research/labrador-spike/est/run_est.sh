#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Run lab_est.py in the sage image of pqz-core/pqzl/params/run.sh against vendor/lattice-estimator-53da598.
set -eu
IMG=sagemath/sagemath@sha256:4f5589eb6c565949a006f8665de2876b8414410daf5ac554f4434a15d4f3d528 # tag 10.7
PIN=53da5982597709ba0fdf94ea37a84d822310fd84
HERE=$(cd "$(dirname "$0")" && pwd)
LE=$(cd "$HERE/../../../../vendor/lattice-estimator-53da598" && pwd)
exec docker run --rm --network none --memory 2g --cpus 1 -e PYTHONPATH=/le -e LE_COMMIT=$PIN \
    -v "$LE":/le:ro -v "$HERE":/p:ro -w /le "$IMG" sage -python -u /p/lab_est.py "$@"
