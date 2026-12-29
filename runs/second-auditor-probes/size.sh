#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# THROW-AWAY: the size probe of runs/2026-12-29-second-auditor-probes-summary.txt, column "chosen" (plan 2026-12-27-second-auditor.md,
# Task 0). It rewrites the sources it runs on: only in a copy of the repository made for it, from smartcontracts/evm, once.
#   sh <repo>/runs/second-auditor-probes/size.sh            then scripts/capped script/release.sh forge build src --sizes --json
set -eu
D=$(cd "$(dirname "$0")" && pwd)
cp "$D/add_second_auditor_probe.py" "$D/move_built_views.py" script/modules/
python3 script/modules/add_second_auditor_probe.py views-in-lib
python3 script/modules/move_built_views.py
python3 "$D/pool_out.py"
python3 script/modules/gen_faces.py
for f in regulated/NormalPqzRegulatedToken regulated/WrappedZetherRegulatedToken; do
    sed -i "/paths = \"src\/regulated\/WrappedPqzRegulatedToken.sol\", via_ir = true/a\\  { paths = \"src/$f.sol\", via_ir = true }," foundry.toml
    sed -i "s#^\(FACES=\".*\)\"#\1 $f\"#" script/release.sh
done
