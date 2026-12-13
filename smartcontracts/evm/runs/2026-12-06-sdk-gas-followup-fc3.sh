#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The gas-split follow-up's FC-3 mutant command: the contract-evm step `e2e.py --self-test (offline)` as ci.yml writes
# it, its run lines run in smartcontracts/evm, npm through scripts/capped (`CAPPED` or the worktree's); e2e's
# `FAIL  <row>` shown as `FAIL: <row>` for the mutant runner. From the repository root.
set -u
root=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$root/smartcontracts/evm" || exit 2
C="${CAPPED:-$root/scripts/capped}"
export C
lines=$(
    python3 -I - <<'PY'
import itertools
s = open("../../.github/workflows/ci.yml").read()
b = s.split("- name: e2e.py --self-test (offline)", 1)[1].split("run: |", 1)[1]
print("\n".join(l.strip() for l in itertools.takewhile(lambda l: l.startswith(" " * 10), b.splitlines()[1:])))
PY
)
[ -n "$lines" ] || {
    echo "FAIL: the step's run lines not found in ci.yml"
    exit 1
}
out=$(sh -e -c "npm() { \"\$C\" npm \"\$@\"; }; $lines" 2>&1)
rc=$?
printf '%s\n' "$out" | sed 's/^FAIL  /FAIL: /'
exit $rc
