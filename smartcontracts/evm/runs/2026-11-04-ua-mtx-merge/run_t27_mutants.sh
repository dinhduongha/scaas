#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ua-mtx-merge T27: each mutant of t27_mutants.py, one at a time on a clean src and script, the skeleton's suites run
# (RegulatedSkeleton, GovDeploy, LinkClosure), src and script restored after each.
# From smartcontracts/evm: runs/2026-11-04-ua-mtx-merge/run_t27_mutants.sh
# Writes ../2026-11-04-ua-mtx-merge-t27-mutants.txt (mutant | tests that went red | rc); full output in git-ignored
# mutant-t27-<name>.log beside this script.
set -uo pipefail
python3 -I "$(dirname "$0")/../../../../scripts/mutant_guard.py" takes '' '' -- "$@" || exit 2
here=$(cd "$(dirname "$0")" && pwd)
export PATH="$HOME/.foundry/bin:$PATH"
git diff --quiet -- src script || {
    echo "src or script is not clean" >&2
    exit 2
}
for m in $(python3 "$here/t27_mutants.py" --list); do
    python3 "$here/t27_mutants.py" "$m" || {
        echo "$m: anchor missing" >&2
        echo 99 >"$here/mutant-t27-$m.rc.log"
        continue
    }
    ../../scripts/capped forge test --match-path 'test/{as/RegulatedSkeleton,governance/GovDeploy,v2/LinkClosure}.t.sol' \
        >"$here/mutant-t27-$m.log" 2>&1
    echo $? >"$here/mutant-t27-$m.rc.log"
    git checkout -- src script
done
python3 - "$here" <<'PY'
import os, re, sys
here = sys.argv[1]
names = os.popen('python3 %s/t27_mutants.py --list' % here).read().split()
rows = ['mutant | test that went red | rc']
for m in names:
    log = open(os.path.join(here, 'mutant-t27-%s.log' % m)).read()
    red = sorted({x for x in re.findall(r'^\[FAIL[^\n]*?\] (\w+)\(\)', log, re.M)})
    if 'Compiler run failed' in log:
        red = ['COMPILE ERROR']
    rc = open(os.path.join(here, 'mutant-t27-%s.rc.log' % m)).read().strip()
    rows.append('%s | %s | %s' % (m, ', '.join(red) or 'NONE (a finding)', rc))
open(os.path.join(here, '..', '2026-11-04-ua-mtx-merge-t27-mutants.txt'), 'w').write('\n'.join(rows) + '\n')
print('\n'.join(rows))
PY
