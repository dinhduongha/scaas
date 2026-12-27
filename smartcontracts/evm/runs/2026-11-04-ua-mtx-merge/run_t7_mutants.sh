#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ua-mtx-merge T7: each mutant of t7_mutants.py, one at a time on a clean src, test/merge then the governance suites and TypedOps.t run, src restored after each.
# From smartcontracts/evm: runs/2026-11-04-ua-mtx-merge/run_t7_mutants.sh
# Writes ../2026-11-04-ua-mtx-merge-t7-mutants.txt (mutant | tests that went red | rc); full output in git-ignored
# mutant-t7-<name>.log beside this script.
set -uo pipefail
python3 -I "$(dirname "$0")/../../../../scripts/mutant_guard.py" takes '' '' -- "$@" || exit 2
here=$(cd "$(dirname "$0")" && pwd)
export PATH="$HOME/.foundry/bin:$PATH"
git diff --quiet -- src || {
    echo "src is not clean" >&2
    exit 2
}
for m in $(python3 "$here/t7_mutants.py" --list); do
    python3 "$here/t7_mutants.py" "$m" || {
        echo "$m: anchor missing" >&2
        echo 99 >"$here/mutant-t7-$m.rc.log"
        continue
    }
    FOUNDRY_TEST=test/merge ../../scripts/capped forge test --match-path 'test/merge/*.t.sol' >"$here/mutant-t7-$m.log" 2>&1
    rc=$?
    ../../scripts/capped forge test --match-path 'test/{governance/*,metatx/TypedOps}.t.sol' >>"$here/mutant-t7-$m.log" 2>&1
    r2=$?
    echo "$rc$r2" >"$here/mutant-t7-$m.rc.log"
    git checkout -- src
done
python3 - "$here" <<'PY'
import os, re, sys
here = sys.argv[1]
names = os.popen('python3 %s/t7_mutants.py --list' % here).read().split()
rows = ['mutant | test that went red | rc']
for m in names:
    log = open(os.path.join(here, 'mutant-t7-%s.log' % m)).read()
    red = sorted({x for x in re.findall(r'^\[FAIL[^\n]*?\] (\w+)\(\)', log, re.M)})
    if 'Compiler run failed' in log:
        red = ['COMPILE ERROR']
    rc = open(os.path.join(here, 'mutant-t7-%s.rc.log' % m)).read().strip()
    rows.append('%s | %s | %s' % (m, ', '.join(red) or 'NONE (a finding)', rc))
open(os.path.join(here, '..', '2026-11-04-ua-mtx-merge-t7-mutants.txt'), 'w').write('\n'.join(rows) + '\n')
print('\n'.join(rows))
PY
