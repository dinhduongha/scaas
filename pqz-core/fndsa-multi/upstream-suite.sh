#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Aerie's own suite on vendor/aerie-49b6c21 as scripts/vendor.sh installed it (plan 2026-12-13-fndsa-multi-l01, Tasks 3
# and 5): `cargo test --workspace --locked --profile ci`, with `--features aerie-prover/internals` as upstream's CI
# (`.github/workflows/rust.yml`) so its `adversarial` test is built. Run through scripts/capped, foreground:
#   scripts/capped pqz-core/fndsa-multi/upstream-suite.sh <label>
# The target dir is outside vendor/ (the tree pins stay); a rerun resumes from the built objects. Full output goes to the
# git-ignored target/upstream-suite-<label>.log; stdout gets progress lines and, at the end, one row per test binary
# (`crate/binary | passed | failed | ignored`) and the totals. Exit 1 on any failed test or build error.
set -u
label=${1:?usage: upstream-suite.sh <label>}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
aerie=$root/vendor/aerie-49b6c21
log=$here/target/upstream-suite-$label.log
mkdir -p "$here/target"
"$root/scripts/vendor.sh" check core >/dev/null || {
    echo "upstream-suite: vendor check core failed" >&2
    exit 1
}
# Aerie's suite runs Python from specs/scripts: no __pycache__ into the vendored tree (its tree pin must hold).
export PYTHONDONTWRITEBYTECODE=1 CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.100.1} CARGO_TARGET_DIR=$here/target/upstream-suite
echo "upstream-suite: start $label ($(git -C "$aerie" rev-parse --short HEAD), $(rustc --version)); log $log"
(cd "$aerie" && cargo test --workspace --locked --profile ci --features aerie-prover/internals --no-fail-fast 2>&1) |
    tee "$log" | awk '
        /^ *(Compiling|Running|Doc-tests)/ { if ($1 == "Compiling") { c++; if (c % 25 == 0) print "upstream-suite: compiled " c " crates"; fflush() } else { print "upstream-suite: " $0; fflush() } }
        /^test result:/ { print "upstream-suite:   " $0; fflush() }
        /^error/ { print "upstream-suite: " $0; fflush() }'
rc=${PIPESTATUS[0]}
find "$aerie" -name __pycache__ -type d -prune -exec rm -rf {} +
python3 - "$log" "$rc" <<'PY'
import re, sys
log, rc = sys.argv[1], int(sys.argv[2])
name, rows = None, []
for line in open(log, encoding="utf-8", errors="replace"):
    # .../deps/<bin>-<hash>) or, with cargo's build-dir layout, .../build/<crate>/<hash>/out/<bin>-<hash>)
    m = re.match(r"\s*Running (?:unittests )?(\S+) \(.*?(?:/build/([A-Za-z0-9_-]+)/[0-9a-f]+/out)?/([A-Za-z0-9_]+)-[0-9a-f]+\)$", line.rstrip())
    if m:
        name = f"{m.group(2) + '/' if m.group(2) else ''}{m.group(3)} ({m.group(1)})"
    m = re.match(r"\s*Doc-tests (\S+)", line)
    if m:
        name = f"{m.group(1)} (doc)"
    m = re.match(r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored", line)
    if m and name:
        rows.append((name, *map(int, m.groups())))
        name = None
print("binary | passed | failed | ignored")
for r in rows:
    print(f"{r[0]} | {r[1]} | {r[2]} | {r[3]}")
t = [sum(r[i] for r in rows) for i in (1, 2, 3)]
print(f"TOTAL {len(rows)} binaries | {t[0]} | {t[1]} | {t[2]} | cargo rc {rc}")
sys.exit(1 if rc or t[1] else 0)
PY
