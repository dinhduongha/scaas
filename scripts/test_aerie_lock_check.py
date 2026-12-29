#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Negative controls of scripts/aerie_lock_check.py lock (spec CTR-PQZ-0049).

  test_aerie_lock_check.py <Cargo.lock> <package>...
For each package: the comparison passes with aerie-49b6c21.VENDORED.md as it is (the control) and fails with that
package's row taken out of it. Used on vendor/aerie-49b6c21/Cargo.lock with `serde_json` (a lock move) and on the
crate's own lock with `wasm-bindgen` (a package only our lock holds).
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
CHECK = os.path.join(HERE, "aerie_lock_check.py")
MD = os.path.join(HERE, "..", "vendor", "aerie-49b6c21.VENDORED.md")


def run(lock, md):
    return subprocess.run(
        [sys.executable, CHECK, "lock", lock, "--vendored", md], check=False, capture_output=True, text=True
    )


def main(lock, names):
    r = run(lock, MD)
    if r.returncode != 0:
        sys.exit(f"FAIL control: the comparison refuses {lock} with the list as it is\n{r.stdout}")
    print(f"ok control: {lock} passes with the list")
    text = Path(MD).read_text(encoding="utf-8").splitlines(keepends=True)
    for n in names:
        rows = [line for line in text if line.startswith(f"| `{n}` |")]
        if len(rows) != 1:
            sys.exit(f"FAIL: {len(rows)} rows for {n} in the list")
        with tempfile.TemporaryDirectory() as t:
            md = os.path.join(t, "VENDORED.md")
            Path(md).write_text("".join(line for line in text if line not in rows), encoding="utf-8")
            r = run(lock, md)
        if r.returncode == 0 or f" {n} " not in r.stdout:
            sys.exit(f"FAIL: without the row {n} the comparison still passes\n{r.stdout}")
        print(f"ok: without the row {n}: refused ({next(x for x in r.stdout.splitlines() if f' {n} ' in x)})")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2:]))
