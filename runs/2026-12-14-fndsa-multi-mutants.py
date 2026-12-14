# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""fndsa512-multi L0/L1 (plan 2026-12-13-fndsa-multi-l01): each task's mutants must fail their named test
(runs/mutants_lib.py on scripts/mutant_guard.py). A mutant of a vendored file edits the installed tree
(vendor/<name>/, as scripts/vendor.sh applied our patch files); the restore puts it back byte for byte.
  FNDSA_MULTI_TASK=<task> python3 runs/2026-12-14-fndsa-multi-mutants.py check | run"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

AKITA_CFG = "vendor/akita-e023b6a/crates/akita-challenges/src/config.rs"
ENTROPY = "scripts/capped bash -c 'cd pqz-core/fndsa-multi && cargo test --locked --release --test entropy_check'"

REGEN = "vendor/aerie-49b6c21/crates/aerie-pcs-config/tests/schedule_catalog_regen.rs"
AUDIT = (
    "scripts/capped bash -c 'cd vendor/aerie-49b6c21 && PYTHONDONTWRITEBYTECODE=1 "
    "CARGO_TARGET_DIR=$PWD/../../pqz-core/fndsa-multi/target/upstream-suite "
    "cargo test --locked --profile ci -p aerie-pcs-config --test schedule_catalog_regen'"
)

TASKS = {
    # Task 2 / owner ruling 2026-12-14: the integer min-entropy check (Akita patch 0001)
    "t2": [
        (
            "comparison flipped: refuse when the bit length exceeds the floor",
            [(AKITA_CFG, "if self.support_bit_length(D) <= u64::from(required_bits) {",
              "if self.support_bit_length(D) > u64::from(required_bits) {")],
            ENTROPY,
            "test result: FAILED",
        ),
        (
            "comparison off by one: `<` for `<=`",
            [(AKITA_CFG, "if self.support_bit_length(D) <= u64::from(required_bits) {",
              "if self.support_bit_length(D) < u64::from(required_bits) {")],
            ENTROPY,
            "test result: FAILED",
        ),
        (
            "term C(w, count_pm1) dropped",
            [(AKITA_CFG, "        mul_binom(&mut n, w, self.count_pm1);\n", "")],
            ENTROPY,
            "test result: FAILED",
        ),
        (
            "term C(D, w) dropped",
            [(AKITA_CFG, "        mul_binom(&mut n, d, w);\n", "")],
            ENTROPY,
            "test result: FAILED",
        ),
        (
            "term 2^w dropped",
            [(AKITA_CFG, "u64::from(64 - top.leading_zeros()) + w as u64", "u64::from(64 - top.leading_zeros())")],
            ENTROPY,
            "test result: FAILED",
        ),
        (
            "w > D no longer refused",
            [(AKITA_CFG, "        if w > d || self.count_pm1 > w {\n            return 0;",
              "        if self.count_pm1 > w {\n            return 0;")],
            ENTROPY,
            "test result: FAILED",
        ),
    ],
    # Task 3 / owner ruling 2026-12-14: the catalog audit's pin check of the vendored Akita (Aerie patch 0003)
    "t3": [
        (
            "pin check dropped: the vendored path accepted without scripts/vendor.sh pin",
            [(REGEN, '    let out = std::process::Command::new("sh")',
              '    return Ok(VENDORED_AKITA_COMMIT.to_owned());\n    #[allow(unreachable_code)]\n'
              '    let out = std::process::Command::new("sh")')],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
        (
            "commit comparison dropped: any commit in the pin row accepted",
            [(REGEN, "    if !stdout.lines().any(|line| line.starts_with(&ok)) {", "    if false {")],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
        (
            "a git source taken as the vendored path",
            [(REGEN, "        if matches.next().is_some() || package.source.is_some() {",
              "        if matches.next().is_some() {")],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
        (
            "workspace path not checked",
            [(REGEN, "        if !manifest.lines().any(|line| line.starts_with(&entry)) {", "        if false {")],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
        (
            "vendor.sh pin ignores the vendor dir (checks vendor/ instead)",
            [("scripts/vendor.sh", '    if [ $# = 2 ]; then V=$(cd "$2" && pwd) || die "NO_VENDOR_DIR: $2"; fi\n', "")],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
        (
            "vendor.sh pin exits 0 on a mismatch",
            [("scripts/vendor.sh", '    check_one "$dir" "$tree" "$kind" "$ver" "$sha"\n    exit 0',
              '    check_one "$dir" "$tree" "$kind" "$ver" "$sha" || true\n    exit 0')],
            AUDIT,
            "vendored_akita_is_accepted_only_at_its_pin ... FAILED",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("FNDSA_MULTI_TASK", "t2")
    main(task, TASKS[task], prefix="2026-12-14-fndsa-multi")
