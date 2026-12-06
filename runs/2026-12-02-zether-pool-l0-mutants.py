# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Zether pool L0 (plan 2026-12-02-zether-anonymity-l0, Global Constraints): one mutant list per task, selected by
ZPOOL_TASK=<n>; each mutant names its killing test, whose failure text the output must hold. runs/mutants_lib.py on
scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target differing from HEAD refused):
ZPOOL_TASK=<n> python3 runs/2026-12-02-zether-pool-l0-mutants.py check | run [name ...]
Record: runs/2026-12-02-zether-pool-<n>-mutants.txt (full output in the git-ignored .log beside it)."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

POOL = "clients/zether-prover/pool"
R_POOL = (
    f"cd {POOL} && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped cargo test --locked --offline --release -j2"
    " --features test-hooks"
)
GEN = f"{POOL}/gen_poseidon.py"
POS = f"{POOL}/src/poseidon.rs"
NOTE = f"{POOL}/src/note.rs"
ZP = "clients/zether-prover"
PLONK = f"{POOL}/src/plonk"
DEP = f"{POOL}/src/circuit/deposit.rs"
WD = f"{POOL}/src/circuit/withdraw.rs"
GAD = f"{POOL}/src/circuit/gadgets.rs"


def w8(name, file, old, new, test):
    """A Task 8 mutant: a value the relation fixes made free (or a constraint dropped), killed by its cheat test."""
    return (name, [(file, old, new)], f"{R_POOL} --test withdraw {test}", test)


# R-pool-wasm; the caller exports WASM_BINDGEN (the CLI 0.2.130), as CI's job does
R_WASM = f"cd {POOL} && CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped ./wasm-smoke.sh"
R_ZP = f"cd {ZP} && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../scripts/capped cargo test --locked --offline --release -j2 --lib"

# One definition file per task (owner 2026-12-06): runs/mutants/zether-pool-l0/<task>.py, each run in this module's
# namespace in ORDER (a later task reads an earlier one's lists and constants); check and run are unchanged
TASKS = {}
ORDER = ['2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '13', '14', '15', 'R1', 'R2', 'R3', 'R4', 'R5', 'R6']
DEFS = Path(__file__).parent / "mutants" / "zether-pool-l0"
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(p.stem for p in DEFS.glob("*.py")) == sorted(ORDER), "a definition file outside ORDER"

# Task 15 Step 5: every task's whole list once more, at the final commit; then the review rounds'
TASKS["all"] = (
    [m for t in sorted((k for k in TASKS if k.isdigit()), key=int) for m in TASKS[t]]
    + TASKS["R1"]
    + TASKS["R2"]
    + TASKS["R3"]
    + TASKS["R4"]
    + TASKS["R5"]
    + TASKS["R6"]
)

# Review round 3's rerun (controller 2026-12-06): after a whole-list run on tree ZPOOL_BASE, the mutants whose target
# files changed since then, plus the R2 and R3 lists; the whole-list record stands for every other mutant
if os.environ.get("ZPOOL_TASK") == "rerun":
    import subprocess

    base = os.environ["ZPOOL_BASE"]
    changed = set(
        subprocess.run(
            ["git", "diff", "--name-only", base, "HEAD"], capture_output=True, text=True, check=True
        ).stdout.split()
    )
    later = {m[0] for m in TASKS["R2"] + TASKS["R3"] + TASKS["R4"] + TASKS["R5"] + TASKS["R6"]}
    TASKS["rerun"] = [m for m in TASKS["all"] if m[0] not in later and any(e[0] in changed for e in m[1])] + [
        m for m in TASKS["all"] if m[0] in later
    ]

# The final rerun after review round 4, run by name (`run <name>...`): each name's last evidence is on an older tree
# whose target file differs from the final one, or it is new. A name in several tasks (the same edit, another test)
# runs once, its first entry; the record maps the result to every entry of that name (controller 2026-12-06)
_first = {}
for _m in TASKS["all"]:
    _first.setdefault(_m[0], _m)
TASKS["final"] = list(_first.values())

# Equivalent mutants: not run, not counted as killed; stated in the task's record (Codex V-10, W-13)
EQUIVALENT = {
    # review CX3 X-3: retired, their guards superseded (recorded in the R1, R2 and all records)
    "R1": [
        "z19-column-bases (the late shared-base comparison in sigma.rs): superseded (review CX4 X-2); pinned() refuses "
        "the edited key first, covered by cx3-c3-shared-bases-unpinned and cx4-x2-b3-unpinned",
        "z12-counts-unchecked (the late counts_ok): removed; the counts and minima are compared in shape_first before any "
        "point is decoded, covered by cx3-a1-counts-after-decode, cx3-a1-minima-after-decode, cx3-a1-eip-shape-skipped",
        "z12-length-unchecked (the post-decode width check): unreachable once point_of checks the hex width first, which "
        "cx2-a4-width-late covers",
    ],
    "R2": [
        "cx2-a4-counts-late, cx2-a4-eip-counts-late: their guards were replaced by shape_first (CX3 A-1), covered by "
        "cx3-a1-counts-after-decode and cx3-a1-eip-shape-skipped",
    ],
    "9": [
        "cr-drop-x-passed (x·passed = 0 alone): implied by passed, x, passed2 boolean with passed2 = passed + x",
        "cr-drop-bool-passed (passed boolean alone): implied by x, passed2 boolean and x·passed = 0",
        "cr-drop-bool-x (x boolean alone): implied by passed, passed2 boolean and x·passed = 0",
        "cr-drop-bool-passed2 (passed2 boolean alone): implied by passed, x boolean and x·passed = 0",
        "the tag as PAIR + 4·passed2 on the constrained boolean wire: equal to the select at both legal values",
    ],
}

if __name__ == "__main__":
    task = os.environ.get("ZPOOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"ZPOOL_TASK must be one of {sorted(TASKS)}")
    # the notes go with a record this invocation wrote (exit 0 or 1), never onto an older one (review CX4 X-3)
    try:
        main(task, TASKS[task], prefix="2026-12-02-zether-pool")
    except SystemExit as e:
        rec = Path(__file__).with_name(f"2026-12-02-zether-pool-{task}-mutants.txt")
        eq = [x for k in EQUIVALENT for x in EQUIVALENT[k]] if task in ("all", "rerun", "final") else EQUIVALENT.get(task, [])
        if sys.argv[1:2] == ["run"] and e.code in (0, 1) and eq:
            with rec.open("a") as f:
                f.write("equivalent or retired, not run, not counted as killed:\n")
                f.writelines(f"  {x}\n" for x in eq)
        raise
