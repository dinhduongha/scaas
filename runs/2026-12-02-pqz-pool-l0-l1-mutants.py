# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ pool L0 / L1 plan's mutants (docs/superpowers/plans/2026-12-02-pqz-anonymity-l0-l1.md, Global Constraints):
one list per task, selected by POOL_TASK=<n>, on runs/mutants_lib.py (scripts/mutant_guard.py: deadline, restore, a
dirty target refused); each mutant names the test that must kill it (`expect`: that test's failure text), so `killed
elsewhere` counts as a survivor. Record: runs/2026-12-02-pqz-pool-<n>-mutants.txt.
Each task's list is its own file, runs/mutants/pqz-pool-l0-l1/<n>.py (`MUTANTS`; the shared paths and commands in
_common.py there); this runner loads the directory (owner 2026-12-06: one definition file per task).
  POOL_TASK=<n> python3 -I runs/2026-12-02-pqz-pool-l0-l1-mutants.py check | run [name...]"""

import importlib.util
import os
import sys
from pathlib import Path

HERE = Path(__file__).parent
DEFS = HERE / "mutants" / "pqz-pool-l0-l1"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(DEFS))
from mutants_lib import main  # noqa: E402


def load(task):
    """task `task`'s mutants, from its definition file"""
    spec = importlib.util.spec_from_file_location(f"pool_mutants_{task}", DEFS / f"{task}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.MUTANTS


TASKS = {t: load(t) for t in sorted(p.stem for p in DEFS.glob("*.py") if not p.stem.startswith("_"))}

# the inputs a fresh CI runner lacks (runs/mutants_lib.py --prepare, .github/workflows/mutants.yml), by the commands that
# read them, as ci.yml's and pqz-gate.yml's jobs make them at the default set: the wasm32 targets, the plugin suite's
# library, fault-hook library, ref/ and corpora (run-tests.sh), clang 18 and libFuzzer (fuzz/build.sh), valgrind (ct.sh)
PLUGIN = (
    "cd pqz-core && (cd ffi && cargo build --release --locked --no-default-features "
    "--features pqzl-rust,set-n2304-kmax4096,fndsa-multi) && (cd nethermind/fault-hooks && cargo build --release --locked "
    "--no-default-features --features pqz-ffi/set-n2304-kmax4096) && mkdir -p nethermind/bin/test-hooks ~/.nuget/packages && "
    "cp nethermind/fault-hooks/target/release/libpqz_ffi_fault_hooks.so nethermind/bin/test-hooks/libpqz_ffi.so && "
    "nethermind/ref.sh && P=$PWD/nethermind/bin && python3 -I nethermind/corpus.py $P/corpus.jsonl && "
    "python3 -I nethermind/corpus.py --pool $P/corpus-pool-n2304-kmax4096.jsonl && "
    "printf 'PQZ_SET=n2304-kmax4096\\nPQZ_FFI_DIR=%s\\nPQZ_HOOKS_DIR=%s\\nPQZ_CORPUS=%s\\nPQZ_POOL_CORPUS=%s\\n' $PWD/ffi/target/release "
    "$P/test-hooks $P/corpus.jsonl $P/corpus-pool-n2304-kmax4096.jsonl >> $GITHUB_ENV"
)
FUZZ = "sudo apt-get update && sudo apt-get install -y --no-install-recommends clang-18 lld-18 libclang-rt-18-dev"
# merkle-fndsa-rev10 runs fuzz targets built beforehand, under its own tag
REV10 = "PQZ_BUILD_TAG=rev10 PQZ_SET=n2304-kmax4096 pqz-core/fuzz/build.sh"
WASM = "rustup target add wasm32-unknown-unknown"
# text of a command: what it needs. A script that builds for a target or calls a tool itself is named by the script
NEEDS = [
    ("--target wasm32-unknown-unknown", WASM),
    ("ffi/wallet-wasm/run.sh", WASM),
    ("--target wasm32-wasip1", "rustup target add wasm32-wasip1"),
    ("prove_cost.wasm", WASM),
    (
        "prove_cost.wasm",
        "cd pqz-core/research/prove-cost && cargo build --release --locked --target wasm32-unknown-unknown --lib "
        "--no-default-features --features set-n2304-kmax4096 --target-dir target/n2304-kmax4096-wasm",
    ),
    ("nethermind/pool-evm-bounds", "python3 -I pqz-core/nethermind/pool-evm-bounds/bounds.py rows n2304-kmax4096"),
    ("ligero/runs/ct.sh", "sudo apt-get update && sudo apt-get install -y --no-install-recommends valgrind"),
    ("nethermind/run-tests.sh", PLUGIN),
    ("fuzz/build.sh", FUZZ),
    ("PQZ_BUILD_TAG=rev10", FUZZ),
    ("PQZ_BUILD_TAG=rev10", REV10),
]
# its one mutant builds a Docker image (cb_vendor_control.sh): the machine's; CI names the committed record
LOCAL_ONLY = {"merkle-7d"}


def prepare(mutants):
    cmds = " ".join(m[2] for m in mutants)
    parts = dict.fromkeys(part for text, part in NEEDS if text in cmds)
    return " && ".join(f"({p})" for p in parts) or None


PREPARE = {t: prepare(m) for t, m in TASKS.items()}

if __name__ == "__main__":
    task = os.environ.get("POOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"POOL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-02-pqz-pool", local_only=LOCAL_ONLY)
