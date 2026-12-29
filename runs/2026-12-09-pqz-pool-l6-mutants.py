# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ pool L6 plan's mutants (docs/superpowers/plans/2026-12-09-pqz-anonymity-l6.md, Global Constraints):
one list per task, chosen by POOL_TASK=<n>, each defined in runs/mutants/pqz-pool-l6/<n>.py (run in this module's
namespace, in task order); record runs/2026-12-09-pqz-pool-l6-<n>-mutants.txt (full output in the git-ignored .log
beside it). runs/mutants_lib.py on scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target
differing from HEAD refused). Each mutant names its killing test and that test's failure text.
Usage: POOL_TASK=<n> python3 runs/2026-12-09-pqz-pool-l6-mutants.py check | run [name ...]
Heavy commands run through scripts/capped (CAPPED_SLOT from the caller's environment). UNAUDITED tooling."""

import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

CLI = "clients/scaas-cli"
SDK = "clients/scaas-sdk"
# CI's scaas-sdk features with both pools
POOL = (
    "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,"
    "pqchat-records,near,algorand,cosmos,aptos,solana,soroban,sui,ton"
)


def cargo_test(crate, args, features=None):
    """A crate's test command, from the worktree root, through scripts/capped."""
    f = f" --features {features}" if features else ""
    up = "../" * len(Path(crate).parts)
    return f"cd {crate} && CARGO_INCREMENTAL=0 {up}scripts/capped cargo test --locked --offline{f} {args}"


def cli_test(name, target="cli"):
    """One test of the CLI through the binary, in the build with the fake chain (plan "Gate recipes", G-cli)."""
    return cargo_test(CLI, f"--test {target} {name} -- --exact", "dev-chain-profiles")


def sdk_test(args, features=None):
    return cargo_test(SDK, args, features)


TASKS = {}
DEFS = Path(__file__).parent / "mutants" / "pqz-pool-l6"
ORDER = sorted((p.stem for p in DEFS.glob("*.py")), key=lambda t: (int(re.match(r"\d*", t).group() or 0), t))
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(TASKS) == sorted(ORDER), "a definition file that defines no task of its name"
# what a fresh CI runner lacks for the rows over clients/scaas-sdk/bindings/js (runs/mutants_lib.py --prepare, mutants.yml):
# the wasm32 target and the wasm-bindgen CLI at the crate's pin, as ci.yml's bindings job installs it; nothing where both are
PREP_JS = (
    "{ rustup target list --installed | grep -qx wasm32-unknown-unknown || rustup target add wasm32-unknown-unknown; } && "
    "{ command -v wasm-bindgen || cargo install wasm-bindgen-cli --version =0.2.130 --locked; }"
)
PREPARE = {t: PREP_JS for t, ms in TASKS.items() if any("bindings/js" in m[2] for m in ms)}

if __name__ == "__main__":
    task = os.environ.get("POOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"POOL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-09-pqz-pool-l6")
