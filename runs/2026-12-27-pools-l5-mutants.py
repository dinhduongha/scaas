# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of L5 (app cores) of both anonymity pools, Zether and PQZ (docs/superpowers/plans/2026-12-09-zether-anonymity-l5.md and
2026-12-09-pqz-anonymity-l5.md, Tasks 1 to 3): the two plans widen the same three tests, so one runner holds both plans' rows, a list per
task chosen by POOL_TASK=<n>. runs/mutants_lib.py on scripts/mutant_guard.py; record runs/2026-12-27-pools-l5-<n>-mutants.txt (full
output in the git-ignored .log beside it). Each mutant names its killing test and that test's failure text.
Usage: POOL_TASK=<n> python3 runs/2026-12-27-pools-l5-mutants.py check | run [name ...]. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

PQC, PQV, SDK = "clients/pqchat-core", "clients/pqvault-core", "clients/scaas-sdk"
# CI's list with `zether-anon`: both pools built in
POOLS = (
    "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,"
    "pqchat-records,near,algorand,cosmos,aptos,solana,soroban,sui,ton"
)


def cargo(crate, args):
    return f"cd {crate} && ../../scripts/capped cargo test --locked {args}"


PQC_TEST = cargo(PQC, "--test deps no_key_node_or_matrix_crate_of_its_own")
PQV_TEST = cargo(PQV, "--test core depends_on_the_sdk_only")
SDK_TEST = cargo(SDK, f"--features {POOLS} --test app_core no_app_core_below_the_sdk")


def dropped(name, file, crate, test):
    """One name taken from the check's list (4 spaces in; the controls' own list, 8 spaces in, keeps it)."""
    return (name, [(file, f'\n    "{crate}",\n', "\n")], test, f'not seen: ["{crate}"]')


def named_in_lock(core):
    """The SDK's lock naming an app core. No manifest edit: a real dependency would be a cycle Cargo refuses before the check
    runs; Cargo passes over a locked package of no source it does not find, `--locked` too."""
    entry = f'name = "{core}"\nversion = "0.1.0"\n\n[[package]]\nname = "pqz-ffi"\n'
    return (
        f"sdk-appcore-dep-{core}",
        [(f"{SDK}/Cargo.lock", 'name = "pqz-ffi"\n', entry)],
        SDK_TEST,
        f'left: ["{core}"]',
    )


TRANSPORT = 'pqchat-transport = { path = "../pqchat-transport" }\n'
UA = 'scaas-ua = { path = "../ua-rs", default-features = false, features = ["wallet"] }\n'
TASKS = {
    "1": [
        dropped("pqc-deps-pool-crate-dropped", f"{PQC}/tests/deps.rs", "zether-pool", PQC_TEST),
        dropped("pqc-deps-prover-dropped", f"{PQC}/tests/deps.rs", "zether-prover", PQC_TEST),
        dropped("pqc-deps-pqz-crate-dropped", f"{PQC}/tests/deps.rs", "pqz-ffi", PQC_TEST),
        (
            "pqc-deps-direct-pool",
            [
                (
                    f"{PQC}/Cargo.toml",
                    TRANSPORT,
                    TRANSPORT + 'zether-pool = { path = "../zether-prover/pool", default-features = false }\n',
                ),
                (
                    f"{PQC}/Cargo.lock",
                    ' "tracing-core",\n "uuid",\n "zeroize",\n',
                    ' "tracing-core",\n "uuid",\n "zeroize",\n "zether-pool",\n',
                ),
            ],
            PQC_TEST,
            'left: ["zether-pool"]',
        ),
        (
            "pqc-deps-direct-pqz-ffi",
            [
                (f"{PQC}/Cargo.toml", TRANSPORT, TRANSPORT + 'pqz-ffi = { path = "../../pqz-core/ffi" }\n'),
                (
                    f"{PQC}/Cargo.lock",
                    ' "pqchat-transport",\n "reqwest",\n',
                    ' "pqchat-transport",\n "pqz-ffi",\n "reqwest",\n',
                ),
            ],
            PQC_TEST,
            'left: ["pqz-ffi"]',
        ),
    ],
    "2": [
        dropped("pqv-deps-rpc-dropped", f"{PQV}/tests/core.rs", "scaas-rpc", PQV_TEST),
        dropped("pqv-deps-pqz-crate-dropped", f"{PQV}/tests/core.rs", "pqz-ffi", PQV_TEST),
        (
            "pqv-deps-direct-ua",
            [
                (f"{PQV}/Cargo.toml", UA, ""),
                (f"{PQV}/Cargo.toml", '\nasync-trait = "0.1"\n', '\nasync-trait = "0.1"\n' + UA),
            ],
            PQV_TEST,
            'left: ["scaas-ua"]',
        ),
    ],
    "3": [
        dropped("sdk-appcore-name-dropped", f"{SDK}/tests/app_core.rs", "pqvault-core", SDK_TEST),
        named_in_lock("pqchat-core"),
        named_in_lock("pqvault-core"),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("POOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"POOL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-27-pools-l5")
