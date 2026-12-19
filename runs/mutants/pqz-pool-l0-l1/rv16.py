# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv16 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import GS

HOOKS = "pqz-core/pqzh/ligero/src/pool/hooks.rs"
T_HOOKS = (
    "CARGO_INCREMENTAL=0 ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/pqzh/ligero/Cargo.toml --release"
    " --offline --features set-n2304-kmax4096,test-hooks --lib hooks::tests"
)
T_GS = "python3 -I pqz-core/params/sets/test_gen_set.py X-2"

# L0 review group 16: hooks::with restores on an unwind (Codex R-15); the digest row reads the code (Fable X-2)
MUTANTS = [
    (
        "rv16-with-no-guard",
        [
            (
                HOOKS,
                "    let _restore = Restore(ON.with(|x| x.replace(Some(c))));\n    f()\n",
                "    let before = ON.with(|x| x.replace(Some(c)));\n    let r = f();\n    ON.with(|x| x.set(before));\n"
                "    std::mem::forget(Restore(None));\n    r\n",
            )
        ],
        T_HOOKS,
        "no cheat left on after a caught unwind",
    ),
    (
        "rv16-transcript-literal",
        [(GS, '"transcript": pool_code("transcript"),', '"transcript": "SCAAS-PQZH-POOL-LIGERO-V1",')],
        T_GS,
        "pool X-2",
    ),
]
