# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv15 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import FFIP

CARGO = "pqz-core/ffi/Cargo.toml"
LOG = "pqz-core/ffi/wallet-wasm/target/out/test-n2304-kmax4096.log"
T = f"${{CAPPED:-scripts/capped}} pqz-core/ffi/wallet-wasm/run.sh n2304-kmax4096 || {{ cat {LOG}; exit 1; }}"

# L0 review group 15: getrandom's js backend never in the wallet module (Fable V-2); the runner restores the edited
# files, the cargo-updated Cargo.lock files are restored by hand after the run (git checkout)
MUTANTS = [
    (
        "rv15-js-backend-back",
        [
            (
                CARGO,
                'getrandom = { version = "0.2.17", optional = true }\n',
                'getrandom = { version = "0.2.17", optional = true }\n'
                "[target.'cfg(target_arch = \"wasm32\")'.dependencies]\n"
                'getrandom = { version = "0.2.17", features = ["js"], optional = true }\n',
            ),
            (FFIP, 'feature = "pqzh", not(target_arch = "wasm32")))]\npub fn prove(', 'feature = "pqzh"))]\npub fn prove('),
            (FFIP, '    any(not(target_arch = "wasm32"), feature = "test-hooks")\n))]\nfn prove_rnd(', '))]\nfn prove_rnd('),
        ],
        T,
        "Refusing: not the PQZ wallet module",
    ),
]
