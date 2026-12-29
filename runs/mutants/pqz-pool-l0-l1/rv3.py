# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv3 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import CSF, RF

T = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml"
    " --release --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks"
    " --test pool_oom"
)

# L0 review group 3: a pool verifier buffer not had is a fault, never an abort (Codex C-4, R-4, E-2; Fable R-4, E-3)
MUTANTS = [
    # re-anchored at the pool circuit cache (6748bcac7): the precheck of the cached path, pqz-ffi's default; again at the
    # final review's B-1 (verify_cached returns a Fault and checks the length after the pass)
    (
        "rv3-no-precheck",
        [
            (
                RF,
                ") -> Result<bool, Fault> {\n    drop(crate::try_vec::<u8>(BUILD_RESERVE)?);\n    #[cfg(feature = \"stage-clock\")]",
                ") -> Result<bool, Fault> {\n    #[cfg(feature = \"stage-clock\")]",
            )
        ],
        T,
        "memory allocation of",
    ),
    (
        "rv3-comb-acc-infallible",
        # re-anchored at the path factoring (the virtual slots after the real ones)
        [(CSF, "let mut acc = filled(m * ell + nv, Acc4::default())?;", "let mut acc = vec![Acc4::default(); m * ell + nv];")],
        T,
        "memory allocation of",
    ),
    # re-anchored: BUILD_RESERVE 24 MiB and its peak-bytes check (L0+L1 review cx E-1)
    (
        "rv3-reserve-small",
        [(RF, "pub const BUILD_RESERVE: usize = 24 << 20;", "pub const BUILD_RESERVE: usize = 1 << 19;")],
        T,
        "at its peak > BUILD_RESERVE",
    ),
]
