# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 7d mutant (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-7d):
the Dockerfile rust stage's `scripts/vendor.sh check core` dropped, so the vendored tree the context carries reaches
cargo unchecked. Killed by the negative control cb_vendor_control.sh (HEAD's archive, the core group installed and
checked, one byte of falcon-rs 0.3.1 changed in the context, the work tree's Dockerfile, target ffi): the build must
stop at the check before cargo; with the mutant it reaches cargo. Docker bypasses scripts/capped: BuildKit capped at
3 GiB, cargo at 2 jobs. runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

DF = "pqz-core/nethermind/Dockerfile"
CONTROL = "sh runs/mutants/pqz-pool-l0-l1/cb_vendor_control.sh n2304-kmax4096"

MUTANTS = [
    (
        "cb-vendor-unchecked",
        [(DF, "RUN sh scripts/vendor.sh check core\n", "RUN true\n")],
        CONTROL,
        "control FAILED: the changed tree reached cargo",
    ),
]
