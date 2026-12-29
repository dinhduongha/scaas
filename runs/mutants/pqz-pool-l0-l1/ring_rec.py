# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Spike C's port's mutants (owner 2026-12-07: the ring rows' recurrence and the zero-sum skip in the pool verifier's
combination, and the three verify options in the shared verify_circuit); runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads
this directory. The combination's are killed by ffi/tests/pool_circuit_cache.rs (the combination against the reference,
the full build's per-row ring sums, on every vector row); the verify options' by ffi/tests/verify_options.rs's verdict
pass (every PQZH form and op 7 shape's honest proof, before its cross-check is turned on): a refusal, not only a
difference from the reference."""

CS = "pqz-core/pqzh/ligero/src/pool/cs.rs"
LIG = "pqz-core/pqzh/ligero/src/ligero.rs"

def t(test):
    return (
        "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml --release"
        " --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks --test " + test
    )


T, V = t("pool_circuit_cache"), t("verify_options")

MUTANTS = [
    # the recurrence without its wrap term (X^m a)_63
    (
        "ring-rec-no-wrap-term",
        [(CS, "            f = rho * f - rp[kk] * xa(mm, kk - 1) - xa(mm, D - 1);", "            f = rho * f - rp[kk] * xa(mm, kk - 1);")],
        T,
        "the combinations differ",
    ),
    # a_j with the first row's weight for every row
    (
        "ring-rec-row-weight",
        [(CS, "                    aa[t].add(&wo[o], Fq::from_i64(p[t]));", "                    aa[t].add(&wo[0], Fq::from_i64(p[t]));")],
        T,
        "the combinations differ",
    ),
    # the skip inverted: every slot with a sum dropped
    (
        "ring-rec-skip-inverted",
        [(CS, "            if rec && a.is_zero() {", "            if rec && !a.is_zero() {")],
        T,
        "the combinations differ",
    ),
    # eta_pow one power off: the opened column's point is the next one
    (
        "verify-eta-pow-off-by-one",
        [(LIG, "        let eta = GEN * om.pow(j as u64);", "        let eta = GEN * om.pow(j as u64 + 1);")],
        V,
        "the honest proof",
    ),
    # sparse_own drops each own row's first nonzero entry
    (
        "verify-sparse-own-drops-last",
        [
            (
                LIG,
                "            nz.extend(v.iter().copied().enumerate().filter(|x| x.1 != F4::ZERO));",
                "            nz.extend(v.iter().copied().enumerate().filter(|x| x.1 != F4::ZERO).skip(1));",
            )
        ],
        V,
        "the honest proof",
    ),
    # fold_s: the column's factor s never applied
    (
        "verify-fold-s-missing",
        [
            (
                LIG,
                "        let lin = (acc + r_at(&beta) * sbeta.get() + sones.get() * ones_at) * s;",
                "        let lin = acc + r_at(&beta) * sbeta.get() + sones.get() * ones_at;",
            )
        ],
        V,
        "the honest proof",
    ),
]
