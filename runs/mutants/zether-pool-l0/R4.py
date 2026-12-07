# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task R4: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

# The L0 review's round 4 (Codex CX4-*, Fable R4-*)
TASKS["R4"] = [
    r1("cx4-c1-quotient-clones-columns",
       [(f"{PLONK}/prover.rs", """        let pi = sum_wiped(
            std::iter::once((&o.pub_inp_poly, Fr::one()))
                .chain(o.cp_polys.iter().map(|p| (p, Fr::one()))),
        );
""", """        let pi = o
            .cp_polys
            .iter()
            .fold(o.pub_inp_poly.clone(), |acc, p| acc + p.clone())
            .coeffs;
""")],
       "cp", "cp_columns_summed_in_the_wiped_accumulator", "a sum outside the wiped accumulator"),
    r1("cx4-c1-batch-scaled-copies",
       [(f"{PLONK}/prover.rs",
         "    let mut batch = Poly::from_coefficients_vec(std::mem::take(&mut *sum_wiped(terms.into_iter())));\n",
         "    let mut batch = terms.iter().fold(Poly::zero(), |acc, &(p, c)| acc + mul_poly(p, &c));\n")],
       "cp", "cp_columns_summed_in_the_wiped_accumulator", "a sum outside the wiped accumulator"),
    r1("cx4-a1-lists-before-s2",
       [(SETUP, """    let s2 = match v.get("s2") {
        Some(s) => Some(point_of(s)?),
        None => None,
    };
    let t = Powers {
        g1: g1.iter().map(point_of).collect::<Result<_, _>>()?,
        g2: g2.iter().map(point_of).collect::<Result<_, _>>()?,
        label: label.into(),
    };
""", """    let t = Powers {
        g1: g1.iter().map(point_of).collect::<Result<_, _>>()?,
        g2: g2.iter().map(point_of).collect::<Result<_, _>>()?,
        label: label.into(),
    };
    let s2 = match v.get("s2") {
        Some(s) => Some(point_of(s)?),
        None => None,
    };
""")],
       "setup", "s2_before_the_lists", "the lists decoded before a malformed s2"),
    r1("cx4-x2-b3-unpinned",
       [(PM, "            if self.cp_bases.iter().any(|c| c.1 != b.1 || c.2 != b.2) {\n",
         "            if self.cp_bases.iter().any(|c| c.1 != b.1) {\n")],
       "sigma", "verifier_reads_only_the_pinned_key", "a column's own B3: the id kept"),
    ("cx4-x1-poseidon-writes-through-link",
     [(f"{POOL}/gen_poseidon.py", "    if path.is_symlink() or (path.exists() and not path.is_file()):\n",
       "    if False:\n")],
     f"python3 -I {POOL}/test_gen_poseidon.py", "SystemExit not raised"),
]
