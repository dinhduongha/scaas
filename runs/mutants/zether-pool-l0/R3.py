# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task R3: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

# The L0 review's round 3 (Fable R3-*, Codex CX3-*)
CLI = f"{ZP}/src/bin/zether-cli.rs"
TASKS["R3"] = [
    ("cx3-c1-column-regrows", [(f"{PLONK}/cp.rs", "    let mut c = Vec::with_capacity(n + 2);\n", "    let mut c = Vec::new();\n")],
     f"{R_POOL} --lib column_allocated_once", "the column regrew"),
    ("cx3-c2-seed-kept", [(SIG, "    zeroize::Zeroize::zeroize(seed);\n", "")],
     f"{R_POOL} --lib rngs_wipe_the_callers_seed", "seed kept"),
    r1("cx3-c3-shared-bases-unpinned",
       [(PM, "            if self.cp_bases.iter().any(|c| c.1 != b.1 || c.2 != b.2) {\n",
         "            if false && self.cp_bases.iter().any(|c| c.1 != b.1 || c.2 != b.2) {\n")],
       "sigma", "verifier_reads_only_the_pinned_key", "a column's own B2: the id kept"),
    ("cx3-a3-zeta-index-error",
     [(f"{PLONK}/prover.rs", """        return Err(PlonkError::from(SnarkError::ParameterError(
            "zeta in the evaluation domain (probability n/r): prove again with another seed".into(),
        )));
""", "        return Err(PlonkError::IndexError);\n")],
     f"{R_POOL} --lib prover_names_zeta_in_domain", "another error"),
    r1("cx3-a1-counts-after-decode",
       [(SETUP, "    if n1 != Some(l1 as u64) || n2 != Some(l2 as u64) || l1 < 2 || l2 < 2 {\n",
         "    if l1 < 2 || l2 < 2 {\n")],
       "setup", "shape_refused_before_decoding", "points read before the declared count was compared"),
    r1("cx3-a1-minima-after-decode",
       [(SETUP, "    if n1 != Some(l1 as u64) || n2 != Some(l2 as u64) || l1 < 2 || l2 < 2 {\n",
         "    if n1 != Some(l1 as u64) || n2 != Some(l2 as u64) {\n")],
       "setup", "minima_and_s2_after_the_shape", "a one-power G2 list: points decoded before the minimum"),
    r1("cx3-a1-eip-shape-skipped",
       [(SETUP, """    shape_first(
        Some(sub.n as u64),
        Some(sub.n2 as u64),
        sub.pot.g1.len(),
        sub.pot.g2.len(),
    )?;
""", "")],
       "setup", "shape_refused_before_decoding", "an EIP-4844 sub-transcript's points read before its count"),
    r1("cx3-a1-s2-first",
       [(SETUP, """    )?;
    let s2 = match v.get("s2") {
        Some(s) => Some(point_of(s)?),
        None => None,
    };
    let t = Powers {
""", """    )?;
    let t = Powers {
"""), (SETUP, """    let pot = &v["powersOfTau"];
""", """    let s2 = match v.get("s2") {
        Some(s) => Some(point_of(s)?),
        None => None,
    };
    let pot = &v["powersOfTau"];
""")],
       "setup", "minima_and_s2_after_the_shape", "s2 decoded before the declared count was compared"),
    r1("r3-2-zether-ua-drift", [(SIG, 'b"scaas.ua.zether-bls12381.v1"', 'b"scaas.ua.zether-bls12381.v2"')],
       "derive", "zether_ua_equals_the_provers", "UA differs from zether-prover's"),
    ("r3-2-write-through-link",
     [(VEC, "    if let Ok(m) = std::fs::symlink_metadata(&p) {\n        if !m.file_type().is_file() {\n",
       "    if let Ok(m) = std::fs::symlink_metadata(&p) {\n        if false && !m.file_type().is_file() {\n")],
     f"{R_POOL} --bin zether-pool-vectors write_in_refuses_a_link", "wrote through a link"),
    ("cx3-x1-cli-writes-through-link",
     [(CLI, "                if std::fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_file()) {\n",
       "                if false {\n")],
     f"cd {ZP} && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../scripts/capped cargo test --locked --offline --release -j2"
     " --test vectors pool_vectors_refuse_a_linked_output", "wrote through a linked output"),
]
