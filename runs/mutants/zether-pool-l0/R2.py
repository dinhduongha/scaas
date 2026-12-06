# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task R2: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

# The L0 review's round 2 (Fable R2-*, Codex CX2-*): the fix undone, killed by its own failure text
SETUP = f"{POOL}/src/setup.rs"
VEC = f"{POOL}/src/bin/zether-pool-vectors.rs"
ZET = f"{ZP}/src/zether.rs"
R_ZP_MEMO = (
    f"cd {ZP} && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../scripts/capped cargo test --locked --offline --release -j2"
    " --features hazmat --test zether_proofs memo_roundtrip"
)
# overflow-checked (the dev profile): A-3's panics show only there
R_POOL_DEV = R_POOL.replace(" --release", "")
TASKS["R2"] = [
    ("r2-1-prepare-sink-unchecked",
     [(ZET, "    if encode_point::<C>(&h_pool) != crate::pool::h_pool_bytes(&header.chain_uid, &header.token) {\n",
       "    if false {\n")],
     f"{R_ZP} pool_sink_is_the_tokens", "prepared, the amount encrypted to it"),
    r1("r2-3-key-fields-unpinned", [(PM, "        (got == *digest).then_some((*id, *digest))", "        Some((*id, *digest))")],
       "sigma", "changed_key_loses_its_id", "a selector changed, the id kept"),
    r1("r2-5-cout-unchecked",
       [(SIG, "    key_ok(&st.c_out, ", "    (|_: &G1Affine, _: &str| Ok::<(), SigmaError>(()))(&st.c_out, ")],
       "sigma", "identity_keys_refused", "C_out = O accepted"),
    r1("r2-5-dout-unchecked",
       [(SIG, "    key_ok(&st.d_out, ", "    (|_: &G1Affine, _: &str| Ok::<(), SigmaError>(()))(&st.d_out, ")],
       "sigma", "identity_keys_refused", "D_out = O accepted"),
    ("r2-5-wipe-keeps-witness",
     [(PM, "        c.witness_mut(i).zeroize();\n", "        let _ = i;\n")],
     f"{R_POOL} --test plonk wipe_zeroes_the_assignment", "variable 1 kept"),
    r1("cx2-c2-points-after-opening",
       [(SIG, """) -> Result<DepositProof, SigmaError> {
    // the points first, before any arithmetic with the opening (review CX2 C-2)
    deposit_points_ok(pk, st)?;
""", """) -> Result<DepositProof, SigmaError> {
""")],
       "sigma", "deposit_points_checked_first", "not refused by the point check"),
    r1("cx2-c4-hidden-w-free", [(SIG, "        w: if var.hidden { Fr::zero() } else { out.public.w },\n", "        w: out.public.w,\n")],
       "sigma", "inactive_result_fields_are_zero", "circuit 9: a result with another w verified"),
    r1("cx2-c4-public-wmemo-free",
       [(SIG, """        wmemo: if var.hidden {
            out.public.wmemo
        } else {
            Fr::zero()
        },
""", "        wmemo: out.public.wmemo,\n")],
       "sigma", "inactive_result_fields_are_zero", "circuit 1: a result with another wMemo verified"),
    r1("cx2-c4-asp-root-free",
       [(SIG, """        asp_root: if var.association {
            out.public.asp_root
        } else {
            Fr::zero()
        },
""", "        asp_root: out.public.asp_root,\n")],
       "sigma", "inactive_result_fields_are_zero", "a result with another aspRoot verified"),
    ("cx2-a2-seal-unbounded", [(ZET, "        if i == MAX_RECIPIENTS {\n", "        if false {\n")],
     R_ZP_MEMO, "17 legs sealed"),
    ("cx2-a2-seal-empty", [(ZET, "    if plain.len() == 1 {\n", "    if false {\n")], R_ZP_MEMO, "no leg sealed"),
    ("cx2-a2-open-unbounded", [(ZET, "        || memo.len() > memo_len(MAX_RECIPIENTS)\n", "")],
     R_ZP_MEMO, "a memo of 17 legs opened"),
    ("cx2-a3-raw-srs-unchecked",
     [(f"{PLONK}/prover.rs", "    if srs.powers_of_g.len() < 2 || srs.powers_of_h.len() < 2 {\n", "    if false {\n")],
     f"{R_POOL_DEV} --test setup raw_strings_checked", "a string without [τ]_2 preprocessed or panicked"),
    ("cx2-a3-bases-unchecked-add",
     [(f"{PLONK}/cp.rs", "n.checked_add(2).is_none_or(|m| g.len() < m)", "g.len() < n + 2")],
     f"{R_POOL_DEV} --test setup raw_strings_checked", "a domain of usize::MAX rows"),
    r1("cx2-a4-width-late", [(SETUP, "    if h.len() != 2 * T::zero().compressed_size() {\n", "    if false {\n")],
       "setup", "shape_refused_before_decoding", "a 49-byte G1 point decoded before its width was checked"),
    r1("cx2-x1-link-followed", [(VEC, "    match std::fs::symlink_metadata(&p) {\n", "    match std::fs::metadata(&p) {\n")],
       "vectors", "check_refuses_a_link", "a linked input accepted"),
]
