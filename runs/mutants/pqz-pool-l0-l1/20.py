# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 20 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import FXC, T20, T20C, T20D, VBIN, kat_pool

MUTANTS = [
    (
        "v-select-c1-ragequit",
        [(VBIN, "        .max_by_key(|&(n, f)| cost(n, f))", "        .max_by_key(|&(n, f)| { let c = cost(n, f); (c.0, c.1, usize::from(f.c), c.2) })")],
        T20,
        "proof_rows_follow_selection",
    ),
    (
        "v-skip-cheat-row",
        [(FXC, '    add("cheat_owner2", wd::PUB, Some(Cheat::Owner2), wd::T::Honest);', "")],
        T20C,
        "cheats_refused",
    ),
    (
        "v-step1-memo-unfolded",
        [(VBIN, "        word(&mut st, H_MEMO_HASH, &unhex32(&folded[2..]));", "")],
        T20D,
        "step1.json differs",
    ),
    (
        "v-proofs-ctx-zero",
        [(VBIN, "            x.stmt.header.ctx = ctx_of(&typed, n.name(), &fl, mname)?;", "            x.stmt.header.ctx = [0; 32];")],
        kat_pool("proofs"),
        "ctx = typed.json's",
    ),
    (
        "v-notes-label-depositno",
        [(VBIN, '                    r.push(("depositNo", N_IN.to_string()));', '                    r.push(("depositNo", (N_IN + 1).to_string()));')],
        kat_pool("notes"),
        "label = H_6(depositNo; pi)",
    ),
    (
        "v-step1-chainuid-kept",
        [(VBIN, "        word(&mut st, H_CHAIN_UID, &CHAIN);", "")],
        kat_pool("proofs"),
        "R_TX words",
    ),
]
