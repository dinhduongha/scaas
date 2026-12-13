# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv8 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import FFIP, RF, T16

T = T16 + " malformed_input_is_named"

# L0 review group 8: a malformed typed witness is "witness", never a panic; the decoder's reject kept (Codex R-7,
# R-8, E-7; Fable R-2, R-3, R-7)
MUTANTS = [
    (
        "rv8-shape-unchecked",
        [(RF, "        Some(w) if fits(w, &z, creator) => w,\n        Some(_) => return None,\n", "        Some(w) => w,\n")],
        T,
        "A1 without its association path",
    ),
    (
        "rv8-prover-honest",
        [(RF, "    let b = build_with(&s, Some(w), p.ell, false).ok_or(\"witness\")?;", "    let b = build_with(&s, Some(w), p.ell, true).ok_or(\"witness\")?;")],
        T,
        "a digit of 16",
    ),
    (
        "rv8-lineage-passes",
        [(RF, "                && (creator || matches!(w.change, ChangeWit::Kept { .. }))", "                && (creator || !creator)")],
        T,
        "a passed change under LINEAGE",
    ),
    (
        "rv8-owner-any",
        [(RF, "            matches!(\n                (&w.owner, &z.owner),\n                (Owner::Keys(_), Owner::Keys(_)) | (Owner::Addr(_), Owner::Addr(_))\n            ) && opt_out", "            opt_out")],
        T,
        "an address owner under C0",
    ),
    (
        "rv8-lengths-unchecked",
        [(RF, "    let len = |a: &Vec<i64>, b: &Vec<i64>| a.len() == b.len();", "    let len = |_: &Vec<i64>, _: &Vec<i64>| true;")],
        T,
        "one short",
    ),
    (
        "rv8-auditor-leg-unchecked",
        [(RF, "                (Some(a), Some(b)) => len(a, b),\n                (None, None) => true,\n                _ => false,", "                (Some(a), Some(b)) => len(a, b),\n                _ => true,")],
        T,
        "U1 without the auditor leg's e2",
    ),
    (
        "rv8-reject-lost",
        [(FFIP, "    pqz_stmt::pool::decode_pool(op, stmt).map_err(crate::ProveError::Statement)?;\n", "")],
        T,
        "the decoder's own reject",
    ),
]
