# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ core mutants of the second-auditor plan (docs/superpowers/plans/2026-12-27-second-auditor.md, Tasks P1 to P5; spec
2026-12-27-second-auditor, SAU-0020 to SAU-0028, SAU-0080): one list per task, chosen by AUD2_TASK=<id>; record
runs/2026-12-29-second-auditor-pqz-<id>-mutants.txt (full output in the git-ignored .log beside it). runs/mutants_lib.py on
scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text. P2 and P3 change one verifier at a
time: `gen` the Rust prover and generic verifier together (the relation both agree on), `sv` the Rust specialised verifier,
`c` the C core's prover and generic verifier, `csv` its specialised one; wasm32 is built from these same four sources.
Usage: AUD2_TASK=<id> python3 runs/2026-12-29-second-auditor-pqz-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

PC = "pqz-core"
STMT = f"{PC}/stmt/src/aud2.rs"
LIB = f"{PC}/stmt/src/lib.rs"
REL, SV = f"{PC}/pqzl/rust/src/rel.rs", f"{PC}/pqzl/rust/src/sv.rs"
CREL, CSV = f"{PC}/pqzl/src/pqz_rel.c", f"{PC}/pqzl/src/pqz_sv.c"
PREL, PTAX = f"{PC}/pqzh/ligero/src/pool/rel.rs", f"{PC}/pqzh/ligero/src/pool/tax.rs"
PSTMT = f"{PC}/stmt/src/pool.rs"
FFI = f"{PC}/ffi/src"
GEN = f"{PC}/params/sets/gen_set.py"
DIFF, CDIFF, CVER = "verify_fast != verify", "C prove != Rust prove", "C's verifiers != verify"
RUN = "CARGO_INCREMENTAL=0 {up}scripts/capped cargo test -j2 --release --offline"


def cargo(crate, args):
    up = "../" * (crate.count("/") + 2)
    return f"cd {PC}/{crate} && {RUN.format(up=up)} {args}"


def pl(test, mode, at="n2304-kmax4096"):
    """a test of pqzl/rust/tests/aud2.rs: the generic verifier alone, with the specialised one, or beside the C core"""
    feat = {"gen": "", "sv": ",sv", "c": ",sv,c-oracle"}[mode]
    return cargo("pqzl/rust", f"--no-default-features --features set-{at},test-hooks{feat} --test aud2 {test}")


def stmt(test, at="n2304-kmax4096"):
    return cargo("stmt", f"--no-default-features --features set-{at} {test}")


def ffi(test, file="aud2"):
    return cargo("ffi", f"--features prove,test-hooks --test {file} {test}")


def pool(file, test):
    return cargo("pqzh/ligero", f"--features test-hooks --test {file} {test}")


def many(name, rows):
    """`rows`: (suffix, edits, command, text)"""
    return [(f"{name}-{s}", e, c, t) for s, e, c, t in rows]


GENSET = f"python3 -I {PC}/params/sets/gen_set.py --all --check"
FORMS, COPY, IDS = "aud2_every_form_proves_and_verifies", "aud2_c_copy_is_the_leg", "aud2_id_picks_the_form"
N2048 = "n2048-kmax1024"
TASKS = {}

# ---------------------------------------------------------------- P1: ids, limits, forms, statements
_LEN = "let form = aud2_form(op, split, legs, fee, aud).ok_or(Reject::Legs)?;"
TASKS["P1"] = [
    (
        "new-limit-for-a-built-id-codec",
        [(LIB, "        Some(MAX_PROOF_PQZL)\n", "        Some(aud2::MAX_PROOF_AUD2)\n")],
        stmt("aud2_built_ids_keep_their_proof_limit"),
        "panicked",
    ),
    (
        "built-limit-for-a-new-id-codec",
        [(LIB, "        Some(aud2::MAX_PROOF_AUD2)\n", "        Some(MAX_PROOF_PQZL)\n")],
        stmt("aud2_built_ids_keep_their_proof_limit"),
        "panicked",
    ),
    (
        "new-limit-for-a-built-id-rust",
        [(REL, "    } else {\n        MAX_PROOF\n    }\n", "    } else {\n        set::MAX_PROOF_AUD2\n    }\n")],
        pl("max_proof_by_id", "gen").replace("--test aud2", "--lib"),
        "the limit under",
    ),
    (
        "new-limit-for-a-built-id-c",
        [(CREL, ">= 0 ? PQZ_MAX_PROOF_AUD2 : PQZ_MAX_PROOF;", ">= -1 ? PQZ_MAX_PROOF_AUD2 : PQZ_MAX_PROOF;")],
        pl("max_proof_by_id", "c").replace("--test aud2", "--lib"),
        "C's limit",
    ),
    (
        "S-from-the-length-codec",
        [
            (
                STMT,
                _LEN,
                "let form = AUD2_FORMS.iter().find(|f| (f.op, f.stmt, f.fee, f.aud) == (op, n, fee, aud)).ok_or(Reject::Legs)?;"
                " let _ = legs;",
            )
        ],
        stmt("aud2_ids_serve_only_theirs", N2048),
        "aud2t",
    ),
    (
        "a-new-form-under-a-built-id",
        [
            (
                STMT,
                "        x if x == PQZL_AUD2_ID => Some(false),",
                "        x if x == PQZL_AUD2_ID || x == crate::PQZL_ID => Some(false),",
            )
        ],
        stmt("aud2_ids_serve_only_theirs"),
        "aud2m10",
    ),
    (
        "a-capacity-below-the-largest-form",
        [
            (
                GEN,
                "top = [max(x, y) for x, y in zip(top, (legs,",
                "top = [min(max(x, y), 24) for x, y in zip(top, (legs,",
            )
        ],
        GENSET,
        "norm blocks",
    ),
    (
        "groups-of-the-built-size-with-both-auditors",
        [(GEN, "M, g = 1 << lg, s2 if A else s", "M, g = 1 << lg, s")],
        f"python3 -I {PC}/params/sets/gen_set.py --all --check",
        "aud2_hint_check",
    ),
]


# ---------------------------------------------------------------- P2: R_TXM2 and R_TXS2
_RC = "            // SAU-0022: the state's row on pk_c, at the leg's window of its group\n            let (g, w) = h.leg(j);\n"
_SVC = "                    ox: 2 * NPK + 2 * NPK * place(j).0,\n                    win: place(j).1,\n                    e2: Some(e2f + 1 + a * m + j),"
_CC = "16 * LEG_WIN (&H, j) + i, i,\n                  (int)(H.e2f + 1 + A * M + j)"
_CSVC = "S->pr[k].e2 = (int)(e2f + 1 + A * M + j),\n          S->pr[k].win = SVLEG_W (j);"


def window0(cond, ccond):
    """C's copy at window 0 of its group for the legs `cond` picks"""
    return (
        [(REL, _RC, _RC + f"            let w = if {cond} {{ 0 }} else {{ w }};\n")],
        [(SV, _SVC, _SVC.replace("win: place(j).1", f"win: if {cond} {{ 0 }} else {{ place(j).1 }}"))],
        [(CREL, _CC, _CC.replace("LEG_WIN (&H, j)", f"({ccond} ? 0 : LEG_WIN (&H, j))"))],
        [(CSV, _CSVC, _CSVC.replace("SVLEG_W (j)", f"{ccond} ? 0 : SVLEG_W (j)"))],
    )


def four(name, edits, test, gen_text, at="n2304-kmax4096"):
    g, s, c, v = edits
    return many(
        name,
        [
            ("gen", g, pl(test, "gen", at), gen_text),
            ("sv", s, pl(test, "sv", at), DIFF),
            ("c", c, pl(test, "c", at), CDIFF),
            ("csv", v, pl(test, "c", at), CVER),
        ],
    )


# the row of C's copy taken out: in a builder it says 0 = 0, in a fold its weight is 0
_FOLD = """        for j in 0..s.copies {
            tx_xinv(&mut gm[kc + j], i, g[e]);
            for b in 0..4 {
                tx_bit(ab, slot(64 * j, 4, i, b), TX_DELTA << b, g[e]);
            }
            r = addq(r, mulq(g[e], negq(t.vc[j][i] as u64)));
"""
_CFOLD = """          tx_xinv (Gm[kC + j], i, g[e]);
          for (b = 0; b < 4; b++)
            tx_bit (Ab, SLOT (64 * j, 4, i, b), TX_DELTA << b, g[e]);
          r = addq (r, mulq (g[e], negq ((uint64_t)T->vc[j][i]))), e++;"""
_UNTIED = (
    [
        (
            REL,
            "            let rhs = -cval(&mut t.vc[j], i);\n",
            "            let rhs = 0;\n            acc_zero(&mut acc);\n",
        ),
        (REL, "Some(&mut t.pkc),", "None,"),
        (REL, "Some(h.e2f + 1 + au * m + j),", "None,"),
    ],
    [(SV, _FOLD, _FOLD.replace("g[e]", "0"))],
    [
        (CREL, "evaleq (S, e++, T->pkc,", "acc_zero (acc, nbin);\n          evaleq (S, e++, NULL,"),
        (CREL, "(int)(H.e2f + 1 + A * M + j), acc, -cval (T->vc[j], i));", "-1, acc, 0);"),
    ],
    [(CSV, _CFOLD, _CFOLD.replace("g[e]", "0"))],
)
# the legs grouped by S_AUD (R_TXM's rule) with both auditors
_WRONG = "return (j / self.lpg, j % self.lpg);"
_GROUPS = (
    [
        (
            REL,
            "            return f.place[j];\n",
            f"            if f.op == 18 {{\n                {_WRONG}\n            }}\n            return f.place[j];\n",
        )
    ],
    [(SV, "(Some(x), _) => x.place[j],", "(Some(x), _) if x.op == 19 => x.place[j],")],
    [
        (
            CREL,
            "(H)->a2 != NULL ? ((H)->a2->grp >> 4 * (j)) & 15",
            "(H)->a2 != NULL && (H)->tax ? ((H)->a2->grp >> 4 * (j)) & 15",
        ),
        (
            CREL,
            "(H)->a2 != NULL ? ((H)->a2->win >> 4 * (j)) & 15",
            "(H)->a2 != NULL && (H)->tax ? ((H)->a2->win >> 4 * (j)) & 15",
        ),
    ],
    [
        (CSV, "(a2 != NULL ? (a2->grp >> 4 * (j)) & 15", "(a2 != NULL && S->tax ? (a2->grp >> 4 * (j)) & 15"),
        (CSV, "(a2 != NULL ? (a2->win >> 4 * (j)) & 15", "(a2 != NULL && S->tax ? (a2->win >> 4 * (j)) & 15"),
    ],
)
_ARENA = cargo(
    "ffi", f"--no-default-features --features pqzl-c,set-{N2048},prove,test-hooks --test arena_refusal"
)
_C_RS = "pqz-core/ffi/src/pqzl/c.rs"
TASKS["P1"] += [
    (
        "the-c-prover-without-the-arena-check",
        [(_C_RS, "room(op, stmt).ok_or(crate::ProveError::PqzlArena(ARENA_REFUSED))?", "room(op, stmt).unwrap_or(0)")],
        _ARENA,
        "PqzlArena",
    ),
    (
        "the-generic-verifier-without-the-arena-check",
        [(_C_RS, "room(op, stmt).ok_or(NodeFault)?", "room(op, stmt).unwrap_or(0)")],
        _ARENA,
        "Err(NodeFault)",
    ),
    (
        "the-arena-bound-under-the-need",
        [("pqz-core/pqzl/src/pqz_rel.c", "b = 7600 * m1 * m1", "b = 5600 * m1 * m1")],
        pl(FORMS, "c"),
        "of the arena, computed",
    ),
]

TASKS["P2"] = (
    four("c-copies-at-window-0", window0("j > 0", "j > 0"), FORMS, "aud2m2")
    + four("c-row-untied", _UNTIED, COPY, "another amount")
    + four("groups-of-S_AUD", _GROUPS, FORMS, "aud2m4")
    + [
        (
            "equal-key-guard-without-c",
            [
                (
                    f"{FFI}/pqzl.rs",
                    "        .chain(pk_a)\n        .chain(pk_c)\n        .collect();",
                    "        .chain(pk_a)\n        .collect();",
                )
            ],
            ffi("multi_equal_keys"),
            "C is",
        ),
        (
            "equal-key-guard-without-c-opening-token",
            [
                (
                    f"{FFI}/opening.rs",
                    "|| pks[..k].contains(&pks[k])",
                    "|| k + 1 < pks.len() && pks[..k].contains(&pks[k])",
                )
            ],
            ffi("split_draws"),
            "C's key is another party's",
        ),
        (
            "the-id-compared-after-the-form-rust",
            [
                (
                    REL,
                    "r.aud2.is_some_and(|f| f.split == split && f.fee == fee)",
                    "r.aud2.is_some_and(|f| (f.split == split || stmt.len() == f.stmt) && f.fee == fee)",
                )
            ],
            pl(IDS, "gen", N2048),
            "aud2t001: the other id",
        ),
        (
            "the-id-compared-after-the-form-c",
            [
                (
                    CREL,
                    "AUD2_F[t].S == S && AUD2_F[t].F == F",
                    "(AUD2_F[t].S == S || AUD2_F[t].stmt == stmt_len) && AUD2_F[t].F == F",
                )
            ],
            pl(IDS, "c", N2048),
            CDIFF,
        ),
    ]
)

# ---------------------------------------------------------------- P3: R_TX_TAX2
# n2048-kmax1024's two-group forms: the tax leg's copy left at the built form's window 1 (SAU-0024: 0)
_TAX1 = (
    [
        (
            REL,
            "            return f.place[j];\n",
            "            if f.op == 19 && !f.split && f.groups == 2 && j == 1 {\n                return (f.place[j].0, 1);\n            }\n            return f.place[j];\n",
        )
    ],
    [
        (
            SV,
            "(Some(x), _) => x.place[j],",
            "(Some(x), _) if x.op == 19 && !x.split && g == 2 && j == 1 => (x.place[j].0, 1),\n                (Some(x), _) => x.place[j],",
        )
    ],
    [
        (
            CREL,
            "((H)->a2->win >> 4 * (j)) & 15",
            "((H)->a2->win >> 4 * (j) & 15) | ((H)->tax && !(H)->a2->S && (H)->groups == 2 && (j) == 1)",
        )
    ],
    [(CSV, "(a2->win >> 4 * (j)) & 15", "(a2->win >> 4 * (j) & 15) | (S->tax && !a2->S && G == 2 && (j) == 1)")],
)
TASKS["P3"] = [
    (
        "c-a-reader-of-the-fee-group",
        [
            (
                f"{FFI}/tax_enc.rs",
                "        let own = (g == 0 && !split).then_some((pk_f, d_f));\n        let pk_c = a.second.filter(|_| g == 0);",
                "        let own = (g == 0 && !split).then_some((pk_f, d_f));\n        let pk_c = a.second;",
            )
        ],
        ffi("tax_every_form"),
        "panicked",
    ),
    (
        "c-named-on-the-tax-leg-too",
        [(GEN, "A, place, G, G - 1 if S else 0, 1)", "A, place, G, G - 1 if S else 0, 2)")],
        GENSET,
        "aud2",
    ),
] + four("tax-leg-at-window-1-in-two-groups", _TAX1, FORMS, "aud2t001", N2048)

# ---------------------------------------------------------------- P4, P4t: the pool's circuits
TASKS["P4"] = [
    (
        "v_c-row-dropped",
        [
            (
                PREL,
                "        enc_leg(b, &polys_of(&c.pk_c), &polys_of(&c.v_c)[0], r, e2c, dg);\n",
                "        let _ = (b, r, e2c, dg);\n",
            )
        ],
        pool("pool_hidden", "cheat_second_auditor_copy"),
        "another amount",
    ),
    (
        "v_c-under-another-r",
        [
            (
                PREL,
                "            enc_second(b, *c, &rv, o, &dg);",
                "            let mut other = rv.clone();\n            other.rotate_left(1);\n            enc_second(b, *c, &other, o, &dg);",
            )
        ],
        pool("pool_hidden", "second_auditor_positives"),
        "op 10",
    ),
]
TASKS["P4t"] = [
    (
        "v_cN-row-dropped",
        [
            (
                PTAX,
                "                enc_leg(b, &polys_of(&c.pk_c), &polys_of(&c.v_c)[0], &rv, e2c, &dj);\n",
                "                let _ = (c, e2c);\n",
            )
        ],
        pool("pool_tax", "a_lying_sender_is_refused"),
        "C's amount",
    ),
    (
        "a-split-tag-where-the-whole-shape-fits",
        [(GEN, "fits(g, U) and not (whole and fits(whole, U))", "fits(g, U)")],
        GENSET,
        "op 22's tags",
    ),
]

# ---------------------------------------------------------------- P5: openings, guards, what is served
_ONLY = "        if pqz_stmt::pool::opening_only(&p.header.op_tag) {"
_AUD2 = cargo(
    "ffi/offchain",
    f"--no-default-features --features pqz-ffi/pqzl-rust,pqz-ffi/pqzh,pqz-ffi/set-{N2048},test-hooks --test pool_aud2 pool_aud2_answers",
)
TASKS["P5"] = [
    (
        "built-label-for-role-2",
        [
            (
                f"{FFI}/opening.rs",
                "true => coins_under(AUD2_COINS, seed_leg, role, p.kem_pk),",
                "true => coins_under(COINS, seed_leg, role, p.kem_pk),",
            )
        ],
        ffi("split_openings_known_answers"),
        "role 0",
    ),
    (
        "built-label-for-role-2-taxed",
        [(f"{FFI}/tax.rs", 'coins: b"SCAAS-PQZ-OPEN-TAX-AUD2-COINS-V1"', 'coins: b"SCAAS-PQZ-OPEN-TAX-COINS-V1"')],
        ffi("tax_every_form"),
        "panicked",
    ),
    (
        "c-left-out-of-the-fingerprint",
        [(f"{FFI}/opening.rs", "    if let Some(s) = second {\n        party(&mut h, s);\n    }\n", "")],
        ffi("split_guard"),
        "C's UA",
    ),
    (
        "c-left-out-of-the-fingerprint-taxed",
        [
            (
                f"{FFI}/tax.rs",
                "        party(&mut h, s);\n        c.v_c.iter()",
                "        let _ = s;\n        c.v_c.iter()",
            )
        ],
        ffi("tax_guard"),
        "C's UA",
    ),
    (
        "the-guard-label-of-a-built-credit",
        [(f"{FFI}/opening.rs", 'Some(_) => b"SCAAS-PQZ-SEAL-GUARD-AUD2-V1"', 'Some(_) => b"SCAAS-PQZ-SEAL-GUARD-V1"')],
        ffi("split_guard_label"),
        "panicked",
    ),
    (
        "the-state-copy-left-out-of-c-check-taxed",
        [
            (
                f"{FFI}/tax.rs",
                "    let audited = c.auditor.is_some();\n    let read = legs[0]",
                "    let audited = false;\n    let read = legs[0]",
            )
        ],
        ffi("tax_second_auditor_check"),
        "panicked",
    ),
    (
        "an-opening-only-tag-served",
        [(f"{FFI}/lib.rs", _ONLY, _ONLY.replace("if pqz", "if false && pqz"))],
        _AUD2,
        "NOTE-OUT-TAX-AUD2 U1",
    ),
    (
        "the-refusal-by-statement-length",
        [
            (
                f"{FFI}/lib.rs",
                _ONLY,
                "        if pqz_stmt::pool::aud2_variants().any(|(n, f)| {\n"
                "            pqz_stmt::pool::opening_only(&pqz_stmt::pool::op_tag(n, f))\n"
                "                && pqz_stmt::pool::stmt_len(n, f) == inp.stmt_bytes.len()\n        }) {",
            )
        ],
        _AUD2,
        "SPLIT-AUD2 U1",
    ),
]

if __name__ == "__main__":
    task = os.environ.get("AUD2_TASK", "")
    if task not in TASKS:
        sys.exit(f"AUD2_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-29-second-auditor-pqz")
