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
POOL = f"{PC}/stmt/src/pool.rs"
PMOD, CODER = f"{PC}/pqzh/ligero/src/pool/mod.rs", f"{PC}/pqzl/rust/src/coder.rs"
_BOUND = "    rel::rows(n, f, m, p.ell).map_or(0, |r| p.max_len_rows(r))\n"
FFI = f"{PC}/ffi/src"
OPEN, TAX = f"{FFI}/opening.rs", f"{FFI}/tax.rs"
GEN = f"{PC}/params/sets/gen_set.py"
DIFF, CDIFF, CVER = "verify_fast != verify", "C prove != Rust prove", "C's verify_fast"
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
        "op 3",
    ),
    (
        "built-limit-for-a-new-id-codec",
        [(LIB, "        Some(aud2::MAX_PROOF_AUD2)\n", "        Some(MAX_PROOF_PQZL)\n")],
        stmt("aud2_built_ids_keep_their_proof_limit"),
        "C's disclosure at its limit",
    ),
    (
        "the-limit-of-op-5-from-the-op",
        [
            (
                LIB,
                "let max = max_proof(id).ok_or(Reject::ProofSystemId)?;",
                "let max = max_proof(if op == 5 { &PQZL_ID } else { id }).ok_or(Reject::ProofSystemId)?;",
            )
        ],
        stmt("aud2_built_ids_keep_their_proof_limit"),
        "C's disclosure at its limit",
    ),
    (
        "kind-3-under-the-built-id",
        [
            (
                LIB,
                "    if !forms(id).contains(&form) {",
                "    if !forms(id).contains(&form) && !(*id == PQZL_ID && form == Form::DiscloseAuditor2) {",
            )
        ],
        stmt("aud2_disclosure"),
        "Some(ProofSystemId)",
    ),
    (
        "a-taxed-body-without-legs-has-a-tag",
        [(POOL, "                if g.is_empty()\n                    || ", "                if ")],
        stmt("a_taxed_body_without_legs_has_no_tag"),
        "Err(OpTag)",
    ),
    (
        "a-proof-over-its-id-s-limit",
        [(GEN, 'h["proof"] * 97 > top * 100', 'h["proof"] > 2 * top')],
        f"python3 -I {PC}/params/sets/test_gen_set.py",
        "BAD  aud2: a form whose proof is over its id's limit",
    ),
    (
        "two-groups-from-s_aud2",
        [
            (
                GEN,
                'two = any(f["op"] == 19 and f["place"][1] == (1, 0) for f in aud2_forms(name))',
                "two = s_aud2(name) == 1",
            )
        ],
        f"python3 -I {PC}/params/sets/test_gen_set.py",
        "BAD  aud2: one leg a group with both auditors",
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
        "aud2s0",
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


def four(name, edits, test, gen_text, at="n2304-kmax4096", c_text=CDIFF):
    g, s, c, v = edits
    return many(
        name,
        [
            ("gen", g, pl(test, "gen", at), gen_text),
            ("sv", s, pl(test, "sv", at), DIFF),
            ("c", c, pl(test, "c", at), c_text),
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
_ARENA = cargo("ffi", f"--no-default-features --features pqzl-c,set-{N2048},prove,test-hooks --test arena_refusal")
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
        [("pqz-core/pqzl/src/pqz_rel.c", "b = 7750 * m1 * m1", "b = 5600 * m1 * m1")],
        pl(FORMS, "c"),
        "of the arena, computed",
    ),
    (
        "the-arena-bound-without-its-5-percent",
        [("pqz-core/pqzl/src/pqz_rel.c", "return b + b / 20;", "return b;")],
        pl(FORMS, "c"),
        "of the arena, computed",
    ),
]

TASKS["P2"] = (
    four("c-copies-at-window-0", window0("j > 0", "j > 0"), FORMS, "aud2m2")
    + four("c-row-untied", _UNTIED, COPY, "another amount", c_text="C's verify")
    + four("groups-of-S_AUD", _GROUPS, FORMS, "aud2m4")
    + [
        (
            # one of the two alone changes nothing: every key has a ciphertext at window 0 of a group C has one in
            "equal-keys-with-c-refused-by-neither-guard-nor-core",
            [
                (
                    f"{FFI}/pqzl.rs",
                    "        .chain(pk_a)\n        .chain(pk_c)\n        .collect();",
                    "        .chain(pk_a)\n        .collect();",
                ),
                (
                    f"{PC}/pqzl/rust/src/keys.rs",
                    "w(j) == w(k) && pks[j] == pks[k]",
                    "w(j) == w(k) && k < j && pks[j] == pks[k]",
                ),
            ],
            ffi("multi_equal_keys"),
            "C is",
        ),
        # C against the sender: the only comparison of the guard the cores do not make too. The leg is one Enc at window 0, where they
        # refuse equal keys (pqzl/rust/src/keys.rs enc_seed, pqzl/src/pqz_keys.c), so C against the payee or the auditor is theirs as well
        (
            "equal-key-guard-without-c-opening-token",
            [
                (
                    OPEN,
                    "any(|k| pks[k] == pk_f ||",
                    "any(|k| (k + 1 < pks.len() && pks[k] == pk_f) ||",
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
        "C's one copy",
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
        'the honest prover: "witness"',
    ),
]
TASKS["P4"].append(
    (
        "v_c-without-the-norm-of-its-e2",
        [
            (
                PREL,
                "        enc_leg(b, &polys_of(&c.pk_c), &polys_of(&c.v_c)[0], r, e2c, dg);\n",
                "        let e = b.sparse(e2c, BETA_2).0;\n"
                "        enc_v(b, &polys_of(&c.pk_c), &polys_of(&c.v_c)[0], r, &e, dg);\n",
            )
        ],
        pool("pool_hidden", "cheat_e2c_norm"),
        "op 11",
    )
)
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
        "v_cN-without-the-norm-of-its-e2",
        [
            (
                PTAX,
                "                enc_leg(b, &polys_of(&c.pk_c), &polys_of(&c.v_c)[0], &rv, e2c, &dj);\n",
                "                let e = b.sparse(e2c, crate::set::BETA_2).0;\n"
                "                super::gadgets::enc_v(b, &polys_of(&c.pk_c), &polys_of(&c.v_c)[0], &rv, &e, &dj);\n",
            )
        ],
        pool("pool_tax", "a_second_copy_over_its_norm_is_refused"),
        "NoteOutTaxAud2",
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
                OPEN,
                "true => coins_under(AUD2_COINS, seed_leg, role, p.kem_pk),",
                'true => coins_under(b"SCAAS-PQZ-OPEN-COINS-V1", seed_leg, role, p.kem_pk),',
            )
        ],
        ffi("split_openings_known_answers"),
        "role 0",
    ),
    (
        "built-label-for-role-2-taxed",
        [(TAX, 'coins: b"SCAAS-PQZ-OPEN-TAX-AUD2-COINS-V1"', 'coins: b"SCAAS-PQZ-OPEN-TAX-COINS-V1"')],
        ffi("tax_every_form"),
        ": C's opening",
    ),
    (
        "c-left-out-of-the-fingerprint",
        [(OPEN, "    if let Some(s) = second {\n        party(&mut h, s);\n    }\n", "")],
        ffi("split_guard"),
        "C's UA",
    ),
    (
        "c-left-out-of-the-fingerprint-taxed",
        [
            (
                TAX,
                "        party(&mut h, s);\n        c.v_c.iter()",
                "        let _ = s;\n        c.v_c.iter()",
            )
        ],
        ffi("tax_guard"),
        "C's UA",
    ),
    (
        "the-guard-label-of-a-built-credit",
        [(OPEN, 'Some(_) => b"SCAAS-PQZ-SEAL-GUARD-AUD2-V1"', 'Some(_) => b"SCAAS-PQZ-SEAL-GUARD-V1"')],
        ffi("split_guard_label"),
        "after a built credit",
    ),
    (
        "the-state-copy-left-out-of-c-check-taxed",
        [
            (
                TAX,
                "    let audited = c.auditor.is_some();\n    let read = legs[0]",
                "    let audited = false;\n    let read = legs[0]",
            )
        ],
        ffi("tax_second_auditor_check"),
        "the copy of the tax leg",
    ),
    (
        "the-state-copy-left-out-of-c-check",
        [(OPEN, "        held(c, leg).filter(|&x| x == d)", "        leg.0.filter(|&x| leg.2 && x == d)")],
        ffi("split_checks"),
        "O_a junk",
    ),
    (
        "c-own-opening-not-compared",
        [(OPEN, "        let d = d_c.filter(|_| o_c)?;", "        let (d, _) = (d_c?, o_c);")],
        ffi("split_checks"),
        "O_c under other coins",
    ),
    (
        "c-own-opening-not-compared-taxed",
        [(TAX, "            d.filter(|_| opening)", "            d.filter(|_| opening || true)")],
        ffi("tax_second_auditor_check"),
        "O_c junk",
    ),
    (
        "built-kek-label",
        [(OPEN, 'b"SCAAS-PQZ-OPEN-AUD2-KEK-V1"', 'b"SCAAS-PQZ-OPEN-KEK-V1"')],
        ffi("split_openings_known_answers"),
        "role 0",
    ),
    (
        "kek-without-the-role",
        [(OPEN, "[AUD2_KEK, &[role as u8]].concat()", "[AUD2_KEK, &[0 * role as u8]].concat()")],
        ffi("split_openings_known_answers"),
        "role 2",
    ),
    (
        "built-reference-label",
        [(TAX, 'pay_ref: b"SCAAS-PQZ-TAX-AUD2-PAYREF-V1"', 'pay_ref: b"SCAAS-PQZ-TAX-PAYREF-V1"')],
        ffi("tax_every_form"),
        "the reference's key",
    ),
    (
        "c-left-out-of-the-reference-context",
        [(TAX, "self.second_auditor.map_or(&[][..], |c| c),", "&[],")],
        ffi("tax_every_form"),
        "the reference's key",
    ),
    (
        "c-with-the-fee-payee-s-opening-key",
        [(TAX, "|(c, (fee, _))| c.kem_pk != fee.kem_pk", "|(c, (fee, _))| c.kem_pk != fee.kem_pk || true")],
        ffi("tax_guard"),
        "C's opening KEM key is the fee payee's",
    ),
    (
        "built-coins-for-c",
        [(OPEN, "    (role != Role::SecondAuditor)\n", "    (role != Role::SecondAuditor || true)\n")],
        ffi("split_openings_known_answers"),
        "C reads no built payment",
    ),
    (
        "c-named-only-in-the-payment-group",
        [(TAX, "GroupSecond::Named => n == 1,", "GroupSecond::Named => true,")],
        ffi("tax_every_form"),
        "the payee's leg without C's copy",
    ),
    (
        "c-a-reader-in-the-fee-group",
        [(TAX, "GroupSecond::Reads(c) => n == 2 && c.vs.len() == 1,", "GroupSecond::Reads(c) => c.vs.len() == 1,")],
        ffi("tax_every_form"),
        "the fee leg with a copy for C",
    ),
]
_SEEDS = f"{FFI}/payout_seed.rs"
_ITS_OPENING = "        info.extend(keccak(&[second.kem_pk]));\n"
TASKS["P5"] += [
    (f"seed_{which}-without-{name}", [(_SEEDS, old, new)], ffi("payout_seeds"), f"seed_{which}")
    for which, name, old, new in (
        ("out", "the-auditor", "    info.extend(auditor.map_or(&[0; 32], |a| a.ua));\n", ""),
        ("out", "c-s-opening-key", ".chain(auditor).chain([second]) {", ".chain(auditor) {"),
        ("pay", "c-s-opening-key", _ITS_OPENING, ""),
        ("pay", "the-legs-ua", "        info.extend(l.ua);\n", ""),
    )
]
TASKS["P5"] += [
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

# ---------------------------------------------------------------- W: the older tests, widened to every form (2026-12-30)
_CORE = "--features c-oracle,test-hooks,bench --test"
TASKS["W"] = [
    (
        "op-19-read-as-op-20",
        [(LIB, "    let op = b[0];\n", "    let op = if b[0] == 19 { 20 } else { b[0] };\n")],
        ffi("op_byte_changed", "pool_precompile"),
        "as op 19",
    ),
    (
        "op-19-read-as-op-20-offchain",
        [(LIB, "    let op = b[0];\n", "    let op = if b[0] == 19 { 20 } else { b[0] };\n")],
        cargo("ffi/offchain", "--features test-hooks --test pool same_answers_as_precompile"),
        "as op 19",
    ),
    (
        "an-aud2-pool-bound-off-its-row",
        [(PMOD, _BOUND, _BOUND.replace("|r| p.max_len_rows(r)", "|r| p.max_len_rows(r) + 8 * n.aud2() as usize"))],
        pool("pool_bounds", "bounds_are_the_vectors"),
        'left: ([("NOTE-OUT-AUD2 ',
    ),
    (
        "a-codec-that-refuses-ops-18-and-19",
        [(CODER, "            MAX_PROOF_AUD2\n", "            MAX_PROOF / 4\n")],
        cargo("pqzl/rust", f"{_CORE} oracle_codec malformed_eq_c"),
        "honest: Rust None C Some",
    ),
    (
        "a-verifier-that-accepts-ops-18-and-19",
        [
            (
                REL,
                "        tbox::verify(&mut hash, &mut f, keys, &mut s)\n",
                "        tbox::verify(&mut hash, &mut f, keys, &mut s).map(|ok| ok || r.aud2.is_some())\n",
            )
        ],
        cargo("pqzl/rust", f"{_CORE} vectors negative_rows_reject"),
        "aud2",
    ),
]

# the evaluation-row cheats of ops 16, 18 and 19 (tests/eval_cheat.rs): the verifier edit of W's last mutant, seen by this test
TASKS["W2"] = [
    (
        "a-verifier-that-accepts-a-false-aud2-row",
        TASKS["W"][-1][1],
        cargo("pqzl/rust", f"{_CORE} eval_cheat"),
        "eval_aud2_overspend: verify ",
    )
]

# what a fresh CI runner lacks (runs/mutants_lib.py --prepare, .github/workflows/mutants.yml installs the core group alone):
# test_gen_set.py runs make.sh over the LaZer and estimator checkouts' pins; its docker and capped are stubs
PREPARE = {
    t: "scripts/vendor.sh install kat research" for t, ms in TASKS.items() if any("test_gen_set.py" in m[2] for m in ms)
}

if __name__ == "__main__":
    task = os.environ.get("AUD2_TASK", "")
    if task not in TASKS:
        sys.exit(f"AUD2_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-29-second-auditor-pqz")
