# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Zether pool L0 (plan 2026-12-02-zether-anonymity-l0, Global Constraints): one mutant list per task, selected by
ZPOOL_TASK=<n>; each mutant names its killing test, whose failure text the output must hold. runs/mutants_lib.py on
scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target differing from HEAD refused):
ZPOOL_TASK=<n> python3 runs/2026-12-02-zether-pool-l0-mutants.py check | run [name ...]
Record: runs/2026-12-02-zether-pool-<n>-mutants.txt (full output in the git-ignored .log beside it)."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

POOL = "clients/zether-prover/pool"
R_POOL = (
    f"cd {POOL} && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped cargo test --locked --offline --release -j2"
    " --features test-hooks"
)
GEN = f"{POOL}/gen_poseidon.py"
POS = f"{POOL}/src/poseidon.rs"
NOTE = f"{POOL}/src/note.rs"
ZP = "clients/zether-prover"
PLONK = f"{POOL}/src/plonk"
DEP = f"{POOL}/src/circuit/deposit.rs"
WD = f"{POOL}/src/circuit/withdraw.rs"
GAD = f"{POOL}/src/circuit/gadgets.rs"


def w8(name, file, old, new, test):
    """A Task 8 mutant: a value the relation fixes made free (or a constraint dropped), killed by its cheat test."""
    return (name, [(file, old, new)], f"{R_POOL} --test withdraw {test}", test)


# R-pool-wasm; the caller exports WASM_BINDGEN (the CLI 0.2.130), as CI's job does
R_WASM = f"cd {POOL} && CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped ./wasm-smoke.sh"
R_ZP = f"cd {ZP} && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../scripts/capped cargo test --locked --offline --release -j2 --lib"

TASKS = {
    "2": [
        (
            "pos-rc-skip-one",
            # one accepted output dropped (a rejected draw skipped would be an equivalent mutant), 195 constants kept
            [
                (
                    GEN,
                    "    for _ in range((R_F + R_P) * T):\n",
                    "    skipped = []\n    while len(rc) < (R_F + R_P) * T:\n",
                ),
                (
                    GEN,
                    "        rc.append(v)\n",
                    "        if len(rc) == 7 and not skipped:\n            skipped.append(v)\n            continue\n        rc.append(v)\n",
                ),
            ],
            f"python3 -I {POOL}/test_gen_poseidon.py GenPoseidon.test_grain_regenerates_committed",
            "FAIL: test_grain_regenerates_committed",
        ),
        (
            "pos-out-index-0",
            [(POS, "    perm([Fr::from(tag), x, y])[1]\n", "    perm([Fr::from(tag), x, y])[0]\n")],
            f"{R_POOL} --test poseidon kat_reference",
            "kat_reference",
        ),
        (
            "pos-tag-ivk-eq-ak",
            [(POS, "    pub const IVK: u64 = 11;\n", "    pub const IVK: u64 = 10;\n")],
            f"{R_POOL} --test poseidon hash2_tags_distinct",
            "hash2_tags_distinct",
        ),
    ],
    "3": [
        (
            "note-owner-no-d",
            [(NOTE, "    hash2(tag::OWNER, o, d)\n", "    hash2(tag::OWNER, o, Fr::zero())\n")],
            f"{R_POOL} --test note key_chain_two_addresses",
            "key_chain_two_addresses",
        ),
        (
            "note-nf-no-poolid",
            [(NOTE, "    Fr::from(index) + pool_id * Fr::from(1u64 << 32)\n", "    Fr::from(index)\n")],
            f"{R_POOL} --test note pool_id_separates",
            "pool_id_separates",
        ),
        (
            # the mask keyed per note (as a mask from nf would be), not by the attempt's changeLeaf
            "note-wmemo-from-nf",
            [
                (
                    NOTE,
                    "    Fr::from(w) + hash2(tag::WMEMO, nsec, change_leaf)\n",
                    "    Fr::from(w) + hash2(tag::WMEMO, nsec, Fr::zero())\n",
                )
            ],
            f"{R_POOL} --test note wmemo_equal_change_differs_by_fee",
            "wmemo_equal_change_differs_by_fee",
        ),
    ],
    "4": [
        (
            "zp-label-source-swapped",
            [
                (
                    f"{ZP}/src/pool.rs",
                    "    src[31] = source as u8;\n",
                    "    src[31] = if source == DepositSource::Hidden { 2 } else { source as u8 };\n",
                )
            ],
            f"{R_ZP} label_rows_pinned",
            "label_rows_pinned",
        ),
        (
            "zp-shift-32",
            [(f"{ZP}/src/pool.rs", "    shr(&h, 34)\n", "    shr(&h, 32)\n")],
            f"{R_ZP} pool_id_222_bits",
            "pool_id_222_bits",
        ),
        (
            "zp-binding-zero",
            [
                (
                    f"{ZP}/src/zether.rs",
                    "        binding: Binding::Unwrap(statement_digest),\n",
                    "        binding: Binding::Direct,\n",
                )
            ],
            f"{R_ZP} pool_tags_roundtrip",
            "pool_tags_roundtrip",
        ),
    ],
    "5": [
        (
            "plonk-drop-masking",
            [
                (
                    f"{PLONK}/prover.rs",
                    "        let now_randomizer = Fr::rand(rng);\n",
                    "        let now_randomizer = Fr::zero();\n",
                )
            ],
            f"{R_POOL} --test plonk masking_check",
            "masking_check",
        ),
        (
            # upstream's usize widths: equal on a 64-bit host, 4 bytes each on wasm32
            "plonk-usize-header",
            [
                (
                    f"{PLONK}/transcript.rs",
                    "        &domain.to_be_bytes(),\n        &inputs.to_be_bytes(),\n",
                    "        &(domain as usize).to_be_bytes(),\n        &(inputs as usize).to_be_bytes(),\n",
                )
            ],
            R_WASM,
            "ERR_ASSERTION",
        ),
    ],
    "6": [
        (
            # cp::commit and CpOpening public again in a build without test-hooks (ZAP-38 condition 5, P1, P3)
            "cp-commit-public",
            [
                (
                    f"{PLONK}/cp.rs",
                    "#[cfg(not(feature = \"test-hooks\"))]\npub(crate) use opening::{commit, CpOpening};\n",
                    "#[cfg(not(feature = \"test-hooks\"))]\npub use opening::{commit, CpOpening};\n",
                )
            ],
            f"cd {POOL} && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped cargo test --locked --offline --release"
            " -j2 --doc",
            "marked `compile_fail`",
        ),
        (
            # P4: the plain prover's own refusal of a key with a CP column dropped (the inner row check still refuses,
            # under another reason: the test asserts the named one)
            "plonk-plain-accepts-cp",
            [(f"{PLONK}/mod.rs", "    if !pk.vk.cp_rows.is_empty() {\n", "    if false && !pk.vk.cp_rows.is_empty() {\n")],
            f"{R_POOL} --test deposit committed_circuit_refused",
            "committed_circuit_refused",
        ),
        (
            # π_k(ζ) still in PI(ζ), its v^10 / v^11 batch term dropped
            "cp-no-batch-term",
            # (prover and verifier both: honest proofs still verify, the forged fixture must be what fails)
            [
                (f"{PLONK}/verifier.rs", "    if batch_cp {\n", "    if batch_cp && false {\n"),
                (f"{PLONK}/prover.rs", "        if batch_cp {\n", "        if batch_cp && false {\n"),
            ],
            f"{R_POOL} --test cp cp_eval_must_open_commitment",
            "forgedCpNotOpened accepted",
        ),
        (
            "cp-absorb-after-beta",
            [
                (
                    f"{PLONK}/verifier.rs",
                    "    ccp.iter().for_each(|c| t.g1(c));\n    let beta = t.challenge();\n",
                    "    let beta = t.challenge();\n    ccp.iter().for_each(|c| t.g1(c));\n",
                )
            ],
            f"{R_POOL} --test cp cp_absorbed_before_beta",
            "cp_absorbed_before_beta",
        ),
        (
            "cp-one-blinder",
            [(f"{PLONK}/prover.rs", "        let r1 = Fr::rand(rng);\n", "        let r1 = Fr::zero();\n")],
            f"{R_POOL} --test cp b3_coefficient_fresh_nonzero",
            "b3_coefficient_fresh_nonzero",
        ),
    ],
    "7": [
        (
            "dep-drop-leaf",
            [(DEP, "    c.enforce_equal(cm, leaf)?;\n", "    let _ = (cm, leaf);\n")],
            f"{R_POOL} --test deposit cheat_leaf",
            "cheat_leaf",
        ),
        (
            "dep-drop-cp-copy",
            [
                (
                    DEP,
                    "    let row = committing_gate(&mut c, v)?;\n",
                    "    let fresh = c.create_variable(value)?;\n    let row = committing_gate(&mut c, fresh)?;\n",
                )
            ],
            f"{R_POOL} --test deposit cheat_committed_v_wire",
            "cheat_committed_v_wire",
        ),
        (
            "dep-drop-selector-gate",
            [(DEP, "    gadgets::selector_exercise(&mut c)?;\n", "")],
            f"{R_POOL} --test deposit selector_commitments_live",
            "is the identity",
        ),
        (
            # the leaf's label a free wire, not the public label (Fable FZ-4)
            "dep-free-label",
            [
                (
                    DEP,
                    "    let cm = gadgets::leaf(&mut c, &mut h, v, label, p)?;\n",
                    "    let ll = c.create_variable(match cheat {\n        Some(Cheat::LeafLabel(x)) => x,\n"
                    "        _ => pub_.label,\n    })?;\n    let cm = gadgets::leaf(&mut c, &mut h, v, ll, p)?;\n",
                )
            ],
            f"{R_POOL} --test deposit cheat_dep_label",
            "cheat_dep_label",
        ),
        (
            # the reference verifier alone does not absorb the external cCp before beta: its challenges leave the
            # prover's and cp_point_bound's accepting half fails (the honest proof refused). This verifier-side kill is
            # the intended one (controller call 23): the refusing half does not depend on the absorb (condition 1's
            # batch term refuses a changed cCp); condition 3 is tested by cp_absorbed_before_beta / cp-absorb-after-beta.
            "plonk-skip-cp-absorb",
            [
                (
                    f"{PLONK}/verifier.rs",
                    "    ccp.iter().for_each(|c| t.g1(c));\n    let beta = t.challenge();\n",
                    "    let beta = t.challenge();\n",
                )
            ],
            f"{R_POOL} --test deposit cp_point_bound",
            "honest deposit proof refused",
        ),
    ],
    "8": [
        # ZAP-28 G1: the single-edge mutant that accepts cheat_ak's witness (a wrong ask, the correct ak supplied)
        w8(
            "w-drop-ak",
            WD,
            "    let ak = h.hash2(&mut c, tag::AK, ask, zero)?;\n",
            "    let ak = c.create_variable(cheat.ak.unwrap_or(crate::note::ak(wit.ask)))?;\n",
            "cheat_ak",
        ),
        w8(
            "w-drop-ivk",
            WD,
            "    let o = h.hash2(&mut c, tag::IVK, ak, nk)?;\n",
            "    let akv = c.witness(ak)?;\n"
            "    let o = c.create_variable(cheat.ivk.unwrap_or(crate::note::ivk(akv, wit.nk)))?;\n",
            "cheat_ivk",
        ),
        w8(
            "w-drop-owner",
            WD,
            "    let a = h.hash2(&mut c, tag::OWNER, o, d)?;\n",
            "    let ov = c.witness(o)?;\n"
            "    let a = c.create_variable(cheat.owner.unwrap_or(crate::note::owner(ov, wit.d)))?;\n",
            "cheat_owner",
        ),
        w8(
            "w-drop-nf-nk",
            WD,
            "    let nsec = if var.creator { rho } else { nk };\n",
            "    let nsec = if var.creator {\n        rho\n    } else {\n"
            "        c.create_variable(cheat.nf_nk.unwrap_or(wit.nk))?\n    };\n",
            "cheat_nf_nk",
        ),
        w8("w-drop-bitcheck", GAD, "    c.enforce_bool(b)?;\n", "", "cheat_path_bit_two"),
        w8(
            "w-drop-index-pack",
            WD,
            "    let index = gadgets::pack_index(&mut c, &bit_vars)?;\n",
            "    let index = c.create_variable(cheat.index_nf.unwrap_or(Fr::from(wit.index)))?;\n",
            "cheat_index_free",
        ),
        w8(
            "w-drop-poolid",
            WD,
            "        &[Fr::one(), Fr::from(1u64 << 32), Fr::zero(), Fr::zero()],\n",
            "        &[Fr::one(), Fr::zero(), Fr::zero(), Fr::zero()],\n",
            "cheat_nf_no_pool_id",
        ),
        w8("w-drop-range-change", WD, "    gadgets::range64(&mut c, change)?;\n", "", "cheat_change_range"),
        w8(
            "w-drop-fee",
            WD,
            "    let spent = c.add(w, fee)?;\n",
            "    let spent = c.add(w, zero)?;\n",
            "cheat_fee_not_in_change",
        ),
        w8(
            "w-drop-change-owner",
            WD,
            "            h.hash2(&mut c, tag::PAIR, a, rho2)?\n",
            "            let aw = c.witness(a)?;\n            let a2 = c.create_variable(cheat.owner2.unwrap_or(aw))?;\n"
            "            h.hash2(&mut c, tag::PAIR, a2, rho2)?\n",
            "cheat_change_owner",
        ),
        w8(
            "w-drop-assoc-label",
            WD,
            "        let al = h.hash2(&mut c, tag::ASSOC, label, zero)?;\n",
            "        let lab = c.create_variable(cheat.assoc_label.unwrap_or(wit.label))?;\n"
            "        let al = h.hash2(&mut c, tag::ASSOC, lab, zero)?;\n",
            "cheat_assoc_label",
        ),
        w8("w-drop-root", WD, "    c.enforce_equal(top, root)?;\n", "    let _ = (top, root);\n", "cheat_root"),
        w8(
            "w-drop-assoc-root",
            WD,
            "        c.enforce_equal(atop, asp_root)?;\n",
            "        let _ = (atop, asp_root);\n",
            "cheat_assoc_root",
        ),
        w8(
            "w-free-change-value",
            WD,
            "    let cl = gadgets::leaf(&mut c, &mut h, change, label, p2)?;\n",
            "    let cv = c.witness(change)?;\n    let chv = c.create_variable(cheat.change_value.unwrap_or(cv))?;\n"
            "    let cl = gadgets::leaf(&mut c, &mut h, chv, label, p2)?;\n",
            "cheat_change_value",
        ),
        w8(
            "w-free-change-label",
            WD,
            "    let cl = gadgets::leaf(&mut c, &mut h, change, label, p2)?;\n",
            "    let chl = c.create_variable(cheat.change_label.unwrap_or(wit.label))?;\n"
            "    let cl = gadgets::leaf(&mut c, &mut h, change, chl, p2)?;\n",
            "cheat_change_label",
        ),
        w8(
            "w-free-note-v",
            WD,
            "    let change = c.sub(v, spent)?;\n",
            "    let nv = c.create_variable(cheat.note_v.unwrap_or(Fr::from(wit.v)))?;\n"
            "    let change = c.sub(nv, spent)?;\n",
            "cheat_note_v",
        ),
        w8("w-drop-range-fee", WD, "    gadgets::range64(&mut c, fee)?;\n", "", "cheat_fee_range"),
    ],
}

def w9(name, edits, test, expect=None):
    """A Task 9 mutant (CREATOR), killed by its cheat in tests/creator.rs."""
    return (name, [(WD, o, n) for o, n in edits], f"{R_POOL} --test creator {test}", expect or test)


# the key chain's single-edge mutants, shared by Task 8 (LINEAGE, circuits 0 and 2) and Task 9 (CREATOR, 4 and 6)
DROP_AK = next(m[1][0][1:] for m in TASKS["8"] if m[0] == "w-drop-ak")
DROP_IVK = next(m[1][0][1:] for m in TASKS["8"] if m[0] == "w-drop-ivk")
DROP_OWNER = next(m[1][0][1:] for m in TASKS["8"] if m[0] == "w-drop-owner")

# CREATOR's flag constraints: any three of {passed, x, passed2 bits; x·passed = 0} imply the fourth, so each single drop
# is an equivalent mutant; each mutant drops a pair, killed by the cheat that meets the two kept (Codex V-10)
BOOL_P = ("        let passed = gadgets::bit(&mut c, ", "        let passed = c.create_variable(")
BOOL_X = ("        let x = gadgets::bit(&mut c, ", "        let x = c.create_variable(")
BOOL_P2 = ("        c.enforce_bool(passed2)?;\n", "")
X_P = ("        c.mul_gate(x, passed, zero)?;\n", "")
TASKS["9"] = [
    w9("cr-drop-ak", [DROP_AK], "cheat_c_ak"),
    w9("cr-drop-ivk", [DROP_IVK], "cheat_c_ivk"),
    w9("cr-drop-owner", [DROP_OWNER], "cheat_c_owner"),
    w9(
        # the change leaf's select on a free wire, not passed2 (Codex W-13)
        "cr-tag-detached",
        [
            (
                "            h.hash2_select(&mut c, passed2, tag::PAIR, tag::PASSED, owner2, rho2)?\n",
                "            let p2v = c.witness(passed2)?;\n"
                "            let t2 = c.create_variable(cheat.tag_passed2.unwrap_or(p2v))?;\n"
                "            h.hash2_select(&mut c, t2, tag::PAIR, tag::PASSED, owner2, rho2)?\n",
            )
        ],
        "cheat_tag_flag_detached",
    ),
    w9("cr-drop-x-passed+bool-passed2", [X_P, BOOL_P2], "cheat_x_times_passed", "x = passed = 1"),
    w9("cr-drop-bool-passed+bool-passed2", [BOOL_P, BOOL_P2], "cheat_passed_two"),
    w9("cr-drop-bool-x+bool-passed2", [BOOL_X, BOOL_P2], "cheat_x_two"),
    w9("cr-drop-x-passed+bool-x", [X_P, BOOL_X], "cheat_x_times_passed", "passed = 1, x = -1"),
    w9(
        "cr-drop-rho-next",
        [
            (
                "            let rho2 = gadgets::select(&mut c, passed, rho2_free, rho_nx)?;\n",
                "            let _ = rho_nx;\n            let rho2 = rho2_free;\n",
            )
        ],
        "cheat_rho_next",
    ),
    w9(
        "cr-drop-owner2",
        [("            let owner2 = gadgets::select(&mut c, x, a, a2)?;\n", "            let owner2 = a2;\n")],
        "cheat_owner2_at_x0",
    ),
    w9(
        # the spent note's tag `PAIR + 4·t` of a value `t` off the `passed` wire (on the wire the form equals the select);
        # a required extra (controller call 21)
        "cr-tag-arith",
        [
            (
                "        Some((passed, _, _)) => h.hash2_select(&mut c, passed, tag::PAIR, tag::PASSED, a, rho)?,\n",
                "        Some(_) => {\n            let t = c.create_variable(cheat.tag_passed.unwrap_or(Fr::from(wit.passed)))?;\n"
                "            h.hash2_select(&mut c, t, tag::PAIR, tag::PASSED, a, rho)?\n        }\n",
            )
        ],
        "cheat_tag_select",
    ),
    w9("cr-nf-nk", [("    let nsec = if var.creator { rho } else { nk };\n", "    let nsec = nk;\n")], "cheat_nf_from_nk"),
]

# Task 10: every cheat parameterized over the circuitIds it applies to (ZAP-9: 8·hidden + 4·creator + 2·association +
# link; controller calls 124, 129); a mutant is killed when its cheat is accepted at every one of them (the test names
# the circuits that accepted it, the expected text below lists them all)
AT = {
    "all": list(range(16)),
    "hidden": list(range(8, 16)),
    "linked": list(range(1, 16, 2)),
    "lineage": [0, 1, 2, 3, 8, 9, 10, 11],
    "hidden-lineage": [8, 9, 10, 11],
    "creator": [4, 5, 6, 7, 12, 13, 14, 15],
    "association": [2, 3, 6, 7, 10, 11, 14, 15],
}


def w10(name, edits, test, at, label=None):
    """A Task 10 mutant, killed by its cheat in tests/variants.rs at every circuitId of `at`."""
    return (name, edits, f"{R_POOL} --test variants {test}", f"{label or test} accepted at {AT[at]}")


def edits_of(task, name):
    return next(m[1] for m in TASKS[task] if m[0] == name)


MASK = "        let mask = h.hash2(&mut c, tag::WMEMO, nsec, change_leaf)?;\n"
TASKS["10"] = [
    w10(
        "h-drop-w-copy",
        [
            (
                WD,
                "        let row = committing_gate(&mut c, w)?;\n",
                "        let wf = c.create_variable(value)?;\n        let row = committing_gate(&mut c, wf)?;\n",
            )
        ],
        "cheat_committed_w_wire",
        "hidden",
    ),
    w10(
        "h-wmemo-free-nsec",
        [
            (
                WD,
                MASK,
                "        let nv = c.witness(nsec)?;\n        let ns = c.create_variable(cheat.wmemo_nsec.unwrap_or(nv))?;\n"
                "        let mask = h.hash2(&mut c, tag::WMEMO, ns, change_leaf)?;\n",
            )
        ],
        "cheat_wmemo_nsec",
        "hidden",
    ),
    w10(
        "h-wmemo-free-leaf",
        [
            (
                WD,
                MASK,
                "        let lv = c.witness(change_leaf)?;\n"
                "        let cl2 = c.create_variable(cheat.wmemo_leaf.unwrap_or(lv))?;\n"
                "        let mask = h.hash2(&mut c, tag::WMEMO, nsec, cl2)?;\n",
            )
        ],
        "cheat_wmemo_change_leaf",
        "hidden",
    ),
    w10(
        "h-wmemo-free-w",
        [
            (
                WD,
                "        let memo = c.add(w, mask)?;\n",
                "        let wv = c.witness(w)?;\n        let wf = c.create_variable(cheat.wmemo_w.unwrap_or(wv))?;\n"
                "        let memo = c.add(wf, mask)?;\n",
            )
        ],
        "cheat_wmemo_w",
        "hidden",
    ),
    w10("h-drop-w-range", [(WD, "    gadgets::range64(&mut c, w)?;\n", "")], "cheat_w_range", "all"),
    w10(
        "h-drop-label-copy",
        [
            (
                WD,
                "        let row = committing_gate(&mut c, label)?;\n",
                "        let lf = c.create_variable(value)?;\n        let row = committing_gate(&mut c, lf)?;\n",
            )
        ],
        "cheat_committed_label_wire",
        "linked",
    ),
    # the key chain (ZAP-73; Codex L0 R-8): Task 8's w-drop-ak / -ivk / -owner and Task 9's cr-drop-* are these
    # mutations, their cheats parameterized here over all 16
    w10("h-drop-ak", [(WD, *DROP_AK)], "cheat_h_ak", "all"),
    w10("h-drop-ivk", [(WD, *DROP_IVK)], "cheat_h_ivk", "all"),
    w10("h-drop-owner", [(WD, *DROP_OWNER)], "cheat_h_owner", "all"),
    w10("h-drop-nf-nk", edits_of("8", "w-drop-nf-nk"), "cheat_h_nf_nk", "lineage"),
    w10(
        "h-wmemo-nsec-free-nk",
        [
            (
                WD,
                MASK,
                "        let ns = if var.creator {\n            nsec\n        } else {\n"
                "            c.create_variable(cheat.wmemo_nsec.unwrap_or(wit.nk))?\n        };\n"
                "        let mask = h.hash2(&mut c, tag::WMEMO, ns, change_leaf)?;\n",
            )
        ],
        "cheat_wmemo_nk",
        "hidden-lineage",
    ),
]
# Task 8's and Task 9's mutants at the circuits their cheats now run at (Fable FZ-6; Task 9's flag mutants as its pairs)
for name, test, at in [
    ("w-drop-bitcheck", "cheat_path_bit_two", "all"),
    ("w-drop-index-pack", "cheat_index_free", "all"),
    ("w-drop-poolid", "cheat_nf_no_pool_id", "all"),
    ("w-drop-range-change", "cheat_change_range", "all"),
    ("w-drop-fee", "cheat_fee_not_in_change", "all"),
    ("w-drop-root", "cheat_root", "all"),
    ("w-free-change-value", "cheat_change_value", "all"),
    ("w-free-change-label", "cheat_change_label", "all"),
    ("w-free-note-v", "cheat_note_v", "all"),
    ("w-drop-range-fee", "cheat_fee_range", "all"),
    ("w-drop-change-owner", "cheat_change_owner", "lineage"),
    ("w-drop-assoc-label", "cheat_assoc_label", "association"),
    ("w-drop-assoc-root", "cheat_assoc_root", "association"),
]:
    TASKS["10"].append(w10(name, edits_of("8", name), test, at))
for name, test, label in [
    ("cr-tag-detached", "cheat_tag_flag_detached", None),
    ("cr-drop-x-passed+bool-passed2", "cheat_x_times_passed", "x = passed = 1"),
    ("cr-drop-bool-passed+bool-passed2", "cheat_passed_two", None),
    ("cr-drop-bool-x+bool-passed2", "cheat_x_two", None),
    ("cr-drop-x-passed+bool-x", "cheat_x_times_passed", "passed = 1, x = -1"),
    ("cr-drop-rho-next", "cheat_rho_next", None),
    ("cr-drop-owner2", "cheat_owner2_at_x0", None),
    ("cr-tag-arith", "cheat_tag_select", None),
    ("cr-nf-nk", "cheat_nf_from_nk", None),
]:
    TASKS["10"].append(w10(name, edits_of("9", name), test, "creator", label))

RQ = f"{POOL}/src/circuit/ragequit.rs"


def w11(name, old, new, test):
    """A Task 11 mutant (ragequit), killed by its cheat in tests/ragequit.rs."""
    return (name, [(RQ, old, new)], f"{R_POOL} --test ragequit {test}", test)


TASKS["11"] = [
    w11("rq-drop-leaf", "    c.enforce_equal(cm, leaf)?;\n", "    let _ = (cm, leaf);\n", "cheat_rq_leaf"),
    w11(
        "rq-drop-v",
        "    let cm = gadgets::leaf(&mut c, &mut h, v, label, p)?;\n",
        "    let lv = c.create_variable(cheat.leaf_v.unwrap_or(pub_.v))?;\n"
        "    let cm = gadgets::leaf(&mut c, &mut h, lv, label, p)?;\n",
        "cheat_rq_v",
    ),
    w11(
        "rq-free-label",
        "    let cm = gadgets::leaf(&mut c, &mut h, v, label, p)?;\n",
        "    let ll = c.create_variable(cheat.leaf_label.unwrap_or(pub_.label))?;\n"
        "    let cm = gadgets::leaf(&mut c, &mut h, v, ll, p)?;\n",
        "cheat_rq_label",
    ),
    w11(
        "rq-drop-index",
        "    let pos = c.lc(\n",
        "    let index = c.create_variable(cheat.index_nf.unwrap_or(pub_.index))?;\n    let pos = c.lc(\n",
        "cheat_rq_index",
    ),
    w11(
        "rq-drop-poolid",
        "        &[Fr::one(), Fr::from(1u64 << 32), Fr::zero(), Fr::zero()],\n",
        "        &[Fr::one(), Fr::zero(), Fr::zero(), Fr::zero()],\n",
        "cheat_rq_pool_id",
    ),
    w11(
        "rq-drop-ak",
        "        let ak = h.hash2(&mut c, tag::AK, ask, zero)?;\n",
        "        let ak = c.create_variable(cheat.ak.unwrap_or(crate::note::ak(wit.ask)))?;\n",
        "cheat_rq_ak",
    ),
    w11(
        "rq-drop-ivk",
        "        let o = h.hash2(&mut c, tag::IVK, ak, nk)?;\n",
        "        let akv = c.witness(ak)?;\n"
        "        let o = c.create_variable(cheat.ivk.unwrap_or(crate::note::ivk(akv, wit.nk)))?;\n",
        "cheat_rq_ivk",
    ),
    w11(
        "rq-drop-owner",
        "        let a = h.hash2(&mut c, tag::OWNER, o, d)?;\n",
        "        let ov = c.witness(o)?;\n"
        "        let a = c.create_variable(cheat.owner.unwrap_or(crate::note::owner(ov, wit.d)))?;\n",
        "cheat_rq_owner",
    ),
    w11(
        "rq-drop-nf-nk",
        "        (p, nk)\n",
        "        (p, c.create_variable(cheat.nf_nk.unwrap_or(wit.nk))?)\n",
        "cheat_rq_nf_nk",
    ),
    w11(
        "rq-drop-bool",
        "        let passed = gadgets::bit(&mut c, ",
        "        let passed = c.create_variable(",
        "cheat_rq_passed_two",
    ),
    w11(
        "rq-free-nf-rho",
        "        (p, rho)\n",
        "        (p, c.create_variable(cheat.nf_rho.unwrap_or(wit.rho))?)\n",
        "cheat_rq_nf_rho",
    ),
]

# Equivalent mutants: not run, not counted as killed; stated in the task's record (Codex V-10, W-13)
EQUIVALENT = {
    "9": [
        "cr-drop-x-passed (x·passed = 0 alone): implied by passed, x, passed2 boolean with passed2 = passed + x",
        "cr-drop-bool-passed (passed boolean alone): implied by x, passed2 boolean and x·passed = 0",
        "cr-drop-bool-x (x boolean alone): implied by passed, passed2 boolean and x·passed = 0",
        "cr-drop-bool-passed2 (passed2 boolean alone): implied by passed, x boolean and x·passed = 0",
        "the tag as PAIR + 4·passed2 on the constrained boolean wire: equal to the select at both legal values",
    ],
}

if __name__ == "__main__":
    task = os.environ.get("ZPOOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"ZPOOL_TASK must be one of {sorted(TASKS)}")
    try:
        main(task, TASKS[task], prefix="2026-12-02-zether-pool")
    finally:
        rec = Path(__file__).with_name(f"2026-12-02-zether-pool-{task}-mutants.txt")
        if sys.argv[1:2] == ["run"] and task in EQUIVALENT and rec.exists():
            with rec.open("a") as f:
                f.write("equivalent, not run, not counted as killed:\n")
                f.writelines(f"  {e}\n" for e in EQUIVALENT[task])
