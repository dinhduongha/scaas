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
                    # re-anchored after review Z-5 (prove_pool_deposit sets the binding on the prepared statement)
                    "    st.header.binding = Binding::Unwrap(statement_digest);\n",
                    "    st.header.binding = Binding::Direct;\n",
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
            [(f"{PLONK}/prover.rs", "            None => (Fr::rand(rng), Fr::rand(rng)),\n", "            None => (Fr::rand(rng), Fr::zero()),\n")],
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

SIG = f"{POOL}/src/sigma.rs"


def m12(name, edits, test, expect=None):
    """A Task 12 mutant, killed by `test` in tests/sigma.rs: its own failure text, else the test's failure header."""
    return (name, edits, f"{R_POOL} --test sigma {test}", expect or f"---- {test} stdout ----")


def reduced(ctx):
    """`sig-digest-reduced`: a transcript absorbs `digest mod r` at one call site."""
    return ctx.replace("&st.digest,\n", "&fr_bytes(&Fr::from_be_bytes_mod_order(&st.digest)),\n", 1).replace(
        "&digest,\n", "&fr_bytes(&Fr::from_be_bytes_mod_order(&digest)),\n", 1
    )


DEP_SIGMA = "        &st.digest,\n        deposit_items(st, &b, &ccp, leaf, &a1, &a2),\n"
DEP_POK = "        &st.digest,\n        1,\n        &proof.to_bytes(),\n"
CR_SIGMA = "                &digest,\n                credit_items(st, &y, &b, &cr, &a),\n"
AU_SIGMA = "                &digest,\n                audit_items(st, &ya, &b, &c_a, &d_a, &ccp, [&a1, &a2, &a3]),\n"
W_POK2 = "                &digest,\n                2,\n                &pb,\n                &b,\n"
W_POK3 = "                &digest,\n                3,\n                &pb,\n                &b,\n"
H_RCPT = "                st.recipient,\n                fr_bytes(&p.wmemo),\n                st.relayer,\n                u256(st.fee),\n"
P_RCPT = "                st.recipient,\n                u256(amount),\n                st.relayer,\n                u256(st.fee),\n"


def reuse(line, pair):
    """`pr-reuse-cp-*`: the entry keeps its first call's blinders of one role (a static), all else fresh."""
    ind = line[: len(line) - len(line.lstrip())]
    return line.replace(
        f"{ind}let {pair} = (Fr::rand(&mut rng), Fr::rand(&mut rng));\n",
        f"{ind}static PREV: std::sync::OnceLock<(Fr, Fr)> = std::sync::OnceLock::new();\n"
        f"{ind}let {pair} = *PREV.get_or_init(|| (Fr::rand(&mut rng), Fr::rand(&mut rng)));\n",
    )


def drop_eq(name, line, test):
    """`sig-drop-eq-<link>-<n>`: the reference verifier without one equation of a link (Fable FZ-5)."""
    ind = line[: len(line) - len(line.lstrip())]
    return m12(name, [(SIG, line, f"{ind}true,\n")], test)


R0 = "    let (r0, r1) = (Fr::rand(&mut rng), Fr::rand(&mut rng));\n"
R0W = "        let (r0w, r1w) = (Fr::rand(&mut rng), Fr::rand(&mut rng));\n"
R0L = "        let (r0l, r1l) = (Fr::rand(&mut rng), Fr::rand(&mut rng));\n"

TASKS["12"] = [
    # ZAP-68: the PoK's k_u = the link's amount nonce, every other nonce fresh, per pair
    m12("sig-reuse-ku-kv-deposit", [(SIG, "    let ku = Fr::rand(&mut rng);\n", "    let ku = kv;\n")],
        "nonce_log_no_repeat", "a nonce repeated"),
    m12("sig-reuse-ku-kv-credit", [(SIG, "            let ku_w = Fr::rand(&mut rng);\n", "            let ku_w = kw;\n")],
        "nonce_log_no_repeat", "a nonce repeated"),
    m12("sig-reuse-ku-kv-auditor", [(SIG, "            let ku_l = Fr::rand(&mut rng);\n", "            let ku_l = kl;\n")],
        "nonce_log_no_repeat", "a nonce repeated"),
    m12("sig-skip-entry-digest", [(SIG, '    t.absorb("stmt", stmt.to_vec());\n', "")],
        "pok_negatives", "another entry's digest accepted"),
    m12("sig-zero-challenge-ok", [(SIG, "    if e.is_zero() {\n", "    if false {\n")], "zero_challenge_refused"),
    # Codex Z-1, Fable FZ-7: one transcript absorbs digest mod r
    m12("sig-digest-reduced-credit", [(SIG, CR_SIGMA, reduced(CR_SIGMA))], "hidden_withdraw_linked",
        "the digest not absorbed unreduced"),
    m12("sig-digest-reduced-auditor", [(SIG, AU_SIGMA, reduced(AU_SIGMA))], "hidden_withdraw_linked",
        "the digest not absorbed unreduced"),
    m12("sig-digest-reduced-deposit", [(SIG, DEP_SIGMA, reduced(DEP_SIGMA))], "deposit_linked",
        "the digest not absorbed unreduced"),
    m12("sig-digest-reduced-pok-deposit", [(SIG, DEP_POK, reduced(DEP_POK))], "deposit_linked",
        "the digest not absorbed unreduced"),
    m12("sig-digest-reduced-pok-withdraw", [(SIG, W_POK2, reduced(W_POK2)), (SIG, W_POK3, reduced(W_POK3))],
        "hidden_withdraw_linked", "the digest not absorbed unreduced"),
    # Fable FZ-5: each equation, killed by the negative that only it refuses
    drop_eq("sig-drop-eq-deposit-1", "            lc(&[gen(), st.h_pool], &[s.z_v, s.z_s]) == rhs(s.a1, e, st.c_out),\n",
            "deposit_wrong_v"),
    drop_eq("sig-drop-eq-deposit-2", "            lc(&[b.0, b.1, b.2], &[s.z_v, s.z_r0, s.z_r1]) == rhs(s.a2, e, out.ccp),\n",
            "cp_value_mismatch_deposit"),
    drop_eq("sig-drop-eq-auditor-1", "        lc(&[g, ya], &[l.z_l, l.z_t]) == rhs(l.a2, e, l.c_a),\n", "audit_wrong_label"),
    drop_eq("sig-drop-eq-auditor-2", "        lc(&[g], &[l.z_t]) == rhs(l.a1, e, l.d_a),\n", "audit_wrong_t"),
    drop_eq("sig-drop-eq-auditor-3", "        lc(&[b.0, b.1, b.2], &[l.z_l, l.z_r0, l.z_r1]) == rhs(l.a3, e, l.ccp),\n",
            "cp_value_mismatch_auditor"),
    drop_eq("sig-drop-eq-credit-1", "        lc(&[g, st.y_rcpt], &[s.z_w, s.z_s]) == rhs(s.a[1], e, c.c_w),\n",
            "credit_wrong_w"),
    drop_eq("sig-drop-eq-credit-2", "        lc(&[g], &[s.z_s]) == rhs(s.a[0], e, c.d_w),\n", "credit_wrong_s"),
    drop_eq("sig-drop-eq-credit-3", "        !copy || lc(&[g, ya], &[s.z_w, s.z_t]) == rhs(s.a[3], e, c.c_wa),\n",
            "credit_copy_wrong_w"),
    drop_eq("sig-drop-eq-credit-4", "        !copy || lc(&[g], &[s.z_t]) == rhs(s.a[2], e, c.d_wa),\n",
            "credit_copy_wrong_t"),
    drop_eq("sig-drop-eq-credit-5", "        lc(&[b.0, b.1, b.2], &[s.z_w, s.z_r0, s.z_r1]) == rhs(s.a[4], e, c.ccp_w),\n",
            "cp_value_mismatch_credit"),
    # Fable FZ-3: the reference without the PoK and the Σ calls
    m12("sig-skip-pok+sigma", [(SIG, "    let (do_sigma, do_pok) = (!skip.sigma, !skip.pok);\n",
                                "    let (do_sigma, do_pok) = (false, false);\n")],
        "cp_out_of_span", "forgedCpOnPublicRow accepted"),
    # Fable F13-1, F14-5, Codex AC-6: ctx off the public inputs (the ragequit); the digest without one field, both encoders
    m12("c-free-ctx", [(f"{POOL}/src/circuit/ragequit.rs", "            self.ctx,\n", "")], "retarget_refused",
        "ragequit ctx retargeted"),
    m12("pr-digest-skip-recipient",
        [(SIG, H_RCPT, H_RCPT.replace("                st.recipient,\n", "", 1)),
         (SIG, P_RCPT, P_RCPT.replace("                st.recipient,\n", "", 1))],
        "retarget_refused", "the call's digest"),
    m12("pr-digest-skip-fee",
        [(SIG, H_RCPT, H_RCPT.replace("                u256(st.fee),\n", "", 1)),
         (SIG, P_RCPT, P_RCPT.replace("                u256(st.fee),\n", "", 1))],
        "retarget_refused", "the call's digest"),
    m12("pr-digest-skip-relayer",
        [(SIG, H_RCPT, H_RCPT.replace("                st.relayer,\n", "", 1)),
         (SIG, P_RCPT, P_RCPT.replace("                st.relayer,\n", "", 1))],
        "retarget_refused", "the call's digest"),
    # Codex Y-9: one role's preparation reused across calls
    m12("pr-reuse-cp-v", [(SIG, R0, reuse(R0, "(r0, r1)"))], "calls_fresh_per_role", "role 1 (v): cCp repeated"),
    m12("pr-reuse-cp-w", [(SIG, R0W, reuse(R0W, "(r0w, r1w)"))], "calls_fresh_per_role", "role 2 (w): cCpW repeated"),
    m12("pr-reuse-cp-label", [(SIG, R0L, reuse(R0L, "(r0l, r1l)"))], "calls_fresh_per_role",
        "role 3 (label): cCp repeated"),
    # P6, Codex Y-4: the seed reaches the PLONK blinding only
    m12("pr-seed-plonk-only", [(SIG, "    let draws = ChaCha20Rng::from_seed(s);\n",
                                "    let draws = ChaCha20Rng::from_seed(*os_seed()?);\n")],
        "seeded_call_reproducible", "one seed, two outputs"),
]

FX = f"{POOL}/src/forged.rs"
ST = f"{POOL}/src/strict.rs"
PM = f"{POOL}/src/plonk/mod.rs"


def m13(name, edits, test, expect):
    """A Task 13 mutant, killed by `test` in tests/forged.rs at its own named check (Codex V-5, Fable FZ-8, F13-6)."""
    return (name, edits, f"{R_POOL} --test forged {test}", expect)


TASKS["13"] = [
    m13("fx-alias-not-shifted",
        [(FX, "copy_from_slice(&plus_r(&public[k])),", "copy_from_slice(&fr_bytes(&public[k])),")],
        "alias_fixtures_live", "aliasNullifier: not live"),
    m13("st-skip-subgroup", [(PM, "    if !p.is_in_correct_subgroup_assuming_on_curve() {\n", "    if false {\n")],
        "strict_refuses_fixtures", "Some(Subgroup)"),
    m13("st-skip-scalar", [(ST, "    if canonical\n        && public\n", "    if false\n        && public\n")],
        "strict_refuses_fixtures", "Public(4)"),
    m13("st-skip-curve", [(PM, "    if !p.is_on_curve() {\n", "    if false {\n")],
        "strict_refuses_fixtures", "Some(Curve)"),
    m13("st-skip-identity", [(PM, "    if b.iter().all(|x| *x == 0) {\n", "    if false {\n")],
        "strict_refuses_fixtures", "Some(Identity)"),
    m13("st-skip-encoding",
        [(PM, "        (f.into_bigint().to_bytes_be() == w[16..])\n            .then_some(f)\n            .ok_or(PointCheck::Encoding)\n",
          "        Ok(f)\n")],
        "strict_refuses_fixtures", "Some(Encoding)"),
    m13("st-skip-length",
        [(ST, "    if proof.len() != proof_len(n) || stmt.len() != 32 * vk.num_inputs || ccp.len() != n {\n",
          "    if stmt.len() != 32 * vk.num_inputs || ccp.len() != n {\n")],
        "strict_refuses_fixtures", "---- strict_refuses_fixtures stdout ----"),
]

TASKS["14"] = [
    ("setup-skip-rlc", [(f"{POOL}/src/setup.rs", "    chains_ok(next)\n}\n", "    let _ = chains_ok;\n    Ok(())\n}\n")],
     f"{R_POOL} --test setup update_checks", "a skipped G1 power"),
    ("keys-preimage-no-role", [(f"{POOL}/src/keys.rs", "        b.push(c.role);\n", "")],
     f"{R_POOL} --test setup digest_moves_with_role", "role w"),
]

TASKS["15"] = [
    # the input hashes not checked: a changed poseidon.json is only found by the regeneration (MISMATCH), not named
    ("vec-no-input-hash",
     [(f"{POOL}/src/bin/zether-pool-vectors.rs", "            if h.as_str() != Some(&sha(&cur)) {\n", "            if false {\n")],
     f"{R_POOL} --test vectors check_refuses_stale_input", "not refused as a stale input"),
]

SIGMA = f"{R_POOL} --test sigma"


def r1(name, edits, test_file, test, expect):
    """A review round 1 mutant (scratchpad STATUS Z-<n>): the fix undone, killed by `test` in tests/<test_file>.rs at
    its own failure text."""
    return (name, edits, f"{R_POOL} --test {test_file} {test}", expect)


# The L0 review's round 1 fixes (Z-1 ... Z-32), one or more mutants per fix
TASKS["R1"] = [
    # Z-1: the key bound to its circuitId
    r1("z1-strict-no-key-id", [(ST, "    if vk.circuit_id() != Some(circuit_id) {\n", "    if false {\n")],
       "forged", "strict_binds_circuit_to_key", "key 17 accepted as circuit 16"),
    r1("z1-withdraw-no-key-id",
       [(SIG, "    key_is(vk.circuit_id(), var.id().id())?;\n    let nb = ", "    let nb = ")],
       "sigma", "entries_bind_circuit_to_key", "key 9 accepted as circuit 13"),
    r1("z1-deposit-no-key-id",
       [(SIG, "    key_is(vk.circuit_id(), 18)?;\n    let b = match vk.cp_bases", "    let b = match vk.cp_bases")],
       "sigma", "entries_bind_circuit_to_key", "a key of no circuitId accepted as the deposit's"),
    r1("z1-prover-no-key-id", [(SIG, "    key_is(pk.vk.circuit_id(), var.id().id())?;\n", "")],
       "sigma", "entries_bind_circuit_to_key", "the prover took key 13 for circuit 9"),
    # Z-21: the unlinked public-amount withdraws through the entry, ctx = ZAP-19's digest
    r1("z21-prover-plain-refused",
       [(SIG, "    key_is(pk.vk.circuit_id(), var.id().id())?;\n",
         "    if !(var.hidden || var.link) {\n        return Err(SigmaError::Input(\"no committed value\"));\n    }\n"
         "    key_is(pk.vk.circuit_id(), var.id().id())?;\n")],
       "sigma", "plain_withdraw_by_the_entry", "no committed value"),
    r1("z21-verify-plain-refused", [(SIG, "    if vk.cp_bases.len() != nb\n", "    if nb == 0 || vk.cp_bases.len() != nb\n")],
       "sigma", "plain_withdraw_by_the_entry", "left: Err(BadProof)"),
    # Z-6: the pool deposit's leg key is the token's H_pool (zether-prover)
    ("z6-sink-unchecked",
     [(f"{ZP}/src/zether.rs", "        if self.pool\n            && encode_point::<C>(&self.legs[0].y_t)\n",
       "        if false\n            && encode_point::<C>(&self.legs[0].y_t)\n")],
     f"{R_ZP} pool_sink_is_the_tokens", "another token's sink passed the statement check"),    # Z-3: the call's keys are non-identity subgroup points
    r1("z3-rcpt-unchecked", [(SIG, "        key_ok(&st.y_rcpt, ", "        (|_: &G1Affine, _: &str| Ok::<(), SigmaError>(()))(&st.y_rcpt, ")],
       "sigma", "identity_keys_refused", "Y_rcpt = O accepted"),
    r1("z3-ya-unchecked", [(SIG, "        key_ok(&ya, ", "        (|_: &G1Affine, _: &str| Ok::<(), SigmaError>(()))(&ya, ")],
       "sigma", "identity_keys_refused", "Y_a = O (the credit's copy) accepted"),
    r1("z3-hpool-unchecked", [(SIG, "    key_ok(&st.h_pool, ", "    (|_: &G1Affine, _: &str| Ok::<(), SigmaError>(()))(&st.h_pool, ")],
       "sigma", "identity_keys_refused", "H_pool = O accepted"),
    # Z-7: a hidden withdraw's recipient is the UA of Y_rcpt
    r1("z7-prover-unchecked",
       [(SIG, "    if var.hidden {\n        recipient_ok(st)?;\n    }\n    Ok(withdraw_call(", "    Ok(withdraw_call(")],
       "sigma", "recipient_is_the_keys_ua", "the prover encrypted to a key other than the recipient's"),
    r1("z7-verify-unchecked",
       [(SIG, "    if var.hidden {\n        recipient_ok(st)?;\n    }\n    if let Some((c, _)) = &out.credit {",
         "    if let Some((c, _)) = &out.credit {")],
       "sigma", "recipient_is_the_keys_ua", "a credit to a key other than the recipient's verified"),
    # Z-5: the pool deposit proves the transfer it prepared, the digest bound and nothing else changed
    ("z5-transfer-moves",
     [(f"{ZP}/src/zether.rs", "    st.header.binding = Binding::Unwrap(statement_digest);\n",
       "    st.header.binding = Binding::Unwrap(statement_digest);\n    st.header.salt[15] ^= 1;\n")],
     f"{R_ZP} pool_transfer_independent_of_digest", "the proved transfer is not the prepared one"),
    # Z-9: the credit's auditor copy is the statement's credit_copy
    r1("z9-copy-unchecked", [(SIG, ") != st.credit_copy {", ") != st.credit_copy && false {")],
       "sigma", "credit_copy_is_the_statements", "verified against credit_copy"),
    # Z-10: the verified result carries the verified digest and public fields
    r1("z10-result-unchecked", [(SIG, "    if out.digest != digest || out.public != public {", "    if false {")],
       "sigma", "result_fields_are_the_verified", "a result with another digest verified"),
    # Z-11: the product deposit prover checks the transfer's opening
    r1("z11-opening-unchecked", [(SIG, "        || (gen() * s).into_affine() != st.d_out\n", "        && (gen() * s).into_affine() != st.d_out\n")],
       "sigma", "deposit_opening_checked", "a deposit with another v than the transfer's was proved"),
    # Z-22, Z-16, Z-12, Z-25: named refusals of out-of-range inputs
    r1("z22-w-truncated", [(SIG, "        if b[1..].iter().any(|l| *l != 0) {", "        if false {")],
       "sigma", "public_w_is_a_uint64", "a w ≥ 2^64 digested as its low 64 bits"),
    r1("z16-path-unbounded",
       [(f"{POOL}/src/tree.rs", "        if u64::from(index) >= self.next || index as usize >= self.leaves.len() {", "        if false {")],
       "note", "path_bounded", "past the last leaf"),
    r1("z12-shape-unchecked", [(f"{POOL}/src/setup.rs", "    (t.g1.len() >= 2 && t.g2.len() >= 2)", "    (true)")],
       "setup", "malformed_strings_refused", "a string of one G2 power reached the key generator"),
    r1("z25-bases-unchecked",
       [(f"{POOL}/src/plonk/cp.rs", "    if n.checked_add(2).is_none_or(|m| g.len() < m) || j as usize >= n || !n.is_power_of_two() {",
         "    if false {")],
       "setup", "bases_checked", "index out of bounds"),
    # Z-4: no nonce log in a product build; witnesses print no secret
    ("z4-trace-logs",
     [(SIG, "        #[cfg(feature = \"test-hooks\")]\n        pub draws: Vec<Draw>,", "        pub draws: Vec<Draw>,")],
     R_POOL.replace(" --features test-hooks", "") + " --lib keeps_no_secret", "the product trace kept a drawn secret"),
    ("z4-debug-prints",
     [(WD, "        f.write_str(\"WithdrawWit { .. }\")", "        f.write_str(&format!(\"{:?}\", self.ask))")],
     R_POOL.replace(" --features test-hooks", "") + " --lib witness_debug_shows_no_secret", "a witness printed its secret"),
    # Z-18: a label's nonce a decimal string in derive.json (the generator, then the committed file's check)
    ("z18-nonce-number",
     [(f"{ZP}/src/vectors.rs", '"source": s as u8, "nonce": n.to_string(),', '"source": s as u8, "nonce": n,')],
     R_ZP.replace(" --lib", " --test vectors pool_vectors_numbers_are_js_safe"), "is not a JS-safe integer"),
    # Z-17: --check opens only the generator's own inputs
    ("z17-any-input",
     [(f"{POOL}/src/bin/zether-pool-vectors.rs", "            if !INPUTS.contains(&i.as_str()) {\n", "            if false {\n")],
     f"{R_POOL} --test vectors check_refuses_unexpected_input", "the named path was opened"),
    # Z-19: the transcript's [tau]_2 is the digest's beta_h; the columns' shared bases are the first's
    ("z19-transcript-power",
     [(f"{PLONK}/transcript.rs", "        vk.open_key\n            .beta_h\n", "        vk.open_key.powers_of_h[1]\n")],
     f"{R_POOL} --test sigma verifier_reads_only_the_pinned_key", "the transcript read a power the digest does not bind"),
    # Z-15: the published deposit negative proved under the statement it is published with (the old construction:
    # proved under dstmt(V), published as dstmt(V + 1)); the generator's isolation check refuses it
    ("z15-swapped-statement",
     [(f"{POOL}/src/bin/zether-pool-vectors.rs", "self.deposit(V + 1, V, 61, Forge::default());", "self.deposit(V, V, 61, Forge::default());"),
      (f"{POOL}/src/bin/zether-pool-vectors.rs", "isolated_deposit(self.vk(18), &dst2, &do2,", "isolated_deposit(self.vk(18), &dstmt(V + 1), &do2,")],
     f"{R_POOL} --test vectors check_regenerates", "not isolated"),
    # Z-32 (Codex A-17): the credit without the copy requires zT = 0
    ("a17-zt-unchecked",
     [(SIG, "s.a[2].is_zero() && s.a[3].is_zero() && s.z_t.is_zero()", "s.a[2].is_zero() && s.a[3].is_zero()")],
     f"{R_POOL} --test sigma credit_without_copy", "zT"),
    # Z-32 (Codex C-13): each role's PoK checked by the full entry
    ("c13-credit-pok-ignored",
     [(SIG, "                &s.pok,\n            )?;", "                &s.pok,\n            )\n            .ok();")],
     f"{R_POOL} --test sigma each_role_checks_its_pok", "credit"),
    ("c13-link-pok-ignored",
     [(SIG, "                &l.pok,\n            )?;", "                &l.pok,\n            )\n            .ok();")],
     f"{R_POOL} --test sigma each_role_checks_its_pok", "auditor link"),
    # Z-32 (Codex A-19): one zeta-in-domain check for the prover and the verifier
    ("a19-zeta-unchecked",
     [(PM, "zeta.pow([n as u64]).is_one()", "false && zeta.pow([n as u64]).is_one()")],
     R_POOL.replace(" --features test-hooks", "") + " --lib zeta_in_domain_exact", "not refused"),
    # Z-2: no bare PLONK verifier in a product build (the doc test plonk_verify_not_public, without test-hooks)
    ("z2-verify-public",
     [(PM, "#[cfg(feature = \"test-hooks\")]\npub fn verify(", "pub fn verify(")],
     R_POOL.replace(" --features test-hooks", "") + " --doc", "Test compiled successfully, but it's marked `compile_fail`"),
]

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

# The L0 review's round 5 (Fable R5-1, R5-3): the release transcript and the release checks
SETUP_BIN = f"{POOL}/src/bin/zether-pool-setup.rs"
TASKS["R5"] = [
    r1("r5-3-keys-compare-skipped",
       [(SETUP_BIN, '            if rows_json(&rows, &t) + "\\n" != String::from_utf8_lossy(&read(committed)) {\n',
         "            if false {\n")],
       "release", "keys_check_accepts_the_rows_and_refuses_an_edit", "a changed key row accepted"),
    r1("r5-3-keys-compare-always",
       [(SETUP_BIN, '            if rows_json(&rows, &t) + "\\n" != String::from_utf8_lossy(&read(committed)) {\n',
         "            if true {\n")],
       "release", "keys_check_accepts_the_rows_and_refuses_an_edit", "the committed key rows refused"),
    r1("r5-3-release-compare-skipped",
       [(VEC, '        if read_in(dir, "proofs-release.json")? != text.as_bytes() {\n', "        if false {\n")],
       "release", "release_check_accepts_the_rows_and_refuses_an_edit", "a changed proof row accepted"),
    r1("r5-3-release-compare-always",
       [(VEC, '        if read_in(dir, "proofs-release.json")? != text.as_bytes() {\n', "        if true {\n")],
       "release", "release_check_accepts_the_rows_and_refuses_an_edit", "the committed release rows refused"),
    r1("r5-3-release-pin-unchecked",
       [(VEC, "    if digest != setup::POOL_TRANSCRIPT_SHA256 {\n", "    if false {\n")],
       "release", "release_refuses_another_transcript", "a changed point accepted"),
    r1("r5-3-label-always-release",
       [(SETUP, "    if *sha256 == POOL_TRANSCRIPT_SHA256 {\n", "    if true {\n")],
       "release", "release_label_only_for_the_pinned_hash", "left: \"release\""),
    r1("r5-1-extract-unpinned",
       [(SETUP, "    if <[u8; 32]>::from(Sha256::digest(upstream)) != EIP4844_TRANSCRIPT_SHA256 {\n", "    if false {\n")],
       "setup", "extract_refuses_another_file", "an input other than the published transcript extracted"),
    # review round 6 (Fable R6-2): extract --check's compare
    r1("r6-2-extract-compare-always",
       [(SETUP, "    made.as_bytes() == committed\n", "    true\n")],
       "release", "extract_check_compares_every_byte", "an extraction with a changed point accepted"),
]

# Task 15 Step 5: every task's whole list once more, at the final commit; then the review rounds'
TASKS["all"] = (
    [m for t in sorted((k for k in TASKS if k.isdigit()), key=int) for m in TASKS[t]]
    + TASKS["R1"]
    + TASKS["R2"]
    + TASKS["R3"]
    + TASKS["R4"]
    + TASKS["R5"]
)

# Review round 3's rerun (controller 2026-12-06): after a whole-list run on tree ZPOOL_BASE, the mutants whose target
# files changed since then, plus the R2 and R3 lists; the whole-list record stands for every other mutant
if os.environ.get("ZPOOL_TASK") == "rerun":
    import subprocess

    base = os.environ["ZPOOL_BASE"]
    changed = set(
        subprocess.run(
            ["git", "diff", "--name-only", base, "HEAD"], capture_output=True, text=True, check=True
        ).stdout.split()
    )
    later = {m[0] for m in TASKS["R2"] + TASKS["R3"] + TASKS["R4"] + TASKS["R5"]}
    TASKS["rerun"] = [m for m in TASKS["all"] if m[0] not in later and any(e[0] in changed for e in m[1])] + [
        m for m in TASKS["all"] if m[0] in later
    ]

# The final rerun after review round 4, run by name (`run <name>...`): each name's last evidence is on an older tree
# whose target file differs from the final one, or it is new. A name in several tasks (the same edit, another test)
# runs once, its first entry; the record maps the result to every entry of that name (controller 2026-12-06)
_first = {}
for _m in TASKS["all"]:
    _first.setdefault(_m[0], _m)
TASKS["final"] = list(_first.values())

# Equivalent mutants: not run, not counted as killed; stated in the task's record (Codex V-10, W-13)
EQUIVALENT = {
    # review CX3 X-3: retired, their guards superseded (recorded in the R1, R2 and all records)
    "R1": [
        "z19-column-bases (the late shared-base comparison in sigma.rs): superseded (review CX4 X-2); pinned() refuses "
        "the edited key first, covered by cx3-c3-shared-bases-unpinned and cx4-x2-b3-unpinned",
        "z12-counts-unchecked (the late counts_ok): removed; the counts and minima are compared in shape_first before any "
        "point is decoded, covered by cx3-a1-counts-after-decode, cx3-a1-minima-after-decode, cx3-a1-eip-shape-skipped",
        "z12-length-unchecked (the post-decode width check): unreachable once point_of checks the hex width first, which "
        "cx2-a4-width-late covers",
    ],
    "R2": [
        "cx2-a4-counts-late, cx2-a4-eip-counts-late: their guards were replaced by shape_first (CX3 A-1), covered by "
        "cx3-a1-counts-after-decode and cx3-a1-eip-shape-skipped",
    ],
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
    # the notes go with a record this invocation wrote (exit 0 or 1), never onto an older one (review CX4 X-3)
    try:
        main(task, TASKS[task], prefix="2026-12-02-zether-pool")
    except SystemExit as e:
        rec = Path(__file__).with_name(f"2026-12-02-zether-pool-{task}-mutants.txt")
        eq = [x for k in EQUIVALENT for x in EQUIVALENT[k]] if task in ("all", "rerun", "final") else EQUIVALENT.get(task, [])
        if sys.argv[1:2] == ["run"] and e.code in (0, 1) and eq:
            with rec.open("a") as f:
                f.write("equivalent or retired, not run, not counted as killed:\n")
                f.writelines(f"  {x}\n" for x in eq)
        raise
