# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 8: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

TASKS["8"] = [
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
]
