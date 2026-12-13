# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 11: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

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
