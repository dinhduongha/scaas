# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's mutants of Fable C-1 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory):
each `digits16` call site after op 8's switched to `digit_limbs` (the digits' ranges dropped), killed by its digit-16
cheat."""

from _common import LIG

REL = "pqz-core/pqzh/ligero/src/pool/rel.rs"
LIMBS = "super::gadgets::digit_limbs(&dg);"


def site(var):
    return (REL, f"    let {var} = digits16(b, &dg);", f"    let {var} = {LIMBS}")


def ind(var):
    return (REL, f"            let {var} = digits16(b, &dg);", f"            let {var} = {LIMBS}")


MUTANTS = [
    ("rx-fc1-op10-digit-limbs", [ind("dl")], LIG + " --test pool_hidden cheat_h_digit_16", "cheat_h_digit_16"),
    (
        "rx-fc1-op11-digit-limbs",
        [site("wl")],
        LIG + " --test pool_hidden cheat_noteout_digit_16",
        "cheat_noteout_digit_16",
    ),
    ("rx-fc1-op12-digit-limbs", [ind("vd")], LIG + " --test pool_ragequit_link cheat_rq_digit_16", "cheat_rq_digit_16"),
    (
        "rx-fc1-op14-digit-limbs",
        [site("nl")],
        LIG + " --test pool_ragequit_link cheat_link_digit_16",
        "cheat_link_digit_16",
    ),
]
