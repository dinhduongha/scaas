# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rv13 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import RF, T10

# L0 review group 13 (Fable C-1, E-1): the change's and step A's w limb ranges stop an overdraw
MUTANTS = [
    (
        "rv13-drop-change-range",
        [(RF, "    let c2 = c2.map(|x| limb(b, x));\n", "    let c2 = c2.map(|x| b.free(x));\n")],
        T10 + " cheat_change_limb",
        "cheat_change_limb",
    ),
    (
        "rv13-drop-w-range",
        [(RF, "            let wl = wl.map(|x| limb(b, x));\n", "            let wl = wl.map(|x| b.free(x));\n")],
        T10 + " cheat_w_limb",
        "cheat_w_limb",
    ),
]
