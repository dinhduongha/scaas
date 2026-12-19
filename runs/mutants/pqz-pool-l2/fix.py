# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the L2 review's last fix round (Codex R3 rows R3-1 to R3-8; the Fable round's rows A to G). Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

S = "smartcontracts/evm/script/"
VA = S + "pqz/verifier_admission.py"


def p(name, f, old, new, cmd, expect):
    return (name, [(f, old, new)], f"python3 -I {S}{cmd}", expect)


def fm(name, f, old, new, path, test, d="pqz/pool"):
    return (name, [(f, old, new)], forge(path, test, d), test)


MUTANTS = [
    # R3-2: the holder enumeration over the verifier kinds only (the first list), and a band one gas off
    p(
        "r3-2-holders-are-verifier-kinds",
        VA,
        "        by[(cap, 192 + (sig + 31) // 32 * 32)].append(n)\n",
        "        if n in kinds(precompile):\n            by[(cap, 192 + (sig + 31) // 32 * 32)].append(n)\n",
        "pqz/verifier_admission.py --self-test",
        "AssertionError",
    ),
    p(
        "r3-2-band-edge-off-by-one",
        VA,
        "            lo, hi = (mid, hi) if line(k, mid, extra) <= CAP else (lo, mid)",
        "            lo, hi = (mid, hi) if line(k, mid, extra) < CAP else (lo, mid)",
        "pqz/verifier_admission.py --self-test",
        "AssertionError",
    ),
]
