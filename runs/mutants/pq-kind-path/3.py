# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 3 (the live fork gate, KP-23 to KP-25): each killed by its case of test_fork_live_gate.py over the counting RPC
# stub (the spec's §7 mutants of this module; the exemption mutant is Task 4's, in the callers).
_G = f"{S}/fork_live_gate.py"
PREPARE["3"] = f"cd {EVM} && forge build script/UAPrecompileProbe.sol"


def _t3(case):
    return py("test_fork_live_gate.py", case)


TASKS["3"] = [
    ("no-eip2537-check", [(_G, "v2537.append(eip2537(n, code, tag))", "v2537.append(True)")],
     _t3("names_each_check_alone"), "in names_each_check_alone"),
    ("no-eip8037-check", [(_G, "    return LO <= d <= HI, d", "    return True, d")],
     _t3("names_each_check_alone"), "in names_each_check_alone"),
    ("failed-call-passes", [(_G, "            ok = vs[0] is True", "            ok = vs[0] is not False")],
     _t3("failover_never_next"), "in failover_never_next"),
    ("lower-bound-200", [(_G, "LO, HI = 1_400 * (R2 - R1)", "LO, HI = 200 * (R2 - R1)")],
     _t3("names_each_check_alone"), "in names_each_check_alone"),
    ("upper-bound-removed", [(_G, "    return LO <= d <= HI, d", "    return LO <= d, d")],
     _t3("slope_not_a_point"), "in slope_not_a_point"),
    ("one-point-bound", [(_G, "    return LO <= d <= HI, d", "    return est[1] >= R2 * 1530, d")],
     _t3("slope_not_a_point"), "in slope_not_a_point"),
    ("verdicts-by-number", [(_G, "            ok = 2 * sum(v is True for v in vs) > len(nodes)",
                             "            ok = 2 * sum(v is True for v in vs) > len(nodes) and len(set(deltas)) == 1")],
     _t3("agreement_by_verdict"), "in agreement_by_verdict"),
    ("end-exclusive", [(_G, "    return LO <= d <= HI, d", "    return LO < d <= HI, d")],
     _t3("window_ends_inclusive"), "in window_ends_inclusive"),
    ("failover-next-node", [
        (_G, "    asked = nodes if agree else nodes[:1]", "    asked = nodes"),
        (_G, "            ok = vs[0] is True", "            ok = next((v for v in vs if v is not None), None) is True"),
    ], _t3("failover_never_next"), "in failover_never_next"),
    ("majority-to-unanimity", [(_G, "            ok = 2 * sum(v is True for v in vs) > len(nodes)",
                                "            ok = sum(v is True for v in vs) == len(nodes)")],
     _t3("agreement_by_verdict"), "in agreement_by_verdict"),
    ("chain-check-removed", [(_G, "    if chain is not None:\n        for i, n in enumerate(asked):",
                              "    if False:\n        for i, n in enumerate(asked):")],
     _t3("another_chain_refused"), "in another_chain_refused"),
]
