# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 11 (the chain step under pqPaths): the plan's mutants, each killed by its case of test_pq_verifiers.py. The plan's
# "code read sent to the first node only under --rpc-agree" is not a one-site edit here: every read of a node runs the
# whole per-block body on that node (pq_verifiers.read), so no site holds a node apart; declared_majority's two
# directions cover the rule.
_PV = f"{S}/pq_verifiers.py"
_DS = "smartcontracts/scripts/deploy.sh"


def _t(case):
    return py("test_pq_verifiers.py", case)


TASKS["11"] = [
    (
        "declaration-ignored",
        [(_PV, "        dec = declared(p)\n", "        dec = None\n")],
        _t("declared_one_wrapper_siblings_untouched"),
        "AssertionError",
    ),
    (
        "software-after-failed-probe",
        [
            (
                _PV,
                '        if k["sim"] == REVERT:\n            raise SystemExit(\n                f"[deploy] pq-verifiers FAIL PQ_PROBE_FAILED {name}: the declared',
                '        if k["sim"] == REVERT:\n            r["kinds"].remove(k)\n            continue\n            raise SystemExit(\n'
                '                f"[deploy] pq-verifiers FAIL PQ_PROBE_FAILED {name}: the declared',
            )
        ],
        _t("declared_absent_probe_failed"),
        "AssertionError",
    ),
    (
        "own-address-for-declared",
        [
            (
                _PV,
                'kinds.append(declared_kind(call, tag, frm, j, dec[name]["address"]))',
                "kinds.append(declared_kind(call, tag, frm, j, own(j)))",
            )
        ],
        _t("declared_one_wrapper_siblings_untouched"),
        "AssertionError",
    ),
    (
        "kp7-refusal-removed",
        [(_PV, "        if dec is not None and any(env.get(n) for n in PATH_FLAGS):", "        if False:")],
        _t("declared_flags_refused"),
        "AssertionError",
    ),
    (
        "code-read-removed",
        [(_PV, '"code": call("eth_getCode", [cand, tag]) not in ("0x", None)}', '"code": False}')],
        _t("declared_has_code"),
        "AssertionError",
    ),
    (
        "edge-call-skipped",
        [(_PV, '    if k["sim"] == "ok":\n        k["edge"]', '    if False:\n        k["edge"]')],
        _t("declared_edge_rows"),
        "AssertionError",
    ),
    (
        "present-wrapper-reprobe-skipped",
        [
            (
                _PV,
                "        ok = reading(call, tag, cand, valid, gas) == 1 and reading(call, tag, cand, bad, gas) == 0",
                "        ok = True",
            )
        ],
        _t("declared_wrapper_present"),
        "AssertionError",
    ),
    (
        "edge-skipped-when-present",
        [
            (
                _PV,
                '    if k["sim"] == "ok":\n        k["edge"]',
                '    if k["sim"] == "ok" and not k["there"]:\n        k["edge"]',
            )
        ],
        _t("declared_wrapper_present"),
        "AssertionError",
    ),
    (
        "reading-last-byte",
        [(_PV, "    return int(len(r) == 64 and int(r, 16) == 1)", '    return int(r[-1:] == "1")')],
        _t("declared_edge_rows"),
        "AssertionError",
    ),
    # Task 19 (the copy's PQ_READ_FAILED): the reading as a top-level call under the probe gas, and the STATICCALL's gas
    (
        "reading-top-level-call",
        [
            (
                _PV,
                '        r = call("eth_call", [{"data": "0x" + read_init(at, gas, data).hex(), "gas": hex(READ_GAS)}, tag])',
                '        r = "0x00" + call("eth_call", [{"to": at, "data": "0x" + data.hex(), "gas": hex(gas)}, tag])[2:]',
            )
        ],
        _t("declared_one_wrapper_siblings_untouched"),
        "AssertionError",
    ),
    (
        "reading-gas-not-probe",
        [(_PV, '        + gas.to_bytes(4, "big")', '        + (READ_GAS - 1).to_bytes(4, "big")')],
        _t("declared_one_wrapper_siblings_untouched"),
        "AssertionError",
    ),
    (
        "deploy-sh-check-removed",
        [
            (
                _DS,
                '        [ -z "${PQ_TEST_PROFILE_JSON:-}" ] || printf \'%s\' "$PQ_TEST_PROFILE_JSON" | python3 -I script/deploybook.py pq-paths || exit 1\n',
                "",
            )
        ],
        _t("deploy_sh_profile_checked"),
        "AssertionError",
    ),
    (
        "sent-creation-from-own",
        [
            (
                _PV,
                'wrapper_init(k["j"], k.get("cand") or own(k["j"]), CAPS[k["j"]]),',
                'wrapper_init(k["j"], own(k["j"]), CAPS[k["j"]]),',
            )
        ],
        _t("declared_one_wrapper_siblings_untouched"),
        "AssertionError",
    ),
    (
        "profile-check-skipped",
        [(_PV, "    check_runtime_profile(env)  # KP-2: before any read\n", "")],
        _t("profile_checked_before_reads"),
        "AssertionError",
    ),
]
