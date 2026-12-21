# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 19's findings (the Nethermind copy run): one mutant per fix, each killed by its offline test.
_FC = f"{S}/forkcheck.py"
_DB = f"{S}/deploybook.py"
_DSH = "smartcontracts/scripts/deploy.sh"
TASKS["19"] = [
    (
        "post-429-not-retried",
        [(_FC, "            if e.code not in RETRY_STATUS or attempt == RETRIES:\n", "            if True:\n")],
        py("test_forkcheck.py", "rate_limit_retried"),
        "FAIL rate_limit_retried",
    ),
    (
        "deploysend-no-start-fresh",
        [(_DSH, '--broadcast --start-fresh --timeout "${DEPLOY_TX_TIMEOUT', '--broadcast --timeout "${DEPLOY_TX_TIMEOUT')],
        py("test_deploybook.py"),
        "FAIL deploysend_rerun_start_fresh",
    ),
    (
        "profile-genesis-unchecked",
        [(_DB, "    runtime_profile(p)\n    return p\n", '    pq_paths(p, "run-time profile")\n    return p\n')],
        py("test_deploybook.py"),
        "FAIL runtime_profile_keyed",
    ),
]
