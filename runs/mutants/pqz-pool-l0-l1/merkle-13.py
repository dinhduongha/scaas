# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 13 mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-13): the
installed pool schedule against SpecTests.Installed_schedule_starts_with_pool (Step 3's control by hand: two distinct,
non-minimum pool prices of the real run exchanged; a Falcon key off the table), add-schedule.py's --pool, the rule over
passes of runs/2026-12-13-t13-pool.py and check-provisional-ids.py's pool ids. Run after the task's commit, with the
design set's artifacts. runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

from _common import run_tests

ENGINE = "pqz-core/nethermind/chain/engine-pqz.json"
ADD = "pqz-core/nethermind/chain/add-schedule.py"
MERGE = "pqz-core/nethermind/runs/2026-12-13-t13-pool.py"
IDS = "pqz-core/nethermind/chain/check-provisional-ids.py"
INSTALLED = "Installed_schedule_starts_with_pool"
# run-tests.sh prints the failed test's name only: its assertion message is read from the run's own log
T_INSTALLED = (
    run_tests(INSTALLED)
    + "; rc=$?; grep -A2 'Error Message' pqz-core/nethermind/runs/$(date +%F)-test-filtered.txt; exit $rc"
)
OP8 = (
    '"gas": {}\n        }},\n        {{\n          "op": 8,\n          "id":'
    ' "0x1ac4d8e7ad72df937e3bf584614f7dcefb44dbeaf05e02e9b0c3cafd46f17749",\n          "stmtLen": 37424,\n'
    '          "gas": {}'
)

MUTANTS = [
    # Step 3's control: op 8's two pool prices (6,981,000 and 6,421,000, neither the smallest) exchanged
    (
        "t13-installed-swap",
        [(ENGINE, OP8.format(6981000, 6421000), OP8.format(6421000, 6981000))],
        T_INSTALLED,
        "the pool proof rows: the saved run's",
    ),
    # a Falcon key one gas off the price table
    (
        "t13-installed-fndsa-off-table",
        [(ENGINE, '"fndsa1024Gas": 21904', '"fndsa1024Gas": 21903')],
        T_INSTALLED,
        "fndsa1024Gas: 21903 != the table's 21904",
    ),
    # --pool: poolSelftestGas taken without the smallest-row check
    (
        "t13-pool-selftest-unchecked",
        [(ADD, 'if s["poolSelftestGas"] != low:', "if False:")],
        f"python3 -I {ADD} --check",
        "--pool poolSelftestGas not the smallest",
    ),
    # --pool: one of the five fields not written
    (
        "t13-pool-field-dropped",
        [
            (
                ADD,
                "        for k in POOL:\n            v = cs.get(k)",
                "        for k in POOL[:-1]:\n            v = cs.get(k)",
            )
        ],
        f"python3 -I {ADD} --check",
        "KeyError: 'poolPathP2Gas'",
    ),
    # the rule over passes: the noisy-pass figure ignored (op 9 0217a990 648 back to its pass-1 tail)
    (
        "t13-merge-noisy-ignored",
        [(MERGE, '        gas[k] = {"noisy": v["figure"]}\n', "")],
        f"python3 -I {MERGE} --check",
        "!= the record's 10654000",
    ),
    # the rule over passes: the owner's discarded passes 5 and 6 read
    (
        "t13-merge-discard-ignored",
        [(MERGE, "if (s, n) in DISCARDED or", "if False or")],
        f"python3 -I {MERGE} --check",
        "the noisy file's passes",
    ),
    # engine-pqz.json checked against the PQZL and PQZH ids only
    (
        "t13-ids-no-pool",
        [(IDS, 'ids["n2304"] | pool_ids(src)', 'ids["n2304"]')],
        f'python3 -I {IDS} | tee /dev/stderr | grep -q "engine-pqz.json (n2304-kmax4096): ok"',
        "refused at start-up",
    ),
]
