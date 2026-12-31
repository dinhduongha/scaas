# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 9b mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-9b):
keep, no rise and the genesis guard (fndsa-precompile FP-4, FP-13 (e)) in the plugin, add-schedule.py, the provisional
files' generator and check, and the first-schedule test. Run after the task's commit, with the design set's artifacts
exported (PQZ_SET, PQZ_FFI_DIR, PQZ_CORPUS, PQZ_HOOKS_DIR). runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this
directory."""

from _common import run_tests

PAR = "pqz-core/nethermind/Nethermind.Pqz/PqzChainSpecEngineParameters.cs"
PLUGIN = "pqz-core/nethermind/Nethermind.Pqz/PqzPlugin.cs"
ADDR = "pqz-core/nethermind/Nethermind.Pqz/Addresses.cs"
SPEC_T = "pqz-core/nethermind/Nethermind.Pqz.Test/SpecTests.cs"
ADD = "pqz-core/nethermind/chain/add-schedule.py"
PROV = "pqz-core/nethermind/chain/provisional-rows.py"
CPI = "pqz-core/nethermind/chain/check-provisional-ids.py"
LOOP = "        for (int i = 1; i < Schedules.Count; i++)\n"
SIG = "    public void CheckKeys()\n"
CALL = "        p.CheckKeys();\n"
RISE = "                if (price > old)\n"
# the head handed to CheckKeys (the two head mutants); 0 for the tests that call it themselves
WITH_HEAD = [(PAR, SIG, "    public void CheckKeys(ulong head = 0)\n"), (PLUGIN, CALL, "        p.CheckKeys(head);\n")]


def py(script):
    return f"python3 -I pqz-core/nethermind/chain/{script} --check"


MUTANTS = [
    # keep: a dropped optional key passes
    (
        "ks-keep-skipped",
        [
            (
                PAR,
                "                if (now[k].Price is not { } price)\n",
                "                if (now[k].Price is not { } price) continue;\n                if (price < 0)\n",
            )
        ],
        run_tests("Schedule_drops_activated_key_refused"),
        "Schedule_drops_activated_key_refused",
    ),
    # no rise: a raised price passes
    (
        "ks-rise-allowed",
        [(PAR, RISE, "                if (price > old && false)\n")],
        run_tests("Schedule_raises_activated_price_refused"),
        "Schedule_raises_activated_price_refused",
    ),
    # only the last two schedules compared
    (
        "ks-last-pair-only",
        [(PAR, LOOP, "        for (int i = Math.Max(1, Schedules.Count - 1); i < Schedules.Count; i++)\n")],
        run_tests("Schedule_rule_broken_anywhere_refused"),
        "Schedule_rule_broken_anywhere_refused",
    ),
    # only the schedules up to the head (+ 1) read
    (
        "ks-head-only",
        WITH_HEAD
        + [(PAR, LOOP, "        for (int i = 1; i < Schedules.Count && Schedules[i].Timestamp <= head + 1; i++)\n")],
        run_tests("Schedule_rule_broken_anywhere_refused"),
        "Schedule_rule_broken_anywhere_refused",
    ),
    # mldsa87Gas exempt from keep and no rise
    (
        "ks-mldsa87-exempt",
        [
            (
                PAR,
                "                if (was[k].Price is not { } old) continue;\n",
                '                if (was[k].Price is not { } old || was[k].Name == "mldsa87Gas") continue;\n',
            )
        ],
        run_tests("Schedule_drops_activated_key_refused"),
        "Schedule_drops_activated_key_refused",
    ),
    # the genesis guard at the ML-DSA addresses only
    (
        "ks-alloc-mldsa-only",
        [
            (
                ADDR,
                "Reserved = [Pqz, MlDsa44, MlDsa65, MlDsa87, FnDsa512, FnDsa1024, FnDsaMulti];",
                "Reserved = [Pqz, MlDsa44, MlDsa65, MlDsa87, FnDsaMulti];",
            )
        ],
        run_tests("Genesis_alloc_at_falcon_address_refused"),
        "Genesis_alloc_at_falcon_address_refused",
    ),
    # add-schedule.py writes a rise
    (
        "as-rise-written",
        [(ADD, "            if new > old:\n", "            if False and new > old:\n")],
        py("add-schedule.py"),
        "AssertionError: mldsa44Gas raised",
    ),
    # revision 2: no rise skips the two required keys
    (
        "ks-rise-required-exempt",
        [(PAR, RISE, "                if (price > old && k >= 2)\n")],
        run_tests("Schedule_raises_activated_price_refused"),
        "Schedule_raises_activated_price_refused",
    ),
    # the generator drops mldsa87Gas again
    (
        "pr-optional-dropped",
        [
            (
                PROV,
                "    } | {k: live[k] for k in OPTIONAL if k in live}\n",
                '    } | {k: live[k] for k in OPTIONAL if k in live and k != "mldsa87Gas"}\n',
            )
        ],
        py("provisional-rows.py"),
        "AssertionError: ('mldsa87Gas'",
    ),
    # the provisional check reads the row ids only
    (
        "cp-optional-unread",
        [
            (
                CPI,
                "        keys = [f\"{k} {s0.get(k, 'absent')} != {base.get(k, 'absent')}\" for k in OPTIONAL if not same(s0, base, k)]\n",
                "        keys = []\n",
            )
        ],
        py("check-provisional-ids.py"),
        "AssertionError: ('lost'",
    ),
    # the provisional check compares with engine-pqz.json's last schedule
    (
        "cp-last-schedule",
        [
            (
                CPI,
                '    return next(s for s in json.loads(path.read_text())["schedules"] if int(str(s["timestamp"]), 0) == 0)\n',
                '    return json.loads(path.read_text())["schedules"][-1]\n',
            )
        ],
        py("check-provisional-ids.py"),
        "AssertionError: the 0x0 schedule, not the last",
    ),
    # the first-schedule test accepts a fourth changed field
    (
        "sp-first-schedule-any-field",
        [
            (
                SPEC_T,
                "            if (!JsonNode.DeepEquals(want[k], got[k])) bad.Add(k);\n",
                '            if (k != "selftestGas" && !JsonNode.DeepEquals(want[k], got[k])) bad.Add(k);\n',
            )
        ],
        run_tests("Engine_pqz_json_is_reset5_relabelled_to_the_set_ids_at_the_same_prices"),
        "Engine_pqz_json_is_reset5_relabelled_to_the_set_ids_at_the_same_prices",
    ),
    # revision 3: prices compared only for schedules after the head
    (
        "ks-rise-after-head-only",
        WITH_HEAD + [(PAR, RISE, "                if (price > old && Schedules[i].Timestamp > head)\n")],
        run_tests("Schedule_raises_activated_price_refused"),
        "Schedule_raises_activated_price_refused",
    ),
]
