# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the second auditor's L1 support (docs/superpowers/plans/2026-12-27-second-auditor.md, Task P7; spec
2026-12-27-second-auditor, SAU-0025, SAU-0028): AUD2_L1_TASK=tools the self-checks of the chain scripts and of the calibration's
runner (the review of 2026-12-30, B-1 to B-4; no clock is read), AUD2_L1_TASK=plugin the
Nethermind plugin's tests, through its test image (PREPARE builds what they read); record
runs/2026-12-30-second-auditor-plugin-<id>-mutants.txt (full output in the git-ignored .log beside it).
Usage: AUD2_L1_TASK=<id> python3 runs/2026-12-30-second-auditor-plugin-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

NM = "pqz-core/nethermind"
PARAMS, PLUGIN = f"{NM}/Nethermind.Pqz/PqzChainSpecEngineParameters.cs", f"{NM}/Nethermind.Pqz/PqzPlugin.cs"
PATCH, ADD, ROWS = (f"{NM}/chain/{f}.py" for f in ("patch-chainspec", "add-schedule", "provisional-rows"))
CORPUS, CEIL = f"{NM}/corpus.py", f"{NM}/pool_ceilings.py"
TIMED = f"{NM}/runs/2026-12-26-tax-calib.py"
SELF = f"python3 -I {NM}/runs/2026-12-30-aud2-calib.py --self-test"
CAL, ORDINARY = f"{NM}/Calibrate/Program.cs", "op is not (PqzSchedule.OpPoolMerkleHash or PqzSchedule.OpPoolSelftest);"
# a mutant of corpus.py writes a file of its own: the shared one stays what the next mutant's tests read
OWN = f"{NM}/bin/corpus-mutant.jsonl"


def nm(test, corpus=""):
    pool = f"PQZ_POOL_CORPUS=$PWD/{NM}/bin/corpus-pool.jsonl"
    if corpus:
        return f"python3 -I {CORPUS} {corpus} > /dev/null && PQZ_CORPUS=$PWD/{corpus} " + nm(test)
    return f"PQZ_TEST_FILTER='Name~{test}' {pool} scripts/capped {NM}/run-tests.sh"


GROUPS = "Pool_schedule_missing_an_aud2_row_or_under_another_group_refused"
WARN, AUD2, DRY = "Provisional_rows_are_named", "Aud2_rows_under", "Calibrate_dry_covers_every_scheduled_row"
TASKS = {
    "tools": [
        (
            "a-provisional-row-in-a-first-activation",
            [(PATCH, "    if not reset and (why := provisional(", "    if False and (why := provisional(")],
            f"python3 -I {PATCH} --check",
            "provisional row accepted: g.json",
        ),
        (
            "a-reset-of-any-chain",
            [(PATCH, '"chainId", "0")), 0) != TESTNET:\n        sys.exit(f"--testnet-reset', '"chainId", "0")), 0) < 0:\n        sys.exit(f"--testnet-reset')],
            f"python3 -I {PATCH} --check",
            "AssertionError",
        ),
        (
            "a-provisional-row-added-on-any-chain",
            [(ADD, "!= _pcm.TESTNET and (\n        why := _pcm.provisional(", "< 0 and (\n        why := _pcm.provisional(")],
            f"python3 -I {ADD} --check",
            "a provisional row copied on chain 22777",
        ),
        (
            "a-provisional-row-refused-on-the-testnet",
            [(ADD, "!= _pcm.TESTNET and (\n        why := _pcm.provisional(", "!= 0 and (\n        why := _pcm.provisional(")],
            f"python3 -I {ADD} --check",
            "(22779, ",
        ),
        (
            "an-opening-only-tag-priced",
            [(ROWS, '            if not r.get("openingOnly"):\n', "            if True:\n")],
            f"python3 -I {ROWS} --check",
            "an opening-only tag keyed",
        ),
        (
            "an-opening-only-tag-in-the-ceilings",
            [(CEIL, 'if not r["openingOnly"]', "if True")],
            f"cd {NM} && python3 -I test_pool_ceilings.py",
            "FAILED",
        ),
        (
            "a-pass-of-another-library-priced",
            [(TIMED, "if not m or m[1] != library():", "if False:")],
            SELF,
            "AssertionError: not refused (pass 2 aud2: not done; ",
        ),
        (
            "passes-of-two-images-priced",
            [(TIMED, "if len(images) > 1:", "if False:")],
            SELF,
            "AssertionError: not refused (more than one image)",
        ),
        (
            "a-finished-step-of-another-image-kept",
            [(TIMED, "if done(p, step, image=image):", "if done(p, step):")],
            SELF,
            "not with 'launched'",
        ),
        (
            "a-new-pass-of-another-library-taken",
            [(TIMED, 'if why := unfit(stem + ".txt", image):', "if why := None:")],
            SELF,
            "AssertionError: run: a new pass of {'lib': ",
        ),
        (
            "t-ecmul-not-compared",
            [(TIMED, "rc = int(spread > MARGIN)", "rc = 0")],
            SELF,
            "AssertionError: t_ecMul 0.332 against 0.373: rc 0",
        ),
        (
            "a-control-above-its-price-not-held",
            [(TIMED, "rc |= not ok or above", "rc |= not ok")],
            SELF,
            "above its installed price: rc 0",
        ),
        (
            "a-control-without-a-saved-figure-skipped",
            [
                (TIMED, "if not step_controls or (none := step_controls - saved.keys()):", "if not step_controls:"),
                (TIMED, "controls |= step_controls", "controls |= step_controls & saved.keys()"),
            ],
            SELF,
            "AssertionError: not refused (a control with no saved figure)",
        ),
        (
            "a-newer-held-file-passed-over",
            [(TIMED, "if is_held(f) and not held:", "if False:")],
            SELF,
            "-prices-held.json is held)",
        ),
        (
            "an-older-held-file-accepted",
            [(TIMED, "if held and not (is_held(f) and os.path.realpath(held) == os.path.realpath(f)):", "if False:")],
            SELF,
            "AssertionError: not refused (is not the newest price file, held)",
        ),
        (
            "prices-of-another-library-installed",
            [(TIMED, 'if prices.get("library") != library():', "if False:")],
            SELF,
            "AssertionError: not refused (library bbbb",
        ),
        (
            "two-price-files-of-one-day",
            [(TIMED, "if os.path.exists(other):", "if False:")],
            SELF,
            "AssertionError: price files of one day: ",
        ),
        (
            "a-schedule-written-before-genesis-is-checked",
            [(TIMED, "    out = [(target(), text), *beside(text)]", '    open(target(), "w").write(text)\n    out = [(target(), text), *beside(text)]')],
            SELF,
            "AssertionError: a file written beside a refused genesis.json",
        ),
    ],
    "plugin": [
        (
            "op-22-under-op-17s-ids",
            [(PARAMS, "20 or 21 => 2, 22 => 3,", "20 or 21 => 2, 22 => 1,")],
            nm(GROUPS),
            f"  Failed {GROUPS}",
        ),
        (
            "an-id-of-another-group",
            [(PARAMS, "!= PqzSchedule.PoolIdGroup(r.Op))", "< 0 != PqzSchedule.PoolIdGroup(r.Op) < 0)")],
            nm(GROUPS),
            f"  Failed {GROUPS}",
        ),
        (
            "ops-20-to-22-out-of-the-checked-table",
            [(PARAMS, "lib = library.Select(", "lib = library.Where(r => r.Op < 20).Select(")],
            nm(GROUPS),
            f"  Failed {GROUPS}",
        ),
        (
            "the-aud2-id-unknown-at-start",
            [(PLUGIN, "PqzSetIds.PqzlTaxId, PqzSetIds.PqzlAud2Id, ..", "PqzSetIds.PqzlTaxId, ..")],
            nm("Scaas_testnet_chainspec_starts"),
            "  Failed Scaas_testnet_chainspec_starts",
        ),
        (
            "the-warning-of-the-first-schedule-alone",
            [(PLUGIN, "[.. p.Schedules.SelectMany(", "[.. p.Schedules.Take(1).SelectMany(")],
            nm(WARN),
            f"  Failed {WARN}",
        ),
        (
            "the-warning-without-a-mark",
            [(PLUGIN, "r => r.Provisional is not null)", "r => true)")],
            nm(WARN),
            f"  Failed {WARN}",
        ),
        (
            "the-warning-not-logged",
            [(PLUGIN, "        if (log.IsWarn) log.Warn(warn);\n", "")],
            nm(WARN),
            f"  Failed {WARN}",
        ),
        (
            "a-split-form-as-an-honest-input",
            [(CORPUS, '("honest", "1") if r["precompile"] else ("split", "0")', '("honest", "1")')],
            nm(AUD2, corpus=OWN),
            f"  Failed {AUD2}",
        ),
        (
            "ops-18-and-19-out-of-the-calibration",
            [(CAL, ORDINARY, ORDINARY.replace(");", " or 18 or 19);"))],
            nm(DRY),
            f"  Failed {DRY}",
        ),
        (
            "op-7-out-of-the-calibration",
            [(CAL, ORDINARY, ORDINARY.replace(");", " or 7);"))],
            nm(DRY),
            f"  Failed {DRY}",
        ),
        # the op keeps its other rows: only the comparison with the schedule's rows sees it
        (
            "one-form-of-op-19-out-of-the-calibration",
            [(CAL, "keys.Where(k => IsOrdinary(k.k.op)", "keys.Where(k => (k.k.op != 19 || k != keys[^1]) && IsOrdinary(k.k.op)")],
            nm(DRY),
            f"  Failed {DRY}",
        ),
        (
            "a-named-op-without-a-row-skipped",
            [(CAL, "is { Count: > 0 } none)", "is { Count: > 99 } none)")],
            nm(DRY),
            f"  Failed {DRY}",
        ),
    ],
}
PREPARE = {
    "plugin": f"mkdir -p ~/.nuget/packages {NM}/bin/test-hooks && scripts/capped sh -c '{NM}/ref.sh && python3 -I {CORPUS} {NM}/bin/corpus.jsonl && python3 -I {CORPUS} --pool {NM}/bin/corpus-pool.jsonl' && "
    "scripts/capped sh -c 'cd pqz-core/ffi && cargo build --release --locked --features fndsa-multi' && "
    f"scripts/capped sh -c 'cd {NM}/fault-hooks && cargo build --release --locked && "
    "cp target/release/libpqz_ffi_fault_hooks.so ../bin/test-hooks/libpqz_ffi.so'"
}

if __name__ == "__main__":
    task = os.environ.get("AUD2_L1_TASK", "")
    if task not in TASKS:
        sys.exit(f"AUD2_L1_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-30-second-auditor-plugin")
