# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutant runner's kill rule (merged-tree review M12): python3 -I clients/scaas-sdk/runs/test_mutants_lib.py"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import COMPILE_ERRORS, failure_line, intended, killed_by, ran_nothing

CARGO = "cd x && ../../scripts/capped cargo test --locked --features F --lib account::msig::tests::msig_members_apart"
assert intended(CARGO) == "account::msig::tests::msig_members_apart"
assert intended("cd x && cargo test --test dex") is None, "a whole binary: any failing test"
assert intended("cd g && python3 -I test_generate.py") is None
assert intended("forge test --match-test 'test_sdkGas_pqzConfRoll$'") == "test_sdkGas_pqzConfRoll"
assert intended(CARGO, "verdict_checked") == "verdict_checked"
red = "test account::msig::tests::msig_members_apart ... FAILED\npanicked at src/a.rs:1:2:\nassertion failed\n"
assert killed_by(red, intended(CARGO))
assert not killed_by(red.replace("msig_members_apart", "other_test"), intended(CARGO)), "another test's failure"
assert not killed_by("error: could not find something\n", None), "no failing test"
assert killed_by("[FAIL: measured at the bound: 64 != 80] test_sdkGas_pqzConfRoll() (gas: 1)\n", "test_sdkGas_pqzConfRoll")
assert failure_line("all good\n") == "-"
# plan T39: forge's failure line is a kill's line; a forge filter as a signature regex names its test; a run of no test
assert failure_line("x\n[FAIL: pinned: false != true] test_a() (gas: 1)\n").startswith("[FAIL: pinned")
assert intended("forge test --match-test '^test_sdkGas_verify\\('") == "test_sdkGas_verify"
assert intended("forge test --match-test 'test_sdkGas_pqzConfRoll\\('") == "test_sdkGas_pqzConfRoll"
# node's spec reporter marks a failing test with ✖ (no `not ok` line): its line is the failure line
assert failure_line("✔ a (1ms)\n✖ finding 5: capped by their bytes (0.6ms)\n  AssertionError [ERR_ASSERTION]: x\n").startswith("✖ finding 5")
assert killed_by("✖ Q4: capped at 1,024 bytes (0.4ms)\n  Error: WebAuthnTooLong: above 1024 bytes\n", None), "a test that throws"
assert not killed_by("✔ Q4: capped at 1,024 bytes (0.4ms)\n", None), "control: a passing test"
assert ran_nothing("Warning: no tests match the provided pattern:\n")
assert ran_nothing("test result: ok. 0 passed; 0 failed; 0 ignored\ntest result: ok. 0 passed; 0 failed; 3 ignored\n")
assert not ran_nothing("test result: ok. 0 passed; 0 failed; 0 ignored\ntest result: ok. 1 passed; 0 failed; 0 ignored\n")
assert not ran_nothing("ℹ pass 3\n"), "control: another runner's output"
dart = "00:00 +0 -1: test/binding_test.dart: load_check: this library passes [E]\n  Expected: throws\n"
assert killed_by(dart, None) and failure_line(dart) != "-", "a dart test's failure"
assert not killed_by("00:00 +3: test/binding_test.dart: load_check: this library passes\n", None), "a dart pass"
gen = "[gen] ok: Go\n[gen] FAIL a generated file differs from the committed one\n"
assert killed_by(gen, None) and failure_line(gen).startswith("[gen] FAIL"), "the generator's drift check"
assert not killed_by("[gen] ok: no drift\n", None)
assert any(e in "Error (2314): Compiler run failed" for e in COMPILE_ERRORS), "solc"
# review R2-D-4: a row with `expect` takes its failure line from the lines naming it, not a green run's own panic print
py = "thread panicked at src/hook.rs:12:21:\nFAIL: test_user_profiles_keychain (__main__.Smoke)\nAssertionError: 'Ok' != 'VaultIo'\n"
assert failure_line(py, "test_user_profiles_keychain").startswith("FAIL: test_user_profiles_keychain"), failure_line(py, "x")
assert failure_line(py).startswith("panicked at src/hook.rs"), "control: no `expect`, the first panic"
# a Rust panic prints its message on the line after `panicked at` (the C-3 row's kill, recorded "other failure" before):
# that message names the row's `expect`, and it is the failure line
rs = ("thread '<unnamed>' (1) panicked at tests/e2e.rs:1668:5:\nassertion `left == right` failed: no message B read was"
      " dropped for its counter (none used twice): {}\nthread 'x' (2) panicked at tests/e2e.rs:1390:10:\n")
want = "no message B read was dropped for its counter"
assert killed_by(rs, want), "a Rust panic's message line"
assert failure_line(rs, want).startswith("assertion `left == right` failed: no message B"), failure_line(rs, want)
assert not killed_by("note: no message B read was dropped for its counter\n", want), "control: no failing test"
# follow-up FF-3: this copy's run loop refuses a green mutant run of no test (rc 2, nothing written, the file restored);
# FF-1: a red one with zero counts goes to the kill rule; the control: a mutant run that ran a test survives
import subprocess
import tempfile

import mutants_lib as L

with tempfile.TemporaryDirectory() as t:
    t = Path(t)
    (t / "n.txt").write_text("1\n")
    g = ["git", "-C", str(t), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    for a in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "t"]):
        subprocess.run([*g, *a], check=True)
    L.ROOT, L.OUT, L.PREFIX, L.NOT_CODE = t, t, "p-", []
    rec = t / "p-t-mutants.txt"
    node = "printf 'ℹ tests %s\\n' \"$(cat n.txt)\""
    assert L.run("t", [("m", [("n.txt", "1", "0")], node)]) == 2 and not rec.exists(), "a green mutant run of no test"
    assert (t / "n.txt").read_text() == "1\n", "the mutated file restored"
    red = (
        "[ \"$(cat n.txt)\" != 0 ] || { printf 'test result: ok. 0 passed; 0 failed\\n'; exit 101; }; echo 'ℹ tests 1'"
    )
    assert L.run("t", [("m", [("n.txt", "1", "0")], red)]) == 1 and "m | other failure" in rec.read_text(), "FF-1"
    assert L.run("t", [("m", [("n.txt", "1", "2")], node)]) == 1 and "m | survived" in rec.read_text(), "control"
    # a baseline that ran no test fails the rows of its own command, the others run
    mixed = [("none", [("n.txt", "1", "2")], "echo 'ℹ tests 0'"), ("m", [("n.txt", "1", "0")], red)]
    assert L.run("t", mixed) == 1
    text = rec.read_text()
    assert "none | not run (its baseline ran no test) | " in text and "m | other failure" in text, text
    assert "2 mutants, 0 killed, 0 survived, 0 not loaded, 1 other failure, 1 not run" in text, text
print("mutants_lib kill rule ok")
