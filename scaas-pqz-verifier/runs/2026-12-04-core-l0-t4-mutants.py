# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""core-l0 T4 mutants (CPZ-3, CPZ-4, CPZ-6; ARCH-POS-23 through scripts/mutant_guard.py): one at a time on a clean
src/lib.rs, each run against its own test only, the file restored and checked byte for byte. A mutant is killed when its
test goes red (a compile error is reported as such, never as a kill). Writes `mutant | test | rc | outcome` to the
-mutants.txt beside this file; full outputs to git-ignored .log files. CPZ-7 is build-only (no mutant, FIXPLAN §1).
Run from scaas-pqz-verifier/: python3 -I runs/2026-12-04-core-l0-t4-mutants.py [ROW...] (e.g. CPZ-3 CPZ-4: those rows
only, run after each row's commit; their lines are appended to the record)"""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(CRATE, "..", "scripts"))
import mutant_guard as g  # noqa: E402

SRC = os.path.join(CRATE, "src/lib.rs")
OUT = os.path.join(HERE, "2026-12-04-core-l0-t4-mutants.txt")
OWNER = "IPqzToken::auditorUAOfCall {\n                            entryRef: d.entry_ref,\n                        },"
MUTANTS = [
    # (name, old, new, test binary, test name)
    ("CPZ-3 kind 2 reads auditorUA() again", OWNER, "IPqzToken::auditorUACall {},", "service",
     "auditor_disclosure_names_the_entrys_auditor"),
    ("CPZ-4 the opening flag ignored", "let open = if opening {", "let open = if false {", "service",
     "disclosure_names_the_leg_owner_on_an_opening_token"),
    ("CPZ-4 one opening subtracted instead of n", "n * OPENING", "OPENING", "service",
     "disclosure_names_the_leg_owner_on_an_opening_token"),
    ("CPZ-6 generation 1..=15", "(1..=MAX_GENERATION).contains", "(1..MAX_GENERATION).contains", "service",
     "registry_generation_is_1_to_16"),
    ("CPZ-6 generation 0..=16", "(1..=MAX_GENERATION).contains", "(0..=MAX_GENERATION).contains", "service",
     "registry_generation_is_1_to_16"),
]


def cmd(test, name):
    return ["../scripts/capped", "cargo", "test", "--offline", "--locked", "-j2", "--test", test, "--", "--exact", name]


def main():
    g.takes(names=[m[0].split()[0] for m in MUTANTS])
    g.refuse_dirty([SRC], CRATE)
    raw = open(SRC, "rb").read()
    src = raw.decode()
    rows, killed = [], 0
    want = sys.argv[1:]
    todo = [(i, m) for i, m in enumerate(MUTANTS, 1) if not want or m[0].split()[0] in want]
    for i, (name, old, new, test, tname) in todo:
        assert src.count(old) == 1, (name, src.count(old))
        # the unmutated tree's run of the same test: green, and the deadline
        dl = g.limit(cmd(test, tname), cwd=CRATE)
        log = os.path.join(HERE, f"2026-12-04-core-l0-t4-mutant-{i}.log")
        try:
            open(SRC, "w").write(src.replace(old, new))
            print(f"[mutants] {i}/{len(MUTANTS)} {name}", flush=True)
            r = g.run(cmd(test, tname), dl, cwd=CRATE, capture_output=True, text=True)
        finally:
            g.restore({SRC: raw})
        text = (r.stdout or "") + (r.stderr or "")
        open(log, "w").write(text)
        if re.search(r"^error(\[E\d+\])?:", text, re.M) and "test result" not in text:
            outcome = "COMPILE ERROR (not a kill)"
        else:
            # killed only when its one test ran and failed
            red = re.search(r"test result: FAILED\. 0 passed; 1 failed", text)
            outcome = g.outcome(r, "killed" if red else "SURVIVED")
        k = outcome.startswith("killed")
        killed += k
        rows.append(f"{name} | {tname} | {r.returncode} | {outcome}")
        print(rows[-1], flush=True)
    new_file = not os.path.exists(OUT)
    with open(OUT, "a") as f:
        if new_file:
            f.write("mutant | test | rc | outcome\n")
        f.write("\n".join(rows) + f"\n# {' '.join(want) or 'all'}: killed {killed}/{len(todo)}\n")
    print(f"killed {killed}/{len(todo)}")
    sys.exit(0 if killed == len(todo) else 1)


if __name__ == "__main__":
    main()
