# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the ci-auto-select change (.github/ci_changes.py): each must turn the self-test red.
Run from the repository root: python3 -I runs/2026-12-06-ci-auto-select-mutants.py; the record goes to
runs/2026-12-06-ci-auto-select-mutants.txt (name | outcome | assertion). Under scripts/mutant_guard.py (ARCH-POS-23)."""

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "scripts")
import mutant_guard as mg  # noqa: E402

F = Path(".github/ci_changes.py")
CMD = [sys.executable, "-I", str(F)]
MUTANTS = [
    ("diff-renames-on", '["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD"]', '["git", "diff", "--name-only", "-z", base, "HEAD"]'),
    ("diff-quoted-names", '"--name-only", "-z", base', '"--name-only", base'),
    ("auto-no-merge-base", "return None if mb is None else diff_paths(mb, cwd)", "return None if mb is None else diff_paths(ref, cwd)"),
    ("vectors-pqz-pool-dropped", '    "smartcontracts/vectors/pqz-pool/": ["contract-evm", "pqz", "clientkeys"] + FFI_BUILDERS,\n', ""),
    ("vectors-zether-pool-node", '["contract-evm", "zether-prover"],', '["contract-evm", "zether-prover", "node"],'),
    ("readers-ignore-runs", "    if not read_by_tests(p):\n        return ()\n    return next(", "    return next("),
    ("bind-cells-all-readers", 'on |= set(langs) if "scaas-sdk" in readers(p) else set()', "on |= set(langs)"),
]


def main():
    mg.takes()
    mg.refuse_dirty([F], ".")
    dl = mg.limit(CMD)
    orig = F.read_bytes()
    rows, killed = [], 0
    try:
        for i, (name, a, b) in enumerate(MUTANTS, 1):
            text = orig.decode()
            assert text.count(a) == 1, f"{name}: the target is not unique"
            print(f"[mutants] {i}/{len(MUTANTS)} {name}: running", flush=True)
            F.write_text(text.replace(a, b))
            try:
                r = mg.run(CMD, dl, capture_output=True, text=True)
            finally:
                mg.restore({F: orig})
            err = (r.stderr or "").strip().splitlines()
            why = next((line for line in reversed(err) if "Error" in line), "")
            out = mg.outcome(r, "killed" if r.returncode != 0 else "SURVIVED")
            killed += mg.counted(out) == "killed"
            print(f"[mutants] {name}: {out}", flush=True)
            rows.append(f"{name} | {out} | {why[:160]}")
    finally:
        mg.restore({F: orig})
    head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    summary = f"{len(MUTANTS)} mutants, {killed} killed, {len(MUTANTS) - killed} survived"
    Path("runs/2026-12-06-ci-auto-select-mutants.txt").write_text(
        f"# ci-auto-select mutants at commit {head} (name | outcome | assertion)\n" + "\n".join(rows) + f"\n{summary}\n"
    )
    print(summary)
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
