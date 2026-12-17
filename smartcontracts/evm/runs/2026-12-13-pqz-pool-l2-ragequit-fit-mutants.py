# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Task 30's mutants (POOL_TASK=30): one change at a time in script/onchain/ragequitfit.py, each killed by
`ragequitfit.py self-test`, through scripts/mutant_guard.py (ARCH-POS-0023). From smartcontracts/evm:
  python3 -I runs/2026-12-13-pqz-pool-l2-ragequit-fit-mutants.py [name ...]
Prints `name | outcome | the failing check`; rc 1 when one survives. UNAUDITED."""

import sys
from pathlib import Path

EVM = Path(__file__).resolve().parents[1]
ROOT = EVM.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import mutant_guard as g  # noqa: E402

F = EVM / "script/onchain/ragequitfit.py"
CMD = [sys.executable, "-I", str(F), "self-test"]
MUTANTS = [
    ("fit-any-revert-is-cap", "    return bool(e) and not e.startswith(\"0x\") and bool(CAP_REFUSAL.search(e))",
     "    return bool(e)"),
    ("fit-accepted-unfit-ok", '        return "ACCEPTED_UNDER_BOUND"', '        return "LANDED"'),
    ("fit-control-not-required", '    return "REFUSED_CAP" if control_landed else "NO_CONTROL"',
     '    return "REFUSED_CAP"'),
    ("fit-gas-from-estimate", '    tot, mx = int(receipt["gasUsed"], 16), int(block["gasUsed"], 16)',
     '    tot, mx = int(receipt.get("gasEstimate", receipt["gasUsed"]), 16), int(block["gasUsed"], 16)'),
    ("fit-row-list-by-hand", ' for d in x["depositorKinds"]]',
     ' for d in x["depositorKinds"] if d["kind"] in ("mldsa44", "mldsa65", "mldsa87", "fndsa512", "fndsa1024")]'),
]  # fmt: skip


def main():
    g.refuse_dirty([F], ROOT)
    only = sys.argv[1:]
    todo = [m for m in MUTANTS if not only or any(o in m[0] for o in only)]
    survived = 0
    dl = g.limit(CMD, cwd=EVM)
    for name, old, new in todo:
        src = F.read_bytes()
        if src.decode().count(old) != 1:
            print(f"[mutants] refused: {name}: the anchor is not unique", flush=True)
            raise SystemExit(2)
        saved = {F: src}
        try:
            F.write_text(src.decode().replace(old, new))
            r = g.run(CMD, dl, cwd=EVM, capture_output=True, text=True)
        finally:
            g.restore(saved)
        res = g.outcome(r, "killed" if r.returncode != 0 else "SURVIVED")
        survived += res == "SURVIVED"
        fails = [ln[6:] for ln in (r.stdout or "").splitlines() if ln.startswith("FAIL  ")]
        print(f"{name} | {res} | {'; '.join(fails)[:200] or (r.stderr or '')[-200:].strip()}", flush=True)
    print(f"[mutants] {len(todo)} mutants, {len(todo) - survived} killed, {survived} survived", flush=True)
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
