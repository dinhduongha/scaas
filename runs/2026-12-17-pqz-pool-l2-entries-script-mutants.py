# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2, the entries stage's chain scripts (owner ruling 2026-12-17, the plan's controller call 27): one change at a
time in pqz-core/ffi/src/bin/pqz-pool-vectors.rs, each killed by the binary's unit tests (script_tests) at
n2304-kmax4096. Through scripts/mutant_guard.py (ARCH-POS-0023). From the repository root:
  python3 -I runs/2026-12-17-pqz-pool-l2-entries-script-mutants.py [name substring ...]
Prints `name | outcome`; rc 1 when one survives. UNAUDITED."""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import mutant_guard as g  # noqa: E402

FFI = ROOT / "pqz-core/ffi"
F = FFI / "src/bin/pqz-pool-vectors.rs"
ENV = {**os.environ, "PQZ_SET": "n2304-kmax4096", "CARGO_TARGET_DIR": str(FFI / "target/n2304-kmax4096")}
CMD = [str(ROOT / "scripts/capped"), "cargo", "test", "--locked", "--release", "--features", "prove,test-hooks,pqzh",
       "--bin", "pqz-pool-vectors", "script_tests"]  # fmt: skip

MUTANTS = [
    ("script-frontier-not-repaired", "                self.front[h] = dec8(&out[64 * (h - 1)..]);\n", ""),
    ("script-excluded-not-late", "    let late = |d: u64| sc.excluded.is_some() && d == 0;",
     "    let late = |d: u64| sc.excluded.is_some() && d == 99;"),
    ("script-out-of-order-ignored", "        pend.swap(0, 1);\n", ""),
    ("script-relay-ignored", "        let (rl, fr) = if relay {", "        let (rl, fr) = if false {"),
    ("script-public-value-unchecked", "                if t.denom != Some(v) {", "                if false {"),
    ("script-public-none-ignored", "    if !scripted || sc.public {", "    if true {"),
    ("script-unknown-key-accepted", "            return Err(format!(\"--script {variant}: unknown key {k}\"));",
     "            let _ = k;"),
    # the L2 review's generator rows
    ("review-d5-pending-length", "            if s.len() != 2 + 2 * ct {", "            if false {"),
    ("review-d5-acc-length", "        if tt.len() != ct {\n            return Err(e(\"depositor: acc is", "        if false {\n            return Err(e(\"depositor: acc is"),
    ("review-f6-fee-not-in-the-rest", "and_then(|x| x.checked_sub(fee))", "and_then(|x| x.checked_sub(0))"),
    ("review-f6-fee-not-in-the-header", "        hd[pqz_stmt::H_FEE] = u64w(fee);\n", ""),
    ("review-f5-amount-in-clear", "    (w ^ u64::from_be_bytes(pad)).to_be_bytes()", "    let _ = pad;\n    w.to_be_bytes()"),
    ("review-f7-ids-order", "            o.swap(i - 1, i);\n", ""),
    ("review-d4-no-provenance", "                    f.push((\"zeroKnowledge\", \"false\".into()));\n", ""),
    ("review-d4-row-file-without", "                    body.push(\"  \\\"zeroKnowledge\\\": false,\\n  \\\"ctxSource\\\": \\\"call\\\"\".into());\n", ""),
    ("review-d3-association-first", "            let ix = tree.append(leaf_d, &mut calls, rec)?;\n            if chain1 {\n                asp.append(asp_leaf(no), &mut calls, rec)?;\n",
     "            if chain1 {\n                asp.append(asp_leaf(no), &mut calls, rec)?;\n            }\n            let ix = tree.append(leaf_d, &mut calls, rec)?;\n            if chain1 {\n", ["--test", "pool_entries"]),
]  # fmt: skip


def main():
    g.takes(names=[o for o in sys.argv[1:] if any(o in m[0] for m in MUTANTS)])
    g.refuse_dirty([F], ROOT)
    only = sys.argv[1:]
    todo = [m for m in MUTANTS if not only or any(o in m[0] for o in only)]
    survived = 0
    cmds = {m[0]: CMD[:-3] + m[3] if len(m) > 3 else CMD for m in todo}  # the named integration test, or script_tests
    dls = {" ".join(c): g.limit(c, cwd=FFI, env=ENV) for c in cmds.values()}
    for name, old, new, *_ in todo:
        cmd = cmds[name]
        src = F.read_bytes()
        text = src.decode()
        if text.count(old) != 1:
            print(f"[mutants] refused: {name}: the anchor is not unique", flush=True)
            raise SystemExit(2)
        saved = {F: src}
        try:
            F.write_text(text.replace(old, new))
            r = g.run(cmd, dls[" ".join(cmd)], cwd=FFI, env=ENV, capture_output=True, text=True)
        finally:
            g.restore(saved)
        res = g.outcome(r, "killed" if r.returncode != 0 else "SURVIVED")
        survived += res == "SURVIVED"
        fails = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.endswith("FAILED")]
        print(f"{name} | {res} | {' '.join(fails)[:200] or (r.stderr or '')[-200:].strip()}", flush=True)
    print(f"[mutants] {len(todo)} mutants, {len(todo) - survived} killed, {survived} survived", flush=True)
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
