#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The early audit's fixes (2026-12-02, units pqz-core-pqzl and pqz-core-pqzh-stmt-ffi; the adjudication's work order): each
fix's test catches its removal. One mutant per run on a clean tree (one or more replacements), its suite run, every file
restored byte for byte after it; a mutant that does not compile kills nothing; a mutant that passes is a finding (exit 1).
The browser loader's mutants of PQH-1 / PQH-6 are pqz-core/ffi/wallet-wasm/mutants.py's (J7, J8, J9).
  python3 -I pqz-core/ffi/runs/2026-12-02-audit-fixes-mutants.py [first last]   (from the worktree root, foreground)
  python3 -I pqz-core/ffi/runs/2026-12-02-audit-fixes-mutants.py check           (every replacement found once, no run)
A hung run: past its deadline (3 x the unmutated baseline, at least 10 min, or `--timeout N`) its process group is killed and
it reads `killed (timeout N s)`; a target file that differs from HEAD refuses the run; the restore holds on SIGINT / SIGTERM
(scripts/mutant_guard.py, ARCH-POS-23)."""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scripts"))
import mutant_guard as guard  # noqa: E402

FFI = "pqz-core/ffi/"
UA = "clients/ua-rs/"
OPN, RB, CB, H = FFI + "src/opening.rs", FFI + "src/pqzl/rust.rs", FFI + "src/pqzl/c.rs", UA + "src/pqz3k/handle.rs"
CAPPED = os.path.abspath("scripts/capped")
CT = [CAPPED, "cargo", "test", "-j2", "--release", "--offline"]
FAULT = (CT + ["--features", "prove,test-hooks", "--test", "fault"], FFI)
FAULT_C = (
    CT + ["--no-default-features", "--features", "pqzl-c,set-n2304-kmax4096,prove,test-hooks", "--test", "fault"],
    FFI,
)
HANDLE = ([CAPPED, "cargo", "test", "-j2", "--locked", "--offline", "--test", "pqz3k", "--", "handle::"], UA)
M = [
    # PQH-1: a check that did not run is an error, never the skip
    (
        "PQH-1 verify_leg: a fault read as a failed expansion (skip)",
        [
            (
                OPN,
                "seed_leg)? else {\n        return Ok(None);",
                "seed_leg).ok().flatten() else {\n        return Ok(None);",
            )
        ],
        FAULT,
    ),
    (
        "PQH-1 Rust backend: Error::Memory / Internal in Enc read as the verdict",
        [(RB, "Err(::pqzl::Error::Memory | ::pqzl::Error::Internal) => Err(NodeFault),", "Err(_) => Ok(None),")],
        FAULT,
    ),
    (
        "PQH-1 C backend: a node fault in Enc read as the verdict",
        [
            (
                CB,
                "    })?;\n    match rc {\n        0 => Ok(Some(c)),",
                "    }).unwrap_or(PQZ_ERR_INPUT);\n    match rc {\n        0 => Ok(Some(c)),",
            )
        ],
        FAULT_C,
    ),
    (
        "PQH-1 ua-rs handle: a check that did not run read as a skip",
        [(H, "            .map_err(|_| Refused::Input(NOT_CHECKED))", "            .or(Ok(None))")],
        HANDLE,
    ),
]

if sys.argv[1:] == ["check"]:
    for name, reps, _ in M:
        for f, a, _ in reps:
            assert open(f, encoding="utf-8").read().count(a) == 1, (name, a)
    print(f"{len(M)} mutants, every replacement found once")
    raise SystemExit(0)
bad = 0
lo, hi = (int(sys.argv[1]), int(sys.argv[2])) if len(sys.argv) == 3 else (1, len(M))
guard.refuse_dirty([f for _, reps, _ in M[lo - 1 : hi] for f, _, _ in reps], ".")
for n, (name, reps, (suite, cwd)) in enumerate(M[lo - 1 : hi], lo):
    orig = {f: open(f, encoding="utf-8").read() for f, _, _ in reps}
    lim, saved = guard.limit(suite, cwd=cwd), {f: open(f, "rb").read() for f in orig}
    new = dict(orig)
    for f, a, b in reps:
        assert new[f].count(a) == 1, (name, a)
        new[f] = new[f].replace(a, b)
    print(f"[mutants] M{n} {name}: running", flush=True)
    try:
        for f, s in new.items():
            open(f, "w", encoding="utf-8").write(s)
        r = guard.run(suite, lim, capture_output=True, text=True, cwd=cwd)
    finally:
        guard.restore(saved)
    out = r.stdout + r.stderr
    loaded = "could not compile" not in out
    failed = sorted(set(re.findall(r"^---- (.+?) stdout ----", out, re.M)))
    msgs = sorted(set(re.findall(r"^(?:assertion .*|.*PQH-\d.*)$", out, re.M)))[:3]
    survived = not r.timeout and (r.returncode == 0 or not loaded)
    bad += survived
    verdict = guard.outcome(r, "SURVIVED" if r.returncode == 0 else "NO-LOAD " if not loaded else "killed  ")
    where = ", ".join(sorted({f for f, _, _ in reps}))
    print(
        f"{verdict} | M{n} {name} | {where} | rc={r.returncode} | failed: {', '.join(failed)} | {' / '.join(msgs)[:300]}",
        flush=True,
    )
print(f"mutants M{lo}-M{hi} of {len(M)}, survived or not loaded: {bad}")
raise SystemExit(1 if bad else 0)
