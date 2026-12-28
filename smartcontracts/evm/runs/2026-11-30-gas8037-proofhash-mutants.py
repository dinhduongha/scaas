#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""gas-8037 T3 (ARCH-POS-33, owner 2026-11-30): `PqzAuth.proofHash` is caught by a test. Each mutant breaks one part of the
rule (the proof's hash in the holder's digest, the hash of the calldata proof, its reuse by the `OFFCHAIN` verdict); one
mutant per run, `forge test` over test/pqz/{PqzTyped,PqzVerifierFee,PqzOffchainCore}.t.sol, every file restored byte for
byte after it (the T3 runner's guard and output; a mutant that passes or does not compile is a finding, exit 1).
  python3 -I smartcontracts/evm/runs/2026-11-30-gas8037-proofhash-mutants.py [first last]   (from the worktree root)
  python3 -I smartcontracts/evm/runs/2026-11-30-gas8037-proofhash-mutants.py check"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scripts"))
import mutant_guard as guard  # noqa: E402

E = "smartcontracts/evm/"
C = E + "src/pqz/PqzCore.sol"
CAPPED = os.path.abspath("scripts/capped")
ENV = dict(
    os.environ,
    FOUNDRY_OUT="out/g8037-ph-mutants",
    FOUNDRY_CACHE_PATH="cache/g8037-ph-mutants",
    PATH=os.path.expanduser("~/.foundry/bin") + os.pathsep + os.environ.get("PATH", ""),
)
BASE_ENV = dict(ENV, FOUNDRY_OUT="out/g8037-ph-base", FOUNDRY_CACHE_PATH="cache/g8037-ph-base")
FORGE = (
    [CAPPED, "forge", "test", "-j", "2", "--match-path", "test/pqz/{PqzTyped,PqzVerifierFee,PqzOffchainCore}.t.sol"],
    E,
)
M = [
    (
        "the holder's digest without proofHash",
        [
            (
                C,
                "            mstore(add(p, 736), ph)\n            h := keccak256(p, 768)",
                "            h := keccak256(p, 736)",
            )
        ],
    ),
    (
        "the holder's digest over the empty proof",
        [(C, "        _auth(o, buf, ph, authSig);", '        _auth(o, buf, keccak256(""), authSig);')],
    ),
    (
        "the verdict over another proof hash",
        [
            (
                C,
                "        if ($().pqzVerifyMode == OFFCHAIN) return _offchain(o, buf, ph, pqzVerdict);",
                "        if ($().pqzVerifyMode == OFFCHAIN) return _offchain(o, buf, bytes32(0), pqzVerdict);",
            )
        ],
    ),
    (
        "proofHash before bodyHash",
        [
            (
                C,
                "            mstore(add(p, 704), keccak256(add(buf, 677), sub(stLen, 640)))\n            mstore(add(p, 736), ph)",
                "            mstore(add(p, 736), keccak256(add(buf, 677), sub(stLen, 640)))\n            mstore(add(p, 704), ph)",
            )
        ],
    ),
]
guard.takes(("check",), span=len(M))
if sys.argv[1:] == ["check"]:
    for name, reps, *_ in M:
        for f, a, _ in reps:
            assert open(f, encoding="utf-8").read().count(a) == 1, (name, a)
    print(f"{len(M)} mutants, every replacement found once")
    raise SystemExit(0)
bad = 0
lo, hi = (int(sys.argv[1]), int(sys.argv[2])) if len(sys.argv) == 3 else (1, len(M))
guard.refuse_dirty([f for _, reps, *_ in M[lo - 1 : hi] for f, _, _ in reps], ".")
for n, (name, reps, *rest) in enumerate(M[lo - 1 : hi], lo):
    lim = guard.limit(FORGE[0], cwd=FORGE[1], env=BASE_ENV)
    suite, cwd = FORGE
    files = sorted({f for f, _, _ in reps})
    saved = {f: open(f, "rb").read() for f in files}
    new = {f: saved[f].decode("utf-8") for f in files}
    for f, a, b in reps:
        assert new[f].count(a) == 1, (name, a)
        new[f] = new[f].replace(a, b)
    try:
        for f, s in new.items():
            open(f, "w", encoding="utf-8").write(s)
        r = guard.run(suite, lim, capture_output=True, text=True, cwd=cwd, env=ENV)
    finally:
        guard.restore(saved)
    out = r.stdout + r.stderr
    loaded = "Compiler run failed" not in out
    failed = sorted(set(re.findall(r"^\[FAIL.*\] (\w+)\(\) \(", out, re.M)))
    survived = not r.timeout and (r.returncode == 0 or not loaded)
    bad += survived
    verdict = guard.outcome(r, "SURVIVED" if r.returncode == 0 else "NO-LOAD " if not loaded else "killed  ")
    where = ", ".join(sorted({f.split("/")[-1] for f in files}))
    print(
        f"{verdict} | M{n} {name} | {where} | rc={r.returncode} | {len(failed)} failed: {', '.join(failed)}", flush=True
    )
print(f"mutants M{lo}-M{hi} of {len(M)}, survived or not loaded: {bad}")
raise SystemExit(1 if bad else 0)
