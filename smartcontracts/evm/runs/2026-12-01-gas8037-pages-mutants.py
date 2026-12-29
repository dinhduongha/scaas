#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""gas-8037 T3 (ARCH-POS-33, owner 2026-11-30, a20fa55e8): `addPathList` in pages is caught by a test. Each mutant breaks
one part of the rule (in order, once; the page against its own hash; the page hashes against the signed `ctListHash`;
the page's size; the list landed only with its last page; the targets at the last page; a ciphertext only after its
page; its hash read in its own page); one mutant per run, `forge test` over test/pqchat/{PqChatTreePages,PqChatTreeRules,
PqChatTreeGuards}.t.sol, every file restored byte for byte after it (a mutant that passes or does not compile is a
finding, exit 1).
  python3 -I smartcontracts/evm/runs/2026-12-01-gas8037-pages-mutants.py [first last]   (from the worktree root)
  python3 -I smartcontracts/evm/runs/2026-12-01-gas8037-pages-mutants.py check"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scripts"))
import mutant_guard as guard  # noqa: E402

E = "smartcontracts/evm/"
C = E + "src/pqchat/PqChatTree.sol"
CAPPED = os.path.abspath("scripts/capped")
ENV = dict(
    os.environ,
    FOUNDRY_OUT="out/g8037-pg-mutants",
    FOUNDRY_CACHE_PATH="cache/g8037-pg-mutants",
    PATH=os.path.expanduser("~/.foundry/bin") + os.pathsep + os.environ.get("PATH", ""),
)
BASE_ENV = dict(ENV, FOUNDRY_OUT="out/g8037-pg-base", FOUNDRY_CACHE_PATH="cache/g8037-pg-base")
FORGE = (
    [
        CAPPED,
        "forge",
        "test",
        "-j",
        "2",
        "--match-path",
        "test/pqchat/{PqChatTreePages,PqChatTreeRules,PqChatTreeGuards}.t.sol",
    ],
    E,
)
M = [
    (
        "pages in any order",
        [(C, "            k == 0 || p != g.pages || pages.length", "            k == 0 || pages.length")],
    ),
    (
        "a page not checked against its own hash",
        [(C, "\n                || PqChatTypes.hashPathList(ctTargets, ctHashes) != pages[p]\n", "\n")],
    ),
    (
        "the page hashes not checked against ctListHash",
        [
            (
                C,
                "                || keccak256(abi.encodePacked(pages)) != ctListHash || ctTargets.length",
                "                || ctTargets.length",
            )
        ],
    ),
    (
        "a page list of any length",
        [
            (
                C,
                "pages.length != (n + PATH_PAGE - 1) / PATH_PAGE",
                "pages.length <= p",
            )
        ],
    ),
    (
        "a page of any size",
        [(C, "|| ctTargets.length != k || ctHashes.length != k", "|| ctHashes.length != ctTargets.length")],
    ),
    (
        "the list landed with every page",
        [
            (C, "        g.pages = uint32(p + 1);\n", "        g.pages = uint32(p + 1);\n        ++ep.landed;\n"),
            (
                C,
                "        if (keccak256(tb) != g.targetsHash) revert IPqChat.PqChatTreeTargets(n);\n        ++ep.landed;\n",
                "        if (keccak256(tb) != g.targetsHash) revert IPqChat.PqChatTreeTargets(n);\n",
            ),
        ],
    ),
    (
        "no targets check at the last page",
        [(C, "        if (keccak256(tb) != g.targetsHash) revert IPqChat.PqChatTreeTargets(n);\n", "")],
    ),
    (
        "a ciphertext before its page",
        [
            (
                C,
                "        if (first + n > (pages - 1) * PATH_PAGE + _entries(_staged(eid).pageAt[pages - 1])) {",
                "        if (false) {",
            )
        ],
    ),
    (
        "a ciphertext's hash read in page 0",
        [(C, "        address a = g.pageAt[i / PATH_PAGE];", "        address a = g.pageAt[0];")],
    ),
    (
        "the hash's offset in the page from the start",
        [(C, "4 * _entries(a) + 32 * (i % PATH_PAGE), 32", "4 * _entries(a) + 32 * i, 32")],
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
