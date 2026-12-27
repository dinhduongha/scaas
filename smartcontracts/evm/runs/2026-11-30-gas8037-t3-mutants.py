#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""gas-8037 T3 (ARCH-POS-33, owner 2026-11-30): each rule of the contract release is caught by a test. `groupMode` 2 (mode 1
plus path-less Adds, 3 and 4 reserved), the tree's size per session (`treeLeaves` 512 or 1,024, its bounds, the ML-DSA-87
refusal at 1,024). One mutant per run, `forge test` over test/pqchat with no gas or size row (as the review-fix runner,
`runs/2026-11-24-review-fix-contract-mutants.py`: a row moves with any code change, so it is not the test of a rule); each
result line names every test that failed. Every file restored byte for byte after it; a mutant that does not compile kills
nothing; a mutant that passes is a finding (exit 1).
  python3 -I smartcontracts/evm/runs/2026-11-30-gas8037-t3-mutants.py [first last]   (from the worktree root)
  python3 -I smartcontracts/evm/runs/2026-11-30-gas8037-t3-mutants.py check           (every replacement found once)
The guard (scripts/mutant_guard.py, ARCH-POS-23): a target file that differs from HEAD refuses the run; the restore holds
on SIGINT / SIGTERM; a hung run is killed at its deadline."""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scripts"))
import mutant_guard as guard  # noqa: E402

E = "smartcontracts/evm/"
P = E + "src/pqchat/PqChat.sol"
T = E + "src/pqchat/PqChatTree.sol"
S = E + "src/pqchat/PqChatTreeMembers.sol"
C = E + "src/pqchat/PqChatCore.sol"
Y = E + "src/pqchat/PqChatTypes.sol"
G = E + "src/pqgroup/PqGroupTree.sol"
CAPPED = os.path.abspath("scripts/capped")
ENV = dict(
    os.environ,
    FOUNDRY_TEST="test/pqchat",
    FOUNDRY_OUT="out/g8037-mutants",
    FOUNDRY_CACHE_PATH="cache/g8037-mutants",
    PATH=os.path.expanduser("~/.foundry/bin") + os.pathsep + os.environ.get("PATH", ""),
)
# the unmutated baseline builds in its own out / cache, so after the first call it compiles nothing (a mutant's build would
# otherwise be undone first): one mutant and its call's baseline fit one 10-minute call
BASE_ENV = dict(ENV, FOUNDRY_OUT="out/g8037-base", FOUNDRY_CACHE_PATH="cache/g8037-base")
NO_GAS = r"^test_gas_|^test_gas[A-Z]_|^test_gas\(|_gas\(|^test_sizes\("
FORGE = ([CAPPED, "forge", "test", "-j", "2", "--no-match-contract", "Gas", "--no-match-test", NO_GAS], E)
M = [
    # groupMode 2 (the CTR-CHAT-25 Change of 2026-11-30)
    ("a path-less commit in any tree session", [(G, "        if (!t.pathlessAdds) _treeFail(T_PATH_REQUIRED, 0, 0);\n", "")]),
    ("mode 1 opened with path-less Adds", [(T, "TreeOpts(s.treeLeaves, s.pathRefreshBound, s.groupMode == 2)", "TreeOpts(s.treeLeaves, s.pathRefreshBound, s.groupMode != 0)")]),
    ("mode 3 accepted", [(P, "        if (s.groupMode > 2) revert PqChatModeUnsupported(s.groupMode);", "        if (s.groupMode > 3) revert PqChatModeUnsupported(s.groupMode);")]),
    ("mode 2 refused", [(P, "        if (s.groupMode > 2) revert PqChatModeUnsupported(s.groupMode);", "        if (s.groupMode > 1) revert PqChatModeUnsupported(s.groupMode);")]),
    ("PqChatModeEntry names mode 1 always", [(C, "revert IPqChat.PqChatModeEntry(t.pathlessAdds ? 2 : 1);", "revert IPqChat.PqChatModeEntry(1);")]),
    ("mode 2 has no tree", [(P, "        if (s.groupMode != 0) _forwardAs(PqChatTree.treeCreate.selector);", "        if (s.groupMode == 1) _forwardAs(PqChatTree.treeCreate.selector);")]),
    # the tree's size per session
    ("one changes bound for both sizes", [(C, "size > TREE_LEAVES_512 ? TREE_CHANGES_MAX_1024 : TREE_CHANGES_MAX", "TREE_CHANGES_MAX")]),
    ("an Add up to the base's limit", [(G, "            if (l > used || l >= t.size) _treeFail(T_LEAF, l, 0);", "            if (l > used || l >= TREE_LEAVES_LIMIT) _treeFail(T_LEAF, l, 0);")]),
    ("used above the size opens", [(G, "        if (used == 0 || used > o.size || o.size > TREE_LEAVES_LIMIT || admins.length > adminsMax) {", "        if (used == 0 || o.size > TREE_LEAVES_LIMIT || admins.length > adminsMax) {")]),
    ("a size above the base's limit opens", [(G, "        if (used == 0 || used > o.size || o.size > TREE_LEAVES_LIMIT || admins.length > adminsMax) {", "        if (used == 0 || used > o.size || admins.length > adminsMax) {")]),
    ("a path array of 9", [(G, "    uint256 internal constant TREE_DEPTH_LIMIT = 10;", "    uint256 internal constant TREE_DEPTH_LIMIT = 9;")]),
    ("a size not stored", [(G, "        (t.pathBound, t.pathlessAdds, t.size) = (o.pathBound, o.pathlessAdds, o.size);", "        (t.pathBound, t.pathlessAdds) = (o.pathBound, o.pathlessAdds);\n        t.size = 1024;")]),
    ("mode 0 takes a size", [(P, "                ? s.pathRefreshBound != 0 || s.confirmTag != 0 || s.treeLeaves != 0", "                ? s.pathRefreshBound != 0 || s.confirmTag != 0")]),
    ("any size in a tree mode", [(P, "                : (s.treeLeaves != TREE_LEAVES_512 && s.treeLeaves != TREE_LEAVES_1024)\n                    || s.pathRefreshBound > s.treeLeaves - 2", "                : s.pathRefreshBound > TREE_LEAVES_1024 - 2")]),
    ("the bound against 1,024 in every size", [(P, "                    || s.pathRefreshBound > s.treeLeaves - 2", "                    || s.pathRefreshBound > TREE_LEAVES_1024 - 2")]),
    ("treeLeaves not signed", [(Y, "                s.confirmTag,\n                s.treeLeaves\n", "                s.confirmTag,\n                uint16(512)\n")]),
    # the ML-DSA-87 refusal at 1,024
    ("no signer refusal", [(C, "        if (t.size <= TREE_LEAVES_512) return;", "        return;")]),
    ("the creator not checked", [(T, "        _treeSigner(reg, _tree(sid), s.creator);\n", "")]),
    ("the author not checked", [(T, "        _treeSigner(reg, t, c.author);\n", "")]),
    ("the leaver not checked", [(S, "        _treeSigner(reg, t, l.member);\n", "")]),
    ("the remover not checked", [(S, "        _treeSigner(reg, t, r.admin);\n", "")]),
    ("the refusal at 512 too", [(C, "        if (t.size <= TREE_LEAVES_512) return;", "        if (t.size < TREE_LEAVES_512) return;")]),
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
guard.refuse_dirty([f for _, reps, *_ in M[lo - 1:hi] for f, _, _ in reps], ".")
for n, (name, reps, *rest) in enumerate(M[lo - 1:hi], lo):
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
    print(f"{verdict} | M{n} {name} | {where} | rc={r.returncode} | {len(failed)} failed: {', '.join(failed)}", flush=True)
print(f"mutants M{lo}-M{hi} of {len(M)}, survived or not loaded: {bad}")
raise SystemExit(1 if bad else 0)
