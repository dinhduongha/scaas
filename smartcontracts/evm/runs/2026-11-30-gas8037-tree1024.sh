#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# gas-8037 T2 step 3b (ARCH-POS-33, owner 2026-11-30 design A: TreeKEM at 512 and 1024 leaves side by side): the TreeKEM
# gas rows of test/pqchat/PqChatTreeGas.t.sol (contract PqChatTreeGasTest) at another tree size, in a test-only lane: a copy
# of smartcontracts/evm and smartcontracts/vectors in scratchpad/gas8037-tree/ (git-ignored; rsync --delete
# --copy-links: real files, no link back; its own out/ and cache/ kept), the bounds changed there only, GAS_MEASURE=true (no
# pin compared; every row logged). The work tree's sources are never written. From smartcontracts/evm:
#   ../../scripts/capped sh runs/2026-11-30-gas8037-tree1024.sh <contract leaves> <test leaves> <changes> <label>
#     contract leaves  PqChatCore.TREE_LEAVES_MAX and the model's room (512 today, 1024)
#     test leaves      the sessions the rows build (512: today's fixtures; 1024: 256 UAs x 4, the worst head 1024 keys)
#     changes          TREE_CHANGES_MAX and the harness's CHANGES (20 today; a multiple of 4)
# In the lane, `_fits` and the over-the-block check of a session record log instead of asserting (FIT lines), so a row
# that does not fit is measured, not stopped at.
# The removal schedule follows `changes` (changes / 4 UAs of 4 keys a commit) and the bound's Adds spread over the tree
# (subtrees of 32 x leaves / 512); the slot-count and node-key asserts log instead (GAS / SLOTS lines).
# Output: runs/2026-11-30-gas8037-tree-<label>.log (git-ignored). Test only.
# Kept as T2's evidence: it patches the sources as they were at a49daf3c8 (`TREE_LEAVES_MAX = 512;`, the path array of 9).
# From T3 on (the tree's size per session, ARCH-POS-33) a session of 1,024 is measured in the work tree itself.
set -eu
CL=${1:?contract leaves}
TL=${2:?test leaves}
CH=${3:?changes}
LABEL=${4:?label}
EVM=$(pwd)
LOG=$EVM/runs/2026-11-30-gas8037-tree-$LABEL.log
L=$EVM/../../scratchpad/gas8037-tree
mkdir -p "$L/smartcontracts"
rsync -a --delete --copy-links --exclude /out --exclude /cache --exclude /runs --exclude /broadcast "$EVM/" "$L/smartcontracts/evm/"
rsync -a --delete --copy-links "$EVM/../vectors/" "$L/smartcontracts/vectors/"
python3 -I - "$L/smartcontracts/evm" "$CL" "$TL" "$CH" <<'PY'
import math, sys
root, cl, tl, ch = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
d = int(math.log2(tl))
assert 2**d == tl and ch % 4 == 0


def sub(path, pairs):
    p = f"{root}/{path}"
    s = open(p).read()
    for a, b in pairs:
        assert a in s, (path, a)
        s = s.replace(a, b)
    open(p, "w").write(s)


sub("src/pqchat/PqChatCore.sol", [("TREE_LEAVES_MAX = 512;", f"TREE_LEAVES_MAX = {cl};"),
                                  ("TREE_CHANGES_MAX = 20;", f"TREE_CHANGES_MAX = {ch};")])
sub("src/pqgroup/PqGroupTree.sol", [("TREE_LEAVES_LIMIT = 512;", f"TREE_LEAVES_LIMIT = {cl};"),
                                   ("new uint256[](9);", f"new uint256[]({int(math.log2(cl))});")])
sub("test/pqchat/PqChatTreeModel.sol", [("MODEL_LEAVES = 512;", f"MODEL_LEAVES = {cl};"),
                                        ("bytes32[] memory nk = new bytes32[](9);",
                                         f"bytes32[] memory nk = new bytes32[]({int(math.log2(cl))});")])
# the lane's per-test gas 2^36 (the fixtures of 1024 keys pass the suite's 2^33 in memory alone; rows are per call)
# and its memory 2^30: forge's default memory limit (2^27 B) stops the 1024-leaf fixtures with an empty revert
sub("foundry.toml", [("gas_limit = 8_589_934_592", "gas_limit = 68_719_476_736\nmemory_limit = 1_073_741_824")])
# more than 255 member UAs: a 16-bit seed, its high byte folded into the last key and KEM bytes (unchanged below 256)
sub("test/pqchat/PqChatBase.sol", [(
    """    function _member(uint8 seed) internal returns (bytes32 ua) {
        bytes memory key = _mlKey(seed);
        IUARegistry.UAAttrs memory a;
        a.kem = _kem(seed);""",
    """    function _member(uint16 seed) internal returns (bytes32 ua) {
        bytes memory key = _mlKey(uint8(seed));
        key[1951] ^= bytes1(uint8(seed >> 8));
        IUARegistry.UAAttrs memory a;
        a.kem = _kem(uint8(seed));
        a.kem.mlkemEk[1567] ^= bytes1(uint8(seed >> 8));
        a.kem.x25519 = bytes32(uint256(seed) << 8 | 0x09);""")])
r = ch // 4  # UAs of 4 keys removed a commit: `ch` Removes (5 at 20 changes)
sc = tl // 512  # the bound's spread scaled to the tree (1 at 512: today's positions)
worst = (tl - ch - 4) // 4  # the worst head: CHANGES + 1 + 3 one-key UAs and `worst` of 4 keys, every position used
spec = -(-(tl // 2 + 1 - (ch + 1)) // 4)  # the spec bound's fillers: more than half the tree, so `tl` leaves
spec = -(-spec // r) * r
if tl == 512 and ch == 20:
    spec = 60  # today's fixture
sub("test/pqchat/PqChatTreeGas.t.sol", [
    ("CHANGES = 20;", f"CHANGES = {ch};"),
    ("_people(128, 4);", f"_people({tl // 4}, 4);"),
    ("cold tree of 512", f"cold tree of {tl}"),
    ('assertEq(st.ctTargets.length, 511, "511 targets");', f'assertEq(st.ctTargets.length, {tl - 1}, "{tl - 1} targets");'),
    # ARCH-POS-33: the list in pages of 128; the page rows' names hold at both sizes (the last page 127 at 512 and 1024)
    ('assertEq(st.nodeKeys.length, 9, "depth 9");', f'assertEq(st.nodeKeys.length, {d}, "depth {d}");'),
    ("the node keys, depth 9", f"the node keys, depth {d}"),
    ("_people(60, 4);", f"_people({spec}, 4);"),
    ("g < 60; g += 5", f"g < {spec}; g += {r}"),
    ("_removesOf(m, f, g, g + 5)", f"_removesOf(m, f, g, g + {r})"),
    ('assertEq(m.leaves, 512, "depth 9");', f'assertEq(m.leaves, {tl}, "depth {d}");'),
    ("512 positions scanned", f"{tl} positions scanned"),
    ("_people(122, 4);", f"_people({worst}, 4);"),
    ('assertEq(mk.length, 512, "512 keys");', f'assertEq(mk.length, {tl}, "{tl} keys");'),
    ('assertEq(m.used, 512, "every leaf position used");', f'assertEq(m.used, {tl}, "every leaf position used");'),
    ("i < 122; i += 5", f"i < {worst}; i += {r}"),
    ("i + 5 < 122 ? i + 5 : 122", f"i + {r} < {worst} ? i + {r} : {worst}"),
    # the removal schedule of test_completionAtTheBound at `r` UAs a commit: reach (r UAs owed), fillers, r - 1 UAs and
    # the author's 3 other keys, then the last r UAs (the bound)
    ("for (uint256 g = 6; g < z - 9; g += 5) {", f"for (uint256 g = {1 + r}; g < z - {2 * r - 1}; g += {r}) {{"),
    ("_removesOf(m, p, g, g + 5 < z - 9 ? g + 5 : z - 9)",
     f"_removesOf(m, p, g, g + {r} < z - {2 * r - 1} ? g + {r} : z - {2 * r - 1})"),
    ("new bytes32[](5);\n        for (uint256 i; i < 5; ++i) {", f"new bytes32[]({r});\n        for (uint256 i; i < {r}; ++i) {{"),
    ("_removesOf(m, p, 1, 6)", f"_removesOf(m, p, 1, {1 + r})"),
    ("_removesOf(m, p, z - 9, z - 5)", f"_removesOf(m, p, z - {2 * r - 1}, z - {r})"),
    ("_removesOf(m, p, z - 5, z)", f"_removesOf(m, p, z - {r}, z)"),
    # the bound: `ch` Adds over subtrees of 32 * sc (then of 16 * sc), the admins 1 + ch + the rest to 32
    ("_people(11, 0);", f"_people({31 - ch}, 0);"),
    ("i < 11; ++i", f"i < {31 - ch}; ++i"),
    ("for (uint256 i = 1; i < 16; ++i) {\n            at[i] = uint32(32 * i);",
     f"for (uint256 i = 1; i < {min(16, ch)}; ++i) {{\n            at[i] = uint32({32 * sc} * i);"),
    ("for (uint256 i; i < 4; ++i) {\n            at[16 + i] = uint32(16 + 32 * i);",
     f"for (uint256 i; i < {max(0, ch - 16)}; ++i) {{\n            at[16 + i] = uint32({16 * sc} + {32 * sc} * i);"),
    ('assertEq(st.nodeKeys.length, 6, "six node keys");', 'emit log_named_uint("GAS the bound node keys count", st.nodeKeys.length);'),
    ('assertEq(fresh, FIXTURE_SLOTS + 1, "the fixture\'s new slots and the ciphertext\'s own");', 'fresh;'),
    ('assertEq(fresh, BOUND_SLOTS + 1, "the spec\'s new slots and the ciphertext\'s own");', 'fresh;'),
    ('assertGt(r65 + rc, CAP, "over 2^24: the record goes alone (spec s13)");', 'r65;'),
    ("[uint256(1), 10, 20]", f"[uint256(1), 10, {ch}]"),
    # the Adds row at its worst (lane only): the same record with 32 admins replaced and 4,124 B of info
    ("""        _count("commit record, 20 Adds on the reached tree of 491, ML-DSA-87", st.c.ctCount);
        vm.revertToState(snap);""",
     """        _count("commit record, 20 Adds on the reached tree of 491, ML-DSA-87", st.c.ctCount);
        vm.revertToState(snap);
        (st.c.admins, st.c.sealedInfo) = (_withAuthor(st.c.author, _people(31, 0)), new bytes(4124));
        snap = vm.snapshotState(); // the 31 admins registered
        ++nonceN;
        _record(st, SIG65);
        _fits("commit record, the Adds on the reached tree, 32 admins, 4,124 B of info, ML-DSA-65", VERIFY65);
        vm.revertToState(snap);
        ++nonceN;
        _record(st, SIG87);
        _fits("commit record, the Adds on the reached tree, 32 admins, 4,124 B of info, ML-DSA-87", VERIFY87);
        vm.revertToState(snap);"""),
    ("uint8 internal seedN = 10;", "uint16 internal seedN = 10;"),
    ("under 2^24 by\", CAP - r87);", "under 2^24 by\", CAP > r87 ? CAP - r87 : 0);"),
    ('assertEq(k, CHANGES, "20 one-key UAs left beside the author");',
     'assertEq(k, CHANGES, "CHANGES one-key UAs left beside the author");'),
    ('''        assertLt(r, CAP, string.concat(what, ": regular under 2^24"));
        assertLe((r + s) * 105 / 100, BLOCK, string.concat(what, ": asked within a 60 M block"));''',
     '''        emit log_named_uint(string.concat("FIT ", what, " regular under 2^24"), r < CAP ? 1 : 0);
        emit log_named_uint(string.concat("FIT ", what, " asked within a 60 M block"), (r + s) * 105 / 100 <= BLOCK ? 1 : 0);'''),
    ('''            assertGt(
                (r + VERIFY65 + st) * 105 / 100, BLOCK, string.concat(what, ": over a 60 M block, as the spec says")
            );''',
     '''            emit log_named_uint(string.concat("FIT ", what, " over a 60 M block"), (r + VERIFY65 + st) * 105 / 100 > BLOCK ? 1 : 0);'''),
])
# the session record at 64 ... `tl` keys (8 a UA), one test each (a test's memory grows with every record it builds)
rows = "".join(
    f"""
    function test_g8037_sessionRecord_{k}() public {{
        bytes32[] memory p = _people({k // 8}, 8);
        _sessionRecord(_keysOf(p, 8), _list(p[0]), true);
    }}
"""
    for k in [64, 128, 256, 512, 768, 1024]
    if k <= tl
)
t = f"{root}/test/pqchat/PqChatTreeGas.t.sol"
s = open(t).read()
a = s.index("contract PqChatTreeGasTest is PqChatTreeModel {")
b = s.index("\n}\n", a)
open(t, "w").write(s[:b] + "\n" + rows + s[b:])
print(f"[tree {cl}/{tl}/{ch}] lane patched: worst head {ch + 4} one-key UAs + {worst} x 4, spec bound {ch + 1} + {spec} x 4,"
      f" {r} UAs removed a commit, the bound spread x {sc}")
PY
cd "$L/smartcontracts/evm"
echo "[tree $LABEL] contract $CL leaves, sessions of $TL, $CH changes" | tee "$LOG"
rc=0
GAS_MEASURE=true forge test --match-path test/pqchat/PqChatTreeGas.t.sol --match-contract '^PqChatTreeGasTest$' -vv >>"$LOG" 2>&1 || rc=$?
grep -E '^\[(PASS|FAIL)|^Suite result' "$LOG" | tail -8
exit $rc
