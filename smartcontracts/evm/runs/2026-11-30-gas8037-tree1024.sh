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
# that does not fit is measured, not stopped at. Output: runs/2026-11-30-gas8037-tree-<label>.log (git-ignored). Test only.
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
sub("foundry.toml", [("gas_limit = 8_589_934_592", "gas_limit = 68_719_476_736")])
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
worst = (tl - ch - 4) // 4  # the worst head: CHANGES + 1 + 3 one-key UAs and `worst` of 4 keys, every position used
spec = -(-(tl // 2 + 1 - (ch + 1)) // 4)  # the spec bound's fillers: more than half the tree, so `tl` leaves
spec = -(-spec // 5) * 5
if tl == 512 and ch == 20:
    spec = 60  # today's fixture
sub("test/pqchat/PqChatTreeGas.t.sol", [
    ("CHANGES = 20;", f"CHANGES = {ch};"),
    ("_people(128, 4);", f"_people({tl // 4}, 4);"),
    ("cold tree of 512", f"cold tree of {tl}"),
    ('assertEq(st.ctTargets.length, 511, "511 targets");', f'assertEq(st.ctTargets.length, {tl - 1}, "{tl - 1} targets");'),
    ("the list of a cold commit, 511 targets", f"the list of a cold commit, {tl - 1} targets"),
    ('assertEq(st.nodeKeys.length, 9, "depth 9");', f'assertEq(st.nodeKeys.length, {d}, "depth {d}");'),
    ("the node keys, depth 9", f"the node keys, depth {d}"),
    ("_people(60, 4);", f"_people({spec}, 4);"),
    ("g < 60; g += 5", f"g < {spec}; g += 5"),
    ('assertEq(m.leaves, 512, "depth 9");', f'assertEq(m.leaves, {tl}, "depth {d}");'),
    ("512 positions scanned", f"{tl} positions scanned"),
    ("_people(122, 4);", f"_people({worst}, 4);"),
    ('assertEq(mk.length, 512, "512 keys");', f'assertEq(mk.length, {tl}, "{tl} keys");'),
    ('assertEq(m.used, 512, "every leaf position used");', f'assertEq(m.used, {tl}, "every leaf position used");'),
    ("i < 122; i += 5", f"i < {worst}; i += 5"),
    ("i + 5 < 122 ? i + 5 : 122", f"i + 5 < {worst} ? i + 5 : {worst}"),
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
print(f"[tree {cl}/{tl}/{ch}] lane patched: worst head {ch + 4} one-key UAs + {worst} x 4, spec bound {ch + 1} + {spec} x 4")
PY
cd "$L/smartcontracts/evm"
echo "[tree $LABEL] contract $CL leaves, sessions of $TL, $CH changes" | tee "$LOG"
rc=0
GAS_MEASURE=true forge test --match-path test/pqchat/PqChatTreeGas.t.sol --match-contract '^PqChatTreeGasTest$' -vv >>"$LOG" 2>&1 || rc=$?
grep -E '^\[(PASS|FAIL)|^Suite result' "$LOG" | tail -8
exit $rc
