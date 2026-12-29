// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {PqzPoolStore} from "../../../src/pqz/pool/PqzPoolStore.sol";
import {PqzPoolTree} from "../../../src/pqz/pool/PqzPoolTree.sol";
import {PqzPoolHashMds} from "../../../src/pqz/pool/PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "../../../src/pqz/pool/PqzPoolHashP2.sol";
import {PqzPoolDigest, PoolNotCanonical} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PqzPoolTreeBase} from "./PqzPoolTreeBase.sol";
import {PqzPoolAssocKit} from "./PqzPoolAssocKit.sol";

/// The association tree of the store (`assoc`, `assocNodes`) under the tree library's own updates (plan Task 18, property
/// 7: the code `poolExclude` and the deposits run), told the matrix and the path (op 13 or the Solidity library).
contract PqzPoolAssocHarness {
    function init(uint8 m) external {
        PqzPoolTree.init(PqzPoolStore.layout().assoc, m);
    }

    function append(PqzPoolDigest calldata leaf, uint8 m, bool op) external returns (uint256) {
        return PqzPoolTree.append(PqzPoolStore.layout().assoc, leaf, m, op, _hash(m));
    }

    function pathWrite(uint256 j, PqzPoolDigest calldata leaf, uint8 m, bool op, bool restart) external {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolTree.pathWrite(l.assoc, l.assocNodes, j, leaf, m, op, _hash(m), restart);
    }

    function excludeFrontier(uint256 j, PqzPoolDigest calldata leaf, PqzPoolDigest[] calldata path, uint8 m, bool op)
        external
    {
        PqzPoolTree.excludeFrontier(PqzPoolStore.layout().assoc, j, leaf, path, m, op, _hash(m));
    }

    function root() external view returns (PqzPoolDigest memory) {
        return PqzPoolTree.root(PqzPoolStore.layout().assoc);
    }

    function isKnownRoot(PqzPoolDigest calldata r) external view returns (bool) {
        return PqzPoolTree.isKnownRoot(PqzPoolStore.layout().assoc, r);
    }

    function _hash(uint8 m) internal pure returns (address) {
        return m == 0 ? address(PqzPoolHashMds) : address(PqzPoolHashP2);
    }
}

/// a scenario row's fields in the file's (alphabetical) order
struct R {
    string class;
    bytes input;
    uint256 len;
    string matrix;
    string name;
    bytes output;
    string scenario;
    uint256 status;
}

/// `merkle-op.json` (3.4 MB) read once per scenario in a frame of its own: a test holding it in memory or storage, or reading
/// it per field, runs out of gas.
contract PqzPoolMerkleOpReader {
    Vm internal constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string internal path;

    /// a scenario of the frontier tree / of the stored nodes / the stored exclusion, its keys in the file's order
    struct Sf {
        bytes append;
        string[] calls;
        uint256[] exclude;
        string kind;
        uint256[] leafIndex;
        bytes[] leafValue;
        string matrix;
        string name;
        uint256 next;
        uint256[] repairH;
        bytes[] repairNode;
        bytes root;
    }

    struct Sd {
        string[] calls;
        bytes[] depositLeaves;
        uint256[] deposits;
        string kind;
        uint256[] leafIndex;
        bytes[] leafValue;
        string matrix;
        string name;
        uint256 next;
        bytes root;
    }

    struct Sx {
        string[] calls;
        uint256[] exclude;
        string kind;
        uint256[] leafIndex;
        bytes[] leafValue;
        string matrix;
        string name;
        uint256 next;
        bytes root;
    }

    constructor(string memory p) {
        path = p;
    }

    /// scenario `k` and its rows, the file read once
    function scenario(uint256 k) external view returns (Sc memory c) {
        string memory j = VM.readFile(path);
        bytes memory raw = VM.parseJson(j, string.concat(".scenarios[", VM.toString(k), "]"));
        uint256 x = k % 8;
        if (x < 2) {
            Sd memory d = abi.decode(raw, (Sd));
            c.name = d.name;
            c.matrix = d.matrix;
            c.next = d.next;
            c.leafIndex = d.leafIndex;
            c.leafValue = d.leafValue;
            c.root = d.root;
            c.calls = d.calls;
            c.deposits = d.deposits;
            c.depositLeaves = d.depositLeaves;
        } else if (x == 2) {
            Sx memory d = abi.decode(raw, (Sx));
            c.name = d.name;
            c.matrix = d.matrix;
            c.next = d.next;
            c.leafIndex = d.leafIndex;
            c.leafValue = d.leafValue;
            c.root = d.root;
            c.calls = d.calls;
            c.exclude = d.exclude;
        } else {
            Sf memory d = abi.decode(raw, (Sf));
            c.name = d.name;
            c.matrix = d.matrix;
            c.next = d.next;
            c.leafIndex = d.leafIndex;
            c.leafValue = d.leafValue;
            c.root = d.root;
            c.calls = d.calls;
            c.exclude = d.exclude;
            c.repairH = d.repairH;
            c.append = d.append;
        }
        bytes memory rr =
            VM.parseJson(j, string.concat("$.rows[?(@.scenario == '", c.name, "' && @.matrix == '", c.matrix, "')]"));
        if (c.calls.length == 1) {
            c.rows = new R[](1);
            c.rows[0] = abi.decode(rr, (R));
        } else {
            c.rows = abi.decode(rr, (R[]));
        }
        require(c.rows.length == c.calls.length, "the scenario's rows");
    }
}

/// one scenario of `merkle-op.json` with its rows
struct Sc {
    string name;
    string matrix;
    uint256 next;
    uint256[] leafIndex;
    bytes[] leafValue;
    uint256[] deposits;
    bytes[] depositLeaves;
    uint256[] exclude;
    uint256[] repairH;
    string[] calls;
    bytes root;
    bytes append;
    R[] rows;
}

/// @notice pqz-pool L2 Task 18 (PQP-0007's `PATH` table, PQP-0009, PQP-0037): the association tree's updates on
///         `merkle-op.json`'s synthetic scenarios, each on the op path (its calls replayed from the scenario's rows by the
///         stand-in) and on the Solidity path, every slot of the two compared after each call, every root compared with the
///         scenario's and with a tree rebuilt from the leaves (`PqzPoolAssocKit`). The stored-node scenarios start from
///         the Solidity path's writes of their leaves (copied to the op side); the frontier ones from the rebuild (the
///         frontier at the set bits of `next`, the root). UNAUDITED.
contract PqzPoolAssocTreeTest is PqzPoolTreeBase, PqzPoolAssocKit {
    uint256 internal constant A = S + 136; // Layout.assoc: counters, frontier at A + 1 + 2i, ring at A + 65 + 2j
    uint256 internal constant NODES = S + 262; // Layout.assocNodes
    bytes4 internal constant FAILED = PqzPoolTree.PoolMerkleHashFailed.selector;
    bytes4 internal constant MISMATCH = PqzPoolTree.PoolPathMismatch.selector;

    PqzPoolMerkleOpReader internal rd;

    modifier pool() {
        if (!PqzSet.HAS_POOL) return;
        pq = _standIn();
        rd = new PqzPoolMerkleOpReader(
            string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", _set(), "/merkle-op.json")
        );
        _;
    }

    // ------------------------------------------------------------------ helpers

    function _p(uint8 m, uint256 k, string memory name) internal view returns (Sc memory p) {
        p = rd.scenario(m * 8 + k);
        assertEq(p.name, name, "the scenario's place");
        assertEq(p.matrix, _mx(m), "the scenario's matrix");
    }

    /// the input and output of the scenario's call `name`
    function _row(Sc memory p, string memory name) internal pure returns (bytes memory, bytes memory) {
        for (uint256 i; i < p.rows.length; ++i) {
            if (keccak256(bytes(p.rows[i].name)) == keccak256(bytes(name))) return (p.rows[i].input, p.rows[i].output);
        }
        revert("no such call");
    }

    /// every call of the scenario loaded into the stand-in
    function _loadCalls(Sc memory p) internal {
        for (uint256 i; i < p.rows.length; ++i) {
            pq.loadRow(p.rows[i].input, p.rows[i].output);
        }
    }

    function _digests(bytes[] memory b) internal pure returns (PqzPoolDigest[] memory d) {
        d = new PqzPoolDigest[](b.length);
        for (uint256 i; i < b.length; ++i) {
            d[i] = _at(b[i], 0);
        }
    }

    function _pair(uint8 m) internal returns (PqzPoolAssocHarness o, PqzPoolAssocHarness s) {
        o = new PqzPoolAssocHarness();
        s = new PqzPoolAssocHarness();
        o.init(m);
        s.init(m);
    }

    function _nodeSlot(uint256 h, uint256 i) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(i, keccak256(abi.encode(h, NODES)))));
    }

    function _stored(address t, uint256 h, uint256 i) internal view returns (PqzPoolDigest memory d) {
        uint256 s = _nodeSlot(h, i);
        (d.w0, d.w1) = (uint256(vm.load(t, bytes32(s))), uint256(vm.load(t, bytes32(s + 1))));
    }

    function _word(address t, uint256 slot) internal view returns (uint256) {
        return uint256(vm.load(t, bytes32(slot)));
    }

    function _put(address t, uint256 slot, uint256 v) internal {
        vm.store(t, bytes32(slot), bytes32(v));
    }

    /// the tree's head (counters, frontier, ring) and the 33 nodes on leaf `j`'s path, slot by slot
    function _same(address a, address b, uint256 j, bool nodes, string memory what) internal view {
        for (uint256 i; i < 126; ++i) {
            _sameWord(a, b, A + i, what);
        }
        if (!nodes) return;
        for (uint256 h; h <= 32; ++h) {
            _sameWord(a, b, _nodeSlot(h, j >> h), what);
            _sameWord(a, b, _nodeSlot(h, j >> h) + 1, what);
        }
    }

    function _copy(address from, address to, uint256[] memory js) internal {
        for (uint256 i; i < 126; ++i) {
            _put(to, A + i, _word(from, A + i));
        }
        for (uint256 k; k < js.length; ++k) {
            for (uint256 h; h <= 32; ++h) {
                uint256 s = _nodeSlot(h, js[k] >> h);
                _put(to, s, _word(from, s));
                _put(to, s + 1, _word(from, s + 1));
            }
        }
    }

    function _assocCounters(address t) internal view returns (uint256 next, uint256 rootCount) {
        uint256 w = _word(t, A);
        return (uint64(w), uint64(w >> 128));
    }

    function _assocFrontier(address t, uint256 i) internal view returns (PqzPoolDigest memory d) {
        (d.w0, d.w1) = (_word(t, A + 1 + 2 * i), _word(t, A + 2 + 2 * i));
    }

    function _opCalls(Vm.AccountAccess[] memory r) internal pure returns (uint256 k) {
        for (uint256 i; i < r.length; ++i) {
            bool call = r[i].kind == VmSafe.AccountAccessKind.Call || r[i].kind == VmSafe.AccountAccessKind.StaticCall;
            if (call && r[i].account == PqzSafety.PQZ && r[i].data.length > 0 && uint8(r[i].data[0]) == 13) ++k;
        }
    }

    function _q() internal pure returns (PqzPoolDigest memory d) {
        d.w0 = PqzSet.Q << 192; // lane 0 = q
    }

    // ------------------------------------------------------------------ the stored-node tree (poolAssocStep() = 2)

    /// Scenario `k` of matrix `m`: both harnesses hold its leaves (the Solidity path's writes, copied), its calls loaded.
    function _storedStart(uint8 m, uint256 k, string memory name)
        internal
        returns (PqzPoolAssocHarness o, PqzPoolAssocHarness s, Sc memory p)
    {
        p = _p(m, k, name);
        (o, s) = _pair(m);
        _kitReset(m);
        uint256[] memory idx = p.leafIndex;
        PqzPoolDigest[] memory val = _digests(p.leafValue);
        for (uint256 i; i < idx.length; ++i) {
            s.pathWrite(idx[i], val[i], m, false, false);
            _kitSet(idx[i], val[i]);
        }
        _copy(address(s), address(o), idx);
        _loadCalls(p);
    }

    /// one write on both paths, compared; the rebuild follows
    function _write(
        PqzPoolAssocHarness o,
        PqzPoolAssocHarness s,
        uint8 m,
        uint256 j,
        PqzPoolDigest memory leaf,
        bool ex
    ) internal {
        o.pathWrite(j, leaf, m, true, ex);
        s.pathWrite(j, leaf, m, false, ex);
        _same(address(o), address(s), j, true, "op path = Solidity path");
        _kitSet(j, leaf);
    }

    function _storedDeposits(uint8 m, uint256 k, string memory name) internal {
        (PqzPoolAssocHarness o, PqzPoolAssocHarness s, Sc memory p) = _storedStart(m, k, name);
        uint256[] memory js = p.deposits;
        PqzPoolDigest[] memory ls = _digests(p.depositLeaves);
        for (uint256 i; i < js.length; ++i) {
            _write(o, s, m, js[i], ls[i], false);
            _eq(o.root(), _kitRoot(), "the root: the rebuild's");
        }
        _eq(o.root(), _at(p.root, 0), "the root: the scenario's");
    }

    /// `stored-deposits-ascending`: leaf 4 into an empty subtree (its level-0 sibling unwritten, `z_0`), then leaf 5 beside
    /// a written one.
    function test_stored_writeIntoEmptySubtree_thenWritten() public pool {
        for (uint8 m; m < 2; ++m) {
            _storedDeposits(m, 0, "stored-deposits-ascending");
        }
    }

    /// `stored-deposits-descending` (Codex ALL-11): deposit 5's step 2 lands first; deposit 4's level-0 sibling is then 5's
    /// stored leaf, read by `nodeAt`.
    function test_stored_adjacentCompletedOutOfOrder() public pool {
        for (uint8 m; m < 2; ++m) {
            _storedDeposits(m, 1, "stored-deposits-descending");
        }
    }

    /// Each of the 33 nodes a write stores, by level and index, is the rebuild's node there.
    function test_stored_nodesAtTheirLevels() public pool {
        uint8 m = 0;
        (PqzPoolAssocHarness o, PqzPoolAssocHarness s, Sc memory p) = _storedStart(m, 1, "stored-deposits-descending");
        uint256[] memory js = p.deposits;
        PqzPoolDigest[] memory ls = _digests(p.depositLeaves);
        for (uint256 i; i < js.length; ++i) {
            _write(o, s, m, js[i], ls[i], false);
            PqzPoolDigest[33] memory want = _kitPath(js[i]);
            for (uint256 h; h <= 32; ++h) {
                _eq(_stored(address(o), h, js[i] >> h), want[h], string.concat("level ", vm.toString(h)));
            }
        }
    }

    /// `stored-exclusion`: `0^8` at index 2 by one `PATH` over the stored siblings; the ring restarted from the new root.
    function test_stored_exclusion() public pool {
        for (uint8 m; m < 2; ++m) {
            (PqzPoolAssocHarness o, PqzPoolAssocHarness s, Sc memory p) = _storedStart(m, 2, "stored-exclusion");
            PqzPoolDigest memory old = o.root();
            uint256[] memory js = p.exclude;
            PqzPoolDigest memory z;
            _write(o, s, m, js[0], z, true);
            _eq(o.root(), _kitRoot(), "the root: the rebuild's");
            _eq(o.root(), _at(p.root, 0), "the root: the scenario's");
            (, uint256 rc) = _assocCounters(address(o));
            assertEq(rc, 1, "the window restarted");
            assertFalse(o.isKnownRoot(old), "the earlier root void");
        }
    }

    // ------------------------------------------------------------------ the frontier tree (poolAssocStep() = 1)

    /// Scenario `k` of matrix `m` on both harnesses: `nextIndex = next`, the rebuild's root alone in the ring, the frontier
    /// at the set bits of `next` (`node(i, (next >> i) − 1)`), its calls loaded.
    function _frontierStart(uint8 m, uint256 k, string memory name)
        internal
        returns (PqzPoolAssocHarness o, PqzPoolAssocHarness s, Sc memory p)
    {
        p = _p(m, k, name);
        (o, s) = _pair(m);
        _kitReset(m);
        uint256[] memory idx = p.leafIndex;
        PqzPoolDigest[] memory val = _digests(p.leafValue);
        for (uint256 i; i < idx.length; ++i) {
            _kitSet(idx[i], val[i]);
        }
        uint256 next = p.next;
        PqzPoolDigest memory r = _kitRoot();
        address[2] memory hs = [address(o), address(s)];
        for (uint256 x; x < 2; ++x) {
            _put(hs[x], A, next | (uint256(1) << 128));
            _put(hs[x], A + 65, r.w0);
            _put(hs[x], A + 66, r.w1);
            for (uint256 i; i < 32; ++i) {
                if ((next >> i) & 1 == 1) {
                    PqzPoolDigest memory f = _kitNode(i, (next >> i) - 1);
                    _put(hs[x], A + 1 + 2 * i, f.w0);
                    _put(hs[x], A + 2 + 2 * i, f.w1);
                }
            }
        }
        _loadCalls(p);
    }

    /// the 32 siblings of a `path-old` row (after its header and leaf)
    function _sibs(bytes memory input) internal pure returns (PqzPoolDigest[] memory path) {
        path = new PqzPoolDigest[](32);
        for (uint256 i; i < 32; ++i) {
            path[i] = _at(input, 96 + 64 * i);
        }
    }

    /// The scenario's exclusions in order on both paths, each compared, its frontier writes recorded (the op side's): only
    /// the two slots of `frontier[h]` (`repairH`), none at 32. Then, below capacity, the append.
    function _frontierRun(uint8 m, uint256 k, string memory name) internal returns (PqzPoolAssocHarness o) {
        PqzPoolAssocHarness s;
        Sc memory p;
        (o, s, p) = _frontierStart(m, k, name);
        uint256[] memory js = p.exclude;
        uint256[] memory hs = p.repairH;
        for (uint256 e; e < js.length; ++e) {
            (bytes memory in0,) = _row(p, p.calls[2 * e]);
            _exclOne(o, s, m, in0, js[e], hs[e]);
        }
        uint256 next = p.next;
        if (next < 1 << 32) {
            PqzPoolDigest memory a = _at(p.append, 0);
            o.append(a, m, true);
            s.append(a, m, false);
            _same(address(o), address(s), 0, false, "the append: op path = Solidity path");
            _kitSet(next, a);
        }
        _eq(o.root(), _at(p.root, 0), "the root: the scenario's");
        _eq(o.root(), _kitRoot(), "the root: the rebuild's");
    }

    /// one exclusion on both paths (the `path-old` row's input `in0` gives the siblings), compared, its writes checked
    function _exclOne(PqzPoolAssocHarness o, PqzPoolAssocHarness s, uint8 m, bytes memory in0, uint256 j, uint256 h)
        internal
    {
        PqzPoolDigest[] memory path = _sibs(in0);
        PqzPoolDigest memory leaf = _at(in0, 32);
        _eq(leaf, _kitNode(0, j), "the first call's leaf: the excluded one");
        PqzPoolDigest memory old = o.root();
        vm.record();
        o.excludeFrontier(j, leaf, path, m, true);
        (, bytes32[] memory w) = vm.accesses(address(o));
        _onlyFrontier(w, h);
        s.excludeFrontier(j, leaf, path, m, false);
        _same(address(o), address(s), 0, false, "op path = Solidity path");
        PqzPoolDigest memory z;
        _kitSet(j, z);
        _eq(o.root(), _kitRoot(), "the root after the exclusion: the rebuild's");
        assertTrue(o.root().w0 != old.w0 || o.root().w1 != old.w1, "the root moved");
        (, uint256 rc) = _assocCounters(address(o));
        assertEq(rc, 1, "the window restarted");
    }

    /// the frontier slots among `w`: exactly `frontier[h]`'s two where `h < 32`, none where 32
    function _onlyFrontier(bytes32[] memory w, uint256 h) internal pure {
        uint256 k;
        for (uint256 i; i < w.length; ++i) {
            uint256 x = uint256(w[i]);
            if (x > A && x <= A + 64) {
                assertTrue(
                    h < 32 && (x == A + 1 + 2 * h || x == A + 2 + 2 * h), "a frontier slot other than frontier[h]"
                );
                ++k;
            }
        }
        if (h < 32) assertGe(k, 2, "frontier[h] written");
    }

    /// `N = 1`, `j = 0` (`h = 0`): `frontier[0] = 0^8`, a wrong one shows only at the append.
    function test_frontier_exclusionThenAppend_h0() public pool {
        for (uint8 m; m < 2; ++m) {
            _frontierRun(m, 3, "frontier-exclusion-h0");
        }
    }

    function test_frontier_exclusionThenAppend_h16() public pool {
        for (uint8 m; m < 2; ++m) {
            _frontierRun(m, 4, "frontier-exclusion-h16");
        }
    }

    /// A sparse tree (its other leaves `0^8`) reaching level 31.
    function test_frontier_exclusionThenAppend_h31() public pool {
        for (uint8 m; m < 2; ++m) {
            _frontierRun(m, 5, "frontier-exclusion-h31");
        }
    }

    /// Two exclusions in different subtrees (`h` 3, then 2), then the append.
    function test_frontier_consecutiveExclusions_thenAppend() public pool {
        for (uint8 m; m < 2; ++m) {
            _frontierRun(m, 6, "frontier-exclusions-consecutive");
        }
    }

    /// `N = 2^32` (`h = 32`, 33 bits): the root moved, no frontier slot written (`_onlyFrontier`), no append.
    function test_frontier_exclusionAtCapacity() public pool {
        for (uint8 m; m < 2; ++m) {
            PqzPoolAssocHarness o = _frontierRun(m, 7, "frontier-exclusion-capacity");
            (uint256 n,) = _assocCounters(address(o));
            assertEq(n, 1 << 32, "N not narrowed");
        }
    }

    /// Every frontier scenario's exclusion writes the two slots of `frontier[h]` and no other frontier slot (op path,
    /// Cauchy; `_frontierRun` checks the recorded writes of each).
    function test_frontier_repair_writesOneEntry() public pool {
        _frontierRun(0, 3, "frontier-exclusion-h0");
        _frontierRun(0, 4, "frontier-exclusion-h16");
        _frontierRun(0, 6, "frontier-exclusions-consecutive");
        _frontierRun(0, 7, "frontier-exclusion-capacity");
    }

    /// One sibling changed (level 0, 16, 31): `PoolPathMismatch()` after one `PATH` call, nothing written. The op side's
    /// answer to the changed input is configured (the `path-new` row's output: a real answer whose root is not the stored
    /// one); the Solidity side computes it.
    function test_frontier_siblingChanged_pathMismatch() public pool {
        (PqzPoolAssocHarness o, PqzPoolAssocHarness s, Sc memory p) = _frontierStart(0, 4, "frontier-exclusion-h16");
        string[] memory c = p.calls;
        (bytes memory in0,) = _row(p, c[0]);
        (, bytes memory out1) = _row(p, c[1]);
        _changed(o, s, in0, out1, 0);
        _changed(o, s, in0, out1, 16);
        _changed(o, s, in0, out1, 31);
    }

    /// the sibling at level `lv` replaced by the (canonical) leaf; the op side's answer to that input configured
    function _changed(PqzPoolAssocHarness o, PqzPoolAssocHarness s, bytes memory in0, bytes memory out1, uint256 lv)
        internal
    {
        PqzPoolDigest[] memory path = _sibs(in0);
        PqzPoolDigest memory leaf = _at(in0, 32);
        path[lv] = leaf;
        bytes memory changed = bytes.concat(in0);
        for (uint256 i; i < 64; ++i) {
            changed[96 + 64 * lv + i] = in0[32 + i];
        }
        pq.loadRow(changed, out1);
        PqzPoolDigest memory r = o.root();
        PqzPoolDigest memory f = _assocFrontier(address(o), 16);
        vm.startStateDiffRecording();
        vm.expectRevert(MISMATCH);
        o.excludeFrontier(7, leaf, path, 0, true);
        assertEq(_opCalls(vm.stopAndReturnStateDiff()), 1, "a single PATH call");
        vm.expectRevert(MISMATCH);
        s.excludeFrontier(7, leaf, path, 0, false);
        _eq(o.root(), r, "nothing written: the root");
        _eq(_assocFrontier(address(o), 16), f, "nothing written: the frontier");
    }

    /// The second call's input is the first's with the leaf replaced by `0^8`: the same 32 siblings (the `path-new` row).
    /// Two scenarios: h16's level-0 sibling is `0^8`, the consecutive exclusions' first is not (every level non-zero).
    function test_frontier_secondCall_sameSiblings() public pool {
        for (uint256 q; q < 4; ++q) {
            uint8 m = uint8(q & 1);
            (PqzPoolAssocHarness o,, Sc memory p) = q < 2
                ? _frontierStart(m, 4, "frontier-exclusion-h16")
                : _frontierStart(m, 6, "frontier-exclusions-consecutive");
            string[] memory c = p.calls;
            (bytes memory in0,) = _row(p, c[0]);
            (bytes memory in1,) = _row(p, c[1]);
            bytes memory want = bytes.concat(in0);
            for (uint256 i = 32; i < 96; ++i) {
                want[i] = 0;
            }
            assertEq(want, in1, "the path-new row: the first input, leaf 0^8");
            vm.expectCall(PqzSafety.PQZ, want, 1);
            o.excludeFrontier(p.exclude[0], _at(in0, 32), _sibs(in0), m, true);
        }
    }

    /// A lane equal to `q` in the leaf or in one `path` member: `PoolNotCanonical()` and no op 13 call.
    function test_path_digestNotCanonical_noCall() public pool {
        uint8 m = 0;
        (PqzPoolAssocHarness o,, Sc memory p) = _frontierStart(m, 4, "frontier-exclusion-h16");
        (bytes memory in0,) = _row(p, p.calls[0]);
        PqzPoolDigest[] memory path = _sibs(in0);
        vm.startStateDiffRecording();
        vm.expectRevert(PoolNotCanonical.selector);
        o.excludeFrontier(7, _q(), path, m, true);
        path[7] = _q();
        vm.expectRevert(PoolNotCanonical.selector);
        o.excludeFrontier(7, _at(in0, 32), path, m, true);
        vm.expectRevert(PoolNotCanonical.selector);
        o.pathWrite(9, _q(), m, true, false);
        assertEq(_opCalls(vm.stopAndReturnStateDiff()), 0, "no op 13 call");
    }

    /// PQP-0007's negatives at the `PATH` positions (the stored write's call, the stored exclusion's, each call of the
    /// two-call exclusion while the other succeeds): a failed call, a successful 32-byte zero word, a successful result of
    /// another length, each alone, `PoolMerkleHashFailed()` and the tree unchanged; the same operation then lands (control).
    function test_merkleHashFailed_path() public pool {
        uint8 m = 0;
        // the stored write: deposit 4 of stored-deposits-ascending
        (PqzPoolAssocHarness o,, Sc memory p) = _storedStart(m, 0, "stored-deposits-ascending");
        (bytes memory a,) = _row(p, p.calls[0]);
        PqzPoolDigest memory leaf = _digests(p.depositLeaves)[0];
        _negatives(a, abi.encodeCall(PqzPoolAssocHarness.pathWrite, (4, leaf, m, true, false)), address(o));
        // the stored exclusion: index 2 of stored-exclusion
        (o,, p) = _storedStart(m, 2, "stored-exclusion");
        (a,) = _row(p, p.calls[0]);
        PqzPoolDigest memory z;
        _negatives(a, abi.encodeCall(PqzPoolAssocHarness.pathWrite, (2, z, m, true, true)), address(o));
        // the two-call exclusion: each call while the other succeeds
        (o,, p) = _frontierStart(m, 4, "frontier-exclusion-h16");
        string[] memory c = p.calls;
        (bytes memory in0,) = _row(p, c[0]);
        (bytes memory in1,) = _row(p, c[1]);
        bytes memory call = abi.encodeCall(PqzPoolAssocHarness.excludeFrontier, (7, _at(in0, 32), _sibs(in0), m, true));
        _negatives(in0, call, address(o));
        _negatives(in1, call, address(o));
    }

    /// at `input`'s position each negative alone, then the control
    function _negatives(bytes memory input, bytes memory call, address o) internal {
        PqzPoolDigest memory r = PqzPoolAssocHarness(o).root();
        for (uint256 kind = 1; kind <= 3; ++kind) {
            pq.setNegative(input, kind, 128);
            (bool ok, bytes memory ret) = o.call(call);
            assertFalse(ok, "refused");
            assertEq(bytes4(ret), FAILED, "PoolMerkleHashFailed()");
            _eq(PqzPoolAssocHarness(o).root(), r, "the tree unchanged");
        }
        pq.setNegative(input, 0, 0);
        uint256 snap = vm.snapshotState();
        (bool landed,) = o.call(call);
        assertTrue(landed, "the control lands");
        vm.revertToState(snap);
    }
}
