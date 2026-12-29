// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {PqzPoolTree} from "../../../src/pqz/pool/PqzPoolTree.sol";
import {PqzPoolHashMds} from "../../../src/pqz/pool/PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "../../../src/pqz/pool/PqzPoolHashP2.sol";
import {PqzPoolDigest, PoolNotCanonical, PoolUnsupportedSet} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PqzPoolTreeBase, PqzPoolTreeHarness} from "./PqzPoolTreeBase.sol";

/// The note tree (PQP-0007; pqz-pool L2 Task 5) through the harness, on both paths: op 13's `APPEND` replayed by the
/// stand-in from `merkle-op.json`, and the Solidity hash library; the pool constant (PQP-0006); the stand-in's own rules
/// (controller call 4). At a set without the pool hash the tree refuses with `PoolUnsupportedSet()`. UNAUDITED.
contract PqzPoolTreeTest is PqzPoolTreeBase {
    bytes4 internal constant FULL = PqzPoolTree.TreeFull.selector;
    bytes4 internal constant FAILED = PqzPoolTree.PoolMerkleHashFailed.selector;

    modifier pool() {
        if (!PqzSet.HAS_POOL) {
            PqzPoolTreeHarness h = new PqzPoolTreeHarness();
            vm.expectRevert(PoolUnsupportedSet.selector);
            h.init(0);
            return;
        }
        pq = _standIn();
        _;
    }

    // ---- creation, the rows, the ring, capacity

    function test_emptyRoot_isZ32_andInRing() public pool {
        for (uint8 m; m < 2; ++m) {
            string memory j = _hashJson(m);
            PqzPoolDigest memory z32 = _d(j, ".tree.emptyRoot");
            PqzPoolTreeHarness h = _newTree(m);
            _eq(h.zero(m, 32), z32, "z_32 = the rows' empty root");
            _eq(h.root(), z32, "the ring's first root");
            assertTrue(h.isKnownRoot(z32), "z_32 known from creation");
            (uint256 n, uint256 r, uint256 rc) = _counters(address(h));
            assertEq(n, 0);
            assertEq(r, 0);
            assertEq(rc, 1);
            PqzPoolDigest memory z0 = h.zero(m, 0);
            assertEq(z0.w0 | z0.w1, 0, "z_0 = 0^8");
        }
    }

    function test_rootsAfterInserts_0to5() public pool {
        for (uint8 m; m < 2; ++m) {
            string memory j = _hashJson(m);
            PqzPoolTreeHarness h = _newTree(m);
            _eq(h.root(), _d(j, ".tree.roots[0]"), "root 0");
            for (uint256 i; i < 5; ++i) {
                assertEq(h.insert(_d(j, _k(".tree.leaves", i)), m, false), i, "the index");
                _eq(h.root(), _d(j, _k(".tree.roots", i + 1)), "root");
                assertTrue(h.isKnownRoot(_d(j, _k(".tree.roots", i))), "the last root still known");
            }
        }
    }

    function test_everyLeafStored() public pool {
        for (uint8 m; m < 2; ++m) {
            MerkleRow[] memory r = _rows("append-seq", m);
            _load(pq, r, 12);
            PqzPoolTreeHarness h = _newTree(m);
            for (uint256 i; i < 12; ++i) {
                h.insert(_leaf(r[i]), m, true);
            }
            for (uint256 i; i < 12; ++i) {
                _eq(h.leafAt(i), _leaf(r[i]), "leaf i");
            }
            (uint256 n,,) = _counters(address(h));
            assertEq(n, 12);
        }
    }

    function test_ring_keepsLast30() public pool {
        MerkleRow[] memory r = _rows("append-seq", 0);
        _load(pq, r, 31);
        PqzPoolTreeHarness h = _newTree(0);
        PqzPoolDigest memory none;
        assertFalse(h.isKnownRoot(none), "an unwritten ring entry is no root");
        PqzPoolDigest[] memory roots = new PqzPoolDigest[](32);
        roots[0] = h.root();
        for (uint256 i; i < 31; ++i) {
            h.insert(_leaf(r[i]), 0, true);
            roots[i + 1] = _at(r[i].output, 0);
            _eq(h.root(), roots[i + 1], "the returned root");
            if (i == 28) {
                // rootCount 30: every root since creation known, z_32 the oldest
                for (uint256 k; k <= 29; ++k) {
                    assertTrue(h.isKnownRoot(roots[k]), "known at 30");
                }
                assertFalse(h.isKnownRoot(none), "still no zero root at 30");
            }
            if (i == 29) assertFalse(h.isKnownRoot(roots[0]), "z_32 gone at 31");
        }
        assertFalse(h.isKnownRoot(roots[1]), "the first insert's root gone after the 31st");
        for (uint256 k = 2; k <= 31; ++k) {
            assertTrue(h.isKnownRoot(roots[k]), "the last 30 known");
        }
    }

    function test_insertAtTwoPow32_reverts() public pool {
        for (uint8 m; m < 2; ++m) {
            for (uint256 p; p < 2; ++p) {
                PqzPoolTreeHarness h = _newTree(m);
                _storeCounters(address(h), 1 << 32, 0, 1);
                vm.expectRevert(FULL);
                h.insert(_d(_hashJson(m), ".tree.leaves[0]"), m, p == 1);
                vm.expectRevert(FULL);
                h.reserve();
            }
        }
    }

    function test_lastIndexAccepted() public pool {
        for (uint8 m; m < 2; ++m) {
            string memory j = _hashJson(m);
            PqzPoolTreeHarness h = _newTree(m);
            _storeCounters(address(h), LAST, 0, 1);
            for (uint256 i; i < 32; ++i) {
                _storeFrontier(address(h), i, _d(j, _k(".index.last.frontier", i)));
            }
            assertEq(h.insert(_d(j, ".index.last.leaf"), m, false), LAST, "the last index");
            _eq(h.root(), _d(j, ".index.last.root"), "the last root");
            (uint256 n,,) = _counters(address(h));
            assertEq(n, 1 << 32);
            vm.expectRevert(FULL);
            h.insert(_d(j, ".index.last.leaf"), m, false);
        }
    }

    function test_reserved_countsAgainstCapacity() public pool {
        PqzPoolTreeHarness h = _newTree(0);
        _storeCounters(address(h), LAST, 1, 1); // nextIndex + reservedLeaves = 2^32
        PqzPoolDigest memory leaf = _d(_hashJson(0), ".tree.leaves[0]");
        vm.expectRevert(FULL);
        h.insert(leaf, 0, false);
        vm.expectRevert(FULL);
        h.reserve();
        vm.expectRevert(FULL);
        h.insert(leaf, 0, true);
        // control: two slots free, two reservations fit, a third refuses; a reserved slot's own insert lands
        _storeCounters(address(h), LAST - 1, 0, 1);
        h.reserve();
        h.reserve();
        (uint256 n, uint256 r,) = _counters(address(h));
        assertEq(n + r, 1 << 32);
        vm.expectRevert(FULL);
        h.reserve();
        vm.expectRevert(FULL);
        h.insert(leaf, 0, false);
        assertEq(h.insertReserved(leaf, 0, false), LAST - 1, "step 2 takes its reserved slot");
        (n, r,) = _counters(address(h));
        assertEq(n, LAST);
        assertEq(r, 1);
    }

    function test_poolDom_rows() public pool {
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", _set(), "/derive.json"));
        PqzPoolTreeHarness h = new PqzPoolTreeHarness();
        uint256 rows;
        bool chains;
        bool tokens;
        for (uint256 i; vm.keyExistsJson(j, _k(".pi", i)); ++i) {
            string memory k = _k(".pi", i);
            bytes32 c = vm.parseJsonBytes32(j, string.concat(k, ".chainUid"));
            address t = vm.parseJsonAddress(j, string.concat(k, ".token"));
            string[] memory want = vm.parseJsonStringArray(j, string.concat(k, ".pi"));
            uint256[6] memory got = h.poolDom(c, t);
            for (uint256 w; w < 6; ++w) {
                assertEq(got[w], vm.parseUint(want[w]), k);
            }
            if (i > 0) {
                chains = chains || c != vm.parseJsonBytes32(j, ".pi[0].chainUid");
                tokens = tokens || t != vm.parseJsonAddress(j, ".pi[0].token");
            }
            ++rows;
        }
        assertGe(rows, 4, "two chains, two tokens");
        assertTrue(chains && tokens);
    }

    // ---- the lazy rule, on both paths

    function test_lazy_writesOneFrontierEntry() public pool {
        for (uint8 m; m < 2; ++m) {
            MerkleRow[] memory r = _rows("append-seq", m);
            _load(pq, r, 40);
            PqzPoolTreeHarness o = _newTree(m);
            PqzPoolTreeHarness s = _newTree(m);
            for (uint256 i; i < 40; ++i) {
                _writesOf(o, r[i], m, true);
                if (i < 9) _writesOf(s, r[i], m, false);
            }
            for (uint256 p; p < 2; ++p) {
                MerkleRow memory t = _merkleRow(_set(), p == 0 ? "append-31" : "append-terminal-4294967295", _mx(m));
                _load(pq, _one(t));
                for (uint256 q; q < 2; ++q) {
                    PqzPoolTreeHarness h = _newTree(m);
                    _startFromInput(address(h), t.input);
                    _writesOf(h, t, m, q == 0);
                }
            }
        }
    }

    function test_lazy_readsOnlySetBits() public pool {
        for (uint8 m; m < 2; ++m) {
            MerkleRow[] memory r = _rows("append-carry", m);
            _load(pq, r);
            for (uint256 q; q < 2; ++q) {
                for (uint256 i; i < 3; ++i) {
                    PqzPoolTreeHarness h = _newTree(m);
                    _startFromInput(address(h), r[i].input);
                    uint256 n = _index(r[i].input);
                    // junk at every zero-bit entry: never read, so the root is the row's
                    for (uint256 b; b < 32; ++b) {
                        if ((n >> b) & 1 == 0) _storeFrontier(address(h), b, _junk(b));
                    }
                    vm.record();
                    h.insert(_leaf(r[i]), m, q == 0);
                    (bytes32[] memory reads,) = vm.accesses(address(h));
                    uint256 t = PqzPoolTree.lowestZero(n);
                    for (uint256 k; k < reads.length; ++k) {
                        uint256 sl = uint256(reads[k]);
                        if (sl < FRONTIER || sl >= RING) continue;
                        uint256 b = (sl - FRONTIER) / 2;
                        // the write of frontier[t] reads its slot back (forge records an SSTORE as a read too)
                        assertTrue((n >> b) & 1 == 1 || b == t, "a frontier read at a zero bit");
                    }
                    _eq(h.root(), _at(r[i].output, 0), "the row's root, junk beside it");
                }
            }
        }
    }

    // ---- the op path

    function test_opInput_isHeaderLeafAndSetBitNodes() public pool {
        for (uint8 m; m < 2; ++m) {
            MerkleRow[] memory r = _rows("append-seq", m);
            _load(pq, r, 17);
            PqzPoolTreeHarness h = _newTree(m);
            for (uint256 i; i < 16; ++i) {
                vm.expectCall(PqzSafety.PQZ, r[i].input, 1);
                h.insert(_leaf(r[i]), m, true);
            }
            // the nodes are the stored ones: a stored node changed changes the input, which is then a miss
            PqzPoolDigest memory f = _frontier(address(h), 4);
            _storeFrontier(address(h), 4, _junk(4));
            vm.expectRevert(); // the poison answer, the test's own state check: the stand-in's miss
            this.insertAndCheckRoot(h, _leaf(r[16]), m, _at(r[16].output, 0));
            _storeFrontier(address(h), 4, f);
            vm.expectCall(PqzSafety.PQZ, r[16].input, 1);
            h.insert(_leaf(r[16]), m, true);
        }
    }

    function insertAndCheckRoot(PqzPoolTreeHarness h, PqzPoolDigest memory leaf, uint8 m, PqzPoolDigest memory want)
        external
    {
        h.insert(leaf, m, true);
        _eq(h.root(), want, "root");
    }

    /// (a counted expectation holds for the rest of the test: set once, before every insert)
    function test_treeFull_beforeCall() public pool {
        vm.expectCall(PqzSafety.PQZ, "", 0);
        for (uint8 m; m < 2; ++m) {
            PqzPoolTreeHarness h = _newTree(m);
            _storeCounters(address(h), 1 << 32, 0, 1);
            vm.expectRevert(FULL);
            h.insert(_d(_hashJson(m), ".tree.leaves[0]"), m, true);
        }
    }

    function test_leafNotCanonical_noCall() public pool {
        uint256 q = PqzSet.Q;
        vm.expectCall(PqzSafety.PQZ, "", 0);
        for (uint8 m; m < 2; ++m) {
            PqzPoolTreeHarness h = _newTree(m);
            for (uint256 lane; lane < 8; ++lane) {
                PqzPoolDigest memory leaf;
                uint256 sh = 192 - 64 * (lane % 4);
                if (lane < 4) leaf.w0 = q << sh;
                else leaf.w1 = q << sh;
                vm.expectRevert(PoolNotCanonical.selector);
                h.insert(leaf, m, true);
            }
        }
    }

    function test_returnedRootAndNode_storedAsReturned() public pool {
        for (uint8 m; m < 2; ++m) {
            MerkleRow[] memory r = _rows("append-seq", m);
            PqzPoolTreeHarness h = _newTree(m);
            // any answer of the position's length is stored as returned: the tree does not recompute it
            bytes memory ans = new bytes(128);
            for (uint256 i; i < 128; ++i) {
                ans[i] = bytes1(uint8(i + 1 + m));
            }
            pq.loadRow(r[0].input, ans);
            h.insert(_leaf(r[0]), m, true);
            _eq(h.root(), _at(ans, 0), "the root as returned");
            _eq(_frontier(address(h), 0), _at(ans, 64), "frontier[0] as returned");
            pq.loadRow(r[0].input, r[0].output);
        }
    }

    /// the op succeeding, refusing (the zero word) and failing: no call into either hash library
    function test_opPath_neverFallsBack() public pool {
        vm.expectCall(address(PqzPoolHashMds), "", 0);
        vm.expectCall(address(PqzPoolHashP2), "", 0);
        for (uint8 m; m < 2; ++m) {
            MerkleRow[] memory r = _rows("append-seq", m);
            _load(pq, r, 2);
            PqzPoolTreeHarness h = _newTree(m);
            h.insert(_leaf(r[0]), m, true);
            for (uint256 kind = 1; kind <= 2; ++kind) {
                pq.setNegative(r[1].input, kind, 0);
                vm.expectRevert(FAILED);
                h.insert(_leaf(r[1]), m, true);
            }
            pq.setNegative(r[1].input, 0, 0);
        }
    }

    function test_solidityPath_makesNoOp13Call() public pool {
        vm.expectCall(PqzSafety.PQZ, "", 0);
        for (uint8 m; m < 2; ++m) {
            PqzPoolTreeHarness h = _newTree(m);
            h.insert(_d(_hashJson(m), ".tree.leaves[0]"), m, false);
        }
    }

    /// PQP-0007's negatives at the 128-byte position: each alone, beside the successful insert as its control
    function test_merkleHashFailed_append() public pool {
        uint256[6] memory lens = [uint256(64), 0, 96, 127, 129, 2048];
        for (uint8 m; m < 2; ++m) {
            MerkleRow[] memory r = _rows("append-seq", m);
            _load(pq, r, 4);
            PqzPoolTreeHarness h = _newTree(m);
            for (uint256 i; i < 3; ++i) {
                h.insert(_leaf(r[i]), m, true);
            }
            _refusals(h, r[3], m, lens);
            h.insert(_leaf(r[3]), m, true); // the control: the same insert replayed lands
            _eq(h.root(), _at(r[3].output, 0), "the control's root");
        }
    }

    /// the same at `n = 2^32 − 1`, where 64 bytes are expected: the other position's 128 among the refused lengths
    function test_merkleHashFailed_appendTerminal() public pool {
        uint256[6] memory lens = [uint256(128), 0, 32 + 1, 63, 65, 96];
        for (uint8 m; m < 2; ++m) {
            MerkleRow memory t = _merkleRow(_set(), "append-terminal-4294967295", _mx(m));
            assertEq(_index(t.input), LAST);
            assertEq(t.output.length, 64);
            _load(pq, _one(t));
            PqzPoolTreeHarness h = _newTree(m);
            _startFromInput(address(h), t.input);
            _refusals(h, t, m, lens);
            h.insert(_leaf(t), m, true);
            _eq(h.root(), _at(t.output, 0), "the control's root");
        }
    }

    // ---- the stand-in (controller call 4)

    function test_standIn_wholeInputMatch() public pool {
        MerkleRow memory r = _rows("append-seq", 0)[5];
        _load(pq, _one(r));
        (bool ok, bytes memory ans) = PqzSafety.PQZ.call(r.input);
        assertTrue(ok);
        assertEq(ans, r.output, "the row");
        assertEq(_failedFlag(), 0);
        bytes memory other = bytes.concat(r.input);
        other[other.length - 1] = bytes1(uint8(other[other.length - 1]) ^ 1);
        (ok, ans) = PqzSafety.PQZ.call(other);
        assertTrue(ok);
        assertEq(ans.length, 128, "the poison has the position's length");
        assertEq(uint256(bytes32(ans)), type(uint256).max, "the poison, not the row");
        assertEq(_failedFlag(), 1, "a miss marks the test failed");
        vm.store(address(vm), bytes32("failed"), bytes32(0)); // this test's own miss, on purpose
    }

    function test_standIn_miss_failsTheTest() public pool {
        MerkleRow memory r = _rows("append-seq", 0)[0];
        // a miss under an expected PoolMerkleHashFailed(): the expectation is not met, so that test fails
        try this.expectFailedOn(r, false) {
            fail();
        } catch (bytes memory why) {
            assertEq(why, abi.encodeWithSignature("CheatcodeError(string)", "next call did not revert as expected"));
        }
        // control: the row loaded, its answer configured as the refusal: the same test passes
        this.expectFailedOn(r, true);
        // a miss with nothing expected: the flag set, the test reported failed
        pq.unloadRow(r.input);
        pq.setNegative(r.input, 0, 0);
        this.insertOnce(r);
        assertEq(_failedFlag(), 1, "the miss fails the test");
        vm.store(address(vm), bytes32("failed"), bytes32(0));
        // control: loaded, no flag
        _load(pq, _one(r));
        this.insertOnce(r);
        assertEq(_failedFlag(), 0);
    }

    function expectFailedOn(MerkleRow memory r, bool loaded) external {
        if (loaded) {
            pq.loadRow(r.input, r.output);
            pq.setNegative(r.input, 2, 0);
        }
        PqzPoolTreeHarness h = _newTree(0);
        vm.expectRevert(FAILED);
        h.insert(_leaf(r), 0, true);
    }

    function insertOnce(MerkleRow memory r) external {
        _newTree(0).insert(_leaf(r), 0, true);
    }

    function test_standIn_configuredNegative_onePosition() public pool {
        MerkleRow[] memory r = _rows("append-seq", 1);
        _load(pq, r, 3);
        PqzPoolTreeHarness h = _newTree(1);
        pq.setNegative(r[1].input, 2, 0);
        h.insert(_leaf(r[0]), 1, true); // the other position replayed
        vm.expectRevert(FAILED);
        h.insert(_leaf(r[1]), 1, true);
        pq.setNegative(r[1].input, 0, 0);
        h.insert(_leaf(r[1]), 1, true);
        h.insert(_leaf(r[2]), 1, true);
        _eq(h.root(), _at(r[2].output, 0), "replayed after the negative");
    }

    // ---- helpers

    function _k(string memory a, uint256 i) internal pure returns (string memory) {
        return string.concat(a, "[", vm.toString(i), "]");
    }

    function _one(MerkleRow memory r) internal pure returns (MerkleRow[] memory a) {
        a = new MerkleRow[](1);
        a[0] = r;
    }

    function _junk(uint256 b) internal pure returns (PqzPoolDigest memory d) {
        d.w0 = (b + 7) << 192 | 1;
        d.w1 = (b + 9) << 64 | 3;
    }

    function _failedFlag() internal view returns (uint256) {
        return uint256(vm.load(address(vm), bytes32("failed")));
    }

    /// one insert's storage writes: exactly `frontier[t]` at the lowest zero bit `t` of `n` (none at `2^32 − 1`), the
    /// ring entry, the leaf, the counters
    function _writesOf(PqzPoolTreeHarness h, MerkleRow memory row, uint8 m, bool op) internal {
        (uint256 n,, uint256 rc) = _counters(address(h));
        vm.record();
        h.insert(_leaf(row), m, op);
        (, bytes32[] memory w) = vm.accesses(address(h));
        bool last = n == LAST;
        uint256 t = last ? 32 : PqzPoolTree.lowestZero(n);
        uint256 ring = RING + 2 * (rc % 30);
        bool f0;
        bool f1;
        for (uint256 k; k < w.length; ++k) {
            uint256 sl = uint256(w[k]);
            if (sl == FRONTIER + 2 * t) {
                f0 = true;
            } else if (sl == FRONTIER + 2 * t + 1) {
                f1 = true;
            } else if (sl != S && sl != ring && sl != ring + 1 && sl != _leafSlot(n) && sl != _leafSlot(n) + 1) {
                revert(string.concat("a write outside the insert's slots at index ", vm.toString(n)));
            }
        }
        assertEq(f0 && f1, !last, "frontier[t] written, none at the last index");
        _eq(h.root(), _at(row.output, 0), "the row's root");
    }

    /// each refusal alone at the insert's call: a failed call, the zero word, each length of `lens`; every tree slot
    /// unchanged after each
    function _refusals(PqzPoolTreeHarness h, MerkleRow memory row, uint8 m, uint256[6] memory lens) internal {
        PqzPoolTreeHarness ctl = new PqzPoolTreeHarness();
        _copyTree(address(h), address(ctl));
        for (uint256 k; k < 8; ++k) {
            if (k == 0) pq.setNegative(row.input, 1, 0);
            else if (k == 1) pq.setNegative(row.input, 2, 0);
            else pq.setNegative(row.input, 3, lens[k - 2]);
            vm.expectRevert(FAILED);
            h.insert(_leaf(row), m, true);
            _sameTree(address(h), address(ctl), _index(row.input), "unchanged");
        }
        pq.setNegative(row.input, 0, 0);
    }

    function _copyTree(address a, address b) internal {
        for (uint256 i; i < 125; ++i) {
            vm.store(b, bytes32(S + i), vm.load(a, bytes32(S + i)));
        }
    }
}
