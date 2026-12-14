// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {PqzPoolStore} from "../../../src/pqz/pool/PqzPoolStore.sol";
import {PqzPoolTree} from "../../../src/pqz/pool/PqzPoolTree.sol";
import {PqzPoolHashMds} from "../../../src/pqz/pool/PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "../../../src/pqz/pool/PqzPoolHashP2.sol";
import {PqzPoolDigest, PqzPoolDigestLib} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PqzPoolPrecompile, PqzPoolPrecompileKit} from "./PqzPoolPrecompile.sol";

/// A harness over the store's note tree (plan Task 5): it takes the leaf as an argument and is told the matrix and the
/// path (op 13 or the Solidity library); a token's own choice of path is Task 11's test.
contract PqzPoolTreeHarness {
    function init(uint8 m) external {
        PqzPoolTree.init(PqzPoolStore.layout().notes, m);
    }

    function insert(PqzPoolDigest calldata leaf, uint8 m, bool op) external returns (uint256) {
        return PqzPoolTree.insert(PqzPoolStore.layout().notes, leaf, m, op, _hash(m));
    }

    function reserve() external {
        PqzPoolTree.reserve(PqzPoolStore.layout().notes);
    }

    function insertReserved(PqzPoolDigest calldata leaf, uint8 m, bool op) external returns (uint256) {
        return PqzPoolTree.insertReserved(PqzPoolStore.layout().notes, leaf, m, op, _hash(m));
    }

    /// the hash library of matrix `m`, as module O supplies it (`PqzPoolLayer._poolHash`)
    function _hash(uint8 m) internal pure returns (address) {
        return m == 0 ? address(PqzPoolHashMds) : address(PqzPoolHashP2);
    }

    function isKnownRoot(PqzPoolDigest calldata r) external view returns (bool) {
        return PqzPoolTree.isKnownRoot(PqzPoolStore.layout().notes, r);
    }

    function root() external view returns (PqzPoolDigest memory) {
        return PqzPoolTree.root(PqzPoolStore.layout().notes);
    }

    function leafAt(uint256 n) external view returns (PqzPoolDigest memory) {
        return PqzPoolStore.layout().notes.leaves[n];
    }

    function poolDom(bytes32 chainUid, address token) external pure returns (uint256[6] memory) {
        return PqzPoolStore.poolDom(chainUid, token);
    }

    function zero(uint8 m, uint256 h) external pure returns (PqzPoolDigest memory) {
        return PqzPoolTree.zero(m, h);
    }
}

/// The slots, the rows and the state writes the tree tests share. UNAUDITED.
abstract contract PqzPoolTreeBase is Test, PqzPoolPrecompileKit {
    uint256 internal constant S = uint256(PqzPoolStore.SLOT);
    uint256 internal constant FRONTIER = S + 1; // frontier[i] at FRONTIER + 2i (w0, w1)
    uint256 internal constant RING = S + 65; // roots[j] at RING + 2j
    uint256 internal constant LEAVES = S + 125; // leaves[n] at keccak256(n ‖ LEAVES)
    uint256 internal constant LAST = (1 << 32) - 1;

    PqzPoolPrecompile internal pq;

    function _set() internal pure returns (string memory) {
        return PqzSet.NAME;
    }

    function _mx(uint8 m) internal pure returns (string memory) {
        return m == 0 ? "mds" : "p2";
    }

    function _hashJson(uint8 m) internal view returns (string memory) {
        return vm.readFile(string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", _set(), "/hash-", _mx(m), ".json"));
    }

    function _d(string memory j, string memory k) internal pure returns (PqzPoolDigest memory) {
        uint256[] memory a = vm.parseJsonUintArray(j, k);
        require(a.length == 8, k);
        uint256[8] memory e;
        for (uint256 i; i < 8; ++i) {
            e[i] = a[i];
        }
        return PqzPoolDigestLib.pack(e);
    }

    function _at(bytes memory b, uint256 off) internal pure returns (PqzPoolDigest memory d) {
        assembly ("memory-safe") {
            mstore(d, mload(add(add(b, 32), off)))
            mstore(add(d, 32), mload(add(add(b, 64), off)))
        }
    }

    function _index(bytes memory input) internal pure returns (uint256 n) {
        assembly ("memory-safe") {
            n := and(mload(add(input, 32)), 0xffffffff)
        }
    }

    function _eq(PqzPoolDigest memory a, PqzPoolDigest memory b, string memory what) internal pure {
        assertEq(a.w0, b.w0, what);
        assertEq(a.w1, b.w1, what);
    }

    function _counters(address h) internal view returns (uint256 next, uint256 reserved, uint256 rootCount) {
        uint256 w = uint256(vm.load(h, bytes32(S)));
        return (uint64(w), uint64(w >> 64), uint64(w >> 128));
    }

    function _storeCounters(address h, uint256 next, uint256 reserved, uint256 rootCount) internal {
        vm.store(h, bytes32(S), bytes32(next | (reserved << 64) | (rootCount << 128)));
    }

    function _storeFrontier(address h, uint256 i, PqzPoolDigest memory d) internal {
        vm.store(h, bytes32(FRONTIER + 2 * i), bytes32(d.w0));
        vm.store(h, bytes32(FRONTIER + 2 * i + 1), bytes32(d.w1));
    }

    function _frontier(address h, uint256 i) internal view returns (PqzPoolDigest memory d) {
        d.w0 = uint256(vm.load(h, bytes32(FRONTIER + 2 * i)));
        d.w1 = uint256(vm.load(h, bytes32(FRONTIER + 2 * i + 1)));
    }

    function _leafSlot(uint256 n) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(n, LEAVES)));
    }

    /// the start state an `APPEND` row's input implies: `nextIndex` and the node at each set bit, in ascending order
    function _startFromInput(address h, bytes memory input) internal {
        uint256 n = _index(input);
        (, uint256 r, uint256 rc) = _counters(h);
        _storeCounters(h, n, r, rc);
        uint256 o = 96;
        for (uint256 i; i < 32; ++i) {
            if ((n >> i) & 1 == 1) {
                _storeFrontier(h, i, _at(input, o));
                o += 64;
            }
        }
    }

    /// every slot of the tree, compared word by word without allocating (a 1,000-insert run stays in linear memory):
    /// the counters, the 32 frontier entries, the ring (125 words), and leaf `n`
    function _sameTree(address a, address b, uint256 n, string memory what) internal view {
        for (uint256 i; i < 125; ++i) {
            _sameWord(a, b, S + i, what);
        }
        _sameWord(a, b, _leafSlot(n), what);
        _sameWord(a, b, _leafSlot(n) + 1, what);
    }

    function _sameWord(address a, address b, uint256 slot, string memory what) internal view {
        bytes32 x = vm.load(a, bytes32(slot));
        bytes32 y = vm.load(b, bytes32(slot));
        if (x != y) assertEq(x, y, string.concat(what, ": slot ", vm.toString(slot)));
    }

    function _newTree(uint8 m) internal returns (PqzPoolTreeHarness h) {
        h = new PqzPoolTreeHarness();
        h.init(m);
    }

    function _rows(string memory class, uint8 m) internal view returns (MerkleRow[] memory) {
        return _merkleRows(_set(), class, _mx(m));
    }

    function _leaf(MerkleRow memory r) internal pure returns (PqzPoolDigest memory) {
        return _at(r.input, 32);
    }
}
