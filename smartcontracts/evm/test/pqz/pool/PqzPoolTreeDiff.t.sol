// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzPoolTreeBase, PqzPoolTreeHarness} from "./PqzPoolTreeBase.sol";

/// The differential (PQP-0007, plan Task 5): the Solidity path and the op path (op 13's native answers replayed from
/// `merkle-op.json`) run the same inserts from the same start, and after each insert every slot of the two trees is
/// compared (the counters, each frontier entry, the ring, the leaf); the Solidity path's root is also the row's
/// returned root. One contract per matrix: a run of 1,000 Solidity inserts fills most of `gas_limit` alone. UNAUDITED.
abstract contract PqzPoolTreeDiff is PqzPoolTreeBase {
    function _m() internal pure virtual returns (uint8);

    /// rows `0 … 999`, from the empty tree
    function test_diff_first1000() public {
        if (!PqzSet.HAS_POOL) return;
        _run("append-seq", false);
    }

    /// the carry over `2^20` (rows `2^20 − 5 … 2^20 + 4`), the start written by `vm.store` from the first row's input
    function test_diff_carry2pow20() public {
        if (!PqzSet.HAS_POOL) return;
        _run("append-carry", true);
    }

    /// the last three indices (`2^32 − 3 … 2^32 − 1`), the start from the first row's input
    function test_diff_lastThree() public {
        if (!PqzSet.HAS_POOL) return;
        _run("append-terminal", true);
    }

    function _run(string memory class, bool fromInput) internal {
        uint8 m = _m();
        pq = _standIn();
        MerkleRow[] memory r = _rows(class, m);
        _load(pq, r);
        PqzPoolTreeHarness o = _newTree(m);
        PqzPoolTreeHarness s = _newTree(m);
        if (fromInput) {
            _startFromInput(address(o), r[0].input);
            _startFromInput(address(s), r[0].input);
        }
        uint256 first = _index(r[0].input);
        for (uint256 i; i < r.length; ++i) {
            assertEq(_index(r[i].input), first + i, "consecutive rows, no index dropped");
            o.insert(_leaf(r[i]), m, true);
            s.insert(_leaf(r[i]), m, false);
            _sameTree(address(o), address(s), first + i, r[i].name);
            _eq(s.root(), _at(r[i].output, 0), r[i].name);
        }
    }
}

contract PqzPoolTreeDiffMdsTest is PqzPoolTreeDiff {
    function _m() internal pure override returns (uint8) {
        return 0;
    }
}

contract PqzPoolTreeDiffP2Test is PqzPoolTreeDiff {
    function _m() internal pure override returns (uint8) {
        return 1;
    }
}
