// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ZetherPoolLib} from "../../../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolStore} from "../../../../src/zether/pool/ZetherPoolStore.sol";

/// The pool's tree functions over the token's own namespace, for the tree tests (L2 plan Task 4). UNAUDITED.
contract PoolTreeHarness {
    function initTrees(bool association) external {
        ZetherPoolLib._initTrees(association);
    }

    /// `payable`: its own transaction under `isolate = true`, for the insert gas rows.
    function insert(bytes32 leaf) external payable returns (uint32) {
        return ZetherPoolLib._insert(leaf);
    }

    function rootKnown(bytes32 root) external view returns (bool) {
        return ZetherPoolLib._rootKnown(root);
    }

    /// The deposit side of ZAP-0012: the label pushed, then its association leaf.
    function pushLabel(bytes32 label) external {
        ZetherPoolStore.$().depositLabels.push(label);
        ZetherPoolLib._assocInsert(label);
    }

    function assocRootKnown(bytes32 root) external view returns (bool) {
        return ZetherPoolLib._assocRootKnown(root);
    }

    function assocZero(uint32 i, bytes32 label, bytes32[32] calldata siblings) external returns (bytes32) {
        return ZetherPoolLib._assocZero(i, label, siblings);
    }

    function view_()
        external
        view
        returns (uint64 nextIndex, uint64 rootCount, uint32 assocEpoch, uint32 assocWindow, bytes32 lastAssocRoot)
    {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        uint32 w = l.assocWindow;
        return (l.nextIndex, l.rootCount, l.assocEpoch, w, w == 0 ? bytes32(0) : l.assocRoots[(w - 1) % 30]);
    }

    function frontier(uint256 h) external view returns (bytes32) {
        return ZetherPoolStore.$().frontier[h];
    }

    function leafAt(uint256 i) external view returns (bytes32) {
        return ZetherPoolStore.$().leaves[i];
    }

    function lastRoot() external view returns (bytes32) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        return l.roots[(l.rootCount - 1) % 30];
    }
}
