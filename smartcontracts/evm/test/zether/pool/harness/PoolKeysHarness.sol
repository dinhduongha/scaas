// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherPoolVerifier} from "../../../../src/zether/pool/IZetherPoolVerifier.sol";
import {ZetherPoolLib} from "../../../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolStore} from "../../../../src/zether/pool/ZetherPoolStore.sol";

/// The pool's key functions over the token's own namespace, for the key tests (L2 plan Task 9). UNAUDITED.
contract PoolKeysHarness {
    function setConfig(uint8 ragequitMode, bool auditorLink, uint8 associationMode) external {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        (l.ragequitMode, l.auditorLink, l.associationMode) = (ragequitMode, auditorLink, associationMode);
    }

    function withdrawId(bool hidden) external view returns (uint8) {
        return ZetherPoolLib._withdrawId(hidden);
    }

    function ragequitId() external view returns (uint8) {
        return ZetherPoolLib._ragequitId();
    }

    function depositId() external pure returns (uint8) {
        return ZetherPoolLib._depositId();
    }

    function checkKeys(IZetherPoolVerifier set, uint8[4] memory ids) external view {
        ZetherPoolLib._checkKeys(set, ids);
    }
}
