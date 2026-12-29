// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTokenBase} from "../../../src/metatx/MetaTokenBase.sol";
import {TokenStore} from "../../../src/metatx/TokenStore.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {PqzPoolLayer} from "../../../src/pqz/pool/PqzPoolLayer.sol";

/// @notice Tests only: the pool layer (between `PqzLayer` and the kinds' cores, plan controller call 2) made deployable,
///         its token parts inert; a test reaches it through a clone with a chain env (`EnvKit.clone`) and sets the stored
///         parts it reads. UNAUDITED.
abstract contract PqzPoolLayerHarness is PqzPoolLayer {
    constructor() MetaTokenBase(address(1)) {}

    function kind() public pure override returns (uint8) {
        return TokenStore.KIND_NORMAL;
    }

    function _validBits() internal pure override returns (uint256) {
        return GovernanceBits.NORMAL_BITS;
    }

    function _init(IFactoryToken.TokenConfig memory) internal pure override {
        revert("harness");
    }
}
