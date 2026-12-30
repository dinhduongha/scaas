// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherTaxInnerProductVerifier} from "../../../src/zether/ZetherTaxInnerProduct.sol";

/// @notice In place of the taxed inner-product verifier: answers with the caller's side of the check.
contract TaxSigmaProbe {
    address public immutable generatorStore; // the built verifier's

    error Folded(bytes32 st, IZetherTaxInnerProductVerifier.TaxFold fold, uint256 rangeBytes);

    constructor(address store) {
        generatorStore = store;
    }

    function verifyFold(bytes32 st, IZetherTaxInnerProductVerifier.TaxFold calldata fold, bytes calldata ranges)
        external
        pure
        returns (bool)
    {
        revert Folded(st, fold, ranges.length);
    }
}
