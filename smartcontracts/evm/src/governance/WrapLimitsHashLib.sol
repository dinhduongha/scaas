// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IWrappedToken} from "../metatx/IWrappedToken.sol";
import {GovernanceRouterTypes as T} from "./GovernanceRouterBase.sol";

/// @title The struct hash of `mtxSetWrapLimits`'s legs, in a linked library.
/// @notice **UNAUDITED.** Moved from `GovernanceRouter` for its size row (CTR-GOV-0019), unchanged: pure, no storage, no caller.
library WrapLimitsHashLib {
    /// @notice EIP-712 `WrapLegLimits[]`: `keccak256` of the concatenated struct hashes.
    function legsHash(IWrappedToken.WrapLegLimits[] calldata legs) public pure returns (bytes32) {
        bytes32[] memory h = new bytes32[](legs.length);
        for (uint256 i; i < legs.length; ++i) {
            IWrappedToken.WrapLegLimits calldata l = legs[i];
            h[i] = keccak256(
                abi.encode(
                    T.WRAP_LEG_LIMITS,
                    l.underlying,
                    l.unitExp,
                    l.decayDays,
                    _limitHash(l.wrapShort),
                    _limitHash(l.wrapLong),
                    _limitHash(l.unwrapShort),
                    _limitHash(l.unwrapLong)
                )
            );
        }
        return keccak256(abi.encodePacked(h));
    }

    function _limitHash(IWrappedToken.WrapLimit calldata x) private pure returns (bytes32) {
        return keccak256(abi.encode(T.WRAP_LIMIT, x.perUser, x.tokenWide, x.period));
    }
}
