// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SSTORE2} from "../../src/common/SSTORE2.sol";
import {PqzPoolStore} from "../../src/pqz/pool/PqzPoolStore.sol";

/// @notice PQP-0005's sink key of chain `chainUid` at this build's set, stored by SSTORE2: the pointer a PQZ release's env
///         names as `deps[ENV_PQZ_POOL_SINK]`. The expansion is the token's own (`PqzPoolStore.sinkKey`), so the deploy
///         script, the tests and the token's check share one; where and when a deploy stores it is Task 27's. UNAUDITED.
library PoolSinkKey {
    function write(bytes32 chainUid) internal returns (address) {
        return SSTORE2.write(PqzPoolStore.sinkKey(PqzPoolStore.sinkSeed(chainUid)));
    }
}
