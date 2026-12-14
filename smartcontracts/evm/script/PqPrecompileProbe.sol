// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSafety} from "../src/pqz/PqzSafety.sol";

/// @title Deploy-time probe of the chain's `PQZ` precompile, which the gen-1 registry's `pqz-mlwe` 0x0142 needs (owner
///        2026-11-15, the gen-1 kind gate of `DeployBase._checkGen1Kinds`).
/// @notice Runs in its constructor and returns `abi.encode(bool pqz)` as its code, so `DeployBase` asks the **chain's own**
///         precompile through an `eth_call` with no `to`, as `UAPrecompileProbe`: `pqz` = the `PQZ` precompile's self-test
///         (`PqzSafety.selfTest`, the set's `OP_SELFTEST` hash). Its ML-DSA part is in `legacy/fndsa-precompile/` (the chain
///         profile decides each PQ verify kind, fndsa-precompile FP-9). UNAUDITED.
contract PqPrecompileProbe {
    constructor() {
        bytes memory out = abi.encode(PqzSafety.selfTest(PqzSafety.PQZ));
        assembly ("memory-safe") {
            return(add(out, 32), mload(out))
        }
    }
}
