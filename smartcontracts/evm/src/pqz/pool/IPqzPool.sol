// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";

/// @title The PQZ pool's views and errors on the four PQZ kinds (PQP-0001, PQP-0002, PQP-0042). **UNAUDITED.**
interface IPqzPool {
    /// @notice `CUSTOM` on a `PRECOMPILE` token whose precompile answers op 15 with a word other than `POOL_SELFTEST`.
    error PoolUnsupportedOnThisChain();

    /// @notice The resolved answer of PQP-0002, fixed at `initialize` for the token's life.
    function poolOn() external view returns (bool);

    /// @notice The pool field as created (`DEFAULT`'s all-zero fields are its defaults).
    function poolConfig() external view returns (IFactoryToken.PqzPoolConfig memory);
}
