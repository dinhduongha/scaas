// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";

/// @title The PQZ pool's views and errors on the four PQZ kinds (PQP-0001, PQP-0002, PQP-0042). **UNAUDITED.**
interface IPqzPool {
    /// @notice `CUSTOM` on a `PRECOMPILE` token whose precompile answers op 15 with a word other than `POOL_SELFTEST`.
    error PoolUnsupportedOnThisChain();

    /// @notice PQP-0005: a pool token's env names no sink key pointer, or one whose data is not the expansion of this
    ///         chain's and set's seed.
    error PoolSinkKeyMismatch();

    /// @notice §6's first common check: the token has no pool (`poolOn()` false).
    error PoolDisabled();

    /// @notice §6's second common check: the struct's `token` is not this token.
    error PoolTokenMismatch();

    /// @notice §6's fourth common check: `block.number > validUntilBlock`. (The third is `IAdmin.ChainUidMismatch`.)
    error PoolExpired();

    /// @notice The resolved answer of PQP-0002, fixed at `initialize` for the token's life.
    function poolOn() external view returns (bool);

    /// @notice The pool field as created (`DEFAULT`'s all-zero fields are its defaults).
    function poolConfig() external view returns (IFactoryToken.PqzPoolConfig memory);

    /// @notice The pool constant `π` (PQP-0006), fixed at `initialize`; zero without a pool.
    function poolConstant() external view returns (uint256[6] memory);

    /// @notice PQP-0005: the sink id `POOL_SINK`, the sink key's pointer (0 without a pool) and the key's public seed of this
    ///         chain and set.
    function poolSink() external view returns (bytes32 sink, address pointer, bytes32 seed);

    /// @notice The pool's proof-system id: the set's pool id of `hashMatrix` (PQP-0003, PQP-0051); 0 without a pool.
    function poolPsid() external view returns (bytes32);

    /// @notice The hidden withdraw's form (PQP-0003): 1 merged, 2 two-step; 0 without a pool.
    function poolWithdrawForm() external view returns (uint8);

    /// @notice Where the association leaf is inserted under `CHAIN_DERIVED` (PQP-0003): 1 step 1, 2 step 2; 0 otherwise.
    function poolAssocStep() external view returns (uint8);
}
