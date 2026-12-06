// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../IZetherToken.sol";

/// @title The pool verifier set (controller call 2; anonymity core spec ZAP-35 to ZAP-38, ZAP-70): one contract, the
///        key libraries linked into it. So far its `verify`; the key views and the support probe come with their tasks.
///        UNAUDITED.
interface IZetherPoolVerifier {
    /// A refused proof: a length other than its circuit's, a word `>= r`, a point a precompile refuses or the identity,
    /// `ζ` in the domain, a failed pairing.
    error BadProof();
    /// A precompile answered with another length than its output's ("success, empty" on a chain without it).
    error PrecompileMissing();

    /// Reverts `BadProof` or `PrecompileMissing` unless `proof` verifies for `circuitId`'s key over `publicInputs` and
    /// the committed columns `cCp` (ZAP-64's order).
    function verify(
        uint8 circuitId,
        uint256[] calldata publicInputs,
        IZetherToken.G1[] calldata cCp,
        bytes calldata proof
    ) external view;
}
