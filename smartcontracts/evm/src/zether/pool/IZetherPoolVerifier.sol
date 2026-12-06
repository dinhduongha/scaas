// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../IZetherToken.sol";

/// @title The pool verifier set (controller call 2; anonymity core spec ZAP-35 to ZAP-38, ZAP-70): one contract, the
///        key libraries linked into it. Its `verify` and key views (ZAP-9); the support probe comes with its task.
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

    /// ZAP-9's digest preimage of `circuitId`'s key, served from its key library's own words (the bytes `verify` uses).
    function keyBytes(uint8 circuitId) external view returns (bytes memory);

    /// The key library's own report of its key's digest: the deploy script's guard against accident, never the check.
    function keyDigest(uint8 circuitId) external view returns (bytes32);

    /// The release's pinned digest of `circuitId`'s key (`sha256` of its preimage), the one the token checks against.
    function POOL_KEY_DIGESTS(uint8 circuitId) external view returns (bytes32);

    /// The sha256 of the transcript the release's keys come from (ZAP-41).
    function POOL_TRANSCRIPT_SHA256() external view returns (bytes32);
}
