// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../IZetherToken.sol";

/// @title The pool verifier set (controller call 2; anonymity core spec ZAP-0035 to ZAP-0038, ZAP-0070): one contract, the
///        key libraries linked into it: `verify`, the key views (ZAP-0009) and the support probe (ZAP-0037). UNAUDITED.
interface IZetherPoolVerifier {
    /// A refused proof: a length other than its circuit's, a word `>= r`, a point a precompile refuses or the identity,
    /// `ζ` in the domain, a failed pairing.
    error BadProof();
    /// A precompile answered with another length than its output's ("success, empty" on a chain without it).
    error PrecompileMissing();

    /// Reverts `BadProof` or `PrecompileMissing` unless `proof` verifies for `circuitId`'s key over `publicInputs` and
    /// the committed columns `cCp` (ZAP-0064's order). A token passes the error on to its caller: a new one here needs its
    /// row in `CALLED` of `script/modules/face_errors.py`, so that the Zether faces declare it.
    function verify(
        uint8 circuitId,
        uint256[] calldata publicInputs,
        IZetherToken.G1[] calldata cCp,
        bytes calldata proof
    ) external view;

    /// ZAP-0009's digest preimage of `circuitId`'s key, served from its key library's own words (the bytes `verify` uses).
    function keyBytes(uint8 circuitId) external view returns (bytes memory);

    /// The key library's own report of its key's digest: the deploy script's guard against accident, never the check.
    function keyDigest(uint8 circuitId) external view returns (bytes32);

    /// The release's pinned digest of `circuitId`'s key (`sha256` of its preimage), the one the token checks against.
    function POOL_KEY_DIGESTS(uint8 circuitId) external view returns (bytes32);

    /// The sha256 of the transcript the release's keys come from (ZAP-0041).
    function POOL_TRANSCRIPT_SHA256() external view returns (bytes32);

    /// ZAP-0037: G1ADD, G1MSM and the pairing answer and refuse as EIP-2537 states. `false` is the chain's answer (a
    /// missing precompile, a wrong answer, a refusal call taken), never the gas: under `probeGas()`'s floor, or when a
    /// call that must succeed fails, it reverts `ProbeGasLow` (PWR-0002).
    function isSupportedOnThisChain() external view returns (bool);

    /// PWR-0002: the gas the probe needs: its bisected floor plus 10 %.
    function probeGas() external view returns (uint256);
}
