// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../../../../src/zether/IZetherToken.sol";
import {ZetherPoolVerifier} from "../../../../src/zether/pool/ZetherPoolVerifier.sol";
import {PoolTestKeys} from "./PoolTestKeys.sol";

/// FORGE-ONLY: the pool verifier over the test-SRS keys, its precompile addresses constructor immutables (a twin with
/// an empty account or a costlier proxy in a precompile's place; L2 plan Task 7). UNAUDITED.
contract PoolVerifierTwin is ZetherPoolVerifier {
    address internal immutable G1ADD;
    address internal immutable G1MSM;
    address internal immutable PAIRING;

    constructor(address g1add, address g1msm, address pairing) {
        (G1ADD, G1MSM, PAIRING) = (g1add, g1msm, pairing);
    }

    function _keyBytes(uint8 circuitId) internal pure override returns (bytes memory) {
        return PoolTestKeys.keyBytes(circuitId);
    }

    function _g1AddAt() internal view override returns (address) {
        return G1ADD;
    }

    function _g1MsmAt() internal view override returns (address) {
        return G1MSM;
    }

    function _pairingAt() internal view override returns (address) {
        return PAIRING;
    }

    /// `payable`: its own transaction under `isolate = true`, for the gas pin.
    function verifyTx(
        uint8 circuitId,
        uint256[] calldata publicInputs,
        IZetherToken.G1[] calldata cCp,
        bytes calldata proof
    ) external payable {
        _verify(circuitId, publicInputs, cCp, proof);
    }

    function betaPreimage(
        uint8 circuitId,
        uint256[] calldata publicInputs,
        IZetherToken.G1[] calldata cCp,
        bytes calldata proof
    ) external pure returns (bytes memory) {
        return _betaPreimage(PoolTestKeys.keyBytes(circuitId), publicInputs, cCp, proof);
    }

    function header(uint64 domain, uint64 inputs) external pure returns (bytes32) {
        return _header(domain, inputs);
    }

    function g2Compressed(uint8 circuitId) external pure returns (bytes memory) {
        return _g2Compressed(PoolTestKeys.keyBytes(circuitId));
    }
}

/// FORGE-ONLY: a precompile behind a proxy that spends nine times the gas the precompile used (a chain pricing it ten
/// times higher), then answers as it did.
contract CostlyPrecompile {
    address internal immutable TARGET;

    constructor(address target) {
        TARGET = target;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        uint256 g = gasleft();
        (bool ok, bytes memory out) = TARGET.staticcall(input);
        uint256 burn = 9 * (g - gasleft());
        uint256 stop = gasleft() - burn;
        while (gasleft() > stop) {}
        if (!ok) revert();
        return out;
    }
}
