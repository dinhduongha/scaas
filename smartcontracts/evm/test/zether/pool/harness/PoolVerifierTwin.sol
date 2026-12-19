// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../../../../src/zether/IZetherToken.sol";
import {ZetherPoolVerifier} from "../../../../src/zether/pool/ZetherPoolVerifier.sol";
import {PoolTestKeys} from "./PoolTestKeys.sol";

/// FORGE-ONLY: the pool verifier over the test-SRS keys, its precompile addresses constructor immutables (a twin with
/// an empty account or a costlier proxy in a precompile's place; L2 plan Task 7). Its pinned digests are the test
/// keys'. UNAUDITED.
contract PoolVerifierTwin is ZetherPoolVerifier {
    address internal immutable G1ADD;
    address internal immutable G1MSM;
    address internal immutable PAIRING;

    constructor(address g1add, address g1msm, address pairing) {
        (G1ADD, G1MSM, PAIRING) = (g1add, g1msm, pairing);
    }

    function _keyBytes(uint8 circuitId) internal view virtual override returns (bytes memory) {
        return PoolTestKeys.keyBytes(circuitId);
    }

    function _keyDigest(uint8 circuitId) internal view virtual override returns (bytes32) {
        return PoolTestKeys.keyDigest(circuitId);
    }

    function POOL_KEY_DIGESTS(uint8 circuitId) external view virtual override returns (bytes32) {
        return PoolTestKeys.keyDigest(circuitId);
    }

    /// No transcript: the test SRS is seeded, not a ceremony's.
    function POOL_TRANSCRIPT_SHA256() external pure virtual override returns (bytes32) {
        return 0;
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

    function probeFloor() external view returns (uint256) {
        return _probeFloor();
    }
}

/// FORGE-ONLY: the verifier set with its probe floor a constructor value (0 to bisect it; L2 plan Task 11).
contract PoolProbeTwin is PoolVerifierTwin {
    uint256 internal immutable FLOOR;

    constructor(address g1add, address g1msm, address pairing, uint256 floor) PoolVerifierTwin(g1add, g1msm, pairing) {
        FLOOR = floor;
    }

    function _probeFloor() internal view override returns (uint256) {
        return FLOOR;
    }
}

/// FORGE-ONLY: the pairing precompile behind a proxy that, by `MODE`, also takes a pair whose G1 is off the subgroup
/// (1) or whose G2 is (2); 0 takes only what the precompile takes.
contract LaxPairing {
    uint8 internal immutable MODE;

    constructor(uint8 mode) {
        MODE = mode;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        if (MODE != 0 && input.length == 384) {
            (bool g1ok,) = address(0x0c).staticcall{gas: 50_000}(abi.encodePacked(input[:128], uint256(1)));
            if (MODE == 1 && !g1ok) return abi.encode(uint256(1));
            if (MODE == 2 && g1ok) {
                (bool ok, bytes memory out) = address(0x0f).staticcall{gas: 100_000}(input);
                return ok ? out : abi.encode(uint256(1));
            }
        }
        (bool ok2, bytes memory out2) = address(0x0f).staticcall(input);
        if (!ok2) revert();
        return out2;
    }
}

/// FORGE-ONLY (review S-8): a G1MSM that checks an input's length only (a multiple of 160 bytes) and no subgroup: the
/// chain's precompile answers what it takes, and an input it refuses is answered with the point at infinity.
contract LaxMsm {
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length == 0 || input.length % 160 != 0) revert();
        (bool ok, bytes memory out) = address(0x0c).staticcall(input);
        return ok ? out : new bytes(128);
    }
}

/// FORGE-ONLY: the test-key verifier set with a key library's place taken (L2 plan Task 9): `pin` sets another pinned
/// digest, `serve` another key's bytes, `report` another library report.
contract PoolKeySetTwin is PoolVerifierTwin {
    mapping(uint8 => bytes) internal served;
    mapping(uint8 => bytes32) internal reported;
    mapping(uint8 => bytes32) internal pinned;

    constructor() PoolVerifierTwin(address(0x0b), address(0x0c), address(0x0f)) {}

    function serve(uint8 circuitId, bytes calldata preimage) external {
        served[circuitId] = preimage;
    }

    function report(uint8 circuitId, bytes32 digest) external {
        reported[circuitId] = digest;
    }

    function pin(uint8 circuitId, bytes32 digest) external {
        pinned[circuitId] = digest;
    }

    function _keyBytes(uint8 circuitId) internal view override returns (bytes memory) {
        bytes memory b = served[circuitId];
        return b.length != 0 ? b : PoolTestKeys.keyBytes(circuitId);
    }

    function _keyDigest(uint8 circuitId) internal view override returns (bytes32) {
        bytes32 d = reported[circuitId];
        return d != 0 ? d : PoolTestKeys.keyDigest(circuitId);
    }

    function POOL_KEY_DIGESTS(uint8 circuitId) external view override returns (bytes32) {
        bytes32 d = pinned[circuitId];
        return d != 0 ? d : PoolTestKeys.keyDigest(circuitId);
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
