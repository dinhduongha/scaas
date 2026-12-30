// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ZetherTranscript as T} from "./ZetherTranscript.sol";
import {G1Bls12381} from "./ZetherCurves.sol";

/// @title The Σ side of the merged check (zether.md §9.1, CTR-ZTH-0053) for the verifiers that are linked libraries: `ρ`, the
///        equations under its consecutive powers, and the points' digests a refusal compares. BLS12-381 only.
/// @notice **UNAUDITED.** `ZetherCurve`'s helpers under the same rules: a library cannot inherit them, and the built verifiers'
///         bytes do not move.
library ZetherFold {
    uint256 internal constant P = 128;
    uint256 internal constant R = G1Bls12381.R;
    /// @dev The digest of the point at infinity (128 zero bytes).
    bytes32 internal constant O = 0x012893657d8eb2efad4de0a91bcd0e39ad9837745dec3ea923737ea803fc8e3d;
    // the generators' slots; the caller's points follow the inner-product verifier's own
    uint256 internal constant SLOT_G = 0;
    uint256 internal constant SLOT_HB = 1;

    struct Fold {
        bytes32 st; // the transcript after the challenge
        uint256 c;
        uint256 rho;
        uint256 w; // the weight of the next equation
        uint256[] f; // one scalar per slot
    }

    /// @dev Draws the challenge under `label` from `st`, then `ρ` from a fork that absorbs `rest`: with every byte of the proof in
    ///      `st` or `rest`, the prover chooses nothing after the weights. False when the challenge is 0.
    function open(Fold memory x, bytes32 st, string memory label, bytes memory rest) internal pure returns (bool) {
        (x.st, x.c) = T.challenge(st, label, R);
        (, x.rho) = T.challenge(T.absorb(x.st, "fold.proof", rest), "fold.rho", R);
        x.w = 1;
        return x.c != 0;
    }

    /// @dev `f[slot] += w·s` mod `r`.
    function term(Fold memory x, uint256 slot, uint256 s) internal pure {
        x.f[slot] = addmod(x.f[slot], mulmod(x.w, s, R), R);
    }

    /// @dev The next equation starts: the next power of `ρ`.
    function next(Fold memory x) internal pure {
        x.w = mulmod(x.w, x.rho, R);
    }

    /// @dev One whole equation `Σ_{i<k} [s_i] slot_i = O`.
    function eq(Fold memory x, uint256[4] memory slots, uint256[4] memory s, uint256 k) internal pure {
        for (uint256 i; i < k; ++i) {
            term(x, slots[i], s[i]);
        }
        next(x);
    }

    /// @dev `n` words of `b` from `off`, each a scalar `< r`; false otherwise.
    function scalars(bytes calldata b, uint256 off, uint256 n) internal pure returns (uint256[] memory z, bool ok) {
        z = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            z[i] = uint256(bytes32(b[off + 32 * i:]));
            if (z[i] >= R) return (z, false);
        }
        return (z, true);
    }

    /// @dev The digest of each point of `pts`: equal exactly when the points' bytes are, `O` for the identity. An encoding of
    ///      a point that is not its canonical one never verifies (the precompile refuses it).
    function digests(bytes memory pts) internal pure returns (bytes32[] memory h) {
        h = new bytes32[](pts.length / P);
        for (uint256 i; i < h.length; ++i) {
            assembly ("memory-safe") {
                mstore(add(add(h, 32), mul(i, 32)), keccak256(add(add(pts, 32), mul(i, 128)), 128))
            }
        }
    }
}
