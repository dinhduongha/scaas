// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {G1Bls12381} from "../../../src/zether/ZetherCurves.sol";

/// @notice What the suites of the second auditor's verifiers share (spec 2026-12-27-second-auditor, plan Z4): reading the
///         `aud2_*` vector files, and the lines of a relation computed one by one, apart from the verifier under test.
abstract contract Aud2Vectors is Test {
    using stdJson for string;

    uint256 constant P = 128;
    uint256 constant R = G1Bls12381.R;

    /// The lines of one proof: each one's name with its leg (`E3_0`) and what it leaves, `O` when it holds.
    string[] internal names;
    bytes[] internal left;

    function _k(string memory a, uint256 i, string memory b) internal pure returns (string memory) {
        return string.concat(a, "[", vm.toString(i), "]", b);
    }

    /// The entries of the array at `path`.
    function _count(string memory j, string memory path) internal view returns (uint256 n) {
        while (vm.keyExistsJson(j, _k(path, n, ""))) {
            ++n;
        }
    }

    function _pair(string memory j, string memory at) internal pure returns (bytes memory st, bytes memory pr) {
        st = j.readBytes(string.concat(at, ".statement"));
        pr = j.readBytes(string.concat(at, ".proof"));
    }

    function _same(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function _cut(bytes memory b, uint256 off, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; i += 32) {
            assembly ("memory-safe") { mstore(add(add(out, 32), i), mload(add(add(b, 32), add(off, i)))) }
        }
    }

    function _word(bytes memory b, uint256 off) internal pure returns (uint256 w) {
        assembly ("memory-safe") { w := mload(add(add(b, 32), off)) }
    }

    function _isO(bytes memory p) internal pure returns (bool) {
        return keccak256(p) == keccak256(new bytes(P));
    }

    function _leg(string memory name, uint256 j) internal pure returns (string memory) {
        return string.concat(name, "_", vm.toString(j));
    }

    function _mul(bytes memory p, uint256 s) internal view returns (bytes memory) {
        uint256[] memory sc = new uint256[](1);
        sc[0] = s;
        return G1Bls12381.msm(p, sc);
    }

    /// `name`: [z0]p0 + [z1]p1 − [c]x − a.
    function _line(
        string memory name,
        bytes[2] memory p,
        uint256[2] memory z,
        bytes memory x,
        uint256 c,
        bytes memory a
    ) internal {
        uint256[] memory sc = new uint256[](4);
        (sc[0], sc[1], sc[2], sc[3]) = (z[0], z[1], R - c, R - 1);
        names.push(name);
        left.push(G1Bls12381.msm(bytes.concat(p[0], p[1], x, a), sc));
    }

    /// The indices of the lines that do not hold.
    function _broken() internal view returns (uint256[] memory b) {
        b = new uint256[](left.length);
        uint256 n;
        for (uint256 i; i < left.length; ++i) {
            if (!_isO(left[i])) b[n++] = i;
        }
        assembly ("memory-safe") { mstore(b, n) }
    }
}
