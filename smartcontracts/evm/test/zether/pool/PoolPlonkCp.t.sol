// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {PoolVerifierTwin} from "./harness/PoolVerifierTwin.sol";

/// @notice zether-pool L2 Task 8 (ZAP-38, ZAP-64's order, §10's proof lengths): the commit-and-prove column in the
///         PLONK verifier, over L0's test-SRS proofs. UNAUDITED.
contract PoolPlonkCpTest is Test {
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 constant CAP = 30_000_000;
    PoolVerifierTwin v;
    string proofs;
    string forged;
    string points;
    string sigma;

    function setUp() public {
        v = new PoolVerifierTwin(address(0x0b), address(0x0c), address(0x0f));
        string memory dir = string.concat(vm.projectRoot(), "/../vectors/zether-pool/");
        proofs = vm.readFile(string.concat(dir, "proofs.json"));
        forged = vm.readFile(string.concat(dir, "forged.json"));
        points = vm.readFile(string.concat(dir, "points.json"));
        sigma = vm.readFile(string.concat(dir, "sigma.json"));
    }

    function _g1(bytes memory b) internal pure returns (IZetherToken.G1 memory g) {
        require(b.length == 128, "G1");
        assembly ("memory-safe") {
            mstore(g, mload(add(b, 32)))
            mstore(add(g, 32), mload(add(b, 64)))
            mstore(add(g, 64), mload(add(b, 96)))
            mstore(add(g, 96), mload(add(b, 128)))
        }
    }

    function _words(string memory j, string memory k) internal pure returns (uint256[] memory w) {
        bytes32[] memory p = vm.parseJsonBytes32Array(j, k);
        w = new uint256[](p.length);
        for (uint256 i; i < p.length; ++i) {
            w[i] = uint256(p[i]);
        }
    }

    /// A row's public inputs and columns in ZAP-64's order: `cCpW` (8-15), then `link.cCp` (odd withdraws); the
    /// deposit's `cCp`, its public `leaf, label, D mod r`.
    function _at(string memory j, string memory k, uint8 c)
        internal
        pure
        returns (uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof)
    {
        proof = vm.parseJsonBytes(j, string.concat(k, ".proof"));
        if (c == 18) {
            pub = new uint256[](3);
            pub[0] = vm.parseJsonUint(j, string.concat(k, ".leaf"));
            pub[1] = vm.parseJsonUint(j, string.concat(k, ".label"));
            pub[2] = vm.parseJsonUint(j, string.concat(k, ".D")) % R;
            cols = new IZetherToken.G1[](1);
            cols[0] = _g1(vm.parseJsonBytes(j, string.concat(k, ".cCp")));
            return (pub, cols, proof);
        }
        pub = _words(j, string.concat(k, ".public"));
        bool hidden = c >= 8 && c < 16;
        bool link = c < 16 && c % 2 == 1;
        cols = new IZetherToken.G1[]((hidden ? 1 : 0) + (link ? 1 : 0));
        if (hidden) cols[0] = _g1(vm.parseJsonBytes(j, string.concat(k, ".credit.cCpW")));
        if (link) cols[cols.length - 1] = _g1(vm.parseJsonBytes(j, string.concat(k, ".link.cCp")));
    }

    function _row(uint8 c) internal view returns (uint256[] memory, IZetherToken.G1[] memory, bytes memory) {
        string memory k = string.concat(".rows[", vm.toString(c), "]");
        assertEq(vm.parseJsonUint(proofs, string.concat(k, ".circuitId")), c);
        return _at(proofs, k, c);
    }

    function _forged(string memory name, uint8 c)
        internal
        view
        returns (uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof)
    {
        for (uint256 i; i < 7; ++i) {
            string memory k = string.concat(".rows[", vm.toString(i), "]");
            if (
                keccak256(bytes(vm.parseJsonString(forged, string.concat(k, ".name")))) == keccak256(bytes(name))
                    && vm.parseJsonUint(forged, string.concat(k, ".circuitId")) == c
            ) {
                proof = vm.parseJsonBytes(forged, string.concat(k, ".proof"));
                pub = _words(forged, string.concat(k, ".public"));
                if (c == 1) {
                    cols = new IZetherToken.G1[](1);
                    cols[0] = _g1(vm.parseJsonBytes(forged, string.concat(k, ".link.cCp")));
                } else {
                    bytes[] memory p = vm.parseJsonBytesArray(forged, string.concat(k, ".cCp"));
                    cols = new IZetherToken.G1[](p.length);
                    for (uint256 j; j < p.length; ++j) {
                        cols[j] = _g1(p[j]);
                    }
                }
                return (pub, cols, proof);
            }
        }
        revert("no such forged row");
    }

    function test_acceptsColumnRows() public view {
        uint8[13] memory ids = [1, 3, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 18];
        for (uint256 i; i < 13; ++i) {
            (uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof) = _row(ids[i]);
            v.verify(ids[i], pub, cols, proof);
        }
    }

    /// The bytes before `β` (state 0, the key part, the public words, the wires, then the columns) and `β` itself, for
    /// circuit 18 (one column) and circuit 9 (two; `sigma.json`'s withdraw).
    function test_betaPreimageEqualsVector() public view {
        string memory t = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether-pool/transcripts.json"));
        for (uint256 i; i < 2; ++i) {
            string memory k = string.concat(".beta[", vm.toString(i), "]");
            uint8 c = uint8(vm.parseJsonUint(t, string.concat(k, ".circuitId")));
            (uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof) =
                c == 18 ? _row(18) : _at(sigma, ".withdraw", c);
            bytes memory pre = v.betaPreimage(c, pub, cols, proof);
            assertEq(pre, vm.parseJsonBytes(t, string.concat(k, ".preimage")), "the beta preimage");
            assertEq(uint256(keccak256(pre)) % R, vm.parseJsonUint(t, string.concat(k, ".beta")), "beta");
        }
    }

    function test_refusesAliasCpEval() public {
        (uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof) = _forged("aliasCpEval", 18);
        vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
        v.verify(18, pub, cols, proof);
    }

    /// ZAP-38 condition 1 (Codex B-11): a column the opening does not batch.
    function test_refusesCpNotOpened() public {
        (uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof) = _forged("forgedCpNotOpened", 18);
        vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
        v.verify(18, pub, cols, proof);
    }

    /// The control: L0 makes `forgedCpOnPublicRow` accepted by the PLONK reference alone, so this standalone verifier
    /// accepts it; its refusal is Task 10's (`BadOpeningPok`) and the entry's on circuit 1 (Task 21, `BadAuditorLink`).
    function test_cpOnPublicRow_acceptedByPlonkAlone() public view {
        (uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof) = _forged("forgedCpOnPublicRow", 1);
        v.verify(1, pub, cols, proof);
    }

    function test_columnOrderMatters() public {
        (uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof) = _row(15);
        v.verify(15, pub, cols, proof);
        (cols[0], cols[1]) = (cols[1], cols[0]);
        vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
        v.verify(15, pub, cols, proof);
    }

    /// A column count other than the key's, the proof at the length of the count supplied (so only the count check
    /// can refuse it early): `BadProof` before any precompile, for a point given to circuit 0, none to circuit 18 and
    /// three to circuit 9.
    function test_wrongColumnCount() public {
        (uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof) = _row(18);
        (uint256[] memory pub0,, bytes memory proof0) = _row(0);
        _refusedEarly(0, pub0, cols, bytes.concat(proof0, new bytes(32)));
        _refusedEarly(18, pub, new IZetherToken.G1[](0), _trim(proof, 32));
        (pub, cols, proof) = _row(9);
        IZetherToken.G1[] memory three = new IZetherToken.G1[](3);
        (three[0], three[1], three[2]) = (cols[0], cols[1], cols[1]);
        _refusedEarly(9, pub, three, bytes.concat(proof, new bytes(32)));
    }

    function _trim(bytes memory b, uint256 n) internal pure returns (bytes memory t) {
        t = new bytes(b.length - n);
        for (uint256 i; i < t.length; ++i) {
            t[i] = b[i];
        }
    }

    function _refusedEarly(uint8 c, uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof) internal {
        uint256 g = gasleft();
        try v.verify{gas: CAP}(c, pub, cols, proof) {
            revert("accepted");
        } catch (bytes memory err) {
            assertEq(bytes4(err), IZetherPoolVerifier.BadProof.selector);
        }
        assertLt(g - gasleft(), 150_000, "refused before the G1MSM");
    }

    /// Each defect as a column point, on circuit 18 and in each position of circuit 9.
    function test_cCpPointFixtures() public {
        string[4] memory bad = ["offCurve", "offSubgroup", "coordGeP", "identity"];
        (uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof) = _row(9);
        (uint256[] memory pub18, IZetherToken.G1[] memory cols18, bytes memory proof18) = _row(18);
        for (uint256 d; d < 4; ++d) {
            IZetherToken.G1 memory p = _g1(vm.parseJsonBytes(points, string.concat(".g1.", bad[d])));
            for (uint256 at; at < 2; ++at) {
                IZetherToken.G1 memory keep = cols[at];
                cols[at] = p;
                vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
                v.verify{gas: CAP}(9, pub, cols, proof);
                cols[at] = keep;
            }
            cols18[0] = p;
            vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
            v.verify{gas: CAP}(18, pub18, cols18, proof18);
        }
    }

    /// §10: 1,984 B plus 32 per column, each circuit's row at its length and one byte either side refused.
    function test_lengthsPerCircuit() public {
        for (uint8 c; c < 19; ++c) {
            (uint256[] memory pub, IZetherToken.G1[] memory cols, bytes memory proof) = _row(c);
            assertEq(proof.length, 1984 + 32 * cols.length, "the length");
            vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
            v.verify(c, pub, cols, _trim(proof, 1));
            vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
            v.verify(c, pub, cols, bytes.concat(proof, hex"00"));
        }
    }
}
