// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {PoolVerifierTwin, CostlyPrecompile} from "./harness/PoolVerifierTwin.sol";

/// @notice zether-pool L2 Task 7 (ZAP-0035, ZAP-0036, ZAP-0037, ZAP-0070): the PLONK verifier on the circuits without a
///         committed value, over L0's test-SRS proofs. UNAUDITED.
contract PoolPlonkTest is Test {
    /// Measured (old: the spike's 487,432, its own key of domain 2^13 and six inputs; this verify reads circuit 0's key
    /// of domain 2^14 and seven inputs as its digest preimage, forwards all gas, and adds the G1ADD form of `A`).
    uint256 constant GAS_VERIFY = 537_948;
    uint256 constant CAP = 30_000_000; // a refused EIP-2537 input burns what it was given
    PoolVerifierTwin v;
    string proofs;
    string forged;
    string points;
    IZetherToken.G1[] none;

    function setUp() public {
        v = new PoolVerifierTwin(address(0x0b), address(0x0c), address(0x0f));
        string memory dir = string.concat(vm.projectRoot(), "/../vectors/zether-pool/");
        proofs = vm.readFile(string.concat(dir, "proofs.json"));
        forged = vm.readFile(string.concat(dir, "forged.json"));
        points = vm.readFile(string.concat(dir, "points.json"));
    }

    function _row(uint8 c) internal view returns (uint256[] memory pub, bytes memory proof) {
        string memory k = string.concat(".rows[", vm.toString(c), "]");
        assertEq(vm.parseJsonUint(proofs, string.concat(k, ".circuitId")), c);
        bytes32[] memory p = vm.parseJsonBytes32Array(proofs, string.concat(k, ".public"));
        pub = new uint256[](p.length);
        for (uint256 i; i < p.length; ++i) {
            pub[i] = uint256(p[i]);
        }
        proof = vm.parseJsonBytes(proofs, string.concat(k, ".proof"));
    }

    function _forged(string memory name, uint8 c) internal view returns (uint256[] memory pub, bytes memory proof) {
        for (uint256 i; i < 7; ++i) {
            string memory k = string.concat(".rows[", vm.toString(i), "]");
            if (
                keccak256(bytes(vm.parseJsonString(forged, string.concat(k, ".name")))) == keccak256(bytes(name))
                    && vm.parseJsonUint(forged, string.concat(k, ".circuitId")) == c
            ) {
                bytes32[] memory p = vm.parseJsonBytes32Array(forged, string.concat(k, ".public"));
                pub = new uint256[](p.length);
                for (uint256 j; j < p.length; ++j) {
                    pub[j] = uint256(p[j]);
                }
                return (pub, vm.parseJsonBytes(forged, string.concat(k, ".proof")));
            }
        }
        revert("no such forged row");
    }

    function _put(bytes memory proof, uint256 at, bytes memory pt) internal pure returns (bytes memory q) {
        q = bytes.concat(proof);
        for (uint256 i; i < 128; ++i) {
            q[at + i] = pt[i];
        }
    }

    function test_acceptsProofRows() public view {
        uint8[6] memory ids = [0, 2, 4, 6, 16, 17];
        for (uint256 i; i < 6; ++i) {
            (uint256[] memory pub, bytes memory proof) = _row(ids[i]);
            v.verify(ids[i], pub, none, proof);
        }
    }

    /// The header at 32- and 64-bit values (a `usize` header of 4-byte counts would differ at the second), and the
    /// compressed `[β]_2` the transcript absorbs.
    function test_transcriptHeaderEqualsVector() public view {
        string memory t = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether-pool/transcripts.json"));
        for (uint256 i; i < 2; ++i) {
            string memory k = string.concat(".plonkHeader[", vm.toString(i), "]");
            assertEq(vm.parseJsonUint(t, string.concat(k, ".fieldBits")), 255);
            assertEq(
                v.header(
                    uint64(vm.parseJsonUint(t, string.concat(k, ".domain"))),
                    uint64(vm.parseJsonUint(t, string.concat(k, ".inputs")))
                ),
                vm.parseJsonBytes32(t, string.concat(k, ".header"))
            );
        }
        for (uint256 i; i < 2; ++i) {
            string memory k = string.concat(".beta[", vm.toString(i), "]");
            uint8 c = uint8(vm.parseJsonUint(t, string.concat(k, ".circuitId")));
            assertEq(v.g2Compressed(c), vm.parseJsonBytes(t, string.concat(k, ".srsG2Compressed")), "[beta]_2");
        }
    }

    /// ZAP-0036: `nf + r` hashed raw while the arithmetic reduces it; live without the check (L0's reference).
    function test_refusesAliasNullifier() public {
        uint8[2] memory ids = [16, 0];
        for (uint256 i; i < 2; ++i) {
            (uint256[] memory pub, bytes memory proof) = _forged("aliasNullifier", ids[i]);
            vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
            v.verify(ids[i], pub, none, proof);
        }
    }

    function test_refusesAliasPermNext() public {
        (uint256[] memory pub, bytes memory proof) = _forged("aliasPermNext", 16);
        vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
        v.verify(16, pub, none, proof);
    }

    /// Each defect at each of the 13 PLONK point positions: `BadProof`; the row itself (the control) verifies.
    function test_refusesPointFixtures() public {
        (uint256[] memory pub, bytes memory proof) = _row(0);
        v.verify(0, pub, none, proof);
        string[4] memory bad = ["offCurve", "offSubgroup", "coordGeP", "identity"];
        for (uint256 d; d < 4; ++d) {
            bytes memory pt = vm.parseJsonBytes(points, string.concat(".g1.", bad[d]));
            assertEq(pt.length, 128);
            for (uint256 at; at < 1664; at += 128) {
                vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
                v.verify{gas: CAP}(0, pub, none, _put(proof, at, pt));
            }
        }
    }

    /// ZAP-0036's identity, which EIP-2537 accepts as a valid input: refused before any precompile call, so at each point
    /// position the refusal costs less than one G1MSM of `B` (32 points, about 200,000 gas) would.
    function test_identityRefusedBeforePrecompiles() public {
        (uint256[] memory pub, bytes memory proof) = _row(0);
        bytes memory o = vm.parseJsonBytes(points, ".g1.identity");
        for (uint256 at; at < 1664; at += 128) {
            bytes memory q = _put(proof, at, o);
            uint256 g = gasleft();
            try v.verify{gas: CAP}(0, pub, none, q) {
                revert("accepted");
            } catch (bytes memory err) {
                assertEq(bytes4(err), IZetherPoolVerifier.BadProof.selector);
            }
            assertLt(g - gasleft(), 150_000, "refused before the G1MSM");
        }
    }

    /// `open`, the operand of the G1ADD that forms `A`, off the subgroup: refused (it is an input of `B`'s G1MSM).
    function test_g1AddOnlyPointThroughMsm() public {
        (uint256[] memory pub, bytes memory proof) = _row(0);
        bytes memory pt = vm.parseJsonBytes(points, ".g1.offSubgroup");
        vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
        v.verify{gas: CAP}(0, pub, none, _put(proof, 1408, pt));
    }

    function test_wrongLength() public {
        (uint256[] memory pub, bytes memory proof) = _row(0);
        bytes memory short = new bytes(1983);
        for (uint256 i; i < 1983; ++i) {
            short[i] = proof[i];
        }
        vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
        v.verify(0, pub, none, short);
        vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
        v.verify(0, pub, none, bytes.concat(proof, hex"00"));
        IZetherToken.G1[] memory one = new IZetherToken.G1[](1);
        vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
        v.verify(0, pub, one, proof);
    }

    /// Each precompile an empty account in turn ("success, empty"): `PrecompileMissing`, never accepted.
    function test_precompileEmptyAnswer() public {
        (uint256[] memory pub, bytes memory proof) = _row(0);
        address e = address(0xE0E0);
        PoolVerifierTwin[3] memory t = [
            new PoolVerifierTwin(e, address(0x0c), address(0x0f)),
            new PoolVerifierTwin(address(0x0b), e, address(0x0f)),
            new PoolVerifierTwin(address(0x0b), address(0x0c), e)
        ];
        for (uint256 i; i < 3; ++i) {
            vm.expectRevert(IZetherPoolVerifier.PrecompileMissing.selector);
            t[i].verify(0, pub, none, proof);
        }
    }

    /// No fixed gas bound: the verify passes where every precompile costs ten times more.
    function test_forwardsAllGas() public {
        (uint256[] memory pub, bytes memory proof) = _row(0);
        PoolVerifierTwin t = new PoolVerifierTwin(
            address(new CostlyPrecompile(address(0x0b))),
            address(new CostlyPrecompile(address(0x0c))),
            address(new CostlyPrecompile(address(0x0f)))
        );
        t.verify(0, pub, none, proof);
    }

    function test_gas_verify() public {
        (uint256[] memory pub, bytes memory proof) = _row(0);
        v.verifyTx(0, pub, none, proof);
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("verify transaction gas, circuit 0", g.gasTotalUsed);
        assertEq(g.gasTotalUsed, GAS_VERIFY, "verify gas pin");
    }
}
