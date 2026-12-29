// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {Vm} from "forge-std/Vm.sol";
import {IZetherVerifier, IZetherInnerProductVerifier} from "../../src/zether/IZetherVerifier.sol";
import {ZetherInnerProductVerifierBls12381, ZetherTransferVerifierBls12381} from "../../src/zether/ZetherVerifier.sol";
import {
    IZetherTaxInnerProductVerifier,
    ZetherTaxInnerProductVerifierBls12381
} from "../../src/zether/ZetherTaxInnerProduct.sol";
import {ZetherTranscript as T} from "../../src/zether/ZetherTranscript.sol";
import {G1Bls12381} from "../../src/zether/ZetherCurves.sol";

/// @notice The taxed inner-product verifier (spec 2026-12-22-zether-taxed-payment ZTX-0013, ZTX-0025): the second
///         store and the 128-wide list in ZTX-0013's slot order, range proofs of `tax_proofs.json` at 64 and 128 bits
///         each alone and folded on their commitments' terms, and the built instance unchanged. UNAUDITED code.
contract ZetherTaxIpaTest is Test {
    using stdJson for string;

    string constant VEC = "../vectors/zether/";
    string constant BUILT = "test/vectors/zether/";
    uint256 constant P = 128;
    uint256 constant R = G1Bls12381.R;
    uint256 constant PPM = 1_000_000;

    IZetherInnerProductVerifier ip;
    IZetherTaxInnerProductVerifier tip;

    function setUp() public {
        ip = new ZetherInnerProductVerifierBls12381();
        tip = new ZetherTaxInnerProductVerifierBls12381(ip);
    }

    // ------------------------------------------------------------------ helpers

    function _at(bytes memory b, uint256 off, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = b[off + i];
        }
    }

    function _pt(bytes memory b, uint256 i) internal pure returns (bytes memory) {
        return _at(b, i * P, P);
    }

    /// A row of `tax_proofs.json` without a fee leg (`M = 2`): the state before its first range proof, and its points
    /// `V_0`, `V_1`, `V_b`. Range proofs from byte 2,368: `(6 + 5M)P` points, `(4 + 3M)` words.
    struct Row {
        bytes statement;
        bytes proof;
        bytes32 st;
        bytes v0;
        bytes v1;
        bytes vb;
    }

    uint256 constant SIGMA = 16 * P; // (6 + 5·2)P
    uint256 constant RANGES = SIGMA + 10 * 32;
    uint256 constant BP64 = 2208;
    uint256 constant BP128 = 2464;

    function _row(uint256 i) internal view returns (Row memory w) {
        string memory j = vm.readFile(string.concat(VEC, "tax_proofs.json"));
        string memory k = string.concat(".rows[", vm.toString(i), "]");
        w.statement = j.readBytes(string.concat(k, ".statement"));
        w.proof = j.readBytes(string.concat(k, ".proof"));
        assertFalse(j.readBool(string.concat(k, ".feeLeg")), "a row without a fee leg");
        bytes32 st = T.absorb(T.init(), "statement", w.statement);
        st = T.absorb(st, "sigma.commit", _at(w.proof, 0, SIGMA));
        (st,) = T.challenge(st, "sigma.c", R);
        w.st = st;
        (w.vb, w.v0, w.v1) = (_pt(w.proof, 0), _pt(w.proof, 6), _pt(w.proof, 11));
    }

    function _msm3(bytes memory a, bytes memory b, uint256 sa, uint256 sb, uint256 sg)
        internal
        view
        returns (bytes memory)
    {
        uint256[] memory sc = new uint256[](3);
        (sc[0], sc[1], sc[2]) = (sa, sb, sg);
        return G1Bls12381.msm(bytes.concat(a, b, G1Bls12381.generator()), sc);
    }

    // ------------------------------------------------------------------ generators

    /// tax_generators_slot_order (forge): the 128-wide list rebuilt from the two stores equals the derivation index by
    /// index (`generators_bls12381.json`, `generators_ext_bls12381.json`, both from the derivation of zether.md §4); the
    /// 64-wide list is `G ‖` the built blob.
    function test_tax_generators_slot_order() public view {
        string memory b = vm.readFile(string.concat(BUILT, "generators_bls12381.json"));
        string memory e = vm.readFile(string.concat(VEC, "generators_ext_bls12381.json"));
        bytes[] memory G = b.readBytesArray(".G");
        bytes[] memory H = b.readBytesArray(".H");
        bytes[] memory Ge = e.readBytesArray(".G");
        bytes[] memory He = e.readBytesArray(".H");
        bytes memory w = tip.foldGenerators(128);
        assertEq(w.length, 259 * P, "259 slots");
        assertEq(_pt(w, 0), G1Bls12381.generator(), "G");
        assertEq(_pt(w, 1), b.readBytes(".h"), "Hb");
        assertEq(_pt(w, 2), b.readBytes(".U"), "U");
        for (uint256 i; i < 64; ++i) {
            assertEq(_pt(w, 3 + i), G[i], "G_i, i < 64");
            assertEq(_pt(w, 67 + i), Ge[i], "G_i, i >= 64");
            assertEq(_pt(w, 131 + i), H[i], "H_i, i < 64");
            assertEq(_pt(w, 195 + i), He[i], "H_i, i >= 64");
        }
        assertEq(tip.foldGenerators(64), bytes.concat(G1Bls12381.generator(), ip.generators()), "the 64-wide list");
        assertEq(tip.foldGenerators(32).length, 0, "no other width");
    }

    /// `blob_ext()` against `generators_ext_bls12381.json`, its pinned hash; the built blob read unchanged.
    function test_blobExt_againstVectors() public view {
        string memory e = vm.readFile(string.concat(VEC, "generators_ext_bls12381.json"));
        bytes[] memory Ge = e.readBytesArray(".G");
        bytes[] memory He = e.readBytesArray(".H");
        bytes memory x = tip.generatorsExt();
        assertEq(x.length, 16_384, "blob_ext 16,384 B");
        for (uint256 i; i < 64; ++i) {
            assertEq(_pt(x, i), Ge[i], "G_64+i");
            assertEq(_pt(x, 64 + i), He[i], "H_64+i");
        }
        assertEq(keccak256(x), e.readBytes32(".blobExtKeccak"), "blobExtKeccak");
        assertEq(keccak256(tip.generators()), e.readBytes32(".blobKeccak"), "blobKeccak");
        assertEq(tip.generatorStore(), ip.generatorStore(), "the built store");
        assertEq(tip.generatorStoreExt().code, bytes.concat(hex"00", x), "SSTORE2: 0x00 then blob_ext");
        assertEq(tip.proofSystemId(), ip.proofSystemId(), "the curve's id");
    }

    /// The constructor refuses an inner-product verifier of no contract.
    function test_refusesNoInnerProduct() public {
        vm.expectRevert();
        new ZetherTaxInnerProductVerifierBls12381(IZetherInnerProductVerifier(address(0xdead)));
    }

    /// The deploy's gas, logged, not asserted (ZTX-0025 "Constructor cost"): the CREATE in a call of its own, so
    /// `vm.lastCallGas()` is that transaction's regular gas (x 64/63 for the probe's call holding back 1/64), the
    /// EIP-8037 state gas apart; the built instance beside it.
    function test_deployCost_logged() public {
        CreateProbe probe = new CreateProbe();
        bytes[2] memory codes = [
            type(ZetherInnerProductVerifierBls12381).creationCode,
            abi.encodePacked(type(ZetherTaxInnerProductVerifierBls12381).creationCode, abi.encode(ip))
        ];
        string[2] memory names = ["built inner-product", "taxed inner-product"];
        for (uint256 i; i < 2; ++i) {
            address a = probe.deploy(codes[i]);
            Vm.Gas memory g = vm.lastCallGas();
            assertTrue(a != address(0), "deploys");
            console2.log(names[i], "deploy: regular gas", g.gasTotalUsed * 64 / 63);
            console2.log(names[i], "deploy: state gas (EIP-8037)", uint256(int256(g.gasStateUsed)));
            console2.log(names[i], "runtime bytes", a.code.length);
        }
    }

    // ------------------------------------------------------------------ proofs alone

    /// A 64-bit proof alone: row "T1 exact", proof 1 on `V_0 − [minAmt]G` (`minAmt = 0`). One changed byte, a 128 width
    /// and a short proof refused.
    function test_proof64_alone() public view {
        Row memory w = _row(0);
        bytes memory bp = _at(w.proof, RANGES, BP64);
        (bool ok,) = tip.verifyRange(w.st, 64, w.v0, bp);
        assertTrue(ok, "proof 1 alone");
        (ok,) = tip.verifyRange(w.st, 128, w.v0, bp);
        assertFalse(ok, "a 64-bit proof at width 128");
        bytes memory bad = _at(bp, 0, BP64);
        bad[BP64 - 1] ^= 0x01;
        (ok,) = tip.verifyRange(w.st, 64, w.v0, bad);
        assertFalse(ok, "a changed byte");
        (ok,) = tip.verifyRange(w.st, 64, w.v1, bp);
        assertFalse(ok, "another commitment");
        (ok,) = tip.verifyRange(w.st, 64, w.v0, _at(bp, 0, BP64 - 32));
        assertFalse(ok, "short");
    }

    /// A 128-bit proof alone: row "T2 without an upper rate" lists rows 1, 2, 4 at 64 bits and row 5 at 128
    /// (`V_Y = [10^6]V_1 − [ρ_lo]V_0 + [10^6 − 1 − 10^6·T_lo]G`, `T_lo = 0`). The first three on the running state, then
    /// row 5; at width 64 refused.
    function test_proof128_alone() public view {
        Row memory w = _row(2);
        bytes32 st = w.st;
        bool ok;
        bytes[3] memory vs = [w.v0, w.v1, w.vb];
        for (uint256 i; i < 3; ++i) {
            (ok, st) = tip.verifyRange(st, 64, vs[i], _at(w.proof, RANGES + i * BP64, BP64));
            assertTrue(ok, "rows 1, 2, 4");
        }
        bytes memory vy = _msm3(w.v1, w.v0, PPM, R - 80_000, PPM - 1);
        bytes memory bp = _at(w.proof, RANGES + 3 * BP64, BP128);
        (bool ok5,) = tip.verifyRange(st, 128, vy, bp);
        assertTrue(ok5, "row 5 alone at 128 bits");
        (ok5,) = tip.verifyRange(st, 64, vy, bp);
        assertFalse(ok5, "a 128-bit proof at width 64");
        (ok5,) = tip.verifyRange(st, 128, _msm3(w.v1, w.v0, PPM, R - 80_000, PPM), bp);
        assertFalse(ok5, "another constant");
    }

    // ------------------------------------------------------------------ the fold on terms

    function _foldRow2(Row memory w, uint256 g5)
        internal
        pure
        returns (IZetherTaxInnerProductVerifier.TaxFold memory f)
    {
        uint256 ext = 259; // a 128-bit proof: the wide list
        f.rho = 0x5EED;
        f.weight = 1;
        f.points = bytes.concat(w.v0, w.v1, w.vb);
        f.scalars = new uint256[](ext + 3);
        f.ranges = new IZetherTaxInnerProductVerifier.Range[](4);
        f.ranges[0] = _range(64, [ext, 0, 0], [uint256(1), 0, 0], 1);
        f.ranges[1] = _range(64, [ext + 1, 0, 0], [uint256(1), 0, 0], 1);
        f.ranges[2] = _range(64, [ext + 2, 0, 0], [uint256(1), 0, 0], 1);
        f.ranges[3] = _range(128, [ext + 1, ext, 0], [PPM, R - 80_000, g5], 3);
    }

    function _range(uint256 width, uint256[3] memory slots, uint256[3] memory coeffs, uint256 n)
        internal
        pure
        returns (IZetherTaxInnerProductVerifier.Range memory g)
    {
        g.width = width;
        g.slots = new uint256[](n);
        g.coeffs = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            (g.slots[i], g.coeffs[i]) = (slots[i], coeffs[i]);
        }
    }

    /// The four proofs of "T2 without an upper rate" in one fold, each commitment as terms on `V_0`, `V_1`, `V_b` and `G`
    /// (slot 0): accepted; a constant one off, a coefficient changed, a 64 width for the 128-bit proof, `ρ = 0` refused.
    function test_foldOnTerms() public view {
        Row memory w = _row(2);
        bytes memory proofs = _at(w.proof, RANGES, 3 * BP64 + BP128);
        IZetherTaxInnerProductVerifier.TaxFold memory f = _foldRow2(w, PPM - 1);
        assertTrue(tip.verifyFold(w.st, f, proofs), "the fold");
        assertFalse(tip.verifyFold(w.st, _foldRow2(w, PPM), proofs), "the constant one off");
        f = _foldRow2(w, PPM - 1);
        f.ranges[3].coeffs[0] = PPM + 1;
        assertFalse(tip.verifyFold(w.st, f, proofs), "a coefficient");
        f = _foldRow2(w, PPM - 1);
        f.ranges[3].width = 64;
        assertFalse(tip.verifyFold(w.st, f, proofs), "a 64 width for the 128-bit proof");
        f = _foldRow2(w, PPM - 1);
        f.rho = R;
        assertFalse(tip.verifyFold(w.st, f, proofs), "rho = 0 mod r");
        f = _foldRow2(w, PPM - 1);
        f.scalars = new uint256[](131 + 3);
        assertFalse(tip.verifyFold(w.st, f, proofs), "the 64-wide layout for a 128-bit proof");
    }

    /// A list with no 128-bit proof folds over the 64-wide list (controller call 1): "T1 exact", its five proofs at 64
    /// bits (rows 1, 2, 4, 5, 6), on the 131-slot layout.
    function test_foldNarrow() public view {
        Row memory w = _row(0);
        uint256 ext = 131;
        IZetherTaxInnerProductVerifier.TaxFold memory f;
        f.rho = 0x5EED;
        f.weight = 1;
        f.points = bytes.concat(w.v0, w.v1, w.vb);
        f.scalars = new uint256[](ext + 3);
        f.ranges = new IZetherTaxInnerProductVerifier.Range[](5);
        f.ranges[0] = _range(64, [ext, 0, 0], [uint256(1), 0, 0], 1);
        f.ranges[1] = _range(64, [ext + 1, 0, 0], [uint256(1), 0, 0], 1);
        f.ranges[2] = _range(64, [ext + 2, 0, 0], [uint256(1), 0, 0], 1);
        // T1 exact: ρ = 80,000 both, T_lo = T_hi = 0. Y = 10^6·T − ρ·N + 10^6 − 1; Z = ρ·N − 10^6·T
        f.ranges[3] = _range(64, [ext + 1, ext, 0], [PPM, R - 80_000, PPM - 1], 3);
        f.ranges[4] = _range(64, [ext, ext + 1, 0], [uint256(80_000), R - PPM, 0], 2);
        bytes memory proofs = _at(w.proof, RANGES, 5 * BP64);
        assertTrue(tip.verifyFold(w.st, f, proofs), "the narrow fold");
        f.scalars = new uint256[](259 + 3);
        assertFalse(tip.verifyFold(w.st, f, proofs), "the wide layout without a 128-bit proof");
    }

    // ------------------------------------------------------------------ the built instance

    /// The built inner-product verifier and the built transfer verifier answer as before beside the new instance: the S3
    /// multi-recipient vector verifies, its store's bytes are the built blob.
    function test_builtAnswersUnchanged() public {
        IZetherVerifier t = IZetherVerifier(address(new ZetherTransferVerifierBls12381(ip)));
        string memory j = vm.readFile(string.concat(BUILT, "s3/transfer_multi_bls12381.json"));
        assertTrue(t.verifyTransferMulti(j.readBytes(".statement"), j.readBytes(".proof")), "the built vector");
        string memory b = vm.readFile(string.concat(BUILT, "generators_bls12381.json"));
        assertEq(keccak256(ip.generators()), b.readBytes32(".blobKeccak"), "the built blob");
    }
}

/// A CREATE in a call of its own, for `vm.lastCallGas()`.
contract CreateProbe {
    function deploy(bytes memory code) external returns (address a) {
        assembly ("memory-safe") { a := create(0, add(code, 32), mload(code)) }
    }
}
