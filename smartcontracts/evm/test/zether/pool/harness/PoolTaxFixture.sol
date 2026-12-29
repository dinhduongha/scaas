// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IZetherToken} from "../../../../src/zether/IZetherToken.sol";
import {IZetherInnerProductVerifier} from "../../../../src/zether/IZetherVerifier.sol";
import {ZetherInnerProductVerifierBls12381} from "../../../../src/zether/ZetherVerifier.sol";
import {
    IZetherTaxInnerProductVerifier,
    ZetherTaxInnerProductVerifierBls12381
} from "../../../../src/zether/ZetherTaxInnerProduct.sol";
import {G1Bls12381} from "../../../../src/zether/ZetherCurves.sol";
import {IZetherPoolTaxVerifier, ZetherPoolTaxVerifier} from "../../../../src/zether/pool/ZetherPoolTaxVerifier.sol";
import {ZetherPoolTypes as T} from "../../../../src/zether/pool/ZetherPoolTypes.sol";

/// The rows of L0's `tax_proofs.json`, `tax_negative.json` and `tax_pool_transcript.json` as `verifyTaxLink`'s arguments
/// (L1 plan Task P5). UNAUDITED.
abstract contract PoolTaxFixture is Test {
    string constant DIR = "../vectors/zether-pool/";
    string constant PROOFS = "tax_proofs.json";
    string constant NEGATIVE = "tax_negative.json";
    string constant TRANSCRIPT = "tax_pool_transcript.json";
    uint256 constant R = G1Bls12381.R;
    uint256 constant BP64 = 2208;
    uint256 constant BP128 = 2464;
    uint256 constant GAS = 200_000_000; // a failing precompile burns all it is sent

    /// A row: `control` the id of its positive (the file's `of`), empty when it is one.
    struct Row {
        string id;
        string control;
        IZetherPoolTaxVerifier.TaxLinkStatement s;
        T.ZetherPoolTaxCredit c;
        T.ZetherPoolTaxSigma z;
        bytes ranges;
    }

    // The JSON objects, read by `vm.parseJsonType` under the type strings below: `vm.parseJson` orders an object's members by
    // any compiled struct of the same names (`ZetherPoolTaxSigmaLeg` has `zV` before `zG`), so by what a run compiled.
    string constant CREDIT = "JCredit(bytes cCpW,bytes dW,JLeg[] legs)JLeg(bytes V,bytes c,bytes cA,bytes dA)";
    string constant SIGMA =
        "JSigma(bytes a1,bytes a5,JSigmaLeg[] legs,bytes32 zR0,bytes32 zR1,bytes32 zS)JSigmaLeg(bytes a2,bytes a3,bytes a4,bytes a6,bytes32 zG,bytes32 zT,bytes32 zV)";

    struct JLeg {
        bytes V;
        bytes c;
        bytes cA;
        bytes dA;
    }

    struct JCredit {
        bytes cCpW;
        bytes dW;
        JLeg[] legs;
    }

    struct JSigmaLeg {
        bytes a2;
        bytes a3;
        bytes a4;
        bytes a6;
        bytes32 zG;
        bytes32 zT;
        bytes32 zV;
    }

    struct JSigma {
        bytes a1;
        bytes a5;
        JSigmaLeg[] legs;
        bytes32 zR0;
        bytes32 zR1;
        bytes32 zS;
    }

    IZetherTaxInnerProductVerifier tip;
    ZetherPoolTaxVerifier tv;

    function setUp() public virtual {
        IZetherInnerProductVerifier ip = new ZetherInnerProductVerifierBls12381();
        tip = new ZetherTaxInnerProductVerifierBls12381(ip);
        tv = new ZetherPoolTaxVerifier(tip);
    }

    // ------------------------------------------------------------------ the rows

    /// Row `i` of `file`, in a call of its own: every read copies the file into memory.
    function load(string memory file, uint256 i) public view returns (Row memory r) {
        string memory j = vm.readFile(string.concat(DIR, file));
        string memory at = string.concat(".rows[", vm.toString(i), "]");
        bool proofs = keccak256(bytes(file)) == keccak256(bytes(PROOFS));
        if (vm.keyExistsJson(j, string.concat(at, ".id"))) r.id = vm.parseJsonString(j, string.concat(at, ".id"));
        if (vm.keyExistsJson(j, string.concat(at, ".of"))) r.control = vm.parseJsonString(j, string.concat(at, ".of"));
        _statement(r.s, j, proofs ? at : "", at, string.concat(at, proofs ? ".args" : ".words"));
        bytes[] memory b = proofs
            ? _keyBases(vm.parseJsonUint(j, string.concat(at, ".circuitId")))
            : vm.parseJsonBytesArray(j, ".bases");
        (r.s.b1, r.s.b2, r.s.b3) = (_g1(b[0]), _g1(b[1]), _g1(b[2]));
        // the auditor key exactly with the copies
        if (!proofs || vm.parseJsonBool(j, string.concat(at, ".creditCopies"))) {
            try vm.parseJsonBytes(j, string.concat(at, ".auditorKey")) returns (bytes memory y) {
                if (y.length != 0) r.s.yA = _g1(y);
            } catch {} // null
        }
        _credit(r.c, abi.decode(vm.parseJsonType(j, string.concat(at, ".credit"), CREDIT), (JCredit)));
        _sigma(r.z, abi.decode(vm.parseJsonType(j, string.concat(at, ".sigma"), SIGMA), (JSigma)));
        r.ranges = vm.parseJsonBytes(j, string.concat(at, ".rangeProofs"));
    }

    function _statement(
        IZetherPoolTaxVerifier.TaxLinkStatement memory s,
        string memory j,
        string memory top,
        string memory at,
        string memory w
    ) private pure {
        s.chainUid = bytes32(_u(j, top, ".domain.chainUid"));
        s.chainId = _u(j, top, ".domain.chainId");
        s.token = vm.parseJsonAddress(j, string.concat(top, ".domain.token"));
        s.digest = bytes32(_u(j, top, ".digest"));
        s.keyEpoch = uint64(_u(j, at, ".keyEpoch"));
        s.payee = bytes32(_u(j, w, ".payee"));
        s.taxAccount = bytes32(_u(j, w, ".taxAccount"));
        s.feePayee = bytes32(_u(j, w, ".feePayee"));
        s.taxRateLo = _u(j, w, ".taxRateLo");
        s.taxFloor = _u(j, w, ".taxFloor");
        s.taxRateHi = _u(j, w, ".taxRateHi");
        s.taxCap = _u(j, w, ".taxCap");
        s.minAmt = _u(j, w, ".minAmt");
        s.feeRateLo = _u(j, w, ".feeRateLo");
        s.feeFloor = _u(j, w, ".feeFloor");
        bytes[] memory k = vm.parseJsonBytesArray(j, string.concat(at, ".keys"));
        (s.yPayee, s.yTax) = (_g1(k[0]), _g1(k[1]));
        if (k.length == 3) s.yFee = _g1(k[2]);
    }

    function _u(string memory j, string memory at, string memory k) private pure returns (uint256 v) {
        uint256 free;
        assembly ("memory-safe") { free := mload(0x40) }
        v = vm.parseJsonUint(j, string.concat(at, k));
        assembly ("memory-safe") { mstore(0x40, free) } // the copy of the file dropped
    }

    /// `B_1` of circuit `c`'s first column (`w`'s), `B_2`, `B_3`, from `keys.json`: `u32be(n) ‖ (u8 ‖ u32be ‖ B_1)* ‖ B_2 ‖ B_3`.
    function _keyBases(uint256 c) private view returns (bytes[] memory b) {
        string memory keys = vm.readFile(string.concat(DIR, "keys.json"));
        bytes memory x = vm.parseJsonBytes(keys, string.concat(".rows[", vm.toString(c), "].bases"));
        uint256 n = uint8(x[3]);
        b = new bytes[](3);
        (b[0], b[1], b[2]) = (_cut(x, 9, 128), _cut(x, 4 + 133 * n, 128), _cut(x, 4 + 133 * n + 128, 128));
    }

    function _credit(T.ZetherPoolTaxCredit memory c, JCredit memory j) private pure {
        (c.dW, c.cCpW) = (_g1(j.dW), _g1(j.cCpW));
        (c.net, c.tax) = (_cleg(j.legs[0]), _cleg(j.legs[1]));
        if (j.legs.length == 3) c.relayFee = _cleg(j.legs[2]);
    }

    function _cleg(JLeg memory l) private pure returns (T.ZetherPoolTaxCreditLeg memory) {
        return T.ZetherPoolTaxCreditLeg(_g1(l.c), _g1(l.cA), _g1(l.dA), _g1(l.V));
    }

    function _sigma(T.ZetherPoolTaxSigma memory z, JSigma memory j) private pure {
        (z.a1, z.a5) = (_g1(j.a1), _g1(j.a5));
        (z.net, z.tax) = (_sleg(j.legs[0]), _sleg(j.legs[1]));
        if (j.legs.length == 3) z.relayFee = _sleg(j.legs[2]);
        (z.zS, z.zR0, z.zR1) = (uint256(j.zS), uint256(j.zR0), uint256(j.zR1));
    }

    function _sleg(JSigmaLeg memory l) private pure returns (T.ZetherPoolTaxSigmaLeg memory) {
        return T.ZetherPoolTaxSigmaLeg(
            _g1(l.a2), _g1(l.a3), _g1(l.a4), _g1(l.a6), uint256(l.zV), uint256(l.zT), uint256(l.zG)
        );
    }

    /// The row of `file` by its id.
    function _row(string memory file, string memory id) internal view returns (Row memory) {
        return this.load(file, this.find(file, id));
    }

    function find(string memory file, string memory id) public view returns (uint256 i) {
        string memory j = vm.readFile(string.concat(DIR, file));
        uint256 free;
        assembly ("memory-safe") { free := mload(0x40) }
        while (!_eq(vm.parseJsonString(j, string.concat(".rows[", vm.toString(i), "].id")), id)) {
            ++i;
            assembly ("memory-safe") { mstore(0x40, free) } // the copy of the file dropped
        }
    }

    // ------------------------------------------------------------------ helpers

    function _g1(bytes memory b) internal pure returns (IZetherToken.G1 memory) {
        require(b.length == 128, "G1");
        return abi.decode(b, (IZetherToken.G1));
    }

    function _cut(bytes memory b, uint256 off, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = b[off + i];
        }
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function _call(Row memory r) internal pure returns (bytes memory) {
        return abi.encodeCall(IZetherPoolTaxVerifier.verifyTaxLink, (r.s, r.c, r.z, r.ranges));
    }

    function _accepts(Row memory r) internal view returns (bool) {
        return tv.verifyTaxLink(r.s, r.c, r.z, r.ranges);
    }

    /// The verdict on encoded arguments; the one revert taken for a refusal is `BadPoint`.
    function _accepts(bytes memory data) internal view returns (bool) {
        (bool ok, bytes memory out) = address(tv).staticcall{gas: GAS}(data);
        if (!ok) {
            assertEq(bytes4(out), G1Bls12381.BadPoint.selector, "a revert other than BadPoint");
            return false;
        }
        return abi.decode(out, (bool));
    }
}
