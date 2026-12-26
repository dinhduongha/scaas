// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IZetherInnerProductVerifier} from "../../src/zether/IZetherVerifier.sol";
import {ZetherInnerProductVerifierBls12381} from "../../src/zether/ZetherVerifier.sol";
import {
    IZetherTaxInnerProductVerifier,
    ZetherTaxInnerProductVerifierBls12381
} from "../../src/zether/ZetherTaxInnerProduct.sol";
import {ZetherTaxVerifierBls12381} from "../../src/zether/ZetherTaxVerifier.sol";
import {G1Bls12381} from "../../src/zether/ZetherCurves.sol";
import {ZetherTaxReference} from "./helpers/ZetherTaxReference.sol";

/// @notice The merged taxed verifier against the unmerged reference (plan Task Z9, ZTX-0014): the same verdict on the
///         vectors and on every point, scalar, header word, block word and length changed, on both generator paths of
///         the plan's controller call 1 (a list without a 128-bit proof folds over 64 generators). A revert counts only as
///         `BadPoint`. UNAUDITED code.
contract ZetherTaxDifferentialTest is Test {
    using stdJson for string;

    string constant VEC = "../vectors/zether/";
    uint256 constant P = 128;
    uint256 constant R = G1Bls12381.R;
    uint256 constant GAS = 200_000_000;

    ZetherTaxVerifierBls12381 tv;
    ZetherTaxReference ref;
    uint256 cases;

    function setUp() public {
        IZetherInnerProductVerifier ip = new ZetherInnerProductVerifierBls12381();
        IZetherTaxInnerProductVerifier tip = new ZetherTaxInnerProductVerifierBls12381(ip);
        tv = new ZetherTaxVerifierBls12381(tip);
        ref = new ZetherTaxReference(tip);
    }

    function merged_(bytes calldata st, bytes calldata pr) external view returns (bool) {
        return tv.verifyTransferTax(st, pr);
    }

    /// The reference's verdict: decoded, and every residual `O`.
    function reference_(bytes calldata st, bytes calldata pr) external view returns (bool) {
        (bool ok,, bytes[] memory res) = ref.residuals(st, pr);
        if (!ok) return false;
        for (uint256 e; e < res.length; ++e) {
            if (!G1Bls12381.isIdentity(res[e])) return false;
        }
        return true;
    }

    /// 0 refused, 1 accepted, 2 `BadPoint`.
    function _verdict(bool merged, bytes memory st, bytes memory pr) internal view returns (uint256) {
        if (merged) {
            try this.merged_{gas: GAS}(st, pr) returns (bool ok) {
                return ok ? 1 : 0;
            } catch (bytes memory e) {
                assertEq(bytes4(e), G1Bls12381.BadPoint.selector, "a revert other than BadPoint");
                return 2;
            }
        }
        try this.reference_{gas: GAS}(st, pr) returns (bool ok) {
            return ok ? 1 : 0;
        } catch (bytes memory e) {
            assertEq(bytes4(e), G1Bls12381.BadPoint.selector, "a revert other than BadPoint");
            return 2;
        }
    }

    function _same(bytes memory st, bytes memory pr, string memory what) internal returns (uint256 v) {
        v = _verdict(true, st, pr);
        assertEq(v, _verdict(false, st, pr), what);
        ++cases;
    }

    function _row(string memory id) internal view returns (bytes memory st, bytes memory pr) {
        string memory j = vm.readFile(string.concat(VEC, "tax_proofs.json"));
        for (uint256 i;; ++i) {
            string memory at = string.concat(".rows[", vm.toString(i), "]");
            if (keccak256(bytes(j.readString(string.concat(at, ".id")))) == keccak256(bytes(id))) {
                return (j.readBytes(string.concat(at, ".statement")), j.readBytes(string.concat(at, ".proof")));
            }
        }
    }

    function _copy(bytes memory b) internal pure returns (bytes memory c) {
        c = new bytes(b.length);
        for (uint256 i; i < b.length; ++i) {
            c[i] = b[i];
        }
    }

    function _put(bytes memory b, uint256 at, bytes memory pt) internal pure {
        for (uint256 i; i < P; ++i) {
            b[at + i] = pt[i];
        }
    }

    /// One row, both verdicts accepted, then each change: every point of the statement and of the proof's Σ part replaced
    /// and of every range proof (`A S T1 T2`, each `L R`) replaced by another valid point, every Σ response and every range
    /// proof scalar plus 1 mod r, every header and block word and
    /// the class plus 1, the length one word longer and shorter.
    function _differential(string memory id) internal {
        (bytes memory st, bytes memory pr) = _row(id);
        assertEq(_same(st, pr, "the vector"), 1, "accepted");
        uint256 m = st.length == 928 + (6 + 4 * 3) * P ? 3 : 2;
        bytes memory other = G1Bls12381.mulBase(7);
        for (uint256 i; i < 6 + 4 * m; ++i) {
            bytes memory s = _copy(st);
            _put(s, 928 + i * P, other);
            _same(s, pr, "a statement point");
        }
        uint256 sigma = (6 + 5 * m) * P;
        for (uint256 i; i < 6 + 5 * m; ++i) {
            bytes memory q = _copy(pr);
            _put(q, i * P, other);
            _same(st, q, "a proof point");
        }
        for (uint256 i; i < 4 + 3 * m; ++i) {
            bytes memory q = _copy(pr);
            uint256 at = sigma + 32 * i;
            uint256 z = uint256(bytes32(_word(q, at)));
            _setWord(q, at, addmod(z, 1, R));
            _same(st, q, "a response");
        }
        // every range proof's five scalars and its points, from the end of the Σ scalars
        uint256 off = sigma + (4 + 3 * m) * 32;
        while (off < pr.length) {
            uint256 len = _rangeLen(pr, off, m);
            for (uint256 k; k < 5; ++k) {
                bytes memory q = _copy(pr);
                uint256 at = off + len - 160 + 32 * k;
                _setWord(q, at, addmod(uint256(bytes32(_word(q, at))), 1, R));
                _same(st, q, "a range proof scalar");
            }
            for (uint256 at = off; at < off + len - 160; at += P) {
                bytes memory q = _copy(pr);
                _put(q, at, other);
                _same(st, q, "a range proof's point");
            }
            off += len;
        }
        for (uint256 w; w < 29; ++w) {
            bytes memory s = _copy(st);
            _setWord(s, 32 * w, uint256(bytes32(_word(s, 32 * w))) + 1);
            _same(s, pr, "a header or block word, or the class");
        }
        _same(bytes.concat(st, new bytes(32)), pr, "a statement word longer");
        _same(st, bytes.concat(pr, new bytes(32)), "a proof word longer");
        bytes memory shorter = new bytes(pr.length - 32);
        for (uint256 i; i < shorter.length; ++i) {
            shorter[i] = pr[i];
        }
        _same(st, shorter, "a proof word shorter");
    }

    /// The range proof at `off`: 2,208 B, or 2,464 B where the 128-bit bound proofs stand.
    function _rangeLen(bytes memory pr, uint256 off, uint256 m) internal pure returns (uint256) {
        uint256 legs = (6 + 5 * m) * P + (4 + 3 * m) * 32 + (m + 1) * 2208;
        if (off < legs) return 2208;
        uint256 rest = pr.length - legs;
        return rest % 2464 == 0 ? 2464 : 2208;
    }

    function _word(bytes memory b, uint256 at) internal pure returns (bytes memory w) {
        w = new bytes(32);
        for (uint256 i; i < 32; ++i) {
            w[i] = b[at + i];
        }
    }

    function _setWord(bytes memory b, uint256 at, uint256 v) internal pure {
        bytes32 x = bytes32(v);
        for (uint256 i; i < 32; ++i) {
            b[at + i] = x[i];
        }
    }

    /// The 64-generator path: "T1 exact" (no 128-bit proof), the auditor on.
    function test_differential_narrow() public {
        _differential("T1 exact");
        emit log_named_uint("cases", cases);
    }

    /// The 128-generator path: "T2 within bounds, fee (d)" (rows 5 to 7 at 128 bits), `M = 3`.
    function test_differential_wide() public {
        _differential("T2 within bounds, fee (d)");
        emit log_named_uint("cases", cases);
    }

    /// Without the auditor: the `O` copies and commitments and the zero responses changed.
    function test_differential_noAuditor() public {
        _differential("T1 exact, fee (c), no auditor copies");
        emit log_named_uint("cases", cases);
    }

    /// Every vector: the same verdict, accepted.
    function test_differential_everyRow() public {
        string memory j = vm.readFile(string.concat(VEC, "tax_proofs.json"));
        for (uint256 i; vm.keyExistsJson(j, string.concat(".rows[", vm.toString(i), "]")); ++i) {
            string memory at = string.concat(".rows[", vm.toString(i), "]");
            bytes memory st = j.readBytes(string.concat(at, ".statement"));
            bytes memory pr = j.readBytes(string.concat(at, ".proof"));
            assertEq(_same(st, pr, j.readString(string.concat(at, ".id"))), 1, "accepted");
        }
    }
}
