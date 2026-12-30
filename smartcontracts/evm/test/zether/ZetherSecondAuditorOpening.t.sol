// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {stdJson} from "forge-std/StdJson.sol";
import {ZetherTranscript} from "../../src/zether/ZetherTranscript.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {G1Bls12381} from "../../src/zether/ZetherCurves.sol";
import {Aud2Vectors} from "./helpers/Aud2Vectors.sol";

/// @notice The opening of the second auditor's copy, kind 4 (spec 2026-12-27-second-auditor SAU-0050), checked here from the
///         rule's own words over every row of `aud2_opening.json` and the opening each row of the pool's `aud2_credit.json` and
///         `aud2_tax_proofs.json` carries (its credit's `dWa cWa2`, leg 0's `dA cA2`, the nullifier for the entry). No contract
///         reads this kind yet: the disclosure is plan Z9's, the pool's opening stays off chain. UNAUDITED code.
contract ZetherSecondAuditorOpeningTest is Aud2Vectors {
    using stdJson for string;

    struct Copy {
        uint256 chainId;
        bytes32 chainUid;
        address token;
        bytes32 entryRef;
        uint256 leg;
        bytes dAud;
        bytes cAud2;
        bytes32 ua;
    }

    /// `[z]G = A1 + [e]Y_c`, `[z]D = A2 + [e](C − [amount]G)`, `Y_c` the key of the copy's word.
    function _holds(Copy memory c, uint256 amount, bytes memory opening) internal view returns (bool) {
        (bytes memory yc, bytes memory a1, bytes memory a2, uint256 z) =
            abi.decode(opening, (bytes, bytes, bytes, uint256));
        if (ZetherTypes.UA.unwrap(ZetherTypes.toUA(yc)) != c.ua || z >= R) return false;
        uint256 e = _challenge(c, amount, bytes.concat(yc, c.dAud, c.cAud2, a1, a2));
        bytes memory n = G1Bls12381.sub(c.cAud2, G1Bls12381.mulBase(amount));
        return _eq(G1Bls12381.mulBase(z), G1Bls12381.add(a1, _mul(yc, e)))
            && _eq(_mul(c.dAud, z), G1Bls12381.add(a2, _mul(n, e)));
    }

    function _challenge(Copy memory c, uint256 amount, bytes memory points) internal pure returns (uint256) {
        return ZetherTranscript.hashToScalar(
            keccak256(
                abi.encodePacked(
                    "SCAAS-ZETHER-DISCLOSE-V2",
                    c.chainId,
                    c.chainUid,
                    c.token,
                    c.entryRef,
                    c.leg,
                    amount,
                    uint8(4),
                    G1Bls12381.generator(),
                    points
                )
            ),
            R
        );
    }

    function test_aud2_openings() public view {
        string memory j = vm.readFile("../vectors/zether/aud2_opening.json");
        uint256 n = _count(j, ".rows");
        assertEq(n, 18, "the file's rows");
        uint256 good;
        for (uint256 i; i < n; ++i) {
            string memory e = _k(".rows", i, ".entry.");
            Copy memory c;
            c.chainId = j.readUint(string.concat(e, "chainId"));
            c.chainUid = j.readBytes32(string.concat(e, "chainUid"));
            c.token = j.readAddress(string.concat(e, "token"));
            c.entryRef = j.readBytes32(string.concat(e, "entryRef"));
            c.leg = j.readUint(string.concat(e, "leg"));
            c.dAud = j.readBytes(string.concat(e, "dAud"));
            c.cAud2 = j.readBytes(string.concat(e, "cAud2"));
            c.ua = j.readBytes32(string.concat(e, "secondAuditorUA"));
            bool holds = j.readBool(_k(".rows", i, ".holds"));
            uint256 amount = j.readUint(_k(".rows", i, ".amount"));
            bytes memory opening = j.readBytes(_k(".rows", i, ".opening"));
            assertEq(_holds(c, amount, opening), holds, j.readString(_k(".rows", i, ".id")));
            if (holds) ++good;
        }
        assertEq(good, 4, "rows that hold");
    }

    function test_aud2_poolOpenings() public view {
        string memory d = "../vectors/zether-pool/";
        _pool(vm.readFile(string.concat(d, "aud2_credit.json")), 5, ".statement", ".credit.dWa", ".credit.cWa2");
        _pool(
            vm.readFile(string.concat(d, "aud2_tax_proofs.json")),
            5,
            ".args",
            ".credit.legs[0].dA",
            ".credit.legs[0].cA2"
        );
    }

    function _pool(string memory j, uint256 rows, string memory st, string memory dAud, string memory cAud2)
        internal
        view
    {
        uint256 n = _count(j, ".rows");
        assertEq(n, rows, "the file's rows");
        for (uint256 i; i < n; ++i) {
            Copy memory c;
            c.chainId = j.readUint(_k(".rows", i, ".domain.chainId"));
            c.chainUid = j.readBytes32(_k(".rows", i, ".domain.chainUid"));
            c.token = j.readAddress(_k(".rows", i, ".domain.token"));
            c.entryRef = j.readBytes32(_k(".rows", i, string.concat(st, ".nullifier")));
            c.dAud = j.readBytes(_k(".rows", i, dAud));
            c.cAud2 = j.readBytes(_k(".rows", i, cAud2));
            c.ua = j.readBytes32(_k(".rows", i, string.concat(st, ".secondAuditorUA")));
            assertEq(j.readUint(_k(".rows", i, ".opening.index")), 0, "the credit's one copy");
            assertEq(j.readBytes32(_k(".rows", i, ".opening.entryRef")), c.entryRef, "the nullifier");
            uint256 amount = j.readUint(_k(".rows", i, ".opening.amount"));
            bytes memory opening = j.readBytes(_k(".rows", i, ".opening.opening"));
            assertTrue(_holds(c, amount, opening), "the opening holds");
            assertFalse(_holds(c, amount + 1, opening), "and for no other amount");
        }
    }
}
