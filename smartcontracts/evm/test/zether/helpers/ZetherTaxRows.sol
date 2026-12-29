// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherTaxToken} from "../../../src/zether/IZetherTaxToken.sol";

/// @notice Reads the named arguments of a row of `vectors/zether/tax_proofs.json` (ZTX-0021's `ZetherTaxPay`).
library ZetherTaxRows {
    using stdJson for string;

    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// Each row alone (the generator's two-space layout), so that a read copies one row and not the file.
    function rows() internal view returns (string[] memory r) {
        string memory f = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether/tax_proofs.json"));
        string[] memory s = vm.split(f, "\n    {\n");
        r = new string[](s.length - 1);
        for (uint256 i; i < r.length; ++i) {
            r[i] = string.concat("{", vm.split(s[i + 1], "\n    }")[0], "}");
        }
    }

    function u64(string memory j, string memory k) internal pure returns (uint64) {
        return uint64(j.readUint(k));
    }

    function _g1(string memory j, string memory k) private pure returns (IZetherToken.G1 memory) {
        return abi.decode(j.readBytes(k), (IZetherToken.G1));
    }

    function _leg(string memory j, string memory k) private pure returns (IZetherToken.ZetherLeg memory l) {
        l.yTo = _g1(j, string.concat(k, ".yTo"));
        l.cOut = _g1(j, string.concat(k, ".cOut"));
        l.cAud = _g1(j, string.concat(k, ".cAud"));
        l.dAud = _g1(j, string.concat(k, ".dAud"));
    }

    function args(string memory j) internal pure returns (IZetherTaxToken.ZetherTaxPay memory t) {
        string memory a = ".args.";
        t.accSeq = u64(j, string.concat(a, "accSeq"));
        t.sendCounter = u64(j, string.concat(a, "sendCounter"));
        t.validUntilBlock = j.readUint(string.concat(a, "validUntilBlock"));
        t.salt = bytes16(j.readBytes(string.concat(a, "salt")));
        t.beneficiaryUA = j.readBytes32(string.concat(a, "beneficiaryUA"));
        (t.yFrom, t.dOut, t.cDeb) =
        (_g1(j, string.concat(a, "yFrom")), _g1(j, string.concat(a, "dOut")), _g1(j, string.concat(a, "cDeb")));
        t.sealedMemo = j.readBytes(string.concat(a, "sealedMemo"));
        (t.net, t.tax, t.relayFee) =
        (_leg(j, string.concat(a, "net")), _leg(j, string.concat(a, "tax")), _leg(j, string.concat(a, "relayFee")));
        t.taxClass = uint8(j.readUint(string.concat(a, "taxClass")));
        t.taxRateLo = uint32(j.readUint(string.concat(a, "taxRateLo")));
        t.taxFloor = u64(j, string.concat(a, "taxFloor"));
        t.taxRateHi = uint32(j.readUint(string.concat(a, "taxRateHi")));
        t.taxCap = u64(j, string.concat(a, "taxCap"));
        t.minAmt = u64(j, string.concat(a, "minAmt"));
        t.feeRateLo = uint32(j.readUint(string.concat(a, "feeRateLo")));
        t.feeFloor = u64(j, string.concat(a, "feeFloor"));
        t.payId = j.readBytes32(string.concat(a, "payId"));
        t.envelopePayee = j.readBytes(string.concat(a, "envelopePayee"));
        t.kemVersionPayee = u64(j, string.concat(a, "kemVersionPayee"));
        t.envelopeTax = j.readBytes(string.concat(a, "envelopeTax"));
        t.kemVersionTax = u64(j, string.concat(a, "kemVersionTax"));
    }
}
