// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IZetherSecondAuditor, IZetherSecondAuditorTax} from "../../src/zether/IZetherSecondAuditor.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {ZetherSecondAuditorLib} from "../../src/zether/ZetherSecondAuditorLib.sol";
import {ZetherSecondAuditorTaxLib} from "../../src/zether/ZetherSecondAuditorTaxLib.sol";
import {ISecondSigned} from "./helpers/ZetherSecondAuditorFixture.sol";
import {ITaxSecondSigned} from "./helpers/ZetherTaxFixture.sol";

/// @notice The rows of `typed_ops_second_auditor.json` (written by clientkeys, SAU-0030) on the libraries' own functions: what the token
///         hashes of a row's calldata and runs for it is the row's struct hash, digest and direct call; the same calldata with a
///         non-zero unbound relayer and fee recipient gives the same. UNAUDITED.
contract ZetherSecondAuditorTypedTest is Test {
    using stdJson for string;

    string internal j;

    function setUp() public {
        j = vm.readFile("../vectors/typed/typed_ops_second_auditor.json");
    }

    function test_transferRow() public view {
        _row(
            "UAZetherTransferSecondAuditor",
            ISecondSigned.mtxConfidentialTransferSecondAuditor.selector,
            this.transferRun.selector,
            address(ZetherSecondAuditorLib),
            ZetherSecondAuditorLib.uaTransferCall.selector
        );
    }

    function test_taxRow() public view {
        _row(
            "UAZetherPayWithTaxSecondAuditor",
            ITaxSecondSigned.mtxConfidentialPayWithTaxSecondAuditor.selector,
            this.taxRun.selector,
            address(ZetherSecondAuditorTaxLib),
            ZetherSecondAuditorTaxLib.uaTaxCall.selector
        );
    }

    /// The signed entry's arguments: its envelope, and the direct call of the same payment.
    function transferRun(
        MetaTxLib.UAEnvelope calldata e,
        IZetherToken.ZetherMulti calldata t,
        IZetherSecondAuditor.ZetherSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata
    ) external pure returns (MetaTxLib.UAEnvelope memory, bytes memory) {
        require(a.cAud2.length == t.legs.length, "C's copy per leg");
        return (e, abi.encodeCall(IZetherSecondAuditor.mtxConfidentialTransferSecondAuditor, (t, a, proof)));
    }

    function taxRun(
        MetaTxLib.UAEnvelope calldata e,
        IZetherTaxToken.ZetherTaxPay calldata t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata
    ) external pure returns (MetaTxLib.UAEnvelope memory, bytes memory) {
        return (e, abi.encodeCall(IZetherSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor, (t, a, proof)));
    }

    /// The row's calldata, then the same with both unbound addresses set, which the token hashes as 0.
    function _row(string memory op, bytes4 entry, bytes4 runner, address lib, bytes4 fn) private view {
        bytes memory args = _args(op, "calldata", entry);
        (MetaTxLib.UAEnvelope memory e, bytes memory run) = _run(runner, args);
        assertEq(uint160(e.relayer) | uint160(e.feeRecipient) | e.mode, 0, "unbound");
        _check(op, lib, fn, args, e, run);
        args = _args(op, "unbound.calldata", entry);
        (MetaTxLib.UAEnvelope memory sent, bytes memory run2) = _run(runner, args);
        assertTrue(sent.relayer != address(0) && sent.feeRecipient != address(0), "both sent");
        (sent.relayer, sent.feeRecipient) = (address(0), address(0)); // `MetaTxLib.canon` at mode 0
        assertEq(run2, run, "one direct call");
        _check(op, lib, fn, args, sent, run);
    }

    function _run(bytes4 runner, bytes memory args)
        private
        view
        returns (MetaTxLib.UAEnvelope memory e, bytes memory run)
    {
        (bool ok, bytes memory ret) = address(this).staticcall(bytes.concat(runner, args));
        assertTrue(ok, "the row's arguments");
        return abi.decode(ret, (MetaTxLib.UAEnvelope, bytes));
    }

    function _at(string memory op, string memory f) private pure returns (string memory) {
        return string.concat(".ops.", op, ".domains.zether.", f);
    }

    /// The arguments of the row's calldata `f`, whose selector is the signed entry's.
    function _args(string memory op, string memory f, bytes4 want) private view returns (bytes memory args) {
        bytes memory cd = j.readBytes(_at(op, f));
        assertEq(bytes4(cd), want, "the signed entry");
        args = new bytes(cd.length - 4);
        for (uint256 i; i < args.length; ++i) {
            args[i] = cd[i + 4];
        }
    }

    /// `lib`'s `fn` over `args`: the struct hash under the envelope `e` as it is hashed, the digest, the
    /// token's own call `run`.
    function _check(
        string memory op,
        address lib,
        bytes4 fn,
        bytes memory args,
        MetaTxLib.UAEnvelope memory e,
        bytes memory run
    ) private view {
        (bool ok, bytes memory ret) = lib.staticcall(bytes.concat(fn, args));
        assertTrue(ok, op);
        (bytes32 typehash, bytes memory words, bytes memory call) = abi.decode(ret, (bytes32, bytes, bytes));
        assertEq(typehash, j.readBytes32(string.concat(".ops.", op, ".typehash")), "typehash");
        bytes32 h = keccak256(
            bytes.concat(
                abi.encode(typehash, e.from),
                words,
                abi.encode(e.batch, e.nonce, e.validUntil, e.mode, e.relayer, e.fee, e.feeRecipient)
            )
        );
        assertEq(h, j.readBytes32(string.concat(".ops.", op, ".structHash")), "struct hash");
        assertEq(
            keccak256(abi.encodePacked(hex"1901", j.readBytes32(_at(op, "domainSeparator")), h)),
            j.readBytes32(_at(op, "digest")),
            "digest"
        );
        assertEq(call, run, "the direct call it runs");
    }
}
