// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IPqzSecondAuditor, IPqzSecondAuditorTax} from "../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzTaxedPayment} from "../../src/pqz/IPqzTaxedPayment.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzSecondAuditorLib} from "../../src/pqz/PqzSecondAuditorLib.sol";
import {PqzSecondAuditorTaxLib} from "../../src/pqz/PqzSecondAuditorTaxLib.sol";
import {IPqzSecondAuditorSigned} from "./helpers/PqzSecondAuditorKit.sol";
import {IPqzSecondAuditorTaxSigned} from "../as/confidential/PqzSecondAuditorTax.t.sol";

/// @notice The rows of `typed_ops_second_auditor_pqz.json` (written by clientkeys, SAU-0030) on the libraries' own functions: what the token
///         hashes of a row's calldata and runs for it is the row's struct hash, digest and direct call; the same calldata with a
///         non-zero unbound relayer and fee recipient gives the same. UNAUDITED.
contract PqzSecondAuditorTypedTest is Test {
    using stdJson for string;

    string internal j;

    function setUp() public {
        j = vm.readFile("../vectors/typed/typed_ops_second_auditor_pqz.json");
    }

    function test_transferRow() public view {
        _row(
            "UAPqzTransferSecondAuditor",
            IPqzSecondAuditorSigned.mtxConfidentialTransferSecondAuditor.selector,
            this.transferRun.selector,
            address(PqzSecondAuditorLib),
            PqzSecondAuditorLib.uaTransferCall.selector
        );
    }

    function test_taxRow() public view {
        _row(
            "UAPqzPayWithTaxSecondAuditor",
            IPqzSecondAuditorTaxSigned.mtxConfidentialPayWithTaxSecondAuditor.selector,
            this.taxRun.selector,
            address(PqzSecondAuditorTaxLib),
            PqzSecondAuditorTaxLib.uaPayCall.selector
        );
    }

    /// CTR-PQZ-0082: the two rows as a `HASH` token takes them (`typed_ops_pqz_hash.json`): the empty proof is what the struct binds and the
    /// call passes on.
    function test_rowsWithoutProof() public {
        j = vm.readFile("../vectors/typed/typed_ops_pqz_hash.json");
        string[2] memory ops = ["UAPqzTransferSecondAuditor", "UAPqzPayWithTaxSecondAuditor"];
        for (uint256 i; i < 2; ++i) {
            bytes memory proof = j.readBytes(string.concat(".ops.", ops[i], ".proof"));
            assertEq(j.readBytes(string.concat(".ops.", ops[i], ".message.proof")).length, 0);
            bytes32 h = j.readBytes32(_at(ops[i], "extra.pqzVerdict.pqzVerdict.proofHash"));
            assertEq(h, keccak256(proof), "the verdict's hash");
        }
        _sent(
            ops[0],
            IPqzSecondAuditorSigned.mtxConfidentialTransferSecondAuditor.selector,
            this.transferRun.selector,
            address(PqzSecondAuditorLib),
            PqzSecondAuditorLib.uaTransferCall.selector
        );
        _sent(
            ops[1],
            IPqzSecondAuditorTaxSigned.mtxConfidentialPayWithTaxSecondAuditor.selector,
            this.taxRun.selector,
            address(PqzSecondAuditorTaxLib),
            PqzSecondAuditorTaxLib.uaPayCall.selector
        );
    }

    /// The signed entry's arguments: its envelope, and the direct call of the same payment.
    function transferRun(
        MetaTxLib.UAEnvelope calldata e,
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IUARegistry.UASig calldata,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external pure returns (MetaTxLib.UAEnvelope memory, bytes memory) {
        return (
            e,
            abi.encodeCall(
                IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor, (t, a, proof, pqzAuth, accHint, pqzVerdict)
            )
        );
    }

    function taxRun(
        MetaTxLib.UAEnvelope calldata e,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IUARegistry.UASig calldata,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external pure returns (MetaTxLib.UAEnvelope memory, bytes memory) {
        return (
            e,
            abi.encodeCall(
                IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor, (t, a, proof, pqzAuth, accHint, pqzVerdict)
            )
        );
    }

    /// The row's calldata, then the same with both unbound addresses set, which the token hashes as 0.
    function _row(string memory op, bytes4 entry, bytes4 runner, address lib, bytes4 fn) private view {
        bytes memory run = _sent(op, entry, runner, lib, fn);
        bytes memory args = _args(op, "unbound.calldata", entry);
        (MetaTxLib.UAEnvelope memory sent, bytes memory run2) = _run(runner, args);
        assertTrue(sent.relayer != address(0) && sent.feeRecipient != address(0), "both sent");
        (sent.relayer, sent.feeRecipient) = (address(0), address(0)); // `MetaTxLib.canon` at mode 0
        assertEq(run2, run, "one direct call");
        _check(op, lib, fn, args, sent, run);
    }

    /// The row's calldata; `run` the direct call of it.
    function _sent(string memory op, bytes4 entry, bytes4 runner, address lib, bytes4 fn)
        private
        view
        returns (bytes memory run)
    {
        bytes memory args = _args(op, "calldata", entry);
        MetaTxLib.UAEnvelope memory e;
        (e, run) = _run(runner, args);
        assertEq(uint160(e.relayer) | uint160(e.feeRecipient) | e.mode, 0, "unbound");
        _check(op, lib, fn, args, e, run);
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
        return string.concat(".ops.", op, ".domains.pqz.", f);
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
