// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {stdJson} from "forge-std/StdJson.sol";
import {ZetherRegFixture} from "../as/confidential/ZetherRegFixture.sol";
import {ZUID} from "./helpers/ZetherFixture.sol";
import {ZetherTaxRows} from "./helpers/ZetherTaxRows.sol";
import {ZetherLib} from "../../src/zether/ZetherLib.sol";
import {ZetherTaxLib} from "../../src/zether/ZetherTaxLib.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {SaltedEIP712Core} from "../../src/common/SaltedEIP712.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";

/// Etched at the rows' token: writes the state a row's statement reads.
contract TaxRowState {
    function write(
        bytes32 from,
        bytes calldata accC,
        bytes calldata accD,
        uint64[2] calldata seqs,
        bytes calldata auditorKey,
        uint256 fee
    ) external {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        ZetherLib.Account storage a = s.acct[ZetherTypes.UA.wrap(from)];
        (a.accC, a.accD, a.accSeq, a.sendCounter) = (accC, accD, seqs[0], seqs[1]);
        (s.auditorKey, s.confidentialFee) = (auditorKey, fee);
        (s.p, s.auditorMode) = (128, ZetherTypes.AuditorMode.OPTIONAL);
    }
}

/// @notice The statement of the taxed payment as the token builds it (ZTX-0011) against the prover's rows
///         (`vectors/zether/tax_proofs.json`), and the typed struct's pin (ZTX-0020). UNAUDITED.
contract ZetherTaxStatementsTest is ZetherRegFixture {
    using stdJson for string;

    /// The rows' token and chain word.
    address internal constant ROW_TOKEN = 0x1111111111111111111111111111111111111111;
    bytes32 internal constant ROW_UID = 0x2424242424242424242424242424242424242424242424242424242424242424;

    function _isWrapped() internal pure virtual override returns (bool) {
        return false;
    }

    function setUp() public override {
        super.setUp();
        assertEq(block.chainid, 31337, "the rows' chain id");
        // `_state` puts a real token's clone at the rows' address with the rows' chain word in its env
        // the rows' parties are registered; each has the KEM record an envelope names
        vm.mockCall(address(reg), abi.encodeWithSelector(IUARegistry.kindOf.selector), abi.encode(uint16(_zkind())));
        IUARegistry.KemKey memory k;
        vm.mockCall(
            address(reg),
            abi.encodeWithSelector(IUARegistry.paymentKemAt.selector),
            abi.encode(k, bytes32(uint256(1)), "")
        );
    }

    function _rowCode() internal view returns (bytes memory c) {
        c = address(tok).code;
        uint256 n;
        for (uint256 i; i + 32 <= c.length; ++i) {
            bytes32 w;
            assembly ("memory-safe") { w := mload(add(add(c, 32), i)) }
            if (w != ZUID) continue;
            assembly ("memory-safe") { mstore(add(add(c, 32), i), ROW_UID) }
            ++n;
        }
        require(n == 1, "the chain word is once in the clone's env");
    }

    function _state(string memory j) internal {
        string memory x = ".context.";
        vm.etch(ROW_TOKEN, type(TaxRowState).runtimeCode);
        TaxRowState(ROW_TOKEN)
            .write(
                j.readBytes32(string.concat(x, "fromUA")),
                j.readBytes(string.concat(x, "accC")),
                j.readBytes(string.concat(x, "accD")),
                [ZetherTaxRows.u64(j, ".args.accSeq"), ZetherTaxRows.u64(j, ".args.sendCounter")],
                j.readBytes(string.concat(x, "auditorKey")),
                j.readUint(string.concat(x, "fee"))
            );
        vm.etch(ROW_TOKEN, _rowCode());
        audUA = ZetherTypes.UA.unwrap(ZetherTypes.toUA(j.readBytes(string.concat(x, "auditorKey"))));
    }

    /// Every row's statement from its named arguments: two and three legs, with and without the auditor's copies, the
    /// envelopes, direct and relayed; the binding is the argument's, no other word moves with it.
    function test_taxStatement_equalsVectors() public {
        string[] memory rows = ZetherTaxRows.rows();
        assertEq(rows.length, 17, "every row read");
        for (uint256 i; i < rows.length; ++i) {
            this.checkRow(rows[i]);
        }
    }

    /// One row in a call of its own: its memory ends with it.
    function checkRow(string memory j) external {
        string memory id = j.readString(".id");
        _state(j);
        IZetherTaxToken.ZetherTaxPay memory t = ZetherTaxRows.args(j);
        bytes32 binding = j.readBytes32(".context.envelopeBinding");
        bytes memory want = _taggedRow(j.readBytes(".statement"), _namedAud(t));
        assertEq(IZetherTaxToken(ROW_TOKEN).taxStatement(t, _namedAud(t), 0, binding), want, id);
        assertEq(want.length, j.readBool(".feeLeg") ? 3232 : 2720, "ZTX-0011's lengths");
        t.taxClass ^= 1;
        assertTrue(
            keccak256(IZetherTaxToken(ROW_TOKEN).taxStatement(t, _namedAud(t), 0, binding)) != keccak256(want),
            "the class is in it"
        );
    }

    /// The view makes the entry's cheap checks: the counters, the shapes.
    function test_taxStatement_cheapChecks() public {
        string memory j = ZetherTaxRows.rows()[0];
        _state(j);
        IZetherTaxToken.ZetherTaxPay memory t = ZetherTaxRows.args(j);
        IZetherTaxToken(ROW_TOKEN).taxStatement(t, _namedAud(t), 0, 0); // control
        t.accSeq += 1;
        vm.expectRevert(abi.encodeWithSelector(IZetherToken.StaleAccSeq.selector, t.accSeq - 1, t.accSeq));
        IZetherTaxToken(ROW_TOKEN).taxStatement(t, _namedAud(t), 0, 0);
        t.accSeq -= 1;
        t.sealedMemo = bytes.concat(t.sealedMemo, hex"00");
        vm.expectRevert(abi.encodeWithSelector(IZetherToken.BadPayload.selector, t.sealedMemo.length));
        IZetherTaxToken(ROW_TOKEN).taxStatement(t, _namedAud(t), 0, 0);
    }

    /// The view's selector, and what a malformed call gives: calldata cut inside its struct, refused with no data; the kind's
    /// implementation, which has no chain word (the same through the module that held the body and through the library).
    function test_taxStatement_selectorAndMalformed() public {
        assertEq(IZetherTaxToken.taxStatement.selector, bytes4(0xc0a1a2de));
        string memory j = ZetherTaxRows.rows()[0];
        _state(j);
        IZetherTaxToken.ZetherTaxPay memory t = ZetherTaxRows.args(j);
        bytes memory cd = abi.encodeCall(IZetherTaxToken.taxStatement, (t, _namedAud(t), 0, 0));
        (bool ok, bytes memory r) = ROW_TOKEN.staticcall(cd);
        assertTrue(ok, "the control");
        for (uint256 n = 4; n < 1000; n += 332) {
            bytes memory cut = new bytes(n);
            for (uint256 i; i < n; ++i) {
                cut[i] = cd[i];
            }
            (ok, r) = ROW_TOKEN.staticcall(cut);
            assertFalse(ok, "cut");
            assertEq(r.length, 0, "no data");
        }
        address impl = factory.implementationOf(_kind(), 1);
        (ok, r) = impl.staticcall(cd);
        assertFalse(ok, "the implementation");
        assertEq(r, abi.encodeWithSelector(SaltedEIP712Core.ChainUidZero.selector));
    }

    function test_proofSystemIdTax() public view {
        assertEq(IZetherTaxToken(address(tok)).proofSystemIdTax(), ZetherTaxLib.PSID_TAX);
        assertEq(ZetherTaxLib.PSID_TAX, 0xd9341bc2b9eb773357c5c14a1cec92f760b6ad63fa00c5a256879b1f0abb1534);
        assertEq(ZetherTaxLib.OP_TAX, 0x4601c8b1bc9eac785c087933a3b503ba6ebaae6471357a6881a68858c7e42fea);
    }

    function test_UAZetherPayWithTaxTypehashIsPinned() public view {
        assertEq(
            ZetherTaxLib.UA_PAY_WITH_TAX_TYPEHASH, 0x019602500f9e15cfcc693905d7a312026a9c077e2fce62e1e7c73ed90e0e063d
        );
        assertEq(ZetherTaxLib.TH_TAX_PAY, 0x3cb1389468a7e354cafead80a4f67bcecf138152394631cbd217ae21f4f2ad0e);
        // the clients' row (ZTX-0021)
        string memory j = vm.readFile("../vectors/typed/typed_ops.json");
        assertEq(j.readBytes32(".ops.UAZetherPayWithTax.typehash"), ZetherTaxLib.UA_PAY_WITH_TAX_TYPEHASH, "the row");
    }
}

/// @notice The same on kind 11: the view is the face's forward to `ZetherTaxLib` there too.
contract ZetherTaxStatementsWrappedTest is ZetherTaxStatementsTest {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}
