// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MockERC20} from "../helpers/Mocks.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {UACall} from "../ua/UACall.sol";
import {IConfidentialToken} from "../../src/confidential/IConfidentialToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../src/pqz/WrappedPqzToken.sol";
import {PqzFixture} from "./helpers/PqzFixture.sol";
import {PqzNamed} from "./helpers/PqzNamed.sol";
import {noVerdict} from "./helpers/PqzVerdicts.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;

/// @notice PFS-0009 (spec 2026-12-27-payment-from-state.md): each shield's payer and amount under its slot, whose sum, block and
///         merge rule are what they were. The signed rollover over a slot of two payers: `PqzThreeKeys`. The PQZ precompile is
///         mocked. UNAUDITED.
contract PqzShieldPayersTest is PqzFixture {
    address internal p1 = address(0x9A1);
    address internal p2 = address(0x9A2);
    address internal relayer = address(0xBEEF);

    function setUp() public {
        _stack();
        tok = _newToken("shield-payers");
        _public(tok, p1, 1000 * SCALE);
        _public(tok, p2, 1000 * SCALE);
    }

    function _shield(address from, uint256 amount) internal {
        vm.prank(from);
        tok.mtxShield(alice, amount);
        _mirrorTrivial(tok, alice, amount);
    }

    /// A shield signed by `ua` and relayed.
    function _shieldUA(bytes32 ua, uint256 amount, uint256 nonce) internal {
        NormalPqzToken(address(tok)).mintToUA(ua, amount * SCALE, EnvKit.codeUidOf(address(tok)));
        minted += amount * SCALE;
        MetaTxLib.UAMetaTransaction memory m;
        (m.from, m.nonce, m.validUntil) = (ua, nonce, block.timestamp + 1 hours);
        m.data = abi.encodeCall(IConfidentialToken.mtxShield, (alice, amount));
        vm.prank(relayer);
        tok.mtxExecute(m, UACall.auth(ua, _mlAuth()));
        _mirrorTrivial(tok, alice, amount);
    }

    /// Slot `i` of `alice` lists exactly `who` with `amounts`, which sum to it; its word names their number less one.
    function _lists(uint64 i, bytes32[] memory who, uint256[] memory amounts) internal view {
        IPqzToken.ShieldPayer[] memory r = tok.pqzShieldPayers(alice, 0, i, 0, type(uint256).max);
        uint256 e = tok.pqzPending(alice, 0, i);
        assertEq(uint256(uint16(e >> 80)) + 1, who.length, "the length in the slot's word");
        assertEq(r.length, who.length, "the records");
        uint256 sum;
        for (uint256 k; k < r.length; ++k) {
            assertEq(r[k].payer, who[k], "the payer");
            assertEq(r[k].amount, amounts[k], "its amount");
            sum += r[k].amount;
        }
        assertEq(e >> 96, sum, "they sum to the slot's amount");
        assertEq(uint16(e >> 64), 0, "a TRIVIAL entry");
        assertEq(tok.pqzPendingCt(alice, 0, i), _trivCt(sum), "its ciphertext");
    }

    function _two(uint256 n) internal pure returns (bytes32[] memory w, uint256[] memory a) {
        return (new bytes32[](n), new uint256[](n));
    }

    function test_payers_sameBlock_thenTheNext() public {
        _shield(p1, 5);
        (bytes32[] memory w, uint256[] memory a) = _two(1);
        (w[0], a[0]) = (MetaTxLib.pad(p1), 5);
        _lists(0, w, a);
        _shield(p1, 7);
        a[0] = 12;
        _lists(0, w, a);
        _shield(p2, 3);
        _shield(p1, 2);
        (w, a) = _two(3);
        (w[0], w[1], w[2]) = (MetaTxLib.pad(p1), MetaTxLib.pad(p2), MetaTxLib.pad(p1));
        (a[0], a[1], a[2]) = (12, 3, 2);
        _lists(0, w, a);
        assertEq(tok.pqzAccount(alice, 0).pendingCount, 1, "one slot a block");
        assertEq(uint64(tok.pqzPending(alice, 0, 0)), block.number, "its block");
        vm.roll(block.number + 1);
        _shield(p1, 1);
        assertEq(tok.pqzAccount(alice, 0).pendingCount, 2, "the next block's");
        _lists(0, w, a);
        (w, a) = _two(1);
        (w[0], a[0]) = (MetaTxLib.pad(p1), 1);
        _lists(1, w, a);
        _roll(tok, alice, 2);
        assertEq(tok.pqzAcc(alice, 0), accOf[alice], "the rollover's sum");
        _assertConservation(tok);
    }

    /// A derived UA is one record; two of them are two payers though an observer sees one address.
    function test_payers_derivedUA() public {
        (bytes32 u1, bytes32 u2) = (_mldsaUA(9), _mldsaUA(10));
        _shield(p1, 1);
        _shieldUA(u1, 2, 0);
        _shieldUA(u1, 4, 1);
        _shieldUA(u2, 8, 0);
        _shield(p2, 16);
        (bytes32[] memory w, uint256[] memory a) = _two(4);
        (w[0], w[1], w[2], w[3]) = (MetaTxLib.pad(p1), u1, u2, MetaTxLib.pad(p2));
        (a[0], a[1], a[2], a[3]) = (1, 6, 8, 16);
        _lists(0, w, a);
        assertEq(tok.balanceOf(relayer), 0, "control: the relayer paid nothing");
    }

    function test_payers_pages() public {
        for (uint256 k; k < 5; ++k) {
            _shield(k % 2 == 0 ? p1 : p2, k + 1);
        }
        IPqzToken.ShieldPayer[] memory r = tok.pqzShieldPayers(alice, 0, 0, 1, 3);
        assertEq(r.length, 3);
        for (uint256 k; k < 3; ++k) {
            assertEq(r[k].amount, k + 2, "from the place asked");
        }
        assertEq(tok.pqzShieldPayers(alice, 0, 0, 4, 9).length, 1, "cut at the end");
        assertEq(tok.pqzShieldPayers(alice, 0, 0, 5, 9).length, 0, "past the end");
        assertEq(tok.pqzShieldPayers(alice, 0, 0, type(uint256).max, type(uint256).max).length, 0);
        assertEq(tok.pqzShieldPayers(alice, 0, 0, 0, 0).length, 0, "none asked");
        assertEq(tok.pqzShieldPayers(alice, 0, 1, 0, 9).length, 0, "an unwritten slot");
        _transfer(tok, bob, alice, bytes32(0), 1, false);
        assertGt(uint16(tok.pqzPending(alice, 0, 1) >> 64), 0, "control: a credit's slot");
        assertEq(tok.pqzShieldPayers(alice, 0, 1, 0, 9).length, 0, "a credit has none");
    }

    /// The list full (its length set by a stored word): a shield by the last payer merges, one by another opens a slot; none refused.
    function test_payers_fullList_opensASlot() public {
        vm.record();
        _shield(p1, 5);
        (, bytes32[] memory ws) = vm.accesses(address(tok));
        uint256 e = tok.pqzPending(alice, 0, 0);
        bytes32 slot;
        for (uint256 i; i < ws.length; ++i) {
            if (uint256(vm.load(address(tok), ws[i])) == e) slot = ws[i];
        }
        vm.store(address(tok), slot, bytes32(e | uint256(type(uint16).max - 1) << 80));
        _shield(p2, 3); // the last place
        assertEq(uint16(tok.pqzPending(alice, 0, 0) >> 80), type(uint16).max);
        _shield(p2, 1);
        assertEq(tok.pqzAccount(alice, 0).pendingCount, 1, "the last payer again");
        assertEq(uint64(tok.pqzPending(alice, 0, 0) >> 96), 9);
        IPqzToken.ShieldPayer[] memory r = tok.pqzShieldPayers(alice, 0, 0, type(uint16).max, 9);
        assertEq(r.length, 1);
        assertEq(r[0].payer, MetaTxLib.pad(p2));
        assertEq(r[0].amount, 4);
        uint256 full = tok.pqzPending(alice, 0, 0);
        vm.prank(p1);
        tok.mtxShield(alice, 6);
        assertEq(tok.pqzAccount(alice, 0).pendingCount, 2, "a new slot");
        assertEq(tok.pqzPending(alice, 0, 0), full, "the full one stands");
        (bytes32[] memory w, uint256[] memory a) = _two(1);
        (w[0], a[0]) = (MetaTxLib.pad(p1), 6);
        _lists(1, w, a);
    }

    /// The statement of a debit over the slot does not know who paid it, and the top-up of a debit is no shield.
    function test_payers_statementAndShieldIn() public {
        uint256 snap = vm.snapshotState();
        _shield(p1, 5);
        _shield(p1, 7);
        IPqzToken.PqzTransferArgs memory t = _ts(_payload(1, 2, alice, bob, bytes32(0), _out(3, false), ""));
        bytes memory st = tok.transferSingleStatement(t, 0);
        assertTrue(vm.revertToState(snap));
        delete pend[alice];
        _shield(p1, 5);
        _shield(p2, 7);
        assertEq(uint16(tok.pqzPending(alice, 0, 0) >> 80), 1, "control: two payers");
        assertEq(tok.transferSingleStatement(t, 0), st, "the statement");
        _public(tok, address(this), 2 * SCALE);
        tok.mtxConfidentialTransferSingle(t, hex"c0de", _pqAuth(), "", noVerdict());
        assertEq(tok.balanceOf(address(this)), 0, "control: the top-up moved");
        (bytes32[] memory w, uint256[] memory a) = _two(2);
        (w[0], w[1]) = (MetaTxLib.pad(p1), MetaTxLib.pad(p2));
        (a[0], a[1]) = (5, 7);
        _lists(0, w, a);
        assertEq(tok.pqzShieldPayers(alice, 0, 1, 0, 9).length, 0, "no slot");
    }

    function test_payers_wrapShield() public {
        _releaseWrapped();
        WrappedPqzToken x = _newWrapped("wrapped");
        MockERC20 usd = MockERC20(x.underlyings()[0]);
        usd.mint(p1, 10 * SCALE);
        vm.startPrank(p1);
        usd.approve(address(x), 10 * SCALE);
        x.mtxWrapShield(address(usd), 10 * SCALE, alice);
        vm.stopPrank();
        IPqzToken.ShieldPayer[] memory r = x.pqzShieldPayers(alice, 0, 0, 0, 9);
        assertEq(r.length, 1);
        assertEq(r[0].payer, MetaTxLib.pad(p1), "the payer");
        assertEq(r[0].amount, 10, "in shielded units");
    }
}
