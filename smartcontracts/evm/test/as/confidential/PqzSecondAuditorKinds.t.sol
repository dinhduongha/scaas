// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {noVerdict} from "../../pqz/helpers/PqzVerdicts.sol";
import {PqzSecondAuditorKit} from "../../pqz/helpers/PqzSecondAuditorKit.sol";
import {PqzRegFixture} from "./PqzRegFixture.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IPqzSecondAuditor} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";

/// SAU-0036, row 23, on the regulated PQZ kinds 12 and 13: the transfer with a second auditor C refuses what its twin refuses, by the
/// same error, before the proof and before a slot is written: a frozen or denied sender, `shieldIn` payer or beneficiary, and
/// the paused token; a frozen or denied payee is credited as the twin's, and a frozen or denied C lands. UNAUDITED.
abstract contract PqzSecondAuditorKinds is PqzRegFixture, PqzSecondAuditorKit {
    address internal constant PAYER = address(0xFA7E);

    function setUp() public override {
        super.setUp();
        _kit();
        _pub(PAYER, 10 * SCALE);
        _shieldTo(alice, BAL);
    }

    function _call(bytes32 ben, uint256 shieldIn) internal view returns (bytes memory) {
        Pay memory k = _payC(address(tok), alice, 2, true, FULL, 1);
        (k.t.beneficiaryUA, k.t.shieldIn) = (ben, shieldIn);
        return abi.encodeCall(
            IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor, (k.t, k.a, P18, _pqAuth(), "", noVerdict())
        );
    }

    /// `cd` from `caller` lands; with `x` done it is refused with `err` alone, the proof not asked and nothing written but, relayed, the
    /// envelope's nonce, which `mtxExecute` takes before the inner call and the refusal gives back.
    function _stopped(bytes memory cd, address caller, function(bytes32) internal x, bytes32 who, bytes memory err)
        internal
    {
        uint256 id = vm.snapshotState();
        vm.prank(caller);
        (bool ok,) = address(tok).call(cd);
        assertTrue(ok, "the control");
        vm.revertToState(id);
        x(who);
        _mockOp(18, 0);
        vm.record();
        vm.prank(caller);
        (bool no, bytes memory ret) = address(tok).call(cd);
        (, bytes32[] memory w_) = vm.accesses(address(tok));
        assertFalse(no);
        assertEq(ret, err);
        assertEq(w_.length, caller == relayer ? 1 : 0, "nothing written");
        _mockOp(18, 1);
        vm.revertToState(id);
    }

    function _paused(bytes32) internal {
        _pause();
    }

    function test_theTwinsRefusals() public {
        bytes32 p = MetaTxLib.pad(PAYER);
        address me = address(this);
        bytes4 f = IRegulatedToken.Frozen.selector;
        _stopped(_call(0, 0), me, _freeze, alice, abi.encodeWithSelector(f, alice));
        _stopped(_call(0, 1), PAYER, _freeze, p, abi.encodeWithSelector(f, p));
        _stopped(
            _call(carol, 0),
            me,
            _freeze,
            carol,
            abi.encodeWithSelector(IRegulatedToken.FeeRecipientFrozen.selector, carol)
        );
        _stopped(_call(carol, 0), me, _attestDenied, carol, _deniedErr(carol));
        _stopped(
            _call(0, 0),
            me,
            _paused,
            0,
            abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, uint64(block.timestamp + 1 days))
        );
        if (!_lists()) return; // the registry's list is of receivers alone
        _stopped(_call(0, 0), me, _attestDenied, alice, _deniedErr(alice));
        _stopped(_call(0, 1), PAYER, _attestDenied, p, _deniedErr(p));
    }

    /// Relayed, the inner call meets the same hooks: they read the payment's sender, not the envelope's.
    function test_theGenericEnvelopeMeetsTheHooks() public {
        MetaTxLib.UAMetaTransaction memory m;
        (m.from, m.validUntil, m.data) = (MetaTxLib.pad(signer), block.timestamp + 300, _call(0, 0));
        IUARegistry.UASig memory s = _sig(tok.mtxDigest(m), false);
        _stopped(
            abi.encodeCall(tok.mtxExecute, (m, s)),
            relayer,
            _freeze,
            alice,
            abi.encodeWithSelector(IRegulatedToken.Frozen.selector, alice)
        );
    }

    function test_frozenOrDeniedPayeeAndCLand() public {
        _freeze(bob);
        _attestDenied(payee[1]);
        for (uint256 i; i < 2; ++i) {
            i == 0 ? _freeze(cAud) : _attestDenied(cAud);
            (bool ok,) = address(tok).call(_call(0, 0));
            assertTrue(ok);
        }
        assertEq(_second(address(tok)).secondAuditorEntryCount(cAud), 2);
        assertEq(tok.pqzAccount(bob, 0).pendingCount, 2);
    }
}

contract PqzSecondAuditorKind12Test is PqzSecondAuditorKinds {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }
}

contract PqzSecondAuditorKind12ListTest is PqzSecondAuditorKinds {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _lists() internal pure override returns (bool) {
        return true;
    }
}

contract PqzSecondAuditorKind13Test is PqzSecondAuditorKinds {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }
}

contract PqzSecondAuditorKind13ListTest is PqzSecondAuditorKinds {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function _lists() internal pure override returns (bool) {
        return true;
    }
}
