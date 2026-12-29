// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IConfidentialWrappedToken} from "../../../src/confidential/IConfidentialToken.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {POOL_SINK} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {MockERC20} from "../../helpers/Mocks.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolStep1Base} from "./PqzPoolStep1Base.sol";
import {PqzNamed} from "../helpers/PqzNamed.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;

/// @notice pqz-pool L2 Task 10 (PQP-0005): `POOL_SINK` is reserved. Only step 1 pays it: op 1 to it, an op 7 leg to it,
///         `mtxShield` to it and the sink as any entry's fee recipient (`beneficiaryUA`) are `PoolSinkReserved()`, each
///         beside its control (the same call to `bob`, or with no beneficiary); the sink key (`sinkPointer`) is read inside
///         `mtxPoolDepositHidden` only. UNAUDITED.
contract PqzPoolReservedTest is PqzPoolStep1Base {
    address internal t;

    function setUp() public override {
        super.setUp();
        t = _make(_u1());
    }

    function _tok() internal view returns (NormalPqzToken) {
        return NormalPqzToken(t);
    }

    /// Op 1 with `to = POOL_SINK` (mutant `op1-accepts-sink-receiver`); the control to `bob` lands.
    function test_op1_toSink_refused() public {
        IPqzToken.PqzTransferArgs memory a = _args(t, POOL_SINK, 0, 0, 1, true);
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        _tok().mtxConfidentialTransferSingle(a, P, _pqAuth(), "", noVerdict());
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        _tok().transferSingleStatement(a, 0);
        _op1(_args(t, bob, 0, 0, 1, true));
    }

    function _op1(IPqzToken.PqzTransferArgs memory a) internal {
        _accept(_tok().transferSingleStatement(a, 0), P);
        _tok().mtxConfidentialTransferSingle(a, P, _pqAuth(), "", noVerdict());
    }

    function _multi(bytes32 leg, bytes32 ben) internal view returns (IPqzToken.PqzMultiArgs memory) {
        bytes32[] memory rec = new bytes32[](2);
        (rec[0], rec[1]) = (bob, leg);
        return _ms(
            _mpayload(
                _tok().pqzAccount(alice, 0).pendingCount, 0, alice, ben, rec, _blob(2, _outLen(2, true)), bytes("")
            )
        );
    }

    /// An op 7 leg to `POOL_SINK` (mutant `op7-accepts-sink-leg`); the control with `carol` passes the receivers (op 7's
    /// proof is the fixture's mocked op 7).
    function test_op7_legToSink_refused() public {
        IPqzToken.PqzMultiArgs memory m = _multi(POOL_SINK, 0);
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        _tok().mtxConfidentialTransfer(m, P, _pqAuth(), "", noVerdict());
        _tok().mtxConfidentialTransfer(_multi(carol, 0), P, _pqAuth(), "", noVerdict());
        assertEq(_tok().pqzAccount(carol, 0).pendingCount, 1);
    }

    function test_mtxShield_toSink_refused() public {
        _public(_tok(), address(this), 10 * SCALE);
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        _tok().mtxShield(POOL_SINK, 1);
        _tok().mtxShield(bob, 1); // control
    }

    /// Review B-3: the sink as `mtxUnshield`'s recipient, in the write and in its statement view; `carol` reaches the proof.
    function test_mtxUnshield_toSink_refused() public {
        IPqzToken.PqzBurnArgs memory b = _burn();
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        _tok().mtxUnshield(b, 5, POOL_SINK, P, _pqAuth(), "", noVerdict());
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        _tok().burnStatement(b, 5, POOL_SINK, 0);
        assertGt(_tok().burnStatement(b, 5, carol, 0).length, 0, "control: the view");
        _mockOp(2, 0); // control: past the recipient to the proof, every op 2 input refused
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        _tok().mtxUnshield(b, 5, carol, P, _pqAuth(), "", noVerdict());
    }

    /// The same on a wrapped kind's `mtxUnshieldUnwrap` (kind 5) and its statement view.
    function test_mtxUnshieldUnwrap_toSink_refused() public {
        _releaseWrapped();
        IFactoryToken.TokenConfig memory c = _cfg(MAX_SHIELDED);
        c.features = (1 << GovernanceBits.PAYABLE);
        (c.lockedFeatures, c.roles.minter) = (0, 0);
        c.legs = new IFactoryToken.Leg[](1);
        MockERC20 usd = new MockERC20("USD", "USD", 6);
        c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        WrappedPqzToken w = WrappedPqzToken(
            payable(factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, abi.encode(c), "sink-w"))
        );
        usd.mint(address(this), SCALE * 100);
        usd.approve(address(w), type(uint256).max);
        w.mtxWrapShield(address(usd), SCALE * 100, alice);
        IPqzToken.PqzBurnArgs memory b = _burnOf(address(w));
        IConfidentialWrappedToken.Unwrap memory x =
            IConfidentialWrappedToken.Unwrap(address(usd), nid(address(0xD00D)), 5, 0);
        _mockOp(2, 0);
        vm.expectRevert(IPqzToken.ProofRejected.selector); // control
        w.mtxUnshieldUnwrap(b, x, P, _pqAuth(), "", noVerdict());
        assertGt(w.unshieldUnwrapStatement(b, x, 0).length, 0, "control: the view");
        x.recipient = POOL_SINK;
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        w.mtxUnshieldUnwrap(b, x, P, _pqAuth(), "", noVerdict());
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        w.unshieldUnwrapStatement(b, x, 0);
    }

    function _burn() internal view returns (IPqzToken.PqzBurnArgs memory) {
        return _burnOf(t);
    }

    function _burnOf(address k) internal view returns (IPqzToken.PqzBurnArgs memory) {
        return _bs(
            bytes.concat(
                abi.encode(uint256(IPqzToken(k).pqzAccount(alice, 0).pendingCount), block.number + 5, 0, alice, 0),
                _blob(4, PqzCt.CT)
            )
        );
    }

    /// The sink as a fee recipient of op 1, op 7, `mtxUnshield` and step 1 itself (`_common`'s beneficiary).
    function test_feeRecipientSink_refused_mtxConfidentialTransferSingle() public {
        IPqzToken.PqzTransferArgs memory a = _args(t, bob, POOL_SINK, 0, 3, true);
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        _tok().mtxConfidentialTransferSingle(a, P, _pqAuth(), "", noVerdict());
        _op1(_args(t, bob, carol, 0, 3, true));
    }

    function test_feeRecipientSink_refused_mtxConfidentialTransfer() public {
        IPqzToken.PqzMultiArgs memory m = _multi(carol, POOL_SINK);
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        _tok().mtxConfidentialTransfer(m, P, _pqAuth(), "", noVerdict());
        _tok().mtxConfidentialTransfer(_multi(carol, bob), P, _pqAuth(), "", noVerdict());
    }

    function test_feeRecipientSink_refused_mtxUnshield() public {
        IPqzToken.PqzBurnArgs memory b = _bs(
            bytes.concat(
                abi.encode(uint256(_tok().pqzAccount(alice, 0).pendingCount), block.number + 5, 0, alice, POOL_SINK),
                _blob(4, PqzCt.CT)
            )
        );
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        _tok().mtxUnshield(b, 5, bytes32(uint256(0xD00D)), P, _pqAuth(), "", noVerdict());
        b.beneficiaryUA = 0;
        _mockOp(2, 0); // control: past the beneficiary to the proof, every op 2 input refused
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        _tok().mtxUnshield(b, 5, bytes32(uint256(0xD00D)), P, _pqAuth(), "", noVerdict());
    }

    function test_feeRecipientSink_refused_mtxPoolDepositHidden() public {
        IPqzToken.PqzTransferArgs memory a = _args(t, POOL_SINK, POOL_SINK, 0, 5, true);
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        IPqzPool(t).mtxPoolDepositHidden(a, _c(1), _dEmpty(), P, _pqAuth(), "", noVerdict());
        _land(t, _args(t, POOL_SINK, bob, 0, 5, true), _c(1), _dEmpty()); // control
    }

    /// PQP-0005: the sink key's pointer is read by step 1 and by no other write: op 1, op 7 and `mtxShield` read no word
    /// of slot 330 of `scaas.pqz.pool` (`on` ‖ `sinkPointer` ‖ `withdrawForm` ‖ `assocStep`); step 1 does.
    function test_sinkKeyRead_onlyInsideDepositHidden() public {
        bytes32 slot = bytes32(ROOT + S_SINK_POINTER);
        IPqzToken.PqzTransferArgs memory o1 = _args(t, bob, 0, 0, 6, true);
        _accept(_tok().transferSingleStatement(o1, 0), P);
        IPqzToken.PqzMultiArgs memory o7 = _multi(carol, 0);
        _public(_tok(), address(this), 10 * SCALE);
        vm.record();
        _tok().mtxConfidentialTransferSingle(o1, P, _pqAuth(), "", noVerdict());
        _tok().mtxConfidentialTransfer(o7, P, _pqAuth(), "", noVerdict());
        _tok().mtxShield(bob, 1);
        assertFalse(_read(slot), "no other write reads the sink key");
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 8, true);
        _accept(_stmt(t, a, _c(3), _dEmpty()), P);
        vm.record();
        IPqzPool(t).mtxPoolDepositHidden(a, _c(3), _dEmpty(), P, _pqAuth(), "", noVerdict());
        assertTrue(_read(slot), "step 1 reads it");
    }

    function _read(bytes32 slot) internal returns (bool) {
        (bytes32[] memory reads,) = vm.accesses(t);
        for (uint256 i; i < reads.length; ++i) {
            if (reads[i] == slot) return true;
        }
        return false;
    }
}
