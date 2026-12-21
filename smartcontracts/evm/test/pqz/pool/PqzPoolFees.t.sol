// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUALedger} from "../../../src/metatx/IUALedger.sol";
import {IERC20MetaTx} from "../../../src/metatx/IERC20MetaTx.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {POOL_SINK, PqzPoolWithdraw} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolWithdrawBase} from "./PqzPoolWithdraw.t.sol";

/// @notice pqz-pool L2 Task 13 (§6's fee rules, PQP-0026): the public withdraw's fee, checked at the first spend before the
///         nullifier is spent: its amount `≤ maxFee` when `maxFee ≠ 0` (`PoolFeeTooHigh()`), a positive fee's recipient non-zero
///         (`PoolFeeRecipient()`) and a valid payout destination; `amount + fee + feeL < 2^64` (`PoolAmountRange()`). On
///         `OFFCHAIN` fixture tokens (`maxFee = 2^32`). UNAUDITED.
contract PqzPoolFeesTest is PqzPoolWithdrawBase {
    function _tok() internal returns (address) {
        return _offTok(4, false);
    }

    /// `fee = maxFee` lands; `maxFee + 1` is `PoolFeeTooHigh()` and the nullifier stays unspent; `maxFee = 0` bounds nothing
    /// (`maxFee + 1` lands).
    function test_feeAboveMax() public {
        address t = _tok();
        PqzPoolWithdraw memory w = _w(t, 500);
        w.fee = MAX_FEE + 1;
        IPqzToken.PqzSignedVerdict memory v = _provedW(t, w);
        vm.expectRevert(IPqzPool.PoolFeeTooHigh.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, v);
        assertEq(_kind(t, w.nullifier), 0, "the nullifier unspent");
        w.fee = MAX_FEE;
        _withdraw(t, w);
        assertEq(_bal(t, w.feeRecipient), uint256(MAX_FEE) * SCALE, "maxFee lands");

        address u = _offTok(4, true); // another fixture name (its salt)
        vm.store(u, bytes32(ROOT + S_MAX_FEE), bytes32(0));
        assertEq(IPqzPool(u).poolConfig().maxFee, 0);
        PqzPoolWithdraw memory x = _w(u, 502);
        x.fee = MAX_FEE + 1;
        _withdraw(u, x);
        assertEq(_kind(u, x.nullifier), 1, "maxFee = 0: unbounded");
    }

    /// A positive fee to recipient zero is `PoolFeeRecipient()`; a zero fee to zero lands (the control).
    function test_positiveFee_zeroRecipient() public {
        address t = _tok();
        PqzPoolWithdraw memory w = _w(t, 510);
        w.feeRecipient = 0;
        vm.expectRevert(IPqzPool.PoolFeeRecipient.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        w.fee = 0;
        _withdraw(t, w);
        assertEq(_kind(t, w.nullifier), 1);
    }

    /// `amount + fee + feeL = 2^64` is `PoolAmountRange()`; at `2^64 − 1` the range passes and the next check refuses
    /// (`PoolFieldForMode()`, the link fields: `feeL` without the link).
    function test_amountRange() public {
        address t = _tok();
        PqzPoolWithdraw memory w = _w(t, 520);
        (w.amount, w.fee, w.feeL) = (type(uint64).max - 11, 10, 2);
        vm.expectRevert(IPqzPool.PoolAmountRange.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        w.feeL = 1;
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
    }

    /// The fee recipient's destination, a positive fee: `POOL_SINK` `PoolSinkReserved()`, `SHIELD_POOL`
    /// `ShieldPoolNotPayable()`, `UA_POOL` `UAPoolNotPayable()`, zero `PoolFeeRecipient()`, the token's own address
    /// `TransferToSelf()`. With fee 0 the reserved ids are still refused (PQP-0005: every fee recipient) and zero lands.
    function test_feeRecipient_reserved_table() public {
        address t = _tok();
        bytes32[5] memory to = [
            POOL_SINK,
            MetaTxLib.pad(MetaTxLib.SHIELD_POOL),
            MetaTxLib.pad(MetaTxLib.UA_POOL),
            bytes32(0),
            MetaTxLib.pad(t)
        ];
        bytes4[5] memory e = [
            IPqzPool.PoolSinkReserved.selector,
            IUALedger.ShieldPoolNotPayable.selector,
            IUALedger.UAPoolNotPayable.selector,
            IPqzPool.PoolFeeRecipient.selector,
            IERC20MetaTx.TransferToSelf.selector
        ];
        for (uint256 i; i < 5; ++i) {
            PqzPoolWithdraw memory w = _w(t, 530);
            w.feeRecipient = to[i];
            vm.expectRevert(e[i]);
            IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        }
        PqzPoolWithdraw memory s = _w(t, 530);
        (s.feeRecipient, s.fee) = (POOL_SINK, 0);
        vm.expectRevert(IPqzPool.PoolSinkReserved.selector);
        IPqzPool(t).mtxPoolWithdraw(s, P, noVerdict());
        PqzPoolWithdraw memory z = _w(t, 530);
        (z.feeRecipient, z.fee) = (0, 0);
        _withdraw(t, z);
        assertEq(_kind(t, z.nullifier), 1, "fee 0 to zero lands");
    }
}
