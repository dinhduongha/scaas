// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUALedger} from "../../../src/metatx/IUALedger.sol";
import {IComplianceRegistry} from "../../../src/regulated/IComplianceRegistry.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PqzPoolDigest,
    PqzPoolLinkOpen,
    PqzPoolWithdraw,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolLinkBase} from "./PqzPoolLink.t.sol";
import {PqzPoolRegKit} from "./PqzPoolRegKit.sol";

/// @notice pqz-pool L2 Task 20 (§6's deferred fee, ruling 16, PQP-0071): on kind 12 a deferred fee (the link's `fee` and
///         `feeL`, step B's `feeB`) whose recipient the fee-recipient hook refuses by a decision (`FeeRecipientFrozen`,
///         `NotAllowed`, `Denied`, `NotEligible`) goes to the payout's recipient's public balance (`PoolFeeRedirected`),
///         nothing burned; an outage of the registry reverts with nothing consumed, never a redirect; the payout's
///         recipient passes the receiver check or is frozen, else `PoolRecipientRefused` with nothing consumed. `KYC` on
///         (`creg`, the `SANCTIONED` mask); the lists in the mirror (`PqzPoolRegKit`). UNAUDITED.
contract PqzPoolFeeRedirectTest is PqzPoolLinkBase {
    function _denylist() internal pure override returns (bool) {
        return true;
    }

    /// A kind 12 `OFFCHAIN` link token (`ALL`, `LINEAGE`, auditor `OPTIONAL`; form 2).
    function _rl() internal returns (address t) {
        t = _make(V(12, true, 0, ALL, false, true, true));
        assertTrue(IPqzPool(t).poolConfig().auditorLink);
    }

    /// A kind 12 `OFFCHAIN` token without the link (form 2, auditor `OPTIONAL`).
    function _rn() internal returns (address) {
        return _make(V(12, true, 0, ALL, false, false, true));
    }

    function _keep() internal view returns (bytes32[] memory k) {
        k = new bytes32[](5);
        (k[0], k[1], k[2], k[3], k[4]) = (alice, bob, _payee(), _feeTo(), _feeLTo());
    }

    /// Decision `i` refusing `a` as a fee recipient on `t`: 0 `FeeRecipientFrozen` (a freeze), 1 `NotAllowed`, 2 `Denied`,
    /// 3 `NotEligible`.
    function _decide(address t, bytes32 a, uint256 i) internal {
        if (i == 0) {
            vm.prank(issuer);
            IRegulatedToken(t).freeze(a, REF, 0, EnvKit.codeUidOf(t));
        } else if (i == 1) {
            PqzPoolRegKit.notAllowed(t, a, _keep());
        } else if (i == 2) {
            PqzPoolRegKit.deny(t, a);
        } else {
            _attestDenied(a);
        }
    }

    function _supply(address t) internal view returns (uint256) {
        return IERC20(t).totalSupply();
    }

    function _pool(address t) internal view returns (uint256) {
        return _bal(t, MetaTxLib.pad(MetaTxLib.SHIELD_POOL));
    }

    // ------------------------------------------------------------------ the redirect

    /// The link of a public withdraw, its `fee` recipient refused by each decision: `fee` to the payout's recipient
    /// (`PoolFeeRedirected`), `feeL` to its own; `SHIELD_POOL` pays the same total; `totalSupply` unchanged.
    function test_linkFeeRecipient_refusedByDecision_redirects_public() public {
        address t = _rl();
        for (uint256 i; i < 4; ++i) {
            uint256 s = vm.snapshotState();
            PqzPoolWithdraw memory w = _wl(t, 3000 + 10 * i);
            _withdraw(t, w);
            _decide(t, _feeTo(), i);
            (uint256 sup, uint256 pool) = (_supply(t), _pool(t));
            Lk memory k = _lk(3100 + 10 * i);
            vm.expectEmit(t);
            emit IPqzPool.PoolFeeRedirected(w.nullifier, _feeTo(), _payee(), WFEE);
            _link(t, _lo(t, w.nullifier, k.k), k.k);
            assertEq(_bal(t, _payee()), (WAMOUNT + WFEE) * SCALE, "amount + the redirected fee");
            assertEq(_bal(t, _feeTo()), 0, "the refused recipient gets nothing");
            assertEq(_bal(t, _feeLTo()), FEEL * SCALE, "feeL to its own");
            assertEq(pool - _pool(t), (WAMOUNT + WFEE + FEEL) * SCALE, "SHIELD_POOL");
            assertEq(_supply(t), sup, "nothing burned");
            vm.revertToState(s);
        }
    }

    /// The link of step A (hidden payout), its `feeL` recipient refused by each decision: `feeL` to step A's recipient's
    /// public balance; `totalSupply` unchanged.
    function test_linkFeeRecipient_refusedByDecision_redirects_hidden() public {
        address t = _rl();
        for (uint256 i; i < 4; ++i) {
            uint256 s = vm.snapshotState();
            PqzPoolWithdrawStepA memory w = _al(t, 3200 + 10 * i);
            _stepA(t, w);
            _decide(t, _feeLTo(), i);
            uint256 sup = _supply(t);
            uint256 b0 = IUALedger(t).balanceOfUA(bob);
            Lk memory k = _lk(3300 + 10 * i);
            vm.expectEmit(t);
            emit IPqzPool.PoolFeeRedirected(w.nullifier, _feeLTo(), bob, FEEL);
            _link(t, _lo(t, w.nullifier, k.k), k.k);
            assertEq(IUALedger(t).balanceOfUA(bob), b0 + FEEL * SCALE, "feeL to step A's recipient");
            assertEq(_bal(t, _feeLTo()), 0, "the refused recipient gets nothing");
            assertEq(_bal(t, _feeTo()), WFEE * SCALE, "fee to its own");
            assertEq(_supply(t), sup, "nothing burned");
            vm.revertToState(s);
        }
    }

    /// The hook at each payment: without the link a public withdraw's refused fee recipient is the hook's error (the fee is
    /// paid with the withdraw, not deferred); with the link the hook runs at the link (the withdraw lands whatever the fee
    /// recipient), `feeL` redirected there; step B's `feeB` redirected at step B.
    function test_feeRecipientHook_atEachPayment() public {
        address n = _rn();
        PqzPoolWithdraw memory w = _w(n, 3401);
        IPqzToken.PqzSignedVerdict memory v = _provedW(n, w);
        _decide(n, _feeTo(), 0);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.FeeRecipientFrozen.selector, _feeTo()));
        IPqzPool(n).mtxPoolWithdraw(w, P, v);

        address t = _rl();
        _decide(t, _feeTo(), 0);
        _decide(t, _feeLTo(), 2);
        PqzPoolWithdraw memory wl = _wl(t, 3410);
        _withdraw(t, wl);
        assertEq(_kind(t, wl.nullifier), 1, "the linked withdraw lands, its fees deferred");
        Lk memory k = _lk(3420);
        vm.expectEmit(t);
        emit IPqzPool.PoolFeeRedirected(wl.nullifier, _feeTo(), _payee(), WFEE);
        vm.expectEmit(t);
        emit IPqzPool.PoolFeeRedirected(wl.nullifier, _feeLTo(), _payee(), FEEL);
        _link(t, _lo(t, wl.nullifier, k.k), k.k);
        assertEq(_bal(t, _payee()), (WAMOUNT + WFEE + FEEL) * SCALE, "both fees redirected");

        vm.prank(issuer);
        IRegulatedToken(n).unfreeze(_feeTo(), REF, EnvKit.codeUidOf(n));
        PqzPoolWithdrawStepA memory a = _sa(n, 3430);
        _stepA(n, a);
        uint256 b0 = IUALedger(n).balanceOfUA(bob);
        _decide(n, _feeTo(), 3);
        vm.expectEmit(n);
        emit IPqzPool.PoolFeeRedirected(a.nullifier, _feeTo(), bob, FEEB);
        _stepB(n, _sb(a), _outH(3440, true).o);
        assertEq(IUALedger(n).balanceOfUA(bob), b0 + FEEB * SCALE, "feeB to step B's recipient");
    }

    /// The registry unavailable at the link: `ComplianceRegistryUnavailable`, never a redirect; nothing consumed; the
    /// registry back, the same link lands.
    function test_registryUnavailable_reverts_nothingConsumed() public {
        address t = _rl();
        PqzPoolWithdraw memory w = _wl(t, 3500);
        _withdraw(t, w);
        Lk memory k = _lk(3510);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        IPqzToken.PqzSignedVerdict memory v = _proveL(t, o, k.k);
        vm.mockCallRevert(address(creg), abi.encodeWithSelector(IComplianceRegistry.hasFlags.selector), "");
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.ComplianceRegistryUnavailable.selector, address(creg)));
        IPqzPool(t).mtxPoolLink(o, k.k, P, v);
        assertFalse(_linked(t, w.nullifier), "nothing consumed");
        vm.clearMockedCalls();
        _link(t, o, k.k);
        assertTrue(_linked(t, w.nullifier), "the control lands");
        assertEq(_bal(t, _feeTo()), WFEE * SCALE, "no redirect");
    }

    /// A gas sweep over the link up to the hooks' reads: every refusal is `ComplianceRegistryGasStarved` or out of gas,
    /// never another error (a starved read taken as a decision would redirect, then refuse the payout's recipient), at least
    /// one starved; nothing consumed. The full call lands with no redirect.
    function test_hookGasStarved_reverts_nothingConsumed() public {
        address t = _rl();
        PqzPoolWithdraw memory w = _wl(t, 3600);
        _withdraw(t, w);
        Lk memory k = _lk(3610);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        IPqzToken.PqzSignedVerdict memory v = _proveL(t, o, k.k);
        bytes memory cd = abi.encodeCall(IPqzPool.mtxPoolLink, (o, k.k, P, v));
        bytes4 starved = IRegulatedToken.ComplianceRegistryGasStarved.selector;
        uint256 seen;
        for (uint256 g = 40_000; g < 400_000; g += 1_000) {
            (bool ok, bytes memory ret) = t.call{gas: g}(cd);
            assertFalse(ok, "lands only with its gas");
            if (ret.length != 0) {
                assertEq(bytes4(ret), starved, "a starved read is never a decision");
                ++seen;
            }
            assertFalse(_linked(t, w.nullifier), "nothing consumed");
        }
        assertGt(seen, 0, "the sweep reaches the hooks");
        _link(t, o, k.k);
        assertEq(_bal(t, _feeTo()), WFEE * SCALE, "no redirect");
    }

    // ------------------------------------------------------------------ the payout's recipient (ruling 16)

    /// Review E-3 (PQP-0026, PQP-0036): the payout's recipient of a linked withdraw is checked at the withdraw with `amount` 0
    /// too, since a refused fee falls to it: denied before, the withdraw is the receiver hook's `Denied(payee)` and the
    /// nullifier unspent; not denied, it lands.
    function test_linkedWithdraw_zeroAmount_recipientChecked() public {
        address t = _rl();
        PqzPoolWithdraw memory w = _wl(t, 3690);
        w.amount = 0;
        uint256 s = vm.snapshotState();
        PqzPoolRegKit.deny(t, _payee());
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.Denied.selector, _payee()));
        IPqzPool(t).mtxPoolWithdraw(w, P, noVerdict());
        assertEq(_kind(t, w.nullifier), 0, "unspent");
        vm.revertToState(s);
        _withdraw(t, w);
        assertEq(_kind(t, w.nullifier), 1, "the control lands");
    }

    /// The redirect needs the payout's recipient to pass: a linked withdraw paying only one deferred fee (`amount` 0), first
    /// `fee` then `feeL`, its recipient denied after the withdraw and the payee denied: the link is `PoolRecipientRefused(payee)` with nothing consumed; the payee frozen instead, the link lands
    /// and pays it the fee.
    function test_redirect_needsPayoutRecipientAllowed() public {
        address t = _rl();
        for (uint256 i; i < 2; ++i) {
            uint256 s0 = vm.snapshotState();
            PqzPoolWithdraw memory w = _wl(t, 3700 + 20 * i);
            (w.amount, w.fee, w.feeL) = i == 0 ? (uint64(0), WFEE, uint64(0)) : (uint64(0), uint64(0), FEEL);
            bytes32 refused = i == 0 ? _feeTo() : _feeLTo();
            _withdraw(t, w);
            PqzPoolRegKit.deny(t, _payee());
            _decide(t, refused, 0);
            Lk memory k = _lk(3710 + 20 * i);
            PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
            uint256 s = vm.snapshotState();
            IPqzToken.PqzSignedVerdict memory v = _proveL(t, o, k.k);
            vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolRecipientRefused.selector, _payee()));
            IPqzPool(t).mtxPoolLink(o, k.k, P, v);
            assertFalse(_linked(t, w.nullifier), "nothing consumed");
            vm.revertToState(s);
            vm.prank(issuer);
            IRegulatedToken(t).freeze(_payee(), REF, 0, EnvKit.codeUidOf(t));
            _link(t, o, k.k);
            assertEq(_bal(t, _payee()), (w.fee + w.feeL) * SCALE, "the frozen payee receives the fee");
            assertEq(_bal(t, refused), 0, "the refused recipient gets nothing");
            vm.revertToState(s0);
        }
    }

    /// Step B's recipient denied, not allowed or not eligible after step A: `PoolRecipientRefused(bob)`, the record
    /// unconsumed; bob frozen instead, step B lands (ruling 16).
    function test_stepB_recipientDeniedBetween() public {
        address t = _rn();
        PqzPoolWithdrawStepA memory a = _sa(t, 3800);
        _stepA(t, a);
        PqzPoolWithdrawStepB memory b = _sb(a);
        for (uint256 i = 1; i < 4; ++i) {
            uint256 s = vm.snapshotState();
            IPqzToken.PqzSignedVerdict memory v = _proveB(t, b, _outH(3810, true).o);
            _decide(t, bob, i);
            vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolRecipientRefused.selector, bob));
            IPqzPool(t).mtxPoolWithdrawStepB(b, _outH(3810, true).o, P, v);
            (,,, bool consumed) = _rec(t, a.nullifier);
            assertFalse(consumed, "the record unconsumed");
            vm.revertToState(s);
        }
        _decide(t, bob, 0);
        _stepB(t, b, _outH(3810, true).o);
        (,,, bool done) = _rec(t, a.nullifier);
        assertTrue(done, "the frozen recipient credited");
    }

    /// Step A's recipient refused by the receiver check (no link): the hook's error, the nullifier unspent; the control lands.
    function test_stepA_receiverCheck_table() public {
        address t = _rn();
        PqzPoolWithdrawStepA memory a = _sa(t, 3850);
        for (uint256 i = 1; i < 4; ++i) {
            uint256 s = vm.snapshotState();
            IPqzToken.PqzSignedVerdict memory v = _proof(t, 9, IPqzPool(t).poolStepAStatement(a));
            _decide(t, bob, i);
            bytes memory err = i == 1
                ? abi.encodeWithSelector(IRegulatedToken.NotAllowed.selector, bob)
                : i == 2
                    ? abi.encodeWithSelector(bytes4(keccak256("Denied(bytes32)")), bob)
                    : abi.encodeWithSelector(IRegulatedToken.NotEligible.selector, bob, uint8(0));
            vm.expectRevert(err);
            IPqzPool(t).mtxPoolWithdrawStepA(a, P, v);
            assertEq(_kind(t, a.nullifier), 0, "unspent");
            vm.revertToState(s);
        }
        _stepA(t, a);
        assertEq(_kind(t, a.nullifier), 3, "the control lands");
    }

    /// The public payout's recipient denied after the linked withdraw: the link is `PoolRecipientRefused(payee)`, nothing
    /// consumed; the list lifted, it lands.
    function test_link_publicRecipientDeniedBetween() public {
        address t = _rl();
        PqzPoolWithdraw memory w = _wl(t, 3900);
        _withdraw(t, w);
        PqzPoolRegKit.deny(t, _payee());
        Lk memory k = _lk(3910);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        IPqzToken.PqzSignedVerdict memory v = _proveL(t, o, k.k);
        vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolRecipientRefused.selector, _payee()));
        IPqzPool(t).mtxPoolLink(o, k.k, P, v);
        assertFalse(_linked(t, w.nullifier), "nothing consumed");
        PqzPoolRegKit.flag(t, _payee(), 0);
        _link(t, o, k.k);
        assertEq(_bal(t, _payee()), WAMOUNT * SCALE, "the control lands");
    }
}
