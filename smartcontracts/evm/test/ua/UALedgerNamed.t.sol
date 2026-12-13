// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {kindArgs} from "../../script/KindModules.sol";

import {PayMetaKit} from "../helpers/PayMetaKit.sol";
import {UACall} from "./UACall.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {IWrappedToken} from "../../src/metatx/IWrappedToken.sol";
import {IUALedger} from "../../src/metatx/IUALedger.sol";
import {MetaTokenBase} from "../../src/metatx/MetaTokenBase.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {normalInit} from "../v2/helpers/V2Fixture.sol";
import {UALedgerBase} from "./UALedgerBase.sol";
import {plainEnv} from "../helpers/Catalogue.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";

/// T-V3-1: the named `ua*` functions build their struct and run its pipeline (CTR-UA-0026 mirroring CTR-MTX-0009) —
/// same digest, same events, one lane consumed once — and enforce only their mode shape.
contract UALedgerNamedTest is UALedgerBase {
    function setUp() public override {
        super.setUp();
        _fund(uaP, 100_000);
    }

    /// `mtxTransfer(f,t,a,b,n,v,mode,r,s) ≡ mtxExecuteTransfer({f,t,a,0,b,n,v,mode,r,0,0}, s)`: one signature, either
    /// entry, once.
    function test_T_V3_1_uaTransfer() public {
        MetaTxLib.UAMetaTransfer memory t = _t(uaP, uaB, 10);
        bytes memory a = _authT(address(tok), t);
        vm.expectEmit(address(tok));
        emit IUALedger.UAMetaTransactionExecuted(uaP, RELAYER, 1, 0, tok.mtxTransferDigest(t), RELAYER, 0);
        vm.prank(RELAYER);
        tok.mtxTransfer(uaP, uaB, 10, 1, 0, t.validUntil, RR, RELAYER, UACall.auth(uaP, a));
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MetaTxBadNonce.selector, 1, 0));
        vm.prank(RELAYER);
        tok.mtxExecuteTransfer(t, UACall.auth(t.from, a));
        t = _t(uaP, uaB, 10);
        a = _authT(address(tok), t);
        vm.prank(RELAYER);
        tok.mtxExecuteTransfer(t, UACall.auth(t.from, a));
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MetaTxBadNonce.selector, 2, 1));
        vm.prank(RELAYER);
        tok.mtxTransfer(uaP, uaB, 10, 1, 1, t.validUntil, RR, RELAYER, UACall.auth(uaP, a));
        assertEq(tok.balanceOfUA(uaB), 20);
    }

    function test_T_V3_1_uaTransferWithFee() public {
        MetaTxLib.UAMetaTransfer memory t = _t(uaP, _pad(bob), 1_000);
        (t.mode, t.fee, t.feeRecipient) = (RR | RF | PCT, 5_000, FEE_TO);
        bytes memory a = _authT(address(tok), t);
        vm.prank(RELAYER);
        tok.mtxTransferWithFee(
            uaP, _pad(bob), 1_000, 1, 0, t.validUntil, t.mode, RELAYER, 5_000, FEE_TO, UACall.auth(uaP, a)
        );
        assertEq(tok.balanceOf(FEE_TO), 5);
        assertEq(tok.balanceOf(bob), 1_000);
        // the fee shape: a fee mode and a bound, non-zero recipient
        vm.expectRevert(abi.encodeWithSelector(MetaTokenBase.MtxModeShape.selector, RR | PCT));
        tok.mtxTransferWithFee(uaP, _pad(bob), 1, 1, 1, t.validUntil, RR | PCT, RELAYER, 1, FEE_TO, UACall.auth(uaP, a));
    }

    /// `mtxPay(t, s, meta)` runs `mtxExecuteTransfer(t, s)`'s pipeline (pay-meta-tax T37, meaning: the struct form, any
    /// lane; here the client's `payLane` convention): one signature lands once through either entry.
    function test_T_V3_1_uaPay() public {
        bytes32 payId = PayMetaKit.ref("request-7");
        MetaTxLib.UAMetaTransfer memory t = _t(uaP, uaB, 300);
        (t.entryRef, t.batch, t.nonce) = (payId, tok.payLane(payId), 0);
        bytes memory a = _authT(address(tok), t);
        vm.expectEmit(address(tok));
        emit IUALedger.UAPaymentSettled(uaP, uaB, 300, 0, RELAYER, payId);
        vm.prank(RELAYER);
        tok.mtxPay(t, UACall.auth(uaP, a), PayMetaKit.meta("request-7"));
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MetaTxBadNonce.selector, 1, 0));
        vm.prank(RELAYER);
        tok.mtxExecuteTransfer(t, UACall.auth(t.from, a));
    }

    /// `mtxPay` is pay: it needs `PAYABLE`, like `mtxPay`; a `UAMetaTransfer` with `entryRef` set is never gated.
    function test_uaPay_needsPayable() public {
        IFactoryToken.TokenConfig memory c = normalInit("NoPay", "NP", 6, 0, address(0), address(this));
        c.features = 1 << GovernanceBits.MINTABLE;
        NormalToken np = NormalToken(
            EnvKit.clone(
                address(new NormalToken(address(this), kindArgs(0, address(this), ""))),
                EnvKit.env(chainUidA, REG_L, address(0), false)
            )
        );
        np.initialize(nid(address(this)), 1, abi.encode(c));
        MetaTxLib.UAMetaTransfer memory g = _t(uaP, uaB, 1);
        g.entryRef = PayMetaKit.ref("p");
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, GovernanceBits.PAYABLE));
        np.mtxPay(g, UACall.auth(uaP, ""), PayMetaKit.meta("p"));
        // a UAMetaTransfer with `entryRef` set is not gated
        np.mint(alice, 10, EnvKit.codeUidOf(address(np)));
        bytes32 ref = keccak256("p");
        MetaTxLib.UAMetaTransfer memory t = _t(_pad(alice), _pad(bob), 7);
        (t.entryRef, t.batch, t.nonce) = (ref, np.payLane(ref), 0);
        bytes memory auth = _authFor(t.from, np.mtxTransferDigest(t));
        vm.prank(RELAYER);
        np.mtxExecuteTransfer(t, UACall.auth(t.from, auth));
        assertEq(np.balanceOf(bob), 7);
    }

    /// On the NORMAL kind no `unwrap` is on the UA allowlist.
    function test_uaUnwrap_refusals() public {
        bytes memory data = abi.encodeWithSignature("unwrap(address,uint256,address,uint256)", address(und), 1, bob, 0);
        MetaTxLib.UAMetaTransaction memory m = _m(address(tok), uaP, data);
        bytes memory a = _authM(address(tok), m);
        vm.expectRevert(abi.encodeWithSelector(IUALedger.MetaTxUnknownOp.selector, bytes4(data)));
        vm.prank(RELAYER);
        tok.mtxExecute(m, UACall.auth(m.from, a));
    }

    /// M2: `UA_POOL` holds every derived balance; an unwrap never pays out to it.
    function test_uaUnwrap_poolRecipientRefused() public {
        _wrapFor(alice, 1_000);
        vm.prank(alice);
        wrp.transferToUA(uaP, 1_000);
        bytes memory data =
            abi.encodeWithSignature("unwrap(address,uint256,address,uint256)", address(und), 10, POOL, 0);
        MetaTxLib.UAMetaTransaction memory m = _m(address(wrp), uaP, data);
        bytes memory a = _authM(address(wrp), m);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.UnwrapRecipientInvalid.selector, POOL));
        vm.prank(RELAYER);
        wrp.mtxExecute(m, UACall.auth(m.from, a));
    }

    /// C5-4: `SHIELD_POOL` is no unwrap recipient either (the plain unwrap would pay the underlying to a keyless address).
    function test_C5_4_shieldPoolRecipientRefused() public {
        _wrapFor(alice, 1_000);
        vm.prank(alice);
        wrp.transferToUA(uaP, 1_000);
        bytes memory data = abi.encodeWithSignature(
            "unwrap(address,uint256,address,uint256)", address(und), 10, MetaTxLib.SHIELD_POOL, 0
        );
        MetaTxLib.UAMetaTransaction memory m = _m(address(wrp), uaP, data);
        bytes memory a = _authM(address(wrp), m);
        vm.expectRevert(abi.encodeWithSelector(IWrappedToken.UnwrapRecipientInvalid.selector, MetaTxLib.SHIELD_POOL));
        vm.prank(RELAYER);
        wrp.mtxExecute(m, UACall.auth(m.from, a));
    }

    function test_uaTransfer_modeShape() public {
        vm.expectRevert(abi.encodeWithSelector(MetaTokenBase.MtxModeShape.selector, RR | RF));
        tok.mtxTransfer(uaP, uaB, 1, 1, 0, block.timestamp + 1, RR | RF, RELAYER, UACall.auth(uaP, ""));
    }
}
