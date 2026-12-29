// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {UACall} from "../ua/UACall.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {Catalogue} from "../helpers/Catalogue.sol";
import {ZetherNamedBase, typedDigest} from "./ZetherTyped.t.sol";
import {n, a, h, ecdsa} from "../metatx/NamedEntry.t.sol";
import {ZetherFixture} from "./helpers/ZetherFixture.sol";
import {ZetherRegFixture} from "../as/confidential/ZetherRegFixture.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {WrappedZetherToken} from "../../src/zether/WrappedZetherToken.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";

/// PFS-0008 (spec 2026-12-27-payment-from-state.md) on `tok`, a token of any Zether kind: a shield's credit leads to its payer,
/// its amount in shielded units and its block, read from state alone. A pool payout's credit has no such record:
/// `pool/PoolWithdraw`, `PoolWithdrawHidden`, `PoolWithdrawTax`, `PoolRagequit`. UNAUDITED.
abstract contract ZetherShieldRecordSuite is ZetherNamedBase {
    /// `u`'s latest credit is `id`'s shield of `amount`, landed in this block (`at`: what the record says of it).
    function _is(User memory u, bytes32 id, uint256 amount, uint256 at) internal view {
        uint64 seq = tok.accountState(u.ua).pendingSeq;
        (bytes32 from, uint64 v, uint64 blk) = tok.shieldAt(u.ua, seq);
        assertEq(from, id, "the payer");
        assertEq(v, amount, "the amount in shielded units");
        assertEq(blk, at, "the block");
        assertEq(tok.creditAt(u.ua, seq), 0, "no payment's word");
        _noShield(address(tok), u.ua, seq + 1);
    }

    function _signedShield(bytes32 from, uint256 amount)
        private
        view
        returns (MetaTxLib.UAEnvelope memory e, bytes32 digest)
    {
        e = _uaEnv(from, 0, 1);
        digest = typedDigest(
            address(tok),
            "UAShield",
            '{"name":"from","type":"bytes32"},{"name":"toUA","type":"bytes32"},{"name":"amount","type":"uint256"}',
            "",
            _msg(from, string.concat('"toUA":', h(bId), ',"amount":', n(amount)), e)
        );
    }

    function test_shieldRecord_direct() public {
        _public(tok, payer, 10 * SCALE);
        vm.prank(payer);
        tok.mtxShield(bId, 10);
        _is(bob, MetaTxLib.pad(payer), 10, block.number);
        _public(tok, address(this), 7 * SCALE);
        vm.roll(block.number + 9);
        tok.mtxShield(bId, 7); // a contract that calls is the payer
        _is(bob, MetaTxLib.pad(address(this)), 7, block.number);
        (bytes32 from, uint64 v, uint64 blk) = tok.shieldAt(bob.ua, tok.accountState(bob.ua).pendingSeq - 1);
        assertEq(from, MetaTxLib.pad(payer), "the earlier one stands");
        assertEq(uint256(v) << 64 | blk, uint256(10) << 64 | (block.number - 9));
    }

    function test_shieldRecord_signedByAnAddress() public {
        _public(tok, payer, 10 * SCALE + 1);
        (MetaTxLib.UAEnvelope memory e, bytes32 d) = _signedShield(MetaTxLib.pad(payer), 10);
        vm.prank(relayer);
        tok.mtxShield(e, bId, 10, _eoa(d));
        _is(bob, MetaTxLib.pad(payer), 10, block.number);
    }

    /// The first word holds `UA_POOL`, the second the signer's UA.
    function test_shieldRecord_signedByADerivedUA() public {
        _public(tok, payer, 5 * SCALE + 1);
        vm.prank(payer);
        tok.transferToUA(aId, 5 * SCALE + 1);
        (MetaTxLib.UAEnvelope memory e, bytes32 d) = _signedShield(aId, 5);
        vm.record();
        vm.prank(relayer);
        tok.mtxShield(e, bId, 5, UACall.auth(aId, abi.encode(bytes(""), _uaAuth(alice, d).signature)));
        (, bytes32[] memory w) = vm.accesses(address(tok));
        _is(bob, aId, 5, block.number);
        bytes32 first = bytes32(block.number << 216 | uint256(5) << 160 | uint160(MetaTxLib.UA_POOL));
        uint256 found;
        for (uint256 i; i < w.length; ++i) {
            if (vm.load(address(tok), w[i]) != first) continue;
            assertEq(vm.load(address(tok), bytes32(uint256(w[i]) + 1)), aId, "the second word");
            ++found;
        }
        assertEq(found, 1, "the first word, written once");
    }

    /// The last block that fits its 40 bits, and two that do not: the shield lands with its payer and amount.
    function test_shieldRecord_blockBound() public {
        _public(tok, payer, 9 * SCALE);
        uint256[3] memory at = [uint256(1 << 40) - 1, 1 << 40, (1 << 40) + 5];
        for (uint256 i; i < 3; ++i) {
            vm.roll(at[i]);
            vm.prank(payer);
            tok.mtxShield(bId, 3);
            _is(bob, MetaTxLib.pad(payer), 3, i == 0 ? at[0] : 0);
        }
    }

    function test_shieldRecord_noneForATransfer() public {
        _public(tok, address(this), 1000 * SCALE);
        tok.mtxShield(aId, 1000);
        tok.mtxRollOver(aId, 1);
        Tx memory x = _proveTransfer(tok, alice, bob, 10, 1000, _none(), 0);
        bytes32 ref = tok.mtxConfidentialTransferSingle(
            _zSingle(x.payload, _none()), _namedAud(_zSingle(x.payload, _none())), 0, x.proof
        );
        uint64 seq = tok.accountState(bob.ua).pendingSeq;
        assertEq(tok.creditAt(bob.ua, seq), ref, "control: its word");
        _noShield(address(tok), bob.ua, seq);
        _noShield(address(tok), bob.ua, 0);
    }
}

abstract contract ZetherWrapShieldRecordSuite is ZetherShieldRecordSuite {
    function _leg() internal view virtual returns (MockERC20);

    function test_shieldRecord_wrapShield() public {
        MockERC20 leg = _leg();
        WrappedZetherToken w = WrappedZetherToken(payable(address(tok)));
        leg.mint(payer, 30 * SCALE);
        vm.startPrank(payer);
        leg.approve(address(w), 30 * SCALE);
        w.mtxWrapShield(address(leg), 20 * SCALE, bId);
        vm.stopPrank();
        _is(bob, MetaTxLib.pad(payer), 20, block.number);
        MetaTxLib.Envelope memory e = _env(0, 0);
        bytes32 d = typedDigest(
            address(w),
            "WrapShield",
            string.concat(
                F_FROM,
                ',{"name":"underlying","type":"address"},{"name":"amountIn","type":"uint256"},{"name":"toUA","type":"bytes32"}'
            ),
            "",
            _msg(
                payer,
                string.concat('"underlying":', a(address(leg)), ',"amountIn":', n(10 * SCALE), ',"toUA":', h(bId)),
                e
            )
        );
        vm.roll(block.number + 1);
        vm.prank(relayer);
        w.mtxWrapShield(e, address(leg), 10 * SCALE, bId, ecdsa(PAYER_PK, d));
        _is(bob, MetaTxLib.pad(payer), 10, block.number);
    }
}

contract ZetherShieldRecordKind2Test is ZetherShieldRecordSuite {
    function setUp() public {
        _deploy(true);
        _ids();
    }
}

contract ZetherShieldRecordKind3Test is ZetherWrapShieldRecordSuite {
    MockERC20 private usd = new MockERC20("USD", "USD", 6);

    function setUp() public {
        _stack();
        Catalogue.release(
            factory, IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, _zenv(), type(WrappedZetherToken).creationCode
        );
        _users();
        _ids();
        IFactoryToken.TokenConfig memory c = _cfg(true, uint256(1) << 40);
        c.features = 1 << GovernanceBits.PAYABLE;
        (c.lockedFeatures, c.roles.minter) = (0, 0);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        tok = NormalZetherToken(factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, abi.encode(c), "sr"));
    }

    function _public(NormalZetherToken t, address to, uint256 units) internal override {
        usd.mint(address(this), units);
        usd.approve(address(t), units);
        WrappedToken(payable(address(t))).wrap(address(usd), units);
        if (to != address(this)) t.transfer(to, units);
    }

    function _leg() internal view override returns (MockERC20) {
        return usd;
    }
}

/// Kinds 10 and 11: the regulated fixture's token and its public units under the same suite.
abstract contract ZetherShieldRecordRegulated is ZetherRegFixture, ZetherShieldRecordSuite {
    function _newToken(bool auditor, bytes32 s, uint256 maxShielded)
        internal
        virtual
        override(ZetherFixture, ZetherRegFixture)
        returns (NormalZetherToken)
    {
        return ZetherRegFixture._newToken(auditor, s, maxShielded);
    }

    function _public(NormalZetherToken t, address to, uint256 units)
        internal
        virtual
        override(ZetherFixture, ZetherRegFixture)
    {
        ZetherRegFixture._public(t, to, units);
    }
}

contract ZetherShieldRecordKind10Test is ZetherShieldRecordRegulated {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract ZetherShieldRecordKind11Test is ZetherShieldRecordRegulated, ZetherWrapShieldRecordSuite {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function _newToken(bool auditor, bytes32 s, uint256 maxShielded)
        internal
        override(ZetherFixture, ZetherShieldRecordRegulated)
        returns (NormalZetherToken)
    {
        return super._newToken(auditor, s, maxShielded);
    }

    function _public(NormalZetherToken t, address to, uint256 units)
        internal
        override(ZetherFixture, ZetherShieldRecordRegulated)
    {
        super._public(t, to, units);
    }

    function _leg() internal view override returns (MockERC20) {
        return usd;
    }
}
