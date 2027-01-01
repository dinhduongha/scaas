// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {noVerdict} from "./helpers/PqzVerdicts.sol";
import {MtxDigest} from "../helpers/MtxDigest.sol";
import {UACall} from "../ua/UACall.sol";
import {PqzFixture} from "./helpers/PqzFixture.sol";
import {PqzLayer} from "../../src/pqz/PqzLayer.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {IPqzPool} from "../../src/pqz/pool/IPqzPool.sol";
import {IPqzSecondAuditor} from "../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../src/pqz/WrappedPqzToken.sol";
import {IConfidentialToken, IConfidentialWrappedToken} from "../../src/confidential/IConfidentialToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {IUALedger} from "../../src/metatx/IUALedger.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {IPqzWrappedToken} from "../../src/pqz/IPqzToken.sol";
import {EnvKit} from "../helpers/EnvKit.sol";

/// Plan 5h Task 3b on the PQZ kinds (the precompile mocked): the shared `IConfidentialToken` signature (`beneficiary`
/// = the payload's, D20), the unshield to a `bytes32` UA recipient (UA-5c (b)), the unshield-unwrap to a UA through a
/// SCaaS ledger leg, and the allow-lists (the rollover and `mtxPrepareAcc` on both paths, owner 2026-10-20).
contract PqzSharedTest is PqzFixture {
    uint256 internal constant KEY = 0xA11CE;
    address internal relayer = address(0xBEEF);
    bytes32 internal fan; // a derived signing UA without a PQZ key

    function setUp() public {
        _stack();
        tok = _newToken("pqz");
        fan = _mldsaUA(9);
    }

    function _pad(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    function _burnPl(uint256 seed, bytes32 ben) internal view returns (bytes memory) {
        return bytes.concat(abi.encode(uint256(1), block.number + 5, uint256(0), alice, ben), _blob(seed, PqzCt.CT));
    }

    // ------------------------------------------------------------------ UA-5c (b)

    /// The recipient word (header word 10) carries the UA id; the units move from the pool to its UA-ledger balance.
    function test_unshieldToDerivedUA() public {
        _fund(tok, alice, 100);
        bytes memory pl = _burnPl(3, bytes32(0));
        bytes memory st = tok.burnStatement(_bs(pl), 40, fan, 0);
        assertEq(bytes32(_cut(st, 320, 32)), fan, "header word 10: the recipient id");
        assertEq(
            bytes32(_cut(tok.burnStatement(_bs(pl), 40, _pad(address(0xD00D)), 0), 320, 32)),
            bytes32(abi.encode(address(0xD00D))),
            "a native recipient: the padded address, as before"
        );
        vm.expectEmit(true, true, false, false, address(tok));
        emit IConfidentialToken.Unshielded(alice, 40, fan, address(0));
        tok.mtxUnshield(_bs(pl), 40, fan, hex"c0de", _pqAuth(), "", noVerdict());
        assertEq(tok.balanceOfUA(fan), 40 * SCALE);
        assertEq(tok.balanceOf(MetaTxLib.SHIELD_POOL), 60 * SCALE);
        assertEq(tok.totalShielded(), 60);
        _assertConservation(tok);
    }

    /// A derived id must be a registered SIGNING UA (before the proof); the refresh keeps `recipient = 0`.
    function test_unshieldRecipient_refused() public {
        _fund(tok, alice, 100);
        bytes memory pl = _burnPl(3, bytes32(0));
        bytes32 ghost = bytes32(uint256(1) << 200);
        vm.expectRevert(abi.encodeWithSelector(IUALedger.UANotRegistered.selector, ghost));
        tok.mtxUnshield(_bs(pl), 40, ghost, hex"c0de", _pqAuth(), "", noVerdict());
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.RefreshRecipient.selector, fan));
        tok.mtxUnshield(_bs(pl), 0, fan, hex"c0de", _pqAuth(), "", noVerdict());
        vm.expectRevert(IPqzToken.ZeroRecipient.selector);
        tok.mtxUnshield(_bs(pl), 40, bytes32(0), hex"c0de", _pqAuth(), "", noVerdict());
    }

    /// The unshield-unwrap to a UA pays it in a SCaaS ledger leg (`transferToUA`); an outside ERC-20 leg reverts
    /// `UALegNotLedger`.
    function test_unshieldUnwrap_toUA() public {
        NormalPqzToken legTok = _newToken("leg");
        MockERC20 usd = new MockERC20("USD", "USD", 6);
        _releaseWrapped();
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        c.features = (1 << GovernanceBits.PAYABLE);
        c.lockedFeatures = 0; // the fixture locks MINTABLE for its minter (B-06); this token has neither
        c.roles.minter = 0;
        c.legs = new IFactoryToken.Leg[](2);
        c.legs[0] = IFactoryToken.Leg(address(legTok), 1, 1);
        c.legs[1] = IFactoryToken.Leg(address(usd), 1, 1);
        WrappedPqzToken w =
            WrappedPqzToken(payable(factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, abi.encode(c), "w")));
        _public(legTok, address(this), 100 * SCALE);
        legTok.approve(address(w), type(uint256).max);
        w.mtxWrapShield(address(legTok), 100 * SCALE, alice);
        usd.mint(address(this), 100 * SCALE);
        usd.approve(address(w), type(uint256).max);
        w.mtxWrapShield(address(usd), 100 * SCALE, alice);
        bytes memory pl = _burnPl(3, bytes32(0));
        w.mtxUnshieldUnwrap(
            _bs(pl),
            IConfidentialWrappedToken.Unwrap(address(legTok), fan, 40, 0),
            hex"c0de",
            _pqAuth(),
            "",
            noVerdict()
        );
        assertEq(legTok.balanceOfUA(fan), 40 * SCALE, "the leg's own UA ledger");
        assertEq(w.totalSupply(), 160 * SCALE, "burnt from the pool");
        vm.expectRevert(abi.encodeWithSelector(IUALedger.UALegNotLedger.selector, address(usd)));
        w.mtxUnshieldUnwrap(
            _bs(pl), IConfidentialWrappedToken.Unwrap(address(usd), fan, 10, 0), hex"c0de", _pqAuth(), "", noVerdict()
        );
        // the UA allowlist of the kind: not `mtxWrapShield` (a UA wrap-shields in two steps)
        _uaRefused(
            NormalPqzToken(address(w)),
            abi.encodeCall(IConfidentialWrappedToken.mtxWrapShield, (address(usd), SCALE, alice))
        );
        (bytes4[] memory s, uint8[] memory cl,) = w.mtxSelectors();
        bytes4[21] memory want = [
            IMetaTx.cancelNonce.selector,
            bytes4(keccak256("wrap(uint256)")),
            bytes4(keccak256("unwrap(uint256,address,uint256)")),
            bytes4(keccak256("wrap(address,uint256)")),
            bytes4(keccak256("unwrap(address,uint256,address,uint256)")),
            WrappedToken.addReserve.selector,
            WrappedToken.wrapToUA.selector,
            WrappedToken.unwrapToUA.selector,
            IConfidentialToken.mtxShield.selector,
            IPqzToken.mtxConfidentialTransfer.selector,
            IPqzToken.mtxConfidentialTransferCompact.selector,
            IPqzToken.mtxUnshield.selector,
            IConfidentialWrappedToken.mtxWrapShield.selector,
            IPqzWrappedToken.mtxUnshieldUnwrap.selector,
            IPqzToken.mtxConfidentialTransferSingle.selector,
            IPqzToken.mtxConfidentialTransferSingleCompact.selector,
            IPqzToken.mtxRollOver.selector,
            IPqzToken.mtxPrepareAcc.selector,
            IPqzToken.mtxRollOverSigned.selector,
            IPqzPool.mtxPoolDepositHidden.selector,
            IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor.selector
        ];
        assertEq(s.length, 21);
        for (uint256 i; i < 21; ++i) {
            assertEq(s[i], want[i]);
            if (i >= 8) assertEq(cl[i], 1, "the PQZ ops ABSOLUTE");
        }
    }

    // ------------------------------------------------------------------ allow-lists

    function _uaRefused(NormalPqzToken t, bytes memory data) internal {
        MetaTxLib.UAMetaTransaction memory m;
        m.from = fan;
        m.data = data;
        m.nonce = t.mtxNonce(fan, 0);
        m.validUntil = block.timestamp + 1 hours;
        vm.expectRevert(abi.encodeWithSelector(IUALedger.MetaTxUnknownOp.selector, bytes4(data)));
        t.mtxExecute(m, UACall.auth(m.from, _mlAuth()));
    }

    /// `NORMAL_PQZ`: exactly `cancelNonce`, `burn`, the six shared PQZ ops, the rollover / `mtxPrepareAcc` (owner
    /// 2026-10-20: every mtx* write is relayable), the holder's `mtxRollOverSigned` (CTR-PQZ-0041), the pool's hidden
    /// deposit, step 1 (`mtxPoolDepositHidden`, PQP-0020), and the transfer with a second auditor (SAU-0030), `ABSOLUTE`.
    function test_allowlists_normalKind() public {
        (bytes4[] memory s, uint8[] memory c,) = NormalPqzToken(address(tok)).mtxSelectors();
        bytes4[13] memory want = [
            IMetaTx.cancelNonce.selector,
            NormalToken.burn.selector,
            IConfidentialToken.mtxShield.selector,
            IPqzToken.mtxConfidentialTransfer.selector,
            IPqzToken.mtxConfidentialTransferCompact.selector,
            IPqzToken.mtxUnshield.selector,
            IPqzToken.mtxConfidentialTransferSingle.selector,
            IPqzToken.mtxConfidentialTransferSingleCompact.selector,
            IPqzToken.mtxRollOver.selector,
            IPqzToken.mtxPrepareAcc.selector,
            IPqzToken.mtxRollOverSigned.selector,
            IPqzPool.mtxPoolDepositHidden.selector,
            IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor.selector
        ];
        assertEq(s.length, 13);
        for (uint256 i; i < 13; ++i) {
            assertEq(s[i], want[i]);
            assertEq(c[i], i == 1 ? 2 : 1);
        }
    }

    // ------------------------------------------------------------------ relayed rollover (owner 2026-10-20)

    function _relayAddr(bytes memory data, uint256 nonce, uint256 fee) internal {
        MetaTxLib.MetaTransaction memory m;
        m.from = vm.addr(KEY);
        m.data = data;
        m.nonce = nonce;
        m.validUntil = block.timestamp + 1 hours;
        m.mode = fee == 0 ? 0 : MetaTxLib.MODE_FEE_FIXED;
        m.fee = fee;
        (uint8 v, bytes32 r, bytes32 sg) = vm.sign(KEY, MtxDigest.metaTx(address(tok), m));
        vm.prank(relayer);
        tok.executeMetaTransaction(m, abi.encodePacked(r, sg, v));
    }

    function _relayUA(bytes memory data, uint256 fee) internal {
        MetaTxLib.UAMetaTransaction memory m;
        m.from = fan;
        m.data = data;
        m.nonce = tok.mtxNonce(fan, 0);
        m.validUntil = block.timestamp + 1 hours;
        m.mode = fee == 0 ? 0 : MetaTxLib.MODE_FEE_FIXED;
        m.fee = fee;
        vm.prank(relayer);
        tok.mtxExecute(m, UACall.auth(m.from, _mlAuth()));
    }

    /// Relayed `mtxPrepareAcc` (both halves) then `mtxRollOver`: fee 0 (address envelope), then fee 5 from the signer's
    /// public balance to the relayer; same on the UA envelope.
    function test_relayedPrepareAndRollOver() public {
        _fund(tok, alice, 5);
        vm.roll(block.number + ROLL_AGE);
        _public(tok, vm.addr(KEY), 5);
        _relayAddr(abi.encodeCall(IPqzToken.mtxPrepareAcc, (alice, uint64(0), 0)), 0, 0);
        _relayAddr(abi.encodeCall(IPqzToken.mtxPrepareAcc, (alice, uint64(0), 1)), 1, 0);
        assertEq(tok.pqzAccount(alice, 0).flags & 6, 6, "both halves prepared");
        assertEq(tok.balanceOf(relayer), 0, "fee 0");
        _relayAddr(abi.encodeCall(IPqzToken.mtxRollOver, (alice, uint64(0), 1)), 2, 5);
        assertEq(tok.pqzAccount(alice, 0).rolled, 1, "rolled");
        assertEq(tok.balanceOf(relayer), 5, "fee to the relayer");
        assertEq(tok.balanceOf(vm.addr(KEY)), 0, "from the signer");
        // the UA envelope
        _fund(tok, alice, 3);
        vm.roll(block.number + ROLL_AGE);
        NormalPqzToken(address(tok)).mintToUA(fan, 5, EnvKit.codeUidOf(address(tok)));
        minted += 5;
        _relayUA(abi.encodeCall(IPqzToken.mtxRollOver, (alice, uint64(0), 1)), 0);
        assertEq(tok.pqzAccount(alice, 0).rolled, 2, "rolled via the UA envelope, fee 0");
        _relayUA(abi.encodeCall(IPqzToken.mtxPrepareAcc, (bob, uint64(0), 0)), 5);
        assertEq(tok.balanceOf(relayer), 10);
        assertEq(tok.balanceOfUA(fan), 0, "UA fee paid");
        assertEq(tok.pqzAccount(bob, 0).flags & 2, 2, "bob half 0 prepared via the UA envelope");
        _assertConservation(tok);
    }
}
