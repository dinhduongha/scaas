// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {noVerdict} from "./helpers/PqzVerdicts.sol";
import {MtxDigest} from "../helpers/MtxDigest.sol";
import {MtxHash} from "../helpers/MtxHash.sol";
import {Erc7739Kit} from "../helpers/Erc7739Kit.sol";
import {UACall} from "../ua/UACall.sol";
import {console2} from "forge-std/Test.sol";
import {PqzFixture} from "./helpers/PqzFixture.sol";
import {PQZ_UID} from "./helpers/PqzRegistryBase.sol";
import {PqzLayer} from "../../src/pqz/PqzLayer.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {IConfidentialToken} from "../../src/confidential/IConfidentialToken.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {PqzNamed} from "./helpers/PqzNamed.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;

/// Relaying (CTR-PQZ-0015 / -0021, P6g plan D4): the address path binds the envelope into the statement (header word 17), the
/// UA path with an `mldsa65` fee UA likewise with its own tag, PQZ selectors are never batched, `PERCENT` is refused.
contract PqzRelayTest is PqzFixture {
    uint256 internal constant KEY = 0xA11CE;
    address internal signer;
    address internal relayer = address(0xBEEF);

    function setUp() public {
        _stack();
        tok = _newToken("pqz");
        signer = vm.addr(KEY);
    }

    function _m(bytes memory data, uint256 nonce, uint256 fee)
        internal
        view
        returns (MetaTxLib.MetaTransaction memory m)
    {
        m.from = signer;
        m.data = data;
        m.nonce = nonce;
        m.validUntil = block.timestamp + 1 hours;
        m.mode = fee == 0 ? 0 : MetaTxLib.MODE_FEE_FIXED;
        m.fee = fee;
    }

    function _sig(MetaTxLib.MetaTransaction memory m) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(KEY, MtxDigest.metaTx(address(tok), m));
        return abi.encodePacked(r, s, v);
    }

    /// ua-mtx-merge T10 (R36): the UA binding of an EOA's envelope (`from` its address zero-padded) as the token's own
    /// `envelopeBinding` answers it, pinned for fixed inputs; `script/pqz/e2e.py --self-test` computes the same word
    /// (`ua_binding`). The relayer is bound (mode bit 0), the fee recipient is not (bit 1 off: a non-zero value counts as 0).
    function test_uaBindingOfAnEoaKat() public {
        address at = address(0x5CAa01);
        vm.etch(at, address(tok).code);
        vm.chainId(22779);
        MetaTxLib.UAMetaTransaction memory m = MetaTxLib.UAMetaTransaction(
            MetaTxLib.pad(0x1111111111111111111111111111111111111111),
            hex"c0de",
            3,
            4,
            5,
            MetaTxLib.MODE_RESTRICT_RELAYER | MetaTxLib.MODE_FEE_FIXED,
            0x2222222222222222222222222222222222222222,
            6,
            0x3333333333333333333333333333333333333333
        );
        assertEq(NormalPqzToken(at).chainUid(), PQZ_UID);
        assertEq(
            NormalPqzToken(at).envelopeBinding(m), 0xbf40b3658daa449a3561396f8d4503b0f4ed5f9b3578916b1de8219b5709dfce
        );
    }

    /// recheck2 P2-2 (CTR-ACC-0002): real wallets, a `SmartKeyAccount` clone and a `MandateWallet`, relay a PQZ shield in
    /// ERC-7739 `TypedDataSign` over the token's `MetaTransaction`; the raw digest is refused.
    function test_erc7739RealWallets_relayShield() public {
        (address ska, address mw) = Erc7739Kit.wallets(0x7739, PQZ_UID);
        _shield7739(ska);
        _shield7739(mw);
    }

    function _shield7739(address w) internal {
        _public(tok, w, 10 * SCALE);
        MetaTxLib.MetaTransaction memory m = _m(abi.encodeCall(IConfidentialToken.mtxShield, (alice, 10)), 0, 0);
        m.from = w;
        bytes32 c = MtxHash.hashStruct(m);
        bytes32 h = MtxDigest.metaTx(address(tok), m);
        assertEq(
            keccak256(abi.encodePacked(hex"1901", Erc7739Kit.separator(address(tok)), c)), h, "the kit rebuilds it"
        );
        bytes memory raw = Erc7739Kit.raw(0x7739, w, h);
        bytes memory sig = Erc7739Kit.sign(
            0x7739, w, address(tok), "MetaTransaction", Erc7739Kit.METATX_TYPE, Erc7739Kit.METATX_TYPE, c
        );
        vm.prank(relayer);
        vm.expectRevert(IMetaTx.MetaTxBadSignature.selector);
        tok.executeMetaTransaction(m, raw);
        vm.prank(relayer);
        tok.executeMetaTransaction(m, sig);
        assertEq(tok.balanceOf(w), 0, "positive control: the ERC-7739 shield ran");
    }

    function test_v1BindingAndFee() public {
        _public(tok, signer, 10 * SCALE + 7);
        // mtxShield from the signer's public balance, relayed with a fixed fee
        MetaTxLib.MetaTransaction memory m = _m(abi.encodeCall(IConfidentialToken.mtxShield, (alice, 10)), 0, 7);
        bytes memory sg = _sig(m);
        vm.prank(relayer);
        tok.executeMetaTransaction(m, sg);
        assertEq((tok.pqzPending(alice, 0, 0) >> 96) & type(uint64).max, 10, "a TRIVIAL entry");
        assertEq(tok.balanceOf(relayer), 7, "outer fee after the op");
        assertEq(tok.balanceOf(signer), 0);

        // a transfer inside an envelope: the statement carries envelopeBinding(m)
        bytes memory out = _out(1, true);
        bytes memory pl = _payload(1, 0, alice, bob, bytes32(0), out, "");
        bytes memory data = abi.encodeCall(
            IPqzToken.mtxConfidentialTransferSingle,
            (_ts(pl), PqzNamed.aud(address(tok), _ts(pl)), 0, 0, hex"c0de", _pqAuth(), bytes(""), noVerdict())
        );
        m = _m(data, 1, 0);
        bytes32 b = _addrBinding(tok, m); // the client formula (R36: no address view)
        assertTrue(b != 0);
        assertEq(
            b,
            keccak256(
                abi.encode(
                    keccak256("SCAAS-PQZ-ENVELOPE-V1"),
                    block.chainid,
                    tok.chainUid(),
                    address(tok),
                    signer,
                    uint256(0),
                    uint256(1),
                    m.validUntil,
                    uint32(0),
                    address(0),
                    uint256(0),
                    address(0)
                )
            )
        );
        bytes memory st = tok.transferSingleStatement(_ts(pl), b);
        assertEq(bytes32(_cut(st, 544, 32)), _relayed(b, ZetherTypes.TransferMode.BUNDLE), "D15: the mode folded in");
        // the proof of the bound statement is valid only there: the mocked precompile accepts exactly that input
        _mockOp(1, 0);
        vm.mockCall(PQZ, abi.encodePacked(uint8(1), uint32(ST_TX), st, hex"c0de"), abi.encode(uint256(1)));
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        tok.mtxConfidentialTransferSingle(_ts(pl), hex"c0de", _pqAuth(), "", noVerdict()); // stripped out of its envelope: the direct binding
        MetaTxLib.MetaTransaction memory other = _m(data, 2, 0); // another nonce: another binding
        sg = _sig(other);
        vm.expectRevert(); // MetaTxBadNonce first; with nonce 1 used elsewhere the binding would differ
        tok.executeMetaTransaction(other, sg);
        sg = _sig(m);
        uint256 g = gasleft();
        tok.executeMetaTransaction(m, sg);
        console2.log("mtxConfidentialTransfer in a v1 envelope (mocked proof) gas", g - gasleft());
        assertEq(tok.pqzAccount(alice, 0).sendCounter, 1);
    }

    function test_percentAndBatchRefused() public {
        _public(tok, signer, 10 * SCALE);
        MetaTxLib.MetaTransaction memory m = _m(abi.encodeCall(IConfidentialToken.mtxShield, (alice, 1)), 0, 0);
        m.mode = MetaTxLib.MODE_FEE_PERCENT;
        m.fee = 100;
        bytes memory sg = _sig(m);
        vm.expectRevert(
            abi.encodeWithSelector(IMetaTx.MtxFeeClass.selector, IConfidentialToken.mtxShield.selector, m.mode)
        );
        tok.executeMetaTransaction(m, sg);
        // ua-mtx-merge T1: the batch is the merged `mtxBatch` (the address one left tokens, MD-1), the signer's own id
        MetaTxLib.UAMetaTransaction[] memory ms = new MetaTxLib.UAMetaTransaction[](1);
        IUARegistry.UASig[] memory sigs = new IUARegistry.UASig[](1);
        ms[0] = _u(abi.encodeCall(IConfidentialToken.mtxShield, (alice, 1)));
        sigs[0] = _uSig(ms[0]);
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MtxNotBatchable.selector, IConfidentialToken.mtxShield.selector));
        tok.mtxBatch(ms, sigs);
        // a non-PQZ selector still batches
        ms[0] = _u(abi.encodeWithSignature("burn(uint256)", 1));
        sigs[0] = _uSig(ms[0]);
        tok.mtxBatch(ms, sigs);
    }

    function _u(bytes memory data) internal view returns (MetaTxLib.UAMetaTransaction memory u) {
        MetaTxLib.MetaTransaction memory m = _m(data, 0, 0);
        u = MetaTxLib.UAMetaTransaction(
            MetaTxLib.pad(m.from), data, m.batch, m.nonce, m.validUntil, m.mode, m.relayer, m.fee, m.feeRecipient
        );
    }

    function _uSig(MetaTxLib.UAMetaTransaction memory u) internal view returns (IUARegistry.UASig memory a) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(KEY, tok.mtxDigest(u));
        a.signature = abi.encodePacked(r, s, v);
    }

    function test_v3FeeUA() public {
        bytes32 fee = _mldsaUA(9);
        NormalPqzToken(address(tok)).mintToUA(fee, 20 * SCALE + 5, EnvKit.codeUidOf(address(tok)));
        minted += 20 * SCALE + 5;
        MetaTxLib.UAMetaTransaction memory m;
        m.from = fee;
        m.data = abi.encodeCall(IConfidentialToken.mtxShield, (alice, 20));
        m.validUntil = block.timestamp + 1 hours;
        m.mode = MetaTxLib.MODE_FEE_FIXED;
        m.fee = 5;
        vm.prank(relayer);
        tok.mtxExecute(m, UACall.auth(m.from, _mlAuth()));
        assertEq(tok.balanceOfUA(fee), 0, "the UA's public units shielded, the fee paid");
        assertEq(tok.balanceOf(relayer), 5);
        assertEq((tok.pqzPending(alice, 0, 0) >> 96) & type(uint64).max, 20, "a TRIVIAL entry");
        _assertConservation(tok);

        // a v3 transfer: the UA binding (its own tag) in the statement; `shieldIn` 2 from the fee UA's own balance
        NormalPqzToken(address(tok)).mintToUA(fee, 2 * SCALE, EnvKit.codeUidOf(address(tok)));
        minted += 2 * SCALE;
        bytes memory pl = _payload(1, 2, alice, bob, bytes32(0), _out(2, false), "");
        m.data = abi.encodeCall(
            IPqzToken.mtxConfidentialTransferSingle,
            (_ts(pl), PqzNamed.aud(address(tok), _ts(pl)), 0, 0, hex"c0de", _pqAuth(), bytes(""), noVerdict())
        );
        m.nonce = 1;
        m.mode = 0;
        m.fee = 0;
        bytes32 b = tok.envelopeBinding(m);
        assertEq(
            b,
            keccak256(
                abi.encode(
                    keccak256("SCAAS-PQZ-UA-ENVELOPE-V1"),
                    block.chainid,
                    tok.chainUid(),
                    address(tok),
                    fee,
                    uint256(0),
                    uint256(1),
                    m.validUntil,
                    uint32(0),
                    address(0),
                    uint256(0),
                    address(0)
                )
            )
        );
        bytes memory st = tok.transferSingleStatement(_ts(pl), b);
        _mockOp(1, 0);
        vm.mockCall(PQZ, abi.encodePacked(uint8(1), uint32(ST_TX0), st, hex"c0de"), abi.encode(uint256(1)));
        uint256 g = gasleft();
        tok.mtxExecute(m, UACall.auth(m.from, _mlAuth()));
        console2.log("mtxConfidentialTransfer in a v3 envelope (mldsa65 fee UA, mocked proof) gas", g - gasleft());
        assertEq(tok.pqzAccount(alice, 0).sendCounter, 1);
        assertEq(tok.balanceOfUA(fee), 0, "shieldIn moved from the signing UA's ledger balance to the pool");
        assertEq(tok.totalShielded(), 22);
        _assertConservation(tok);
        MetaTxLib.UAMetaTransaction[] memory ms = new MetaTxLib.UAMetaTransaction[](1);
        ms[0] = m;
        bytes[] memory auths = new bytes[](1);
        auths[0] = _mlAuth();
        vm.expectRevert(
            abi.encodeWithSelector(IMetaTx.MtxNotBatchable.selector, IPqzToken.mtxConfidentialTransferSingle.selector)
        );
        tok.mtxBatch(ms, UACall.auths(ms, auths));
        // UA-6: a holder is a signing UA, so alice (registered with her PQZ key in one call) signs an envelope herself;
        // the same envelope under a signature the `mldsa65` precompile rejects is refused (no `authRef`, no foreign signer)
        NormalPqzToken(address(tok)).mintToUA(alice, 3 * SCALE, EnvKit.codeUidOf(address(tok)));
        minted += 3 * SCALE;
        MetaTxLib.UAMetaTransaction memory h;
        h.from = alice;
        h.data = abi.encodeCall(IConfidentialToken.mtxShield, (bob, 3));
        h.validUntil = block.timestamp + 1 hours;
        vm.mockCall(ML65, bytes(""), abi.encode(uint256(0))); // every ML-DSA verification now fails
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, alice));
        tok.mtxExecute(h, UACall.auth(h.from, _mlAuth()));
        vm.mockCall(ML65, bytes(""), abi.encode(uint256(1)));
        tok.mtxExecute(h, UACall.auth(h.from, _mlAuth()));
        assertEq(tok.balanceOfUA(alice), 0, "alice's own signature shielded her units");
        assertEq((tok.pqzPending(bob, 0, 1) >> 96) & type(uint64).max, 3, "after alice's credit");
        _assertConservation(tok);
        assertEq(UAKinds.PQZ_MLWE, 0x0142);
    }
}
