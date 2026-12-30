// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ITaxSecondSigned, ZetherTaxFixture, IZetherTaxSigned} from "./helpers/ZetherTaxFixture.sol";
import {ZetherKeys} from "./helpers/ZetherKeys.sol";
import {MtxDigest} from "../helpers/MtxDigest.sol";
import {Catalogue} from "../helpers/Catalogue.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IRegulatedToken, IConfidentialTax} from "../../src/regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {ZetherTaxLib} from "../../src/zether/ZetherTaxLib.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {IConfidentialToken} from "../../src/confidential/IConfidentialToken.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";
import {IZetherSecondAuditor, IZetherSecondAuditorTax} from "../../src/zether/IZetherSecondAuditor.sol";
import {IZetherTaxVerifier} from "../../src/zether/ZetherTaxVerifier.sol";
import {ITransferDisclosure} from "../../src/zether/ITransferDisclosure.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {WrappedZetherToken} from "../../src/zether/WrappedZetherToken.sol";
import {IERC20MetaTx} from "../../src/metatx/IERC20MetaTx.sol";
import {IConfidentialWrappedToken} from "../../src/confidential/IConfidentialToken.sol";
import {NormalZetherRegulatedToken} from "../../src/regulated/NormalZetherRegulatedToken.sol";
import {WrappedZetherRegulatedToken} from "../../src/regulated/WrappedZetherRegulatedToken.sol";
import {IZetherPoolTax} from "../../src/zether/pool/IZetherPoolTax.sol";
import {ZetherPoolTypes} from "../../src/zether/pool/ZetherPoolTypes.sol";
import {IZetherUnwrapDirect} from "../as/confidential/ZetherRegFixture.sol";
import {regArgs} from "../helpers/Catalogue.sol";
import {kindArgs} from "../../script/KindModules.sol";

interface IReenter {
    function reenter(bytes calldata data) external;
}

/// Each regulated Zether kind with one guarded call-out to the caller (`reenter`): a frame that holds the guard.
contract TaxGuardKind10 is NormalZetherRegulatedToken {
    constructor(address f) NormalZetherRegulatedToken(f, kindArgs(10, f, regArgs())) {}

    function holdGuard(bytes calldata data) external nonReentrant {
        IReenter(msg.sender).reenter(data);
    }
}

contract TaxGuardKind11 is WrappedZetherRegulatedToken {
    constructor(address f) WrappedZetherRegulatedToken(f, kindArgs(11, f, regArgs())) {}

    function holdGuard(bytes calldata data) external nonReentrant {
        IReenter(msg.sender).reenter(data);
    }
}

/// The entry (ZTX-0020): direct, named and generic relay, one stored form.
abstract contract ZetherTaxEntryBase is ZetherTaxFixture {
    function setUp() public override {
        super.setUp();
        _public(tok, payer, 1000);
    }

    function _direct(IZetherTaxToken.ZetherTaxPay memory t, bytes memory proof) internal view returns (bytes memory) {
        return abi.encodeCall(IZetherTaxToken.mtxConfidentialPayWithTax, (t, _namedAud(t), 0, proof));
    }

    function _exec(MetaTxLib.UAEnvelope memory e, bytes memory data)
        internal
        view
        returns (MetaTxLib.UAMetaTransaction memory m, IUARegistry.UASig memory s)
    {
        m = MetaTxLib.UAMetaTransaction(
            e.from, data, e.batch, e.nonce, e.validUntil, e.mode, e.relayer, e.fee, e.feeRecipient
        );
        s = _eoa(tok.mtxDigest(m));
    }

    function _mt(uint256 fee) internal view returns (MetaTxLib.MetaTransaction memory) {
        return MetaTxLib.MetaTransaction(
            payer,
            "",
            LANE,
            0,
            block.timestamp + 300,
            fee == 0 ? MetaTxLib.MODE_FEE_NONE : FIX,
            address(0),
            fee,
            address(0)
        );
    }

    function _mtSig(MetaTxLib.MetaTransaction memory m) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(PAYER_PK, MtxDigest.metaTx(address(tok), m));
        return abi.encodePacked(r, s, v);
    }

    function _send(bytes memory cd, bytes memory err) internal {
        vm.prank(relayer);
        if (err.length != 0) vm.expectRevert(err);
        (bool ok,) = address(tok).call(cd);
        if (err.length == 0) assertTrue(ok, "lands");
    }

    bytes internal constant REJECTED = abi.encodePacked(IZetherToken.ProofRejected.selector);
    bytes internal constant BAD_SIG = abi.encodePacked(IMetaTx.MetaTxBadSignature.selector);

    /// CTR-MTX-0018: the taxed payment's two overloads and the pool's, and the second auditor's four beside them, are
    /// `nonReentrant`: from a frame that holds the guard each is refused by it; outside one, the same call gets past it to its own first check.
    function test_taxedEntries_nonReentrant() public {
        address h = _isWrapped()
            ? address(new TaxGuardKind11(address(factory)))
            : address(new TaxGuardKind10(address(factory)));
        vm.etch(factory.implementationOf(_kind(), 1), h.code);
        IZetherTaxToken.ZetherTaxPay memory t;
        MetaTxLib.UAEnvelope memory e;
        IUARegistry.UASig memory s;
        ZetherPoolTypes.ZetherPoolPayWithTax memory p;
        ZetherPoolTypes.ZetherPoolTaxCredit memory c;
        ZetherPoolTypes.ZetherPoolTaxSigma memory z;
        ZetherPoolTypes.ZetherPoolDelivery memory d;
        ZetherPoolTypes.ZetherPoolAuditorLink memory l;
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a;
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs memory b;
        bytes[7] memory calls = [
            _direct(t, ""),
            abi.encodeCall(IZetherTaxSigned.mtxConfidentialPayWithTax, (e, t, 0, 0, "", s)),
            abi.encodeCall(IZetherPoolTax.mtxPoolPayWithTax, (p, c, z, "", "", "", "", d, l, "")),
            abi.encodeCall(IZetherSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor, (t, a, "")),
            abi.encodeCall(IZetherSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor, (p, c, b, z, "", d, l, "")),
            _hiddenSecond(),
            abi.encodeCall(ITaxSecondSigned.mtxConfidentialPayWithTaxSecondAuditor, (e, t, a, "", s))
        ];
        for (uint256 i; i < calls.length; ++i) {
            vm.expectRevert(IMetaTx.Reentrancy.selector);
            TaxGuardKind10(address(tok)).holdGuard(calls[i]);
            (bool ok, bytes memory ret) = address(tok).call(calls[i]);
            assertTrue(!ok && bytes4(ret) != IMetaTx.Reentrancy.selector, "the control: not held");
        }
    }

    /// The pool's hidden withdraw with a second auditor, every word 0 (a frame of its own for its memory structs).
    function _hiddenSecond() private pure returns (bytes memory) {
        ZetherPoolTypes.ZetherPoolWithdrawHidden memory w;
        ZetherPoolTypes.ZetherPoolCredit memory c;
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs memory a;
        ZetherPoolTypes.ZetherPoolCreditSigma memory z;
        ZetherPoolTypes.ZetherPoolDelivery memory d;
        ZetherPoolTypes.ZetherPoolAuditorLink memory l;
        return abi.encodeCall(IZetherSecondAuditor.mtxPoolWithdrawHiddenSecondAuditor, (w, c, a, z, d, l, ""));
    }

    /// The harness's call-out: back into the token.
    function reenter(bytes calldata data) external {
        (bool ok, bytes memory ret) = address(tok).call(data);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
    }

    /// The generic relay's inner data is the direct calldata, byte for byte; both land the same payment.
    function test_direct_and_relayed_sameCalldata() public {
        uint256 snap = vm.snapshotState();
        Pay memory p = _pay(1000, 100);
        (bytes32 ref,, bytes memory proof) = _land(p, BAL);
        assertEq(ref, _ref(tok, alice, 0));
        _hold(BAL - 1100, 1000, 100, 0);
        assertEq(tok.accountState(alice.ua).sendCounter, 1);
        vm.revertToState(snap);
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        proof = _proof(t, p, BAL, _uaBindingOf(tok, e));
        (MetaTxLib.UAMetaTransaction memory m, IUARegistry.UASig memory s) = _exec(e, _direct(t, proof));
        vm.prank(relayer);
        tok.mtxExecute(m, s);
        _hold(BAL - 1100, 1000, 100, 0);
        assertEq(tok.balanceOf(relayer), 3, "the outer fee");
        assertEq(tok.transferEntry(ref).length, 1296, "the same entryRef");
    }

    /// The two fields are the payer's: changed on a direct call the proof fails, on a relayed one the signature does.
    function test_auditorFields_bound() public {
        (bytes memory key, bytes memory pop, bytes32 w) =
            (ZetherKeys.pub(0xB0D1E5, bls), _listPop(tok, 0xB0D1E5), _word());
        vm.startPrank(audHolder);
        tok.enrolAuditorKey(key, pop, w);
        _nameAuditor(0xB0D1E5, 0);
        tok.setUaAuditor(aId, audUA, w);
        vm.stopPrank();
        Pay memory p = _pay(1000, 100);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, 0);
        audCheck = 1; // passes the token's check
        _refused(t, proof, REJECTED);
        audCheck = 3;
        _early(t, abi.encodeWithSelector(IConfidentialToken.BadAuditorCheck.selector, uint8(3)));
        audCheck = 0;
        audUA = _uaOfKey(X_AUD);
        _refused(t, proof, REJECTED);
        audUA = _uaOfKey(0xB0D1E5);
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        proof = _proof(t, p, BAL, _uaBindingOf(tok, e));
        bytes memory auth = _named(e, t, proof);
        IUARegistry.UASig memory s = _auth(e, _digest(e, t, proof), false);
        _send(abi.encodeCall(IZetherTaxSigned.mtxConfidentialPayWithTax, (e, t, audUA, 1, proof, s)), BAD_SIG);
        _send(abi.encodeCall(IZetherTaxSigned.mtxConfidentialPayWithTax, (e, t, _uaOfKey(X_AUD), 0, proof, s)), BAD_SIG);
        _send(auth, "");
        _hold(BAL - 1100, 1000, 100, 0);
    }

    function test_relayed_feeZero() public {
        MetaTxLib.UAEnvelope memory e = _envOf(MetaTxLib.pad(payer), false);
        Pay memory p = _pay(1000, 100);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        _send(_named(e, t, _proof(t, p, BAL, _uaBindingOf(tok, e))), "");
        _hold(BAL - 1100, 1000, 100, 0);
        assertEq(tok.balanceOf(payer), 1000, "no outer fee");
        assertEq(tok.mtxNonce(e.from, LANE), 1);
        (p, t) = (_pay(100, 10), _args(_pay(100, 10)));
        MetaTxLib.MetaTransaction memory m = _mt(0);
        m.nonce = 1;
        m.data = _direct(t, _proof(t, p, BAL - 1100, _addrBinding(tok, m)));
        vm.prank(relayer);
        tok.executeMetaTransaction(m, _mtSig(m));
        _hold(BAL - 1210, 1100, 110, 0);
    }

    /// A proof lifted from a pending envelope: refused direct and in another envelope.
    function test_relayed_named_bindingInStatement() public {
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        Pay memory p = _pay(1000, 100);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, _uaBindingOf(tok, e));
        _refused(t, proof, REJECTED);
        MetaTxLib.UAEnvelope memory other = _nEnv(0, 4);
        _send(_named(other, t, proof), REJECTED);
        _send(_named(e, t, proof), ""); // control
        _hold(BAL - 1100, 1000, 100, 0);
    }

    function test_generic_bothPaths_crossBindingRefused() public {
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        MetaTxLib.MetaTransaction memory m = _mt(3);
        Pay memory p = _pay(1000, 100);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory ua = _proof(t, p, BAL, _uaBindingOf(tok, e));
        bytes memory addr = _proof(t, p, BAL, _addrBinding(tok, m));
        uint256 snap = vm.snapshotState();
        (MetaTxLib.UAMetaTransaction memory um, IUARegistry.UASig memory us) = _exec(e, _direct(t, addr));
        vm.expectRevert(REJECTED);
        tok.mtxExecute(um, us);
        (um, us) = _exec(e, _direct(t, ua));
        tok.mtxExecute(um, us); // control
        _hold(BAL - 1100, 1000, 100, 0);
        vm.revertToState(snap);
        m.data = _direct(t, ua); // `mtxExecute`'s proof, which is the named overload's too
        bytes memory sig = _mtSig(m);
        vm.expectRevert(REJECTED);
        tok.executeMetaTransaction(m, sig);
        m.data = _direct(t, addr);
        sig = _mtSig(m);
        tok.executeMetaTransaction(m, sig); // control
        _hold(BAL - 1100, 1000, 100, 0);
    }

    /// The named overload and `mtxExecute` with every envelope field equal: one binding, one proof, two signatures.
    function test_uaPaths_oneBinding_twoSignatures() public {
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        Pay memory p = _pay(1000, 100);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, _uaBindingOf(tok, e));
        // one landing on each path, and the `nonce` case: the verifier is called for nothing else
        vm.expectCall(address(taxVer), abi.encodeWithSelector(IZetherTaxVerifier.verifyTransferTax.selector), 3);
        (MetaTxLib.UAMetaTransaction memory m, IUARegistry.UASig memory s) = _exec(e, _direct(t, proof));
        IUARegistry.UASig memory ns = _auth(e, _digest(e, t, proof), false);
        bytes32 st = _state();
        vm.expectRevert(BAD_SIG);
        tok.mtxExecute(m, ns);
        vm.expectRevert(BAD_SIG);
        IZetherTaxSigned(address(tok)).mtxConfidentialPayWithTax(e, t, _namedAud(t), 0, proof, s);
        assertEq(_state(), st, "nothing moved");
        assertEq(tok.mtxNonce(e.from, LANE), 0);
        uint256 snap = vm.snapshotState();
        tok.mtxExecute(m, s);
        _hold(BAL - 1100, 1000, 100, 0);
        vm.revertToState(snap);
        IZetherTaxSigned(address(tok)).mtxConfidentialPayWithTax(e, t, _namedAud(t), 0, proof, ns);
        _hold(BAL - 1100, 1000, 100, 0);
        vm.revertToState(snap);
        e.nonce = 1; // proven for nonce 0, submitted on another lane position
        vm.prank(payer);
        tok.cancelNonce(LANE);
        _send(_named(e, t, proof), REJECTED);
    }

    function _signedCall(
        MetaTxLib.UAEnvelope memory e,
        IZetherTaxToken.ZetherTaxPay memory t,
        bytes memory proof,
        IUARegistry.UASig memory s
    ) internal view returns (bytes memory) {
        return abi.encodeCall(IZetherTaxSigned.mtxConfidentialPayWithTax, (e, t, _namedAud(t), 0, proof, s));
    }

    /// Unbound, the outer fee's recipient is the submitter's word: zero in the digest and in the binding. The hidden fee's
    /// payee is in the statement.
    function test_relayed_outerFeeRecipient() public {
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, _uaBindingOf(tok, e));
        IUARegistry.UASig memory s = _auth(e, _digest(e, t, proof), false);
        uint256 snap = vm.snapshotState();
        e.feeRecipient = address(0x0FEE);
        _send(_signedCall(e, t, proof, s), "");
        assertEq(tok.balanceOf(address(0x0FEE)), 3, "another submitter's recipient");
        _hold(BAL - 1105, 1000, 100, 5);
        vm.revertToState(snap);
        t.relayFee.yTo = _zPoint(carol.y, 0);
        e.feeRecipient = address(0);
        _send(_named(e, t, proof), REJECTED);
    }

    /// Restricted, it is the signer's word.
    function test_relayed_outerFeeRecipient_restricted() public {
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        e.mode = FIX | MetaTxLib.MODE_RESTRICT_FEE_RECIPIENT;
        e.feeRecipient = address(0x0FEE);
        IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
        bytes memory proof = _proof(t, _pay(1000, 100), BAL, _uaBindingOf(tok, e));
        IUARegistry.UASig memory s = _auth(e, _digest(e, t, proof), false);
        bytes memory cd = _signedCall(e, t, proof, s);
        e.feeRecipient = relayer;
        bytes32 st = _state();
        _send(_signedCall(e, t, proof, s), BAD_SIG);
        assertEq(_state(), st);
        _send(cd, ""); // control
        assertEq(tok.balanceOf(address(0x0FEE)), 3);
    }

    function test_batch_refused() public {
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        Pay memory p = _pay(1000, 100);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        MetaTxLib.UAMetaTransaction[] memory ms = new MetaTxLib.UAMetaTransaction[](1);
        IUARegistry.UASig[] memory ss = new IUARegistry.UASig[](1);
        (ms[0], ss[0]) = _exec(e, _direct(t, _proof(t, p, BAL, _uaBindingOf(tok, e))));
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MtxNotBatchable.selector, PAY));
        tok.mtxBatch(ms, ss);
        tok.mtxExecute(ms[0], ss[0]); // control: alone
        _hold(BAL - 1100, 1000, 100, 0);
    }

    function test_percentOuterFee_refused() public {
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 100);
        e.mode = MetaTxLib.MODE_FEE_PERCENT;
        IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
        _send(_named(e, t, ""), abi.encodeWithSelector(IMetaTx.MtxFeeClass.selector, PAY, e.mode));
        e = _nEnv(0, 3);
        _send(_named(e, t, ""), REJECTED); // control: the same call at a fixed fee reaches the proof
    }

    /// The default form and COMPACT keep one stored form: the record, the memo, the events of a commit-reveal transfer.
    function test_bothTokenModes_sameStoredForm() public {
        for (uint8 mode; mode < 2; ++mode) {
            if (mode == 1) {
                dMode = uint8(ZetherTypes.DisclosureMode.COMPACT);
                _use(_taxCfg(), "compact");
                assertEq(uint8(tok.disclosureMode()), dMode);
            }
            (bytes32 ref, IZetherTaxToken.ZetherTaxPay memory t,) = _land(_pay(1000, 100), BAL);
            bytes memory r = bytes.concat(
                t.salt,
                abi.encode(t.net.yTo, t.net.cOut, t.dOut, t.net.cAud, t.net.dAud),
                abi.encode(t.tax.yTo, t.tax.cOut, t.dOut, t.tax.cAud, t.tax.dAud)
            );
            assertEq(tok.transferEntry(ref), r, "R");
            assertEq(tok.transferMemo(ref), bytes.concat(t.salt, t.sealedMemo), "the memo");
            _hold(BAL - 1100, 1000, 100, 0);
        }
    }

    function _lists(address t) internal view returns (bool listed) {
        (bytes4[] memory s, uint8[] memory cls,) = IMetaTx(t).mtxSelectors();
        for (uint256 i; i < s.length; ++i) {
            if (s[i] == PAY) {
                listed = true;
                assertEq(cls[i], 1, "ABSOLUTE");
            }
        }
    }

    function test_taxSelector_absentOnKinds2_3() public {
        assertTrue(_lists(address(tok)), "control");
        NormalZetherToken own = tok;
        Catalogue.release(
            factory, IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, _zenv(), type(WrappedZetherToken).creationCode
        );
        for (uint8 k = 2; k < 4; ++k) {
            IFactoryToken.TokenConfig memory c = _cfg(true, uint256(1) << 40);
            if (k == 3) {
                c.features = 1 << GovernanceBits.PAYABLE;
                (c.roles.minter, c.lockedFeatures) = (0, 0);
                c.legs = new IFactoryToken.Leg[](1);
                c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
            }
            IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
            tok = NormalZetherToken(factory.createToken(IOpenFactory.TokenKind(k), 1, abi.encode(c), "plain"));
            assertFalse(_lists(address(tok)));
            MetaTxLib.UAEnvelope memory e = _nEnv(0, 0);
            e.mode = MetaTxLib.MODE_FEE_NONE;
            (MetaTxLib.UAMetaTransaction memory m, IUARegistry.UASig memory s) = _exec(e, _direct(t, ""));
            vm.expectRevert(abi.encodeWithSignature("MtxSelectorNotAllowed(bytes4)", PAY));
            tok.mtxExecute(m, s);
            (bool ok,) = address(tok).call(_direct(t, ""));
            assertFalse(ok, "no such entry");
            tok = own;
        }
    }

    /// Nothing of a seller's request on this route (ZTX-0003): the selectors and the parameters are the pinned ones.
    function test_noRequestSurface() public view {
        assertEq(PAY, bytes4(0x0297f1c5), "direct");
        assertEq(IZetherTaxSigned.mtxConfidentialPayWithTax.selector, bytes4(0xdf0e7146), "signed");
        string memory ops = vm.readFile("../vectors/typed/typed_ops.json");
        assertTrue(vm.keyExistsJson(ops, ".ops.UAZetherPayWithTax"), "control");
        assertFalse(vm.keyExistsJson(ops, ".ops.ZetherTaxRequest"));
        assertFalse(vm.keyExistsJson(ops, ".ops.UAZetherPayWithTax.message.taxRequest"));
        assertFalse(vm.keyExistsJson(ops, ".ops.UAZetherPayWithTax.message.args.taxRequest"));
    }

    /// The bytes the view returns are the ones the verifier gets, direct and relayed.
    function test_statementView_equalsVerified() public {
        Pay memory p = _pay(1000, 100);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, 0);
        vm.expectCall(
            address(taxVer),
            abi.encodeCall(IZetherTaxVerifier.verifyTransferTax, (_x().taxStatement(t, _namedAud(t), 0, 0), proof)),
            1
        );
        _x().mtxConfidentialPayWithTax(t, _namedAud(t), 0, proof);
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        (p, t) = (_pay(100, 10), _args(_pay(100, 10)));
        bytes memory st = _x().taxStatement(t, _namedAud(t), 0, _uaBindingOf(tok, e));
        proof = _proofOver(st, t, p, BAL - 1100);
        vm.expectCall(address(taxVer), abi.encodeCall(IZetherTaxVerifier.verifyTransferTax, (st, proof)), 1);
        _send(_named(e, t, proof), "");
        _hold(BAL - 1210, 1100, 110, 0);
    }
}

contract ZetherTaxEntryKind10Test is ZetherTaxEntryBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract ZetherTaxEntryKind11Test is ZetherTaxEntryBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}

/// The checks in order (ZTX-0022), one negative each beside its control.
abstract contract ZetherTaxChecksBase is ZetherTaxFixture {
    bytes internal constant REJECTED = abi.encodePacked(IZetherToken.ProofRejected.selector);

    function _e(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    // ------------------------------------------------------------------ step 1

    function test_feature23_off_refused() public {
        IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
        _reaches(t);
        bytes32 w = _word();
        vm.prank(ownerA);
        IGovernance(address(tok)).disableFeature(TAX, w);
        _early(t, abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, TAX));
    }

    /// No class yet, or each retired: the token is not configured for a taxed payment.
    function test_noLiveClass_refused() public {
        IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
        _reaches(t);
        _retire(1);
        _early(t, _e(IConfidentialTax.ConfTaxNotConfigured.selector));
        t.accSeq += 1; // it comes before the counters
        _early(t, _e(IConfidentialTax.ConfTaxNotConfigured.selector));
    }

    function test_expiry_and_counters_refused() public {
        IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
        t.validUntilBlock = block.number;
        _reaches(t);
        t.validUntilBlock = block.number - 1;
        _early(t, abi.encodeWithSelector(IZetherToken.TransferExpired.selector, t.validUntilBlock));
        t.validUntilBlock = block.number;
        t.accSeq += 1;
        _early(t, abi.encodeWithSelector(IZetherToken.StaleAccSeq.selector, t.accSeq - 1, t.accSeq));
        t.accSeq -= 1;
        t.sendCounter += 1;
        _early(t, abi.encodeWithSelector(IZetherToken.StaleSendCounter.selector, t.sendCounter - 1, t.sendCounter));
    }

    /// The built hooks for the sender and the beneficiary; the pause.
    function test_senderAndBeneficiaryHooks() public {
        Pay memory p = _pay(1000, 100);
        p.ben = cId;
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        _reaches(t);
        uint256 snap = vm.snapshotState();
        _freeze(aId);
        _early(t, abi.encodeWithSelector(IRegulatedToken.Frozen.selector, aId));
        vm.revertToState(snap);
        _freeze(cId);
        _early(t, abi.encodeWithSelector(IRegulatedToken.FeeRecipientFrozen.selector, cId));
        vm.revertToState(snap);
        uint64 until = _pause();
        _early(t, abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        vm.revertToState(snap);
        t.beneficiaryUA = nid(SHIELD_POOL_);
        bytes32 s = _state();
        vm.expectRevert(abi.encodeWithSignature("ShieldPoolNotPayable()")); // an unshield's recipient rule
        _x().mtxConfidentialPayWithTax(t, _namedAud(t), 0, "");
        assertEq(_state(), s);
    }

    /// The entries that name an inner fee's beneficiary, `ben`, without a proof; the taxed payment's is well formed, for its
    /// first checks precede this one.
    function _benCalls(bytes32 ben) internal view returns (bytes[] memory b) {
        ZetherTypes.UA u = ZetherTypes.UA.wrap(ben);
        Pay memory p = _pay(1000, 100);
        p.ben = ben;
        IZetherToken.ZetherMulti memory m;
        m.beneficiaryUA = ben;
        bytes32 to = nid(address(0xD00D));
        b = new bytes[](_isWrapped() ? 8 : 7);
        b[0] = abi.encodeCall(IZetherToken.mtxConfidentialTransfer, (m, 0, 0, ""));
        b[1] = abi.encodeCall(IZetherToken.mtxConfidentialTransferCompact, (m, 0, 0, ""));
        b[2] = abi.encodeCall(IZetherToken.mtxConfidentialTransferSingle, (_zSingle("", u), 0, 0, ""));
        b[3] = abi.encodeCall(IZetherToken.mtxUnshield, (_zBurn("", u), 1, to, ""));
        b[4] = abi.encodeCall(IZetherTaxToken.mtxConfidentialPayWithTax, (_args(p), audUA, 0, ""));
        (b[5], b[6]) = _benSecond(m, p);
        if (!_isWrapped()) return b;
        b[7] = abi.encodeCall(
            IZetherUnwrapDirect.mtxUnshieldUnwrap,
            (_zBurn("", u), IConfidentialWrappedToken.Unwrap(address(usd), to, 1, 0), "")
        );
    }

    /// The two with a second auditor (their hooks run before C is read).
    function _benSecond(IZetherToken.ZetherMulti memory m, Pay memory p)
        private
        view
        returns (bytes memory, bytes memory)
    {
        IZetherSecondAuditor.ZetherSecondAuditorArgs memory a;
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory b;
        return (
            abi.encodeCall(IZetherSecondAuditor.mtxConfidentialTransferSecondAuditor, (m, a, "")),
            abi.encodeCall(IZetherSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor, (_args(p), b, ""))
        );
    }

    /// CTR-ZTH-0005: the token itself is no beneficiary, with an inner fee and without one, before a proof is read; beside it
    /// another native id is not refused there. (The hidden deposit's case is in `PoolDepositHidden.t`.)
    function test_beneficiaryTokenItself_everyEntry() public {
        for (uint256 f; f < 2; ++f) {
            if (f == 1) _noInnerFee();
            assertEq(tok.confidentialFee(), f == 0 ? FEE : 0);
            bytes[] memory own = _benCalls(nid(address(tok)));
            bytes[] memory other = _benCalls(nid(address(0xFEE0)));
            for (uint256 i; i < own.length; ++i) {
                (bool ok, bytes memory ret) = address(tok).call(own[i]);
                assertFalse(ok);
                assertEq(ret, _e(IERC20MetaTx.TransferToSelf.selector), string.concat("entry ", vm.toString(i)));
                (ok, ret) = address(tok).call(other[i]);
                assertTrue(!ok && bytes4(ret) != IERC20MetaTx.TransferToSelf.selector, "the control");
            }
        }
    }

    function _noInnerFee() internal {
        IFactoryToken.TokenConfig memory c = _taxCfg();
        c.conf.confidentialFee = 0;
        _use(c, "no-inner-fee");
    }

    /// The same with a real proof on a token without an inner fee, where no move of the fee would refuse it.
    function test_beneficiaryTokenItself_noInnerFee_provenPayment() public {
        _noInnerFee();
        Pay memory p = _pay(1000, 100);
        p.ben = nid(address(tok));
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        _refused(t, _proof(t, p, BAL + FEE, 0), _e(IERC20MetaTx.TransferToSelf.selector)); // the witness takes `FEE` off
        p.ben = nid(address(0xFEE0)); // control: it lands
        _land(p, BAL + FEE);
        _hold(BAL - 1100, 1000, 100, 0);
        assertEq(tok.balanceOf(address(0xFEE0)), 0, "no fee");
    }

    /// The own deny list and the registry's deny mask on one token.
    function _strict() internal {
        IFactoryToken.TokenConfig memory c = _taxCfg();
        c.features |= (uint256(1) << GovernanceBits.DENYLIST) | (uint256(1) << GovernanceBits.KYC);
        (c.reg.complianceRegistry, c.reg.deniedFlags) = (address(creg), SANCTIONED);
        _use(c, "strict");
        _floors(0, 5);
    }

    /// `ua` frozen (0), denied (1), not eligible (2).
    function _bad(bytes32 ua, uint256 how) internal {
        if (how == 0) return _freeze(ua);
        if (how == 2) return _attestDenied(ua);
        bytes32[] memory one = new bytes32[](1);
        one[0] = ua;
        bytes32 w = _word();
        vm.prank(issuer);
        IRegulatedToken(address(tok)).setDenied(one, true, w);
    }

    function _badErr(bytes32 ua, uint256 how) internal pure returns (bytes memory) {
        if (how == 0) return abi.encodeWithSelector(IRegulatedToken.FeeRecipientFrozen.selector, ua);
        if (how == 1) return abi.encodeWithSelector(IRegulatedToken.Denied.selector, ua);
        return abi.encodeWithSelector(IRegulatedToken.NotEligible.selector, ua, uint8(0));
    }

    /// The tax account and a hidden fee's payee take the fee-leg seat, before the proof; the payee is not read.
    function test_creditSeats() public {
        _strict();
        Pay memory p = _payFee(1000, 100, 5);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, 0);
        uint256 snap = vm.snapshotState();
        for (uint256 how; how < 3; ++how) {
            for (uint256 seat; seat < 2; ++seat) {
                bytes32 ua = seat == 0 ? tId : dId;
                _bad(ua, how);
                _refused(t, proof, _badErr(ua, how));
                _early(t, _badErr(ua, how)); // before the proof
                vm.revertToState(snap);
            }
            _bad(bId, how);
            _x().mtxConfidentialPayWithTax(t, _namedAud(t), 0, proof);
            _hold(BAL - 1105, 1000, 100, 5);
            vm.revertToState(snap);
        }
        _x().mtxConfidentialPayWithTax(t, _namedAud(t), 0, proof); // control: all three in good standing
        _hold(BAL - 1105, 1000, 100, 5);
    }

    /// Kinds 10 and 11 have no `ALLOWLIST` (CTR-GOV-0017): refused at creation and as a later enable.
    function test_allowlist_refused_kinds10_11() public {
        IFactoryToken.TokenConfig memory c = _taxCfg();
        c.features |= uint256(1) << GovernanceBits.ALLOWLIST;
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureInvalidForKind.selector, GovernanceBits.ALLOWLIST));
        factory.createToken(_kind(), 1, abi.encode(c), "allow");
        bytes32 w = _word();
        vm.prank(ownerA);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureInvalidForKind.selector, GovernanceBits.ALLOWLIST));
        IRegulatedToken(address(tok)).enableFeature(GovernanceBits.ALLOWLIST, w);
    }

    // ------------------------------------------------------------------ step 2

    /// A payment lands in the live class it names, with one class and with three; an unknown and a retired one are refused.
    function test_class_payerNamed() public {
        (bytes32 ref,,) = _land(_pay(1000, 100), BAL);
        assertEq(_x().taxedEntry(ref).taxClass, 1);
        _class(2, 2, 50_000, 100_000, true, 0);
        _class(3, 3, 0, 0, false, 5);
        Pay memory p = _pay(100, 7);
        p.class = 2;
        (ref,,) = _land(p, BAL - 1100);
        assertEq(_x().taxedEntry(ref).taxClass, 2);
        p.class = 3;
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        _reaches(t);
        t.taxClass = 4;
        _early(t, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, 4));
        t.taxClass = 0;
        _early(t, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, 0));
        t.taxClass = 3;
        _retire(3);
        _early(t, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassRetired.selector, 3));
    }

    /// Two live classes with equal words: the class is proven, so nobody moves the payment to the other.
    function test_class_boundByProof() public {
        _class(2, 1, 100_000, 0, false, 0);
        Pay memory p = _pay(1000, 100);
        p.class = 2;
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, 0);
        t.taxClass = 1;
        _refused(t, proof, REJECTED);
        t.taxClass = 2;
        bytes32 ref = _x().mtxConfidentialPayWithTax(t, _namedAud(t), 0, proof); // control
        assertEq(_x().taxedEntry(ref).taxClass, 2);
    }

    /// Each of the five words that is not the one in force; then the class changed after the call was built.
    function test_termsMismatch_refused() public {
        _minAmt(10);
        IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
        bytes memory e = _e(IConfidentialTax.TaxTermsMismatch.selector);
        _reaches(t);
        t.taxRateLo -= 1;
        _early(t, e);
        t.taxRateLo += 1;
        t.taxFloor += 1;
        _early(t, e);
        t.taxFloor -= 1;
        t.taxRateHi += 1;
        _early(t, e);
        t.taxRateHi -= 1;
        t.taxCap += 1;
        _early(t, e);
        t.taxCap -= 1;
        t.minAmt -= 1;
        _early(t, e);
        t.minAmt += 1;
        _reaches(t);
        _class(1, 1, 80_000, 0, false, 0);
        _early(t, e);
    }

    function test_feeFloorMismatch_refused() public {
        _floors(0, 5);
        IZetherTaxToken.ZetherTaxPay memory t = _args(_payFee(1000, 100, 5));
        bytes memory e = _e(IConfidentialTax.FeeFloorMismatch.selector);
        _reaches(t);
        t.feeFloor = 4;
        _early(t, e);
        (t.feeRateLo, t.feeFloor) = (1, 5);
        _early(t, e);
        t.feeRateLo = 0;
        _floors(10_000, 0);
        _early(t, e);
        (t.feeRateLo, t.feeFloor) = (10_000, 0);
        _reaches(t);
    }

    /// PTX-0014: features 33 and 34 off freeze their words; the payment still meets them.
    function test_features33_34_off_wordsStillChecked() public {
        _floors(0, 5);
        _map(bId, cId);
        bytes32 w = _word();
        vm.startPrank(ownerA);
        IGovernance(address(tok)).disableFeature(FEE_MIN, w);
        IGovernance(address(tok)).disableFeature(ACCOUNT, w);
        vm.stopPrank();
        Pay memory p = _payFee(1000, 100, 5);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        _early(t, abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, cId, tId));
        p.to[1] = carol;
        t = _args(p);
        t.feeFloor = 0;
        _early(t, _e(IConfidentialTax.FeeFloorMismatch.selector));
        _land(p, BAL); // control
        assertTrue(_holds(tok, carol, 100, false), "the mapped account");
    }

    /// The tax goes to the account state names for the payee; its holder reads exactly `T` from the credit and from `R`.
    function test_taxToAccount() public {
        Pay memory p = _pay(1000, 100);
        p.to[1] = carol;
        _early(_args(p), abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, tId, cId));
        (bytes32 ref,,) = _land(_pay(1000, 100), BAL);
        (, uint256 got) = _balances(tok, taxU, 200);
        assertEq(got, 100, "T from the credit");
        bytes memory r = tok.transferEntry(ref);
        uint256 leg = 16 + 640;
        assertEq(_decrypt(_cut(r, leg + 128, 128), _cut(r, leg + 256, 128), taxU.x, 200), 100, "T from R");
        _map(bId, cId);
        p.n = 500;
        p.tax = 50;
        _land(p, BAL - 1100); // the seller's own account wins over the default
        assertTrue(_holds(tok, carol, 50, false));
    }

    function _cut(bytes memory b, uint256 at, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = b[at + i];
        }
    }

    // ------------------------------------------------------------------ step 3

    function test_unregisteredParty_refused() public {
        User memory ghost;
        (ghost.x, ghost.y) = (0x6057, ZetherKeys.pub(0x6057, bls));
        ghost.ua = ZetherTypes.toUA(ghost.y);
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        _reaches(_args(p));
        bytes memory e = abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, ghost.ua);
        p.to[0] = ghost;
        _early(_args(p), e);
        p.to[0] = bob;
        p.to[2] = ghost;
        _early(_args(p), e);
        // the sender's kind gone from the registry (the counters and the key are the token's)
        p.to[2] = dave;
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        vm.mockCall(address(reg), abi.encodeWithSelector(IUARegistry.kindOf.selector, aId), abi.encode(uint16(0)));
        _early(t, abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, alice.ua));
        vm.clearMockedCalls();
        _reaches(t); // control
    }

    /// `net.yTo` = `O`, then `tax.yTo` = `O` with the account's slot written by the test.
    function test_zeroPayeeKey_refused() public {
        IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
        _reaches(t);
        delete t.net.yTo;
        _early(t, abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, _zeroUA()));
    }

    function test_zeroTaxKey_refused() public {
        IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
        _reaches(t);
        delete t.tax.yTo;
        _early(
            t,
            abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, tId, ZetherTypes.UA.unwrap(_zeroUA()))
        );
        // the account of state forced to the UA of `O`: the registration answers
        vm.record();
        _c().confTaxAccount();
        (bytes32[] memory reads,) = vm.accesses(address(tok));
        bytes32 slot;
        for (uint256 i; i < reads.length; ++i) {
            if (vm.load(address(tok), reads[i]) == tId) slot = reads[i];
        }
        assertTrue(slot != 0, "the default account's slot");
        vm.store(address(tok), slot, ZetherTypes.UA.unwrap(_zeroUA()));
        _early(t, abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, _zeroUA()));
    }

    function _zeroUA() internal pure returns (ZetherTypes.UA) {
        return ZetherTypes.toUA(new bytes(128));
    }

    /// Any two of the four parties equal: six cases by name.
    function test_equalParties_refused() public {
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        _reaches(_args(p)); // control: four distinct accounts
        p.to[0] = alice;
        _early(_args(p), _e(IZetherToken.SelfTransfer.selector));
        p = _payFee(1000, 100, 5);
        _map(bId, aId);
        p.to[1] = alice;
        _early(_args(p), _e(IZetherToken.SelfTransfer.selector));
        _map(bId, 0);
        p = _payFee(1000, 100, 5);
        p.to[2] = alice;
        _early(_args(p), _e(IZetherToken.SelfTransfer.selector));
        p.to[2] = bob;
        _early(_args(p), abi.encodeWithSelector(IZetherToken.DuplicateRecipient.selector, bob.ua));
        p.to[2] = taxU;
        _early(_args(p), abi.encodeWithSelector(IZetherToken.DuplicateRecipient.selector, taxU.ua));
        p.to[2] = dave;
        p.to[0] = taxU; // the default account sells: its tax account is itself
        _early(_args(p), _e(IRegulatedToken.TaxRecipientIsPayee.selector));
    }

    /// The auditor key in state is a party's, the copies left out: refused for the seller, the tax account, the fee's payee.
    function test_auditorKeyAsParty_withoutCopies() public {
        _floors(0, 5);
        audOut = true;
        Pay memory p = _payFee(1000, 100, 5);
        uint256[3] memory xs = [bob.x, taxU.x, dave.x];
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 3; ++i) {
            _auditorIs(xs[i], 1);
            _early(_args(p), _e(IZetherToken.AuditorKeyAsParty.selector));
            vm.revertToState(snap);
        }
        _auditorIs(0xB0D1E5, 1); // control: another auditor key
        _land(p, BAL);
        _hold(BAL - 1105, 1000, 100, 5);
    }

    /// With the copies: each of the three legs and the sender.
    function test_auditorKeyAsParty_tax() public {
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        uint256[4] memory xs = [bob.x, taxU.x, dave.x, alice.x];
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 4; ++i) {
            _auditorIs(xs[i], 1);
            _early(_args(p), _e(IZetherToken.AuditorKeyAsParty.selector));
            vm.revertToState(snap);
        }
        _auditorIs(0xB0D1E5, 1);
        _reaches(_args(p));
    }

    /// ZTX-0022 step 3's order (ABS-0001): a payment with the copies names a listed auditor under a known flag before a
    /// party's key is held against the auditor's; for each party, in the entry and in the statement's view.
    function test_auditorNamed_beforeThePartyCheck() public {
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        uint256[4] memory xs = [bob.x, taxU.x, dave.x, alice.x];
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 4; ++i) {
            _auditorIs(xs[i], 1);
            IZetherTaxToken.ZetherTaxPay memory t = _args(p);
            _refusedNaming(t, 0, 0, abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, bytes32(0)));
            _refusedNaming(t, audUA, 3, abi.encodeWithSelector(IConfidentialToken.BadAuditorCheck.selector, uint8(3)));
            _refusedNaming(t, audUA, 0, _e(IZetherToken.AuditorKeyAsParty.selector)); // control
            vm.revertToState(snap);
        }
    }

    /// `t` naming `ua` under `check` is refused with `err` before a proof is read, by the entry and by the view.
    function _refusedNaming(IZetherTaxToken.ZetherTaxPay memory t, bytes32 ua, uint8 check, bytes memory err) private {
        bytes32 s = _state();
        vm.expectRevert(err);
        _x().mtxConfidentialPayWithTax(t, ua, check, "");
        assertEq(_state(), s, "nothing moved");
        vm.expectRevert(err);
        _x().taxStatement(t, ua, check, 0);
    }

    /// ZTX-0002: an account set while valid, then the auditor key replaced by its key: refused with and without the copies,
    /// until the entry changes.
    function test_taxAccount_auditorKeyReplacedLater_paymentRefused() public {
        _map(bId, cId);
        Pay memory p = _pay(1000, 100);
        p.to[1] = carol;
        _reaches(_args(p));
        _auditorIs(carol.x, 1);
        for (uint256 i; i < 2; ++i) {
            audOut = i == 1;
            _early(_args(p), _e(IZetherToken.AuditorKeyAsParty.selector));
        }
        _map(bId, 0);
        _reaches(_args(_pay(1000, 100)));
    }

    // ------------------------------------------------------------------ the auditor list (ABS-0014, the taxed payment)

    uint256 internal constant X_B = 0xB0D1E5;

    /// `[x]G`'s auditor on the list, and named by the next payments under `check`.
    function _listed(uint256 x, uint8 check) internal {
        (bytes memory key, bytes memory pop, bytes32 w) = (ZetherKeys.pub(x, bls), _listPop(tok, x), _word());
        vm.prank(audHolder);
        tok.enrolAuditorKey(key, pop, w);
        _nameAuditor(x, check);
    }

    function _assign(bytes32 ua, bytes32 auditor) internal {
        bytes32 w = _word();
        vm.prank(audHolder);
        tok.setUaAuditor(ua, auditor, w);
    }

    function _notAssigned(bytes32 auditor, bytes32 resolved) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IConfidentialToken.AuditorNotAssigned.selector, auditor, resolved);
    }

    /// Flag 0 for a listed auditor: the landing records it in one word, the flag in the other; the disabled one is refused.
    function test_auditorList_lands_andRecords() public {
        _listed(X_B, 0);
        Pay memory p = _pay(1000, 100);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, 0);
        bytes32 w = _word();
        vm.prank(audHolder);
        tok.disableAuditor(audUA, w);
        _refused(t, proof, abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, audUA));
        vm.prank(audHolder);
        tok.enableAuditor(audUA, w);
        bytes32 ref = _x().mtxConfidentialPayWithTax(t, audUA, 0, proof);
        assertEq(tok.entryAuditorUA(ref), audUA);
        (bool shared, uint8 check, uint32 epoch) = tok.entryAuditorMeta(ref);
        assertTrue(!shared && check == 0 && epoch == 0, "no meta word");
        assertEq(tok.auditorKeyOf(ref), audKey);
        _nameAuditor(X_AUD, 1);
        (ref,,) = _land(_pay(10, 1), BAL - 1100);
        assertEq(tok.entryAuditorUA(ref), 0);
        (shared, check,) = tok.entryAuditorMeta(ref);
        assertTrue(shared && check == 1, "the shared auditor's word");
    }

    /// Flag 1 is the buyer's side; flag 2 the payee's alone: the auditor of the tax account and of the fee's payee is refused.
    function test_auditorCheck_sides() public {
        _floors(0, 5);
        _listed(X_B, 2);
        Pay memory p = _payFee(1000, 100, 5);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        _assign(tId, audUA);
        _assign(ZetherTypes.UA.unwrap(dave.ua), audUA);
        _assign(aId, audUA);
        _early(t, _notAssigned(audUA, _uaOfKey(X_AUD)));
        _assign(aId, 0);
        _assign(bId, audUA);
        _reaches(t);
        audCheck = 1;
        _early(t, _notAssigned(audUA, _uaOfKey(X_AUD)));
        _assign(aId, audUA);
        _assign(bId, 0);
        _land(p, BAL);
    }

    /// Without the copies a named auditor or a flag is refused.
    function test_auditorFields_withoutCopies() public {
        _listed(X_B, 0);
        audOut = true;
        IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
        vm.expectRevert(IZetherToken.AuditorForbidden.selector);
        _x().mtxConfidentialPayWithTax(t, audUA, 0, "");
        vm.expectRevert(IZetherToken.AuditorForbidden.selector);
        _x().mtxConfidentialPayWithTax(t, 0, 2, "");
        _reaches(t);
    }

    /// A listed auditor is no party of the payment that names it: the sender, the payee, the tax account, the fee's payee.
    function test_listedAuditorAsParty_refused() public {
        _floors(0, 5);
        uint256[4] memory xs = [alice.x, bob.x, taxU.x, dave.x];
        Pay memory p = _payFee(1000, 100, 5);
        for (uint256 i; i < 4; ++i) {
            _listed(xs[i], 0);
            _early(_args(p), _e(IZetherToken.AuditorKeyAsParty.selector));
        }
        _listed(X_B, 0);
        _reaches(_args(p));
    }

    function test_auditorOptional_bothChoicesLand() public {
        Pay memory p = _pay(500, 50);
        IZetherTaxToken.ZetherTaxPay memory on = _args(p);
        bytes memory pOn = _proof(on, p, BAL, 0);
        audOut = true;
        IZetherTaxToken.ZetherTaxPay memory off = _args(p);
        bytes memory pOff = _proof(off, p, BAL, 0);
        _refused(on, pOff, REJECTED);
        _refused(off, pOn, REJECTED);
        uint256 snap = vm.snapshotState();
        bytes32 ref = _x().mtxConfidentialPayWithTax(on, _namedAud(on), 0, pOn);
        assertTrue(_x().taxedEntry(ref).auditorOn);
        vm.revertToState(snap);
        ref = _x().mtxConfidentialPayWithTax(off, _namedAud(off), 0, pOff);
        assertFalse(_x().taxedEntry(ref).auditorOn);
        audOut = false;
        IZetherTaxToken.ZetherTaxPay memory mixed = _args(p);
        delete mixed.tax.cAud;
        _early(mixed, _e(IZetherToken.AuditorLegsMixed.selector));
    }

    function test_auditorFull_optOut_refused() public {
        aMode = uint8(ZetherTypes.AuditorMode.FULL);
        _use(_taxCfg(), "full");
        _reaches(_args(_pay(1000, 100)));
        audOut = true;
        _early(_args(_pay(1000, 100)), _e(IZetherToken.AuditorRequired.selector));
        _auditorIs(bob.x, 1); // step 3's order: the copies first, then a party's key
        _early(_args(_pay(1000, 100)), _e(IZetherToken.AuditorRequired.selector));
    }

    function test_auditorNone_copiesRefused() public {
        IFactoryToken.TokenConfig memory c = _regCfg(false, uint256(1) << 40);
        IFactoryToken.TokenConfig memory x = _taxCfg();
        (c.grantDelay, c.features, c.reg) = (0, x.features & ~(uint256(1) << 32), x.reg);
        _use(c, "none");
        _reaches(_args(_pay(1000, 100)));
        audForce = true;
        _early(_args(_pay(1000, 100)), _e(IZetherToken.AuditorForbidden.selector));
    }

    // ------------------------------------------------------------------ steps 4 and 5

    /// A field its form does not use is empty, 0 or `O`.
    function test_unusedField_refused() public {
        IZetherTaxToken.ZetherTaxPay memory t = _args(_pay(1000, 100));
        bytes memory e = abi.encodeWithSelector(IZetherToken.BadPayload.selector, 0);
        _reaches(t);
        t.feeRateLo = 1;
        _early(t, e);
        (t.feeRateLo, t.feeFloor) = (0, 1);
        _early(t, e);
        t.feeFloor = 0;
        t.kemVersionPayee = 1;
        _early(t, e);
        (t.kemVersionPayee, t.kemVersionTax) = (0, 1);
        _early(t, e);
        t.kemVersionTax = 0;
        t.relayFee.cOut = t.net.cOut; // a half-filled fee leg
        _early(t, e);
        delete t.relayFee.cOut;
        t.relayFee.cAud = t.net.cAud;
        _early(t, e);
        delete t.relayFee.cAud;
        t.relayFee.dAud = t.net.dAud;
        _early(t, e);
        delete t.relayFee.dAud;
        t.sealedMemo = new bytes(121);
        _early(t, abi.encodeWithSelector(IZetherToken.BadPayload.selector, 121));
        t.sealedMemo = new bytes(81);
        _reaches(t);
    }

    /// PTX-0011's envelope refusals, for each role.
    function test_envelopes_refused() public {
        Pay memory p = _pay(1000, 100);
        p.payId = keccak256("invoice");
        for (uint8 role; role < 2; ++role) {
            p.env[role] = _env1680(1);
            p.version[role] = 3;
            bytes32 ua = role == 0 ? bId : tId;
            _early(_args(p), abi.encodeWithSelector(IZetherTaxToken.PayEnvelopeNoKey.selector, ua, uint64(3)));
            uint256 snap = vm.snapshotState();
            _kemRecords();
            _reaches(_args(p));
            p.payId = 0;
            _early(_args(p), _e(IZetherTaxToken.PayEnvelopeWithoutPayId.selector));
            p.payId = keccak256("invoice");
            p.env[role] = new bytes(1679);
            _early(_args(p), abi.encodeWithSelector(IZetherTaxToken.PayEnvelopeLength.selector, role, 1679));
            vm.clearMockedCalls();
            vm.revertToState(snap);
            (p.env[role], p.version[role]) = ("", 0);
        }
        _reaches(_args(p)); // a reference without an envelope
    }

    // ------------------------------------------------------------------ step 6 and the ledger

    /// ZTX-0011's binding: each bound word changed after the proof, state changed with it where the token compares it.
    function test_eachBoundWordBound() public {
        _floors(0, 5);
        _class(1, 2, 50_000, 200_000, true, 0);
        _kemRecords();
        Pay memory p = _payFee(1000, 100, 5);
        (p.ben, p.payId, p.env[0], p.version[0]) = (cId, keccak256("invoice"), _env1680(1), 3);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, 0);
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 17; ++i) {
            IZetherTaxToken.ZetherTaxPay memory u = abi.decode(abi.encode(t), (IZetherTaxToken.ZetherTaxPay));
            _change(u, i);
            _refused(u, proof, REJECTED);
            vm.revertToState(snap);
        }
        _x().mtxConfidentialPayWithTax(t, _namedAud(t), 0, proof); // control
        _hold(BAL - 1105 - FEE, 1000, 100, 5);
    }

    function _change(IZetherTaxToken.ZetherTaxPay memory u, uint256 i) internal {
        if (i == 0) u.validUntilBlock -= 1;
        else if (i == 1) u.salt = bytes16(uint128(0x5A18));
        else if (i == 2) u.beneficiaryUA = dId;
        else if (i == 3) u.sealedMemo[5] = 0x01;
        else if (i == 4) u.net.yTo = _zPoint(carol.y, 0);
        else if (i == 5) (u.tax.yTo, u.taxClass) = (_zPoint(carol.y, 0), _mapped());
        else if (i == 6) u.relayFee.yTo = _zPoint(carol.y, 0);
        else if (i == 7) (u.taxRateLo, u.taxClass) = (40_000, _set2(40_000, 200_000));
        else if (i == 8) (u.taxRateHi, u.taxClass) = (300_000, _set2(50_000, 300_000));
        else if (i == 9) (u.minAmt, u.taxClass) = (7, _setMin(7));
        else if (i == 10) (u.feeFloor, u.taxClass) = (4, _setFloor(4));
        else if (i == 11) u.payId = keccak256("another");
        else if (i == 12) u.envelopePayee = _env1680(2);
        else if (i == 13) u.kemVersionPayee = 4;
        else if (i == 14) (u.envelopeTax, u.kemVersionTax) = (_env1680(1), 3);
        else if (i == 15) (u.beneficiaryUA) = 0;
        else (u.taxRateLo, u.taxFloor, u.taxRateHi, u.taxCap) = _t3();
    }

    function _mapped() internal returns (uint8) {
        _map(bId, cId);
        return 1;
    }

    function _set2(uint32 lo, uint32 hi) internal returns (uint8) {
        _class(1, 2, lo, hi, true, 0);
        return 1;
    }

    function _setMin(uint64 v) internal returns (uint8) {
        _minAmt(v);
        return 1;
    }

    function _setFloor(uint64 v) internal returns (uint8) {
        _floors(0, v);
        return 1;
    }

    /// Class 1 becomes T3 with floor 5: `taxFloor` and `taxCap` move with the rates.
    function _t3() internal returns (uint32, uint64, uint32, uint64) {
        _class(1, 3, 0, 0, false, 5);
        return (0, 5, 1_000_000, type(uint64).max);
    }

    /// ZTX-0015 on a ledger: T3 words with `T_lo = 0`, `T ≡ −1 (mod r)` beside `N + 1`: only the tax leg's proof refuses it.
    function test_legProofDropped_ledger() public {
        _class(2, 3, 0, 0, false, 0);
        Pay memory p = _pay(1001, ver.groupOrder() - 1);
        p.class = 2;
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, 0);
        _refused(t, proof, REJECTED);
        (p.n, p.tax) = (1000, 0);
        _land(p, BAL); // control: the same sum with `T = 0`
        _hold(BAL - 1000, 1000, 0, 0);
    }

    /// `N + T + fee` one above the balance.
    function test_overspend_refused() public {
        _class(2, 3, 0, 0, false, 0);
        Pay memory p = _pay(BAL - 100, 100 - FEE + 1);
        (p.class, p.ben) = (2, cId);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        bytes memory proof = _proof(t, p, BAL, 0);
        _refused(t, proof, REJECTED);
        p.tax -= 1;
        _land(p, BAL); // control: the whole balance
        _hold(0, BAL - 100, 100 - FEE, 0);
    }

    /// The rule refused by the proof on the token: one unit under and over T1's tax.
    function test_wrongTax_refused() public {
        for (uint256 i; i < 2; ++i) {
            Pay memory p = _pay(1000, i == 0 ? 99 : 101);
            IZetherTaxToken.ZetherTaxPay memory t = _args(p);
            bytes memory proof = _proof(t, p, BAL, 0);
            _refused(t, proof, REJECTED);
        }
    }

    function test_feePayee_isBeneficiary_lands() public {
        _floors(0, 5);
        Pay memory p = _payFee(1000, 100, 5);
        p.ben = dId; // the relayer takes the public fee and the hidden one
        _land(p, BAL);
        _hold(BAL - 1105 - FEE, 1000, 100, 5);
        assertEq(tok.balanceOfUA(dId), FEE * SCALE, "the public fee");
    }

    function test_zeroTax_lands() public {
        Pay memory p = _pay(9, 0); // 10 % of 9, rounded down
        _land(p, BAL);
        _hold(BAL - 9, 9, 0, 0);
    }

    /// ZTX-0016's stated limit: one custodian's keys `Y_1 = [3]Y_0` pass every check, and `3·N − T` is public.
    function test_tax_related_keys_limit() public {
        User memory rel = _user(3 * bob.x, address(0xE6));
        _map(bId, ZetherTypes.UA.unwrap(rel.ua));
        Pay memory p = _pay(100, 10);
        p.to[1] = rel;
        (, IZetherTaxToken.ZetherTaxPay memory t,) = _land(p, BAL);
        bytes memory d = ver.g1Sub(ver.g1Mul(abi.encode(t.net.cOut), 3), abi.encode(t.tax.cOut));
        assertEq(keccak256(d), keccak256(ver.g1MulBase(3 * 100 - 10)), "3N - T from public points");
    }
}

contract ZetherTaxChecksKind10Test is ZetherTaxChecksBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract ZetherTaxChecksKind11Test is ZetherTaxChecksBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}
