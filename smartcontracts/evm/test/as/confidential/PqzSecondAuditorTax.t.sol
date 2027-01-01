// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {PqzTaxFixture} from "./PqzTaxFixture.sol";
import {T_ARGS, payJson} from "./PqzTax.t.sol";
import {ecdsa} from "../../metatx/NamedEntry.t.sol";
import {typedDigest, hexJson} from "../../zether/ZetherTyped.t.sol";
import {openingJson} from "../../pqz/PqzTyped.t.sol";
import {noVerdict} from "../../pqz/helpers/PqzVerdicts.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IConfidentialToken} from "../../../src/confidential/IConfidentialToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {IPqzSecondAuditor, IPqzSecondAuditorTax} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IConfidentialTax, IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/// The signed overload alone, so `abi.encodeCall` can name it.
interface IPqzSecondAuditorTaxSigned {
    function mtxConfidentialPayWithTaxSecondAuditor(
        MetaTxLib.UAEnvelope calldata e,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IUARegistry.UASig calldata auth,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32);
}

string constant T_SECOND =
    '"PqzTaxSecondAuditorArgs":[{"name":"auditorUA","type":"bytes32"},{"name":"auditorKeyVersion","type":"uint64"},{"name":"auditorCheck","type":"uint8"},{"name":"secondAuditorUA","type":"bytes32"},{"name":"secondAuditorKeyVersion","type":"uint64"},{"name":"vNetSecondAuditor","type":"bytes"},{"name":"uTax","type":"bytes"},{"name":"openingSecondAuditor","type":"PqzOpening"}]';

/// The taxed payment with a second auditor C (SAU-0024, SAU-0030 to SAU-0032, SAU-0038; rows 2, 5, 6, 7, 8, 13, 23) on the kinds 12
/// and 13. Expected bytes are assembled here from the arguments, never by the library's own functions. UNAUDITED.
abstract contract PqzSecondAuditorTaxKit is PqzTaxFixture {
    bytes32 internal cAud; // C
    bytes32 internal constant AUTH2 = keccak256(
        "PqzTaxSecondAuditorAuth(uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 envHash,uint8 taxClass,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion)"
    );

    struct Pay2 {
        IPqzTaxedPayment.PqzPayWithTaxArgs t;
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs a;
    }

    function setUp() public virtual override {
        super.setUp();
        _mockOp(19, 1);
        _mockOp(16, 0); // no built op stands in for it
        cAud = more[6];
    }

    function _x() internal view returns (IPqzSecondAuditorTax) {
        return IPqzSecondAuditorTax(address(tok));
    }

    function _sa() internal view returns (IPqzSecondAuditor) {
        return IPqzSecondAuditor(address(tok));
    }

    function _two(bool s, bool a_) internal pure returns (bool) {
        return PqzSet.TAX_AUD2_TWO_GROUPS && a_ && !s;
    }

    /// `_pay`'s form `(s, f, a)` with C.
    function _pay2(bool s, bool f, bool a_, uint256 seed) internal view returns (Pay2 memory k) {
        k.t = _pay(s, f, a_, seed);
        k.a.secondAuditorUA = cAud;
        k.a.vNetSecondAuditor = _blob(seed * 100 + 80, PqzCt.V);
        if (a_) k.a.auditorUA = aud;
        if (s) k.a.openingSecondAuditor = _opening(seed * 100 + 90);
        if (_two(s, a_)) (k.a.uTax, k.t.uFee) = (_blob(seed * 100 + 81, PqzCt.PK), "");
    }

    function _send(Pay2 memory k) internal returns (bytes32) {
        IPqzToken.PqzSignedVerdict memory v = noVerdict();
        if (tok.pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN) {
            v = _signTax(_x().taxSecondAuditorStatement(k.t, k.a, 0), _sa().secondAuditorPsid());
        }
        return _x().mtxConfidentialPayWithTaxSecondAuditor(k.t, k.a, PROOF, _pqAuth(), "", v);
    }

    /// `k` refused with `err`; the token writes no slot before it.
    function _no(Pay2 memory k, bytes memory err) internal {
        vm.record();
        vm.expectRevert(err);
        _x().mtxConfidentialPayWithTaxSecondAuditor(k.t, k.a, PROOF, _pqAuth(), "", noVerdict());
        (, bytes32[] memory ws) = vm.accesses(address(tok));
        assertEq(ws.length, 0, "no state written");
    }

    // ------------------------------------------------------------------ what the client computes

    function _main2(Pay2 memory k) internal pure returns (bytes memory) {
        return bytes.concat(
            _openRefOr(k.t.openingPayee),
            _openRefOr(k.t.openingTax),
            _openRefOr(k.t.openingAuditor),
            _openRefOr(k.a.openingSecondAuditor)
        );
    }

    function _memo2(Pay2 memory k) internal view returns (bytes32) {
        bytes memory pre = bytes.concat(dMode == 1 ? bytes.concat(k.t.salt, k.t.sealedMemo) : bytes(""), k.t.ownTag);
        if (k.t.uFrom.length != 0) {
            pre = bytes.concat(
                pre,
                keccak256(bytes.concat(_main2(k), _openRefOr(k.t.openingFeePayee), _openRefOr(k.t.openingFeeAuditor)))
            );
        }
        return keccak256(pre);
    }

    /// The twin's 32 words with the form's tag, id and memo hash, then the body with C's key and copy.
    function _stmt2(Pay2 memory k, uint256 fee, bytes32 bindingWord) internal view returns (bytes memory) {
        bytes memory b = _stmtRef(k.t, fee, bindingWord);
        bytes memory head = bytes.concat(
            PqzSet.TAX_AUD2_OP_TAG,
            k.t.uFrom.length != 0 ? PqzSet.PQZL_AUD2_SPLIT_ID : PqzSet.PQZL_AUD2_ID,
            _slice(b, 64, 544),
            _memo2(k),
            _slice(b, 640, 384)
        );
        bytes memory keys = bytes.concat(_keyOf(alice), _keyOf(k.t.payee), _keyOf(k.t.taxAccount));
        if (k.t.feePayee != 0) keys = bytes.concat(keys, _keyOf(k.t.feePayee));
        if (k.t.vNetAuditor.length != 0) keys = bytes.concat(keys, _keyOf(aud));
        bytes memory sigma = _sumRange(_acc(alice), alice, tok.pqzAccount(alice, 0).rolled, k.t.p, k.t.shieldIn);
        return bytes.concat(
            bytes.concat(head, keys, _keyOf(k.a.secondAuditorUA), sigma),
            bytes.concat(k.t.uPay, k.t.uFee, k.a.uTax, k.t.uFrom),
            bytes.concat(k.t.vNet, k.t.vTax, k.t.vFee, k.t.vFrom),
            bytes.concat(k.t.vNetAuditor, k.t.vTaxAuditor, k.t.vFeeAuditor, k.a.vNetSecondAuditor)
        );
    }

    function _directWord() internal view returns (bytes32) {
        uint8 mode = dMode == 1 ? 0 : 1;
        if (tok.pqzVerifyConfig().pqzVerifyMode != PqzCore.OFFCHAIN) {
            return keccak256(abi.encode(keccak256("SCAAS-PQZ-DIRECT-MODE-V1"), mode));
        }
        return keccak256(
            abi.encode(keccak256("SCAAS-PQZ-DIRECT-MODE-VF-V1"), mode, uint256(tok.pqzVerifyConfig().verifierFee))
        );
    }

    function _digest2(Pay2 memory k, bytes memory st) internal view returns (bytes32) {
        bytes32 h_ = keccak256(
            bytes.concat(
                abi.encode(AUTH2, uint256(19)),
                _slice(st, 0, 1_024),
                abi.encode(k.t.taxClass, keccak256(_slice(st, 1_024, st.length - 1_024)), keccak256(PROOF)),
                abi.encode(k.a.auditorUA, k.a.auditorKeyVersion, k.a.auditorCheck),
                abi.encode(k.a.secondAuditorUA, k.a.secondAuditorKeyVersion)
            )
        );
        return MessageHashUtils.toTypedDataHash(_sepOf(address(tok)), h_);
    }

    /// The registry accepts `alice`'s signature over `d` under the twin's purpose, and nothing else.
    function _authOnly(bytes32 purpose, bytes32 d) internal {
        bytes4 sel = IUARegistry.requireAuthorized.selector;
        vm.mockCallRevert(
            address(reg),
            abi.encodeWithSelector(sel, alice),
            abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, alice)
        );
        vm.mockCall(address(reg), abi.encodeWithSelector(sel, alice, purpose, d), "");
    }

    function _r2(Pay2 memory k) internal pure returns (bytes memory) {
        bool two = k.a.uTax.length != 0;
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = k.t;
        bytes memory legs =
            bytes.concat(_packed(t.vNet), _packed(t.vNetAuditor), _packed(k.a.vNetSecondAuditor), t.payee);
        if (!two) legs = bytes.concat(legs, _packed(t.vTax), _packed(t.vTaxAuditor), t.taxAccount);
        return bytes.concat(
            bytes.concat(t.salt, _packed(t.uPay), legs, t.payId),
            t.envelopePayee.length == 0 ? bytes("") : bytes.concat(t.envelopePayee, bytes8(t.kemVersionPayee)),
            t.envelopeTax.length == 0 ? bytes("") : bytes.concat(t.envelopeTax, bytes8(t.kemVersionTax)),
            t.sealedRef
        );
    }

    function _mainBlob2(Pay2 memory k) internal view returns (bytes memory) {
        bool two = k.a.uTax.length != 0;
        bool a_ = k.t.vNetAuditor.length != 0;
        bytes memory kv = abi.encodePacked(_ver(k.t.payee));
        if (!two) kv = abi.encodePacked(kv, _ver(k.t.taxAccount));
        if (a_) kv = abi.encodePacked(kv, _ver(aud));
        kv = abi.encodePacked(kv, _ver(k.a.secondAuditorUA));
        return bytes.concat(
            bytes.concat(_r2(k), _packed(k.t.uFrom), _packed(k.t.vFrom), _main2(k), k.t.ownTag),
            kv,
            _originRef(k.t),
            bytes1(uint8(0x80 | (kv.length / 8)))
        );
    }

    function _otherBlob2(Pay2 memory k) internal view returns (bytes memory b) {
        if (k.a.uTax.length == 0) {
            b = _feeRef(k.t);
            b[b.length - 1] |= 0x80;
            return b;
        }
        bool f = k.t.feePayee != 0;
        b = bytes.concat(_packed(k.a.uTax), _packed(k.t.vTax), _packed(k.t.vTaxAuditor), k.t.taxAccount);
        bytes memory kv = abi.encodePacked(_ver(k.t.taxAccount));
        if (f) {
            b = bytes.concat(b, _packed(k.t.vFee), _packed(k.t.vFeeAuditor), k.t.feePayee);
            kv = abi.encodePacked(kv, _ver(k.t.feePayee));
        }
        kv = abi.encodePacked(kv, _ver(aud));
        return bytes.concat(b, kv, _originRef(k.t), bytes1(uint8(0x80 | (kv.length / 8))));
    }

    /// Every object of `k` read back from state after it landed as `ref`.
    function _landed(Pay2 memory k, bytes32 ref) internal view {
        bool f = k.t.feePayee != 0;
        bool a_ = k.t.vNetAuditor.length != 0;
        bool two = k.a.uTax.length != 0;
        (address main, bool split, IPqzTaxedPayment.TaxedBlobView memory v,) = _x().secondAuditorTaxedEntry(ref);
        assertEq(_read(main), _mainBlob2(k), "the main blob");
        assertEq(split, two);
        assertEq(abi.encode(v.opening, v.auditorOn, v.feeLeg), abi.encode(k.t.uFrom.length != 0, a_, f), "the form");
        assertEq(
            abi.encode(v.envelope0, v.envelope1, v.sealedRef),
            abi.encode(k.t.envelopePayee.length != 0, k.t.envelopeTax.length != 0, k.t.sealedRef.length != 0)
        );
        assertEq(abi.encode(v.part, v.taxClass), abi.encode(1, k.t.taxClass));
        assertEq(v.auditorUA, k.a.auditorUA, "the state's auditor");
        assertEq(v.auditorCheck, k.a.auditorCheck);
        assertEq(v.other != address(0), f || two, "a second blob with a fee leg or a second group only");
        if (v.other != address(0)) assertEq(_read(v.other), _otherBlob2(k), "the second blob");
        IPqzSecondAuditor.SecondAuditorRecord memory r = _sa().secondAuditorOf(ref);
        assertEq(abi.encode(r.secondAuditorUA, r.payId), abi.encode(cAud, k.t.payId), "C and the reference");
        assertEq(abi.encode(r.stateCopy, r.legs, r.landedBlock), abi.encode(a_, f ? 3 : 2, block.number));
        _legs2(k, ref, main, v.other);
    }

    function _legs2(Pay2 memory k, bytes32 ref, address main, address other) internal view {
        bool two = k.a.uTax.length != 0;
        uint256 v0 = 16 + PqzCt.PKP;
        uint256 leg = 32 + PqzCt.VP * (k.t.vNetAuditor.length != 0 ? 2 : 1);
        _slot(k.t.payee, main, 16, v0);
        if (two) _slot(k.t.taxAccount, other, 0, PqzCt.PKP);
        else _slot(k.t.taxAccount, main, 16, v0 + leg + PqzCt.VP);
        if (k.t.feePayee != 0) _slot(k.t.feePayee, other, 0, PqzCt.PKP + (two ? leg : 0));
        IPqzSecondAuditor.SecondAuditorLeg memory l = _sa().secondAuditorLeg(ref, 0);
        assertEq(l.vSecondAuditor, _packed(k.a.vNetSecondAuditor), "C's copy");
        assertEq(l.u, _packed(k.t.uPay));
        l = _sa().secondAuditorLeg(ref, 1);
        assertEq(l.vSecondAuditor.length, 0, "no copy of the tax leg");
        assertEq(l.v, _packed(k.t.vTax));
    }

    // ------------------------------------------------------------------ the landing, on every form (rows 2, 13)

    /// The four forms of the token in force with the envelopes or the reference: the statement view equals the bytes built here,
    /// exactly those are signed and verified, every object is in state, and the sender's next debit reads it.
    function _everyForm(bool s) internal {
        for (uint256 i; i < 8; ++i) {
            Pay2 memory k = _pay2(s, i & 1 != 0, i & 2 != 0, i + 1);
            if (s && i & 4 != 0) k.t.sealedRef = _blob(77, 80);
            if (!s) _envelopes(k.t, i & 4 != 0, i & 1 != 0);
            if (i & 4 != 0) _class2(k.t);
            bytes memory st = _stmt2(k, tok.pqzVerifyConfig().verifierFee, _directWord());
            assertEq(_x().taxSecondAuditorStatement(k.t, k.a, 0), st, "the statement");
            assertEq(st.length, _len2(s, i & 1 != 0, i & 2 != 0), "PqzSet's length");
            _authOnly(TAX_PURPOSE, _digest2(k, st));
            _mockOp(19, 0);
            vm.mockCall(PQZ, abi.encodePacked(uint8(19), uint32(st.length), st, PROOF), abi.encode(uint256(1)));
            bytes32 ref = _send(k);
            _landed(k, ref);
            assertEq(tok.pqzDebitRecord(alice, uint64(i)).proofHash, keccak256(PROOF), "the proof's hash");
            _afterDebit(alice, s ? k.t.uFrom : k.t.uPay, k.t.vFrom);
            assertEq(tok.pqzAcc(alice, 0), accOf[alice], "the sender's acc, from state");
            assertEq(_sa().secondAuditorEntryCount(cAud), i + 1);
        }
        assertEq(tok.balanceOf(MetaTxLib.SHIELD_POOL), tok.totalShielded() * SCALE, "conservation");
    }

    function _len2(bool s, bool f, bool a_) internal pure returns (uint256) {
        return [
            PqzSet.STMT_TAX_AUD2_000,
            PqzSet.STMT_TAX_AUD2_001,
            PqzSet.STMT_TAX_AUD2_010,
            PqzSet.STMT_TAX_AUD2_011,
            PqzSet.STMT_TAX_AUD2_100,
            PqzSet.STMT_TAX_AUD2_101,
            PqzSet.STMT_TAX_AUD2_110,
            PqzSet.STMT_TAX_AUD2_111
        ][(s ? 4 : 0) + (f ? 2 : 0) + (a_ ? 1 : 0)];
    }

    function _offchain(bool s, bytes32 id) internal {
        _useOffchain(s, id);
        _scoped(cAud, address(tok), _spk(++keySeed), s);
    }
}

/// The tests, on the kinds 12 and 13 below.
abstract contract PqzSecondAuditorTaxBase is PqzSecondAuditorTaxKit {
    function test_everyForm_precompile() public {
        _everyForm(false);
    }

    function test_everyForm_compact() public {
        dMode = 1;
        _fresh("compact");
        _everyForm(false);
        Pay2 memory k = _pay2(false, true, true, 20);
        vm.clearMockedCalls();
        _mockOp(19, 1);
        _mockMlDsa();
        bytes32 ref = _send(k);
        assertEq(_sa().secondAuditorEntry(ref), bytes.concat(keccak256(_r2(k)), k.t.salt, k.t.sealedMemo), "the memo");
    }

    function test_everyForm_opening() public {
        _offchain(true, "open");
        _everyForm(true);
    }

    function test_offchain_withoutTheOpening() public {
        _offchain(false, "plain");
        Pay2 memory k = _pay2(false, true, true, 1);
        _landed(k, _send(k));
    }

    /// Row 13: the forms of an opening token are refused on a token without the opening by their fields, and the reverse.
    function test_theOpeningFormOnATokenWithoutIt_refused() public {
        _no(_pay2(true, false, false, 1), _bad(PqzCt.PK));
        Pay2 memory k = _pay2(false, false, false, 1);
        k.a.openingSecondAuditor = _opening(5);
        _no(k, _bad(1_568));
        _offchain(true, "open");
        _no(_pay2(false, false, false, 1), _bad(0));
        k = _pay2(true, false, false, 1);
        delete k.a.openingSecondAuditor;
        _no(k, _bad(0));
        _send(_pay2(true, false, false, 1));
    }

    /// A verdict under the twin's id, or on the twin's statement, is none here.
    function test_verdictOfAnotherForm_refused() public {
        _offchain(true, "open");
        Pay2 memory k = _pay2(true, false, true, 1);
        bytes memory st = _x().taxSecondAuditorStatement(k.t, k.a, 0);
        IPqzToken.PqzSignedVerdict memory v = _signTax(st, _tax().proofSystemIdTax());
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(2))); // the id
        _x().mtxConfidentialPayWithTaxSecondAuditor(k.t, k.a, PROOF, _pqAuth(), "", v);
        v = _signTax(_tax().taxStatement(k.t, aud, 0, 0, 0), _sa().secondAuditorPsid());
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(3))); // the statement
        _x().mtxConfidentialPayWithTaxSecondAuditor(k.t, k.a, PROOF, _pqAuth(), "", v);
        _send(k);
    }

    /// The largest blobs of the build's set within one blob's bound: both envelopes, or the reference and four openings.
    function test_blobSize_underCeiling() public pure {
        uint256 rest = 16 + PqzCt.PKP + 6 * PqzCt.VP + 96 + 32 + 32 + 42; // `R` without references, `P(v_f)`, `ownTag`, the tail
        assertLe(rest + 2 * 1_688, PqzCore.PQZ_BLOB_MAX);
        assertLe(rest + 80 + PqzCt.PKP + 4 * OPEN, PqzCore.PQZ_BLOB_MAX);
        assertLe(PqzCt.PKP + 4 * PqzCt.VP + 64 + 24 + 42 + 2 * OPEN, PqzCore.PQZ_BLOB_MAX); // the second blob
    }

    // ------------------------------------------------------------------ C and its key (rows 5, 6)

    function test_cIsAParty_refused() public {
        bytes32[5] memory who = [alice, bob, carol, feeUA, aud];
        for (uint256 i; i < 5; ++i) {
            Pay2 memory k = _pay2(false, true, true, i + 1);
            k.a.secondAuditorUA = who[i];
            _no(k, _err(IPqzSecondAuditor.SecondAuditorAsParty.selector, who[i]));
        }
        Pay2 memory c = _pay2(false, false, false, 9);
        c.a.secondAuditorUA = aud; // the state's auditor as C, not named as the auditor
        _send(c);
        assertEq(_sa().secondAuditorEntryCount(aud), 1);
        c = _pay2(false, false, true, 10);
        c.a.secondAuditorUA = feeUA; // no fee leg: no party
        _send(c);
    }

    function test_cKey() public {
        Pay2 memory k = _pay2(false, true, true, 1);
        k.a.secondAuditorUA = 0;
        _no(k, _err(IPqzSecondAuditor.SecondAuditorRequired.selector));
        bytes32 none = _mldsaUA(200);
        k.a.secondAuditorUA = none;
        _no(k, _err(IPqzSecondAuditor.SecondAuditorKeyMissing.selector, none));
        k.a.secondAuditorUA = cAud;
        k.a.secondAuditorKeyVersion = 1;
        _no(k, abi.encodeWithSelector(IPqzSecondAuditor.SecondAuditorKeyMoved.selector, cAud, 1, 0));
        k.a.secondAuditorKeyVersion = 0;
        _send(k);
    }

    /// C's key bytes are those of the sender, a leg or the state's auditor under another UA.
    function test_cKeyBytesOfAParty_refused() public {
        bytes32[5] memory who = [alice, bob, carol, feeUA, aud];
        for (uint256 i; i < 5; ++i) {
            (uint64 v, address p, bytes32 h_, bool proven) = reg.pqzKeyOf(who[i]);
            vm.mockCall(address(reg), abi.encodeCall(IUARegistry.pqzKeyOf, (cAud)), abi.encode(v, p, h_, proven));
            _no(_pay2(false, true, true, i + 1), _err(IPqzToken.KeyReused.selector, cAud));
        }
        _send(_pay2(false, false, false, 9)); // the auditor's bytes, the auditor not in it
    }

    /// SAU-0004's order: C's name, key and place, then the state's auditor, then the fields, then the signature and the proof.
    function test_theOrderOfTheChecks() public {
        _mockOp(19, 0);
        Pay2 memory k = _pay2(false, true, true, 1);
        k.a.auditorUA = more[7]; // no auditor of the token
        k.t.payee = cAud;
        k.a.vNetSecondAuditor = hex"00";
        _no(k, _err(IPqzSecondAuditor.SecondAuditorAsParty.selector, cAud));
        k.t.payee = bob;
        _no(k, _err(IConfidentialToken.AuditorNotListed.selector, more[7]));
        k.a.auditorUA = aud;
        _no(k, _bad(1));
        k.a.vNetSecondAuditor = _blob(180, PqzCt.V);
        _no(k, _err(IPqzToken.ProofRejected.selector));
        _mockOp(19, 1);
        _send(k);
    }

    // ------------------------------------------------------------------ the modes and the fields (row 8)

    function test_auditorModes() public {
        aMode = uint8(ZetherTypes.AuditorMode.FULL);
        _fresh("full");
        _no(_pay2(false, true, false, 1), _err(IPqzToken.AuditorRequired.selector));
        _send(_pay2(false, true, true, 1));
        aMode = uint8(ZetherTypes.AuditorMode.NONE);
        _fresh("none");
        _no(_pay2(false, true, true, 1), _err(IPqzToken.AuditorForbidden.selector));
        for (uint256 i; i < 3; ++i) {
            Pay2 memory k = _pay2(false, true, false, 1);
            if (i == 0) k.a.auditorUA = aud;
            else if (i == 1) k.a.auditorKeyVersion = 1;
            else k.a.auditorCheck = 1;
            _no(k, _err(IPqzToken.AuditorForbidden.selector));
        }
        _send(_pay2(false, true, false, 1));
    }

    /// `uTax` belongs to the form in two groups alone, and `uFee` to no such form; each of the entry's own fields of its length.
    function test_fields_refused() public {
        for (uint256 i; i < 10; ++i) {
            Pay2 memory k = _pay2(false, true, true, 1);
            bytes memory err = _bad(1);
            if (i == 0) k.a.vNetSecondAuditor = hex"00";
            else if (i == 1) k.t.vNet = hex"00";
            else if (i == 2) k.t.vFeeAuditor = hex"00";
            else if (i == 3) k.t.sealedMemo = hex"00";
            else if (i == 4) (k.a.vNetSecondAuditor[0], err) = (0xff, _err(IPqzToken.NonCanonical.selector));
            else if (i == 5) (k.t.uPay, err) = (new bytes(PqzCt.PK), _err(IPqzToken.ZeroU.selector));
            else if (i == 6) k.t.uFrom = hex"00";
            else if (i == 7 && _two(false, true)) (k.a.uTax, k.t.uFee, err) = ("", _blob(9, PqzCt.PK), _bad(0));
            else if (i == 7) (k.a.uTax, k.t.uFee, err) = (_blob(9, PqzCt.PK), "", _bad(PqzCt.PK));
            else if (i == 8) k.a.uTax = hex"00";
            else k.t.uFee = hex"00";
            _no(k, err);
        }
        Pay2 memory c = _pay2(false, false, true, 1);
        c.t.feeRateLo = 7;
        _no(c, _bad(7));
        c.t.feeRateLo = 0;
        _send(c);
    }

    // ------------------------------------------------------------------ what the payer signs (row 7)

    /// Each word this form adds alone, and the three of the state's auditor: a registry that takes the digest with that one word
    /// changed takes no payment.
    function test_eachAddedWordIsSigned() public {
        for (uint256 i; i < 5; ++i) {
            Pay2 memory k = _pay2(false, false, false, i + 1);
            bytes memory st = _x().taxSecondAuditorStatement(k.t, k.a, 0);
            Pay2 memory b = abi.decode(abi.encode(k), (Pay2));
            if (i == 0) b.a.secondAuditorUA = more[7];
            else if (i == 1) b.a.secondAuditorKeyVersion = 1;
            else if (i == 2) b.a.auditorUA = aud;
            else if (i == 3) b.a.auditorKeyVersion = 1;
            else b.a.auditorCheck = 1;
            _authOnly(TAX_PURPOSE, _digest2(b, st));
            _no(k, _err(IPqzToken.AuthRejected.selector));
            _authOnly(TAX_PURPOSE, _digest2(k, st));
            _send(k);
            vm.clearMockedCalls();
            _mockOp(19, 1);
            _mockMlDsa();
        }
    }

    /// A signature over the twin's struct at this entry and the reverse, and one under `PqzAuth`'s purpose.
    function test_separation() public {
        Pay2 memory k = _pay2(false, false, false, 1);
        bytes memory st = _x().taxSecondAuditorStatement(k.t, k.a, 0);
        _authOnly(TAX_PURPOSE, _authRef(st, 1));
        _no(k, _err(IPqzToken.AuthRejected.selector));
        _authOnly(keccak256("scaas.ua.purpose.pqz-auth.v1"), _digest2(k, st));
        _no(k, _err(IPqzToken.AuthRejected.selector));
        _mockOp(16, 1);
        bytes memory bt = _tax().taxStatement(k.t, 0, 0, 0, 0);
        _authOnly(TAX_PURPOSE, _digest2(k, bt));
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        _tax().mtxConfidentialPayWithTax(k.t, 0, 0, 0, PROOF, _pqAuth(), "", noVerdict());
        _authOnly(TAX_PURPOSE, _authRef(bt, 1));
        _tax().mtxConfidentialPayWithTax(k.t, 0, 0, 0, PROOF, _pqAuth(), "", noVerdict());
    }

    // ------------------------------------------------------------------ relayed (row 7)

    function _outer(MetaTxLib.UAEnvelope memory u, Pay2 memory k) internal view returns (bytes32) {
        IPqzSecondAuditorTax.PqzTaxSecondAuditorArgs memory a = k.a;
        string memory second = string.concat(
            string.concat('{"auditorUA":"', vm.toString(a.auditorUA), '","auditorKeyVersion":'),
            string.concat(vm.toString(a.auditorKeyVersion), ',"auditorCheck":', vm.toString(a.auditorCheck)),
            string.concat(',"secondAuditorUA":"', vm.toString(a.secondAuditorUA), '","secondAuditorKeyVersion":'),
            string.concat(
                vm.toString(a.secondAuditorKeyVersion), ',"vNetSecondAuditor":', hexJson(a.vNetSecondAuditor)
            ),
            string.concat(',"uTax":', hexJson(a.uTax), ',"openingSecondAuditor":', openingJson(a.openingSecondAuditor)),
            "}"
        );
        return typedDigest(
            address(tok),
            "UAPqzPayWithTaxSecondAuditor",
            '{"name":"from","type":"bytes32"},{"name":"args","type":"PqzPayWithTaxArgs"},{"name":"second","type":"PqzTaxSecondAuditorArgs"},{"name":"proof","type":"bytes"},{"name":"accHint","type":"bytes"}',
            string.concat(",", T_ARGS, ",", T_SECOND),
            _msgOf(
                u,
                string.concat(
                    '"args":', payJson(k.t), ',"second":', second, ',"proof":', hexJson(PROOF), ',"accHint":"0x"'
                )
            )
        );
    }

    function _relay(MetaTxLib.UAEnvelope memory u, Pay2 memory k, IUARegistry.UASig memory s, bytes4 err)
        internal
        returns (bytes32)
    {
        if (err != 0) vm.expectRevert(err);
        return IPqzSecondAuditorTaxSigned(address(tok))
            .mtxConfidentialPayWithTaxSecondAuditor(u, k.t, k.a, PROOF, _pqAuth(), "", s, noVerdict());
    }

    /// The signed entry: the wallet's digest from the JSON of the types, each field of C's in it, an unbound relayer and fee
    /// recipient read as 0, and the statement bound to the envelope.
    function test_signedEntry_andItsFields() public {
        MetaTxLib.UAEnvelope memory u = _envOf(false);
        Pay2 memory k = _pay2(false, true, true, 1);
        IUARegistry.UASig memory s = _sig(_outer(u, k), false);
        (u.relayer, u.feeRecipient) = (address(0xD1), address(0xD2));
        for (uint256 i; i < 8; ++i) {
            Pay2 memory c = _pay2(false, true, true, 1);
            if (i == 0) c.a.secondAuditorUA = more[7];
            else if (i == 1) c.a.secondAuditorKeyVersion = 1;
            else if (i == 2) c.a.auditorKeyVersion = 1;
            else if (i == 3) c.a.auditorCheck = 1;
            else if (i == 4) c.a.vNetSecondAuditor[7] ^= 0x01;
            else if (i == 5) c.a.uTax = hex"00";
            else if (i == 6) c.a.openingSecondAuditor.x25519Eph = bytes32(uint256(1));
            else c.t.payId = 0;
            _relay(u, c, s, IMetaTx.MetaTxBadSignature.selector);
        }
        bytes32 b = tok.envelopeBinding(
            MetaTxLib.UAMetaTransaction(
                u.from, "", u.batch, u.nonce, u.validUntil, u.mode, u.relayer, u.fee, u.feeRecipient
            )
        );
        bytes memory st = _stmt2(k, 0, keccak256(abi.encode(b, uint8(1))));
        assertEq(_x().taxSecondAuditorStatement(k.t, k.a, b), st, "the envelope's statement");
        vm.expectCall(PQZ, abi.encodePacked(uint8(19), uint32(st.length), st, PROOF));
        _landed(k, _relay(u, k, s, 0));
        assertEq(tok.mtxNonce(u.from, u.batch), 1);
    }

    /// The direct calldata relayed at fee 0; it and its signed twin in no batch, and the twin no inner call.
    function test_executeAndBatch() public {
        MetaTxLib.UAEnvelope memory u = _envOf(false);
        MetaTxLib.UAMetaTransaction memory m;
        (m.from, m.batch, m.validUntil) = (u.from, u.batch, u.validUntil);
        Pay2 memory k = _pay2(false, true, true, 1);
        m.data = abi.encodeCall(
            IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor, (k.t, k.a, PROOF, _pqAuth(), "", noVerdict())
        );
        tok.mtxExecute(m, _sig(tok.mtxDigest(m), false));
        assertEq(_sa().secondAuditorEntryCount(cAud), 1);
        m.nonce = 1;
        _notInABatch(m, IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor.selector);
        m.data = abi.encodeCall(
            IPqzSecondAuditorTaxSigned.mtxConfidentialPayWithTaxSecondAuditor,
            (u, k.t, k.a, PROOF, _pqAuth(), "", _pqAuth(), noVerdict())
        );
        bytes4 twin = IPqzSecondAuditorTaxSigned.mtxConfidentialPayWithTaxSecondAuditor.selector;
        assertEq(bytes32(twin), bytes32(bytes4(0xc3d68f42)), "the layer's");
        _notInABatch(m, twin);
        IUARegistry.UASig memory s = _sig(tok.mtxDigest(m), false);
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MtxSelectorNotAllowed.selector, twin));
        tok.mtxExecute(m, s);
    }

    function _notInABatch(MetaTxLib.UAMetaTransaction memory m, bytes4 sel) internal {
        MetaTxLib.UAMetaTransaction[] memory ms = new MetaTxLib.UAMetaTransaction[](1);
        IUARegistry.UASig[] memory ss = new IUARegistry.UASig[](1);
        (ms[0], ss[0]) = (m, _sig(tok.mtxDigest(m), false));
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MtxNotBatchable.selector, sel));
        tok.mtxBatch(ms, ss);
    }

    // ------------------------------------------------------------------ the token's own rules (row 23)

    /// The twin's refusals by the same errors, before the proof: a frozen sender, `shieldIn` payer, beneficiary, tax account and
    /// fee payee, a paused token, an expired call, an unknown class and terms not in force; a frozen C lands.
    function test_theTwinsRefusals() public {
        Pay2 memory k = _pay2(false, true, true, 1);
        k.t.beneficiaryUA = more[7];
        bytes4 f = IRegulatedToken.Frozen.selector;
        bytes4 r = IRegulatedToken.FeeRecipientFrozen.selector;
        _whenFrozen(k, alice, _err(f, alice));
        _whenFrozen(k, more[7], _err(r, more[7]));
        _whenFrozen(k, carol, _err(r, carol));
        _whenFrozen(k, feeUA, _err(r, feeUA));
        k.t.shieldIn = 1;
        _whenFrozen(k, MetaTxLib.pad(address(this)), _err(f, MetaTxLib.pad(address(this))));
        k.t.shieldIn = 0;
        uint256 id = vm.snapshotState();
        _pause();
        _no(k, abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, uint64(block.timestamp + 1 days)));
        vm.revertToState(id);
        uint256 until = k.t.validUntilBlock;
        k.t.validUntilBlock = block.number - 1;
        _no(k, abi.encodeWithSelector(IPqzToken.Expired.selector, block.number - 1));
        (k.t.validUntilBlock, k.t.taxClass) = (until, 9);
        _no(k, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, uint8(9)));
        (k.t.taxClass, k.t.minAmt) = (1, 11);
        _no(k, _err(IConfidentialTax.TaxTermsMismatch.selector));
        vm.expectRevert(IConfidentialTax.TaxTermsMismatch.selector); // the view reads the terms as the entry does
        _x().taxSecondAuditorStatement(k.t, k.a, 0);
        k.t.minAmt = 10;
        k.t.beneficiaryUA = 0;
        _freeze(cAud);
        _freeze(bob); // the payee is not read, as in the twin
        _send(k);
    }

    function test_feature23_off_refused() public {
        bytes32 c = EnvKit.codeUidOf(address(tok));
        bytes32 ref = _send(_pay2(false, false, true, 1));
        vm.prank(ownerA);
        tok.disableFeature(GovernanceBits.TAX, c);
        Pay2 memory k = _pay2(false, false, true, 2);
        (k.t.taxClass, k.t.validUntilBlock) = (9, 0);
        _no(k, abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, GovernanceBits.TAX));
        (address main,,,) = _x().secondAuditorTaxedEntry(ref);
        assertTrue(main != address(0), "a landed one stays readable");
    }

    /// `shieldIn` enters, the public fee leaves to the beneficiary, and the twin's event names both blobs.
    function test_shieldInAndTheFee() public {
        Pay2 memory k = _pay2(false, true, true, 1);
        (k.t.shieldIn, k.t.beneficiaryUA) = (7, more[7]);
        _pub(address(this), 7 * SCALE);
        uint256 total = tok.totalShielded();
        vm.recordLogs();
        bytes32 ref = _send(k);
        Vm.Log[] memory l = vm.getRecordedLogs();
        assertEq(tok.totalShielded(), total + 7 - 3);
        assertEq(tok.balanceOf(MetaTxLib.SHIELD_POOL), tok.totalShielded() * SCALE);
        assertEq(tok.balanceOfUA(more[7]), 3 * SCALE, "the fee");
        (address main,, IPqzTaxedPayment.TaxedBlobView memory v,) = _x().secondAuditorTaxedEntry(ref);
        uint256 n_;
        for (uint256 i; i < l.length; ++i) {
            if (l[i].topics[0] != IPqzTaxedPayment.ConfidentialPaymentTaxed.selector) continue;
            ++n_;
            assertEq(abi.encode(l[i].topics[1], l[i].topics[2], l[i].topics[3]), abi.encode(ref, alice, bob));
            assertEq(
                l[i].data, abi.encode(carol, feeUA, more[7], uint256(3), uint64(0), PAY_ID, uint8(1), main, v.other)
            );
        }
        assertEq(n_, 1, "one event");
    }

    // ------------------------------------------------------------------ what the state keeps of the landing

    /// The versions of the words and the fee of the landing, after the words and the fee have moved.
    function test_theWordsOfTheLanding() public {
        bytes32 c = EnvKit.codeUidOf(address(tok));
        Pay2 memory k = _pay2(false, true, true, 1);
        k.t.beneficiaryUA = more[7];
        bytes32 a_ = _send(k);
        vm.startPrank(issuer);
        _t().setConfTaxClass(1, 1, 70_000, 0, false, 0, c);
        _t().setConfMinAmt(9, c);
        vm.stopPrank();
        vm.prank(minter34);
        _t().setConfFeeFloors(9_000, 0, c);
        k = _pay2(false, true, true, 2);
        (k.t.taxRateLo, k.t.taxRateHi, k.t.minAmt, k.t.feeRateLo) = (70_000, 70_000, 9, 9_000);
        bytes32 b_ = _send(k);
        (,,, IPqzTaxedPayment.TaxedLanding memory x) = _x().secondAuditorTaxedEntry(a_);
        (,,, IPqzTaxedPayment.TaxedLanding memory y) = _x().secondAuditorTaxedEntry(b_);
        assertEq(y.termsVersion, x.termsVersion + 1);
        assertEq(y.minAmtVersion, x.minAmtVersion + 1);
        assertEq(y.feeFloorsVersion, x.feeFloorsVersion + 1);
        assertEq(abi.encode(x.fee, y.fee, x.verifierFee), abi.encode(3, 0, 0), "the public fee where there was one");
    }

    function test_theVerifiersFeeOfTheLanding() public {
        (vFee, vFeeMax) = (2, 10);
        _offchain(false, "fee");
        Pay2 memory k = _pay2(false, false, true, 1);
        bytes32 ref = _send(k);
        assertEq(tok.balanceOf(vm.addr(VKEY)), 2 * SCALE);
        bytes32 c = EnvKit.codeUidOf(address(tok));
        vm.prank(ownerA);
        tok.setVerifierFee(5, c);
        (,,, IPqzTaxedPayment.TaxedLanding memory l) = _x().secondAuditorTaxedEntry(ref);
        assertEq(abi.encode(l.verifierFee, l.fee), abi.encode(2, 2), "the landing's, not today's");
    }

    /// The state's auditor of the landing and its flag, after another one took the shared line.
    function test_theNamedAuditorIsKept() public {
        IFactoryToken.TokenConfig memory c = _taxCfg();
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        delete pend[alice];
        _use(factory.createToken(_kind(), 1, abi.encode(c), "aud"));
        bytes32 uid = EnvKit.codeUidOf(address(tok));
        vm.prank(ownerA);
        tok.grantRole(GovernanceBits.AUDITOR, nid(address(0xA0D)), uid);
        Pay2 memory k = _pay2(false, true, true, 1);
        k.a.auditorCheck = 1;
        bytes32 ref = _send(k);
        bytes32 next = _pqzUA(_pk(41), 41);
        vm.prank(address(0xA0D));
        tok.setAuditorUA(next, 1, _pqAuth(), uid);
        k = _pay2(false, true, true, 2);
        k.a.auditorUA = next;
        k.a.auditorCheck = 1;
        bytes32 later = _send(k);
        (,, IPqzTaxedPayment.TaxedBlobView memory v,) = _x().secondAuditorTaxedEntry(ref);
        assertEq(abi.encode(v.auditorUA, v.auditorCheck), abi.encode(aud, 1));
        (,, v,) = _x().secondAuditorTaxedEntry(later);
        assertEq(abi.encode(v.auditorUA, v.auditorEpoch), abi.encode(next, 1));
    }

    function _whenFrozen(Pay2 memory k, bytes32 who, bytes memory err) internal {
        uint256 id = vm.snapshotState();
        _freeze(who);
        _no(k, err);
        vm.revertToState(id);
    }
}

/// Kind 12, with the token's own deny list (bit 9).
contract PqzSecondAuditorTax12Test is PqzSecondAuditorTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _lists() internal pure override returns (bool) {
        return true;
    }
}

/// Kind 13, with the registry's deny mask (bit 28 `KYC`).
contract PqzSecondAuditorTax13Test is PqzSecondAuditorTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }
}
