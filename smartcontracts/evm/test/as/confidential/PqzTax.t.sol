// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {PqzTaxFixture} from "./PqzTaxFixture.sol";
import {TaxLanding} from "../helpers/TaxLanding.sol";
import {noVerdict} from "../../pqz/helpers/PqzVerdicts.sol";
import {PqzOrigin} from "../../pqz/helpers/PqzOrigin.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {
    n,
    h,
    ecdsa,
    TYPED_OPS,
    VM,
    checkRow,
    onChain,
    domainField,
    msgField,
    rowEnvelope2
} from "../../metatx/NamedEntry.t.sol";
import {typedDigest, hexJson} from "../../zether/ZetherTyped.t.sol";
import {openingJson} from "../../pqz/PqzTyped.t.sol";
import {UACall} from "../../ua/UACall.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzTaxLib} from "../../../src/pqz/PqzTaxLib.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {POOL_SINK} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {IConfidentialTax, IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {PqzNamed, T_NAMED} from "../../pqz/helpers/PqzNamed.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;
using PqzNamed for IPqzTaxedPayment;

/// The enveloped form alone, so `abi.encodeCall` can name it.
interface IPayWithTaxSigned {
    function mtxConfidentialPayWithTax(
        MetaTxLib.UAEnvelope calldata e,
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IUARegistry.UASig calldata auth,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32);
}

// The argument struct's members in a wallet's JSON of the types.
string constant T_ARGS = '"PqzPayWithTaxArgs":[{"name":"p","type":"uint64"},{"name":"validUntilBlock","type":"uint256"},{"name":"shieldIn","type":"uint256"},{"name":"fromUA","type":"bytes32"},{"name":"keyVersion","type":"uint64"},{"name":"beneficiaryUA","type":"bytes32"},{"name":"salt","type":"bytes16"},{"name":"ownTag","type":"bytes32"},{"name":"vFrom","type":"bytes"},{"name":"uFrom","type":"bytes"},{"name":"sealedMemo","type":"bytes"},{"name":"payee","type":"bytes32"},{"name":"taxAccount","type":"bytes32"},{"name":"feePayee","type":"bytes32"},{"name":"taxClass","type":"uint8"},{"name":"taxRateLo","type":"uint32"},{"name":"taxFloor","type":"uint64"},{"name":"taxRateHi","type":"uint32"},{"name":"taxCap","type":"uint64"},{"name":"minAmt","type":"uint64"},{"name":"feeRateLo","type":"uint32"},{"name":"feeFloor","type":"uint64"},{"name":"payId","type":"bytes32"},{"name":"envelopePayee","type":"bytes"},{"name":"kemVersionPayee","type":"uint64"},{"name":"envelopeTax","type":"bytes"},{"name":"kemVersionTax","type":"uint64"},{"name":"sealedRef","type":"bytes"},{"name":"uPay","type":"bytes"},{"name":"vNet","type":"bytes"},{"name":"vTax","type":"bytes"},{"name":"vNetAuditor","type":"bytes"},{"name":"vTaxAuditor","type":"bytes"},{"name":"uFee","type":"bytes"},{"name":"vFee","type":"bytes"},{"name":"vFeeAuditor","type":"bytes"},{"name":"openingPayee","type":"PqzOpening"},{"name":"openingTax","type":"PqzOpening"},{"name":"openingAuditor","type":"PqzOpening"},{"name":"openingFeePayee","type":"PqzOpening"},{"name":"openingFeeAuditor","type":"PqzOpening"}],'
    '"PqzOpening":[{"name":"mlkemCt","type":"bytes"},{"name":"x25519Eph","type":"bytes32"},{"name":"sealedSeed","type":"bytes"}]';

/// The wallet's JSON of the argument struct.
function payJson(IPqzTaxedPayment.PqzPayWithTaxArgs memory t) pure returns (string memory) {
    return string.concat(
        string.concat(
            '{"p":',
            n(t.p),
            ',"validUntilBlock":',
            n(t.validUntilBlock),
            ',"shieldIn":',
            n(t.shieldIn),
            ',"fromUA":',
            h(t.fromUA),
            ',"keyVersion":',
            n(t.keyVersion),
            ',"beneficiaryUA":',
            h(t.beneficiaryUA),
            ',"salt":',
            hexJson(abi.encodePacked(t.salt)),
            ',"ownTag":',
            h(t.ownTag)
        ),
        string.concat(
            ',"vFrom":',
            hexJson(t.vFrom),
            ',"uFrom":',
            hexJson(t.uFrom),
            ',"sealedMemo":',
            hexJson(t.sealedMemo),
            ',"payee":',
            h(t.payee),
            ',"taxAccount":',
            h(t.taxAccount),
            ',"feePayee":',
            h(t.feePayee),
            ',"taxClass":',
            n(t.taxClass),
            ',"taxRateLo":',
            n(t.taxRateLo)
        ),
        string.concat(
            ',"taxFloor":',
            n(t.taxFloor),
            ',"taxRateHi":',
            n(t.taxRateHi),
            ',"taxCap":',
            n(t.taxCap),
            ',"minAmt":',
            n(t.minAmt),
            ',"feeRateLo":',
            n(t.feeRateLo),
            ',"feeFloor":',
            n(t.feeFloor),
            ',"payId":',
            h(t.payId),
            ',"envelopePayee":',
            hexJson(t.envelopePayee)
        ),
        string.concat(
            ',"kemVersionPayee":',
            n(t.kemVersionPayee),
            ',"envelopeTax":',
            hexJson(t.envelopeTax),
            ',"kemVersionTax":',
            n(t.kemVersionTax),
            ',"sealedRef":',
            hexJson(t.sealedRef),
            ',"uPay":',
            hexJson(t.uPay),
            ',"vNet":',
            hexJson(t.vNet),
            ',"vTax":',
            hexJson(t.vTax),
            ',"vNetAuditor":',
            hexJson(t.vNetAuditor)
        ),
        string.concat(
            ',"vTaxAuditor":',
            hexJson(t.vTaxAuditor),
            ',"uFee":',
            hexJson(t.uFee),
            ',"vFee":',
            hexJson(t.vFee),
            ',"vFeeAuditor":',
            hexJson(t.vFeeAuditor),
            ',"openingPayee":',
            openingJson(t.openingPayee),
            ',"openingTax":',
            openingJson(t.openingTax),
            ',"openingAuditor":',
            openingJson(t.openingAuditor),
            ',"openingFeePayee":',
            openingJson(t.openingFeePayee)
        ),
        string.concat(',"openingFeeAuditor":', openingJson(t.openingFeeAuditor)),
        "}"
    );
}

/// The taxed confidential payment (PTX-0009, PTX-0011, PTX-0016, PTX-0030 to PTX-0035) on kinds 12 and 13. UNAUDITED.
abstract contract PqzTaxBase is PqzTaxFixture, TaxLanding {
    // ------------------------------------------------------------------ the words of the landing (PFS-0011)

    function _landingToken() internal view override returns (address, address) {
        return (address(tok), address(factory));
    }

    function _landingWords(Words w_, bool retire) internal override {
        uint32 d = uint32(w_);
        if (retire) return _retire(1);
        bytes32 c = _uid();
        vm.startPrank(issuer);
        _t().setConfTaxClass(1, 1, [uint32(80_000), 70_000, 90_000][d], 0, false, 0, c);
        _t().setConfMinAmt([uint64(10), 9, 11][d], c);
        vm.stopPrank();
        vm.prank(minter34);
        _t().setConfFeeFloors([uint32(10_000), 9_000, 11_000][d], 0, c);
    }

    function _landTaxed(uint256 i, bool feeLeg) internal override returns (bytes32 ref, bytes memory words) {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, feeLeg, true, i + 1);
        ref = _land(t);
        words = abi.encode(t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap, t.minAmt, t.feeRateLo, t.feeFloor);
    }

    function _landingOf(bytes32 ref) internal view override returns (uint16[3] memory) {
        (,, IPqzTaxedPayment.TaxedLanding memory l) = _tax().taxedEntry(ref);
        return [l.termsVersion, l.minAmtVersion, l.feeFloorsVersion];
    }

    // ------------------------------------------------------------------ landing, on every form

    /// Every object of `t` read back from state after it landed as `ref`: the blobs byte for byte (`_mainRef`, `_feeRef`), the
    /// record on both, one pending slot per leg, the built readers, the sender's debit.
    function _checkLanded(IPqzTaxedPayment.PqzPayWithTaxArgs memory t, bytes32 ref) internal view {
        (address main, IPqzTaxedPayment.TaxedBlobView memory v,) = _tax().taxedEntry(ref);
        bool a_ = t.vNetAuditor.length != 0;
        bool f = t.feePayee != 0;
        assertEq(_read(main), _mainRef(t), "the main blob");
        assertEq(tok.pqzEntryBlob(ref), _mainRef(t), "pqzEntryBlob");
        assertEq(tok.transferCiphertextHash(ref), keccak256(_rRef(t)), "R by the built reader");
        assertEq(
            tok.transferEntry(ref),
            dMode == 1 ? bytes.concat(keccak256(_rRef(t)), t.salt, t.sealedMemo) : _rRef(t),
            "transferEntry"
        );
        assertEq(abi.encode(v), abi.encode(_tax().taxedBlob(main)), "taxedEntry is taxedBlob of the main blob");
        assertEq(v.part, 1);
        assertEq(abi.encode(v.opening, v.auditorOn, v.feeLeg), abi.encode(t.uFrom.length != 0, a_, f), "the form");
        assertEq(
            abi.encode(v.envelope0, v.envelope1, v.sealedRef),
            abi.encode(t.envelopePayee.length != 0, t.envelopeTax.length != 0, t.sealedRef.length != 0),
            "the reference"
        );
        assertEq(v.taxClass, t.taxClass);
        assertEq(v.auditorUA, a_ ? aud : bytes32(0), "the auditor of the landing");
        assertEq(v.other != address(0), f, "a fee blob with a fee leg only");
        uint256 vAt = 16 + PqzCt.PKP;
        _slot(t.payee, main, 16, vAt);
        _slot(t.taxAccount, main, 16, vAt + 32 + PqzCt.VP * (a_ ? 2 : 1));
        uint256 k = tok.pqzAccount(t.fromUA, t.keyVersion).sendCounter - 1;
        PqzOrigin.check(main, address(tok), _uid(), ref, 1, t.fromUA, k, true);
        if (f) PqzOrigin.check(v.other, address(tok), _uid(), ref, 1, t.fromUA, k, false);
        if (!f) return;
        assertEq(_read(v.other), _feeRef(t), "the fee blob");
        _slot(t.feePayee, v.other, 0, PqzCt.PKP);
        IPqzTaxedPayment.TaxedBlobView memory b = _tax().taxedBlob(v.other);
        (v.part, v.other) = (2, main);
        assertEq(abi.encode(b), abi.encode(v), "the fee blob's record: part 2, the main blob, all else equal");
    }

    /// The registry accepts `alice`'s signature over the `PqzTaxAuth` of `st` in class `cls` and over nothing else, and the
    /// precompile `st` with `PROOF` and nothing else: a payment that lands carried exactly them.
    function _only(bytes memory st, uint8 cls) internal {
        _authOnly(TAX_PURPOSE, _authRef(st, cls));
        _mockOp(16, 0);
        vm.mockCall(PQZ, abi.encodePacked(uint8(16), uint32(st.length), st, PROOF), abi.encode(uint256(1)));
    }

    function _authOnly(bytes32 purpose, bytes32 digest) internal {
        bytes4 sel = IUARegistry.requireAuthorized.selector;
        vm.mockCallRevert(
            address(reg),
            abi.encodeWithSelector(sel, alice),
            abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, alice)
        );
        vm.mockCall(address(reg), abi.encodeWithSelector(sel, alice, purpose, digest), "");
    }

    /// The four forms of the token in force, each with every combination of envelopes or of the reference: the statement view
    /// equals the bytes built here, exactly those are authorized and verified, and every object is in state.
    function _everyForm(bool s) internal {
        for (uint256 i; i < (s ? 8 : 16); ++i) {
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(s, i & 1 != 0, i & 2 != 0, i + 1);
            if (s && i & 4 != 0) t.sealedRef = _blob(77, 80);
            if (!s) _envelopes(t, i & 4 != 0, i & 8 != 0);
            if ((i ^ (i >> 1) ^ (i >> 2)) & 1 != 0) _class2(t); // half of the forms, each `(F, A)` in both classes
            uint256[4] memory n0 = _counts();
            bytes memory st = _stmtRef(t, tok.pqzVerifyConfig().verifierFee, _directWord());
            assertEq(_tax().taxStatement(t, 0), st, "the statement");
            assertEq(st.length, _stLen(s, i & 1 != 0, i & 2 != 0), "PqzSet's length");
            _only(st, t.taxClass);
            bytes32 ref = _land(t);
            _checkLanded(t, ref);
            _afterDebit(alice, s ? t.uFrom : t.uPay, t.vFrom);
            uint256[4] memory m = _counts();
            for (uint256 j; j < 3; ++j) {
                assertEq(m[j], n0[j] + (j < 2 || i & 1 != 0 ? 1 : 0), "one slot per leg");
            }
            assertEq(m[3], n0[3], "none of the sender's");
            assertEq(tok.pqzAcc(alice, 0), accOf[alice], "the sender's acc, from state");
        }
        assertEq(tok.balanceOf(MetaTxLib.SHIELD_POOL), tok.totalShielded() * SCALE, "conservation");
    }

    /// KV-7: the payee, the tax account, the fee payee and the auditor each at a key version of its own: the credits go to those
    /// ledgers and both tails name them.
    function test_keyVersions_perLeg() public {
        bytes32[4] memory who = [bob, carol, feeUA, aud];
        for (uint64 i; i < 4; ++i) {
            (, address ptr, bytes32 kh,) = reg.pqzKeyOf(who[i]);
            vm.mockCall(address(reg), abi.encodeCall(IUARegistry.pqzKeyOf, (who[i])), abi.encode(i + 1, ptr, kh, true));
        }
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        // the auditor is signed at its own version 4 (ABS-0001)
        bytes32 ref = _tax().mtxConfidentialPayWithTax(t, aud, 4, 0, PROOF, _pqAuth(), "", noVerdict());
        _checkLanded(t, ref);
        for (uint64 i; i < 3; ++i) {
            assertEq(tok.pqzAccount(who[i], i + 1).pendingCount, 1, "the current version's ledger");
            assertEq(tok.pqzAccount(who[i], 0).pendingCount, 0, "not version 0's");
        }
    }

    function _counts() internal view returns (uint256[4] memory c) {
        c[0] = tok.pqzAccount(bob, 0).pendingCount;
        c[1] = tok.pqzAccount(carol, 0).pendingCount;
        c[2] = tok.pqzAccount(feeUA, 0).pendingCount;
        c[3] = tok.pqzAccount(alice, 0).pendingCount;
    }

    /// CTR-PQZ-0025, CTR-PQZ-0036: a direct call's binding word; the mode's number is 0 for commit-reveal, 1 for BUNDLE.
    function _directWord() internal view returns (bytes32) {
        uint8 mode = dMode == 1 ? 0 : 1;
        if (tok.pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN) {
            return keccak256(
                abi.encode(keccak256("SCAAS-PQZ-DIRECT-MODE-VF-V1"), mode, uint256(tok.pqzVerifyConfig().verifierFee))
            );
        }
        return keccak256(abi.encode(keccak256("SCAAS-PQZ-DIRECT-MODE-V1"), mode));
    }

    function _stLen(bool s, bool f, bool a_) internal pure returns (uint256) {
        uint256[8] memory l = [
            PqzSet.STMT_TRANSFER_TAX_000,
            PqzSet.STMT_TRANSFER_TAX_001,
            PqzSet.STMT_TRANSFER_TAX_010,
            PqzSet.STMT_TRANSFER_TAX_011,
            PqzSet.STMT_TRANSFER_TAX_100,
            PqzSet.STMT_TRANSFER_TAX_101,
            PqzSet.STMT_TRANSFER_TAX_110,
            PqzSet.STMT_TRANSFER_TAX_111
        ];
        return l[(s ? 4 : 0) + (f ? 2 : 0) + (a_ ? 1 : 0)];
    }

    /// PTX-0033 step 6, PTX-0034 (`test_statementView_equalsVerified`, `test_blob_layout`, `test_taxedBlob_record`,
    /// `test_tail_onEveryForm`, `test_builtReaders_onTaxedEntry`, `test_credits_oneSlotPerLeg` of the plan) on a `PRECOMPILE`
    /// token.
    function test_everyForm_precompile() public {
        assertEq(_tax().proofSystemIdTax(), PqzSet.PQZL_TAX_ID);
        _everyForm(false);
    }

    /// The same on a commit-reveal token: the memo in state and in `memoHash`.
    function test_everyForm_compact() public {
        dMode = 1;
        _fresh("compact");
        _everyForm(false);
    }

    /// The same on an `OFFCHAIN` token without the opening, a verifier fee in word 8 and in the binding.
    function test_everyForm_offchain() public {
        (vFee, vFeeMax) = (2, 10);
        _useOffchain(false, "off");
        assertEq(_tax().proofSystemIdTax(), PqzSet.PQZL_TAX_ID);
        _everyForm(false);
    }

    function test_everyForm_opening() public {
        dMode = 1;
        _useOffchain(true, "open");
        assertEq(_tax().proofSystemIdTax(), PqzSet.PQZL_TAX_SPLIT_ID);
        _everyForm(true);
    }

    function _landWith(
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t,
        bytes memory proof,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (IPqzToken.DebitRecordView memory) {
        uint64 k = tok.pqzAccount(alice, 0).sendCounter;
        _tax().mtxConfidentialPayWithTax(t, proof, _pqAuth(), "", v);
        return tok.pqzDebitRecord(alice, k);
    }

    /// CTR-PQZ-0082: a taxed payment leaves its proof's hash in the debit's record, on a `PRECOMPILE`, a `PROOF` and a `HASH`
    /// token; the last takes it with the proof or without it.
    function test_proofHash_everyToken() public {
        assertEq(_landWith(_pay(false, true, true, 1), PROOF, noVerdict()).proofHash, keccak256(PROOF), "PRECOMPILE");
        for (uint8 carry; carry < 2; ++carry) {
            pCarry = carry;
            _useOffchain(false, bytes32(uint256(0xCA00) + carry));
            IPqzTaxedPayment x = _tax();
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
            IPqzToken.PqzSignedVerdict memory v = _verdictOf(t, 0);
            uint256 snap = vm.snapshotState();
            IPqzToken.DebitRecordView memory a = _landWith(t, PROOF, v);
            assertEq(a.proofHash, keccak256(PROOF), "with the proof");
            vm.revertToState(snap);
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(4)));
            x.mtxConfidentialPayWithTax(t, hex"0bad", _pqAuth(), "", v);
            if (carry == 0) {
                vm.expectRevert(IPqzToken.PqzProofMissing.selector);
                x.mtxConfidentialPayWithTax(t, "", _pqAuth(), "", v);
            } else {
                assertEq(abi.encode(_landWith(t, "", v)), abi.encode(a), "without it: one record");
            }
        }
    }

    /// `memoHash` with the openings is `keccak256(memo ‖ ownTag ‖ keccak256(O_payee ‖ O_tax ‖ O_aud ‖ O_fee ‖ O_audF))` in blob
    /// order: each opening swapped with its neighbour gives another word.
    function test_memoHash_openingsInBlobOrder() public {
        _useOffchain(true, "openings");
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(true, true, true, 1);
        bytes32 want = keccak256(
            bytes.concat(
                OWN_TAG,
                keccak256(
                    bytes.concat(
                        _openRef(_opening(120)),
                        _openRef(_opening(130)),
                        _openRef(_opening(140)),
                        _openRef(_opening(150)),
                        _openRef(_opening(160))
                    )
                )
            )
        );
        assertEq(_wordOf(_tax().taxStatement(t, 0), 19), want);
        (t.openingPayee, t.openingTax) = (t.openingTax, t.openingPayee);
        assertTrue(_wordOf(_tax().taxStatement(t, 0), 19) != want, "payee and tax");
        (t.openingPayee, t.openingTax) = (t.openingTax, t.openingPayee);
        (t.openingTax, t.openingAuditor) = (t.openingAuditor, t.openingTax);
        assertTrue(_wordOf(_tax().taxStatement(t, 0), 19) != want, "tax and auditor");
        (t.openingTax, t.openingAuditor) = (t.openingAuditor, t.openingTax);
        (t.openingFeePayee, t.openingFeeAuditor) = (t.openingFeeAuditor, t.openingFeePayee);
        assertTrue(_wordOf(_tax().taxStatement(t, 0), 19) != want, "fee payee and its auditor");
    }

    /// The four sets' committed statements, byte for byte but the words of the token's own state.
    function test_statementView_vectors() public {
        string memory file = "proof_pqzl_tax.json";
        for (uint256 i; i < 8; ++i) {
            this.vectorRow(file, i);
        }
    }

    /// One row in a frame of its own: the file is megabytes, and the memory of one frame costs its square.
    function vectorRow(string memory file, uint256 i) external {
        uint256 snap = vm.snapshotState();
        string memory r = string.concat(".rows[", vm.toString(i), "]");
        bytes memory st = _vecHex(file, string.concat(r, ".stmt"));
        (bool s, bool f, bool a_) = (i & 4 != 0, i & 2 != 0, i & 1 != 0);
        assertEq(st.length, _stLen(s, f, a_));
        if (s) _useOffchain(true, "vec");
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(s, f, a_, 1);
        uint256 o = 1_024 + PqzCt.PK * (3 + (f ? 1 : 0) + (a_ ? 1 : 0)) + PqzCt.CT;
        (t.uPay, o) = (_slice(st, o, PqzCt.PK), o + PqzCt.PK);
        if (f) (t.uFee, o) = (_slice(st, o, PqzCt.PK), o + PqzCt.PK);
        if (s) (t.uFrom, o) = (_slice(st, o, PqzCt.PK), o + PqzCt.PK);
        (t.vNet, t.vTax, o) = (_slice(st, o, PqzCt.V), _slice(st, o + PqzCt.V, PqzCt.V), o + 2 * PqzCt.V);
        if (f) (t.vFee, o) = (_slice(st, o, PqzCt.V), o + PqzCt.V);
        (t.vFrom, o) = (_slice(st, o, PqzCt.V), o + PqzCt.V);
        if (a_) {
            (t.vNetAuditor, t.vTaxAuditor) = (_slice(st, o, PqzCt.V), _slice(st, o + PqzCt.V, PqzCt.V));
            if (f) t.vFeeAuditor = _slice(st, o + 2 * PqzCt.V, PqzCt.V);
        }
        bytes memory got = _tax().taxStatement(t, 0);
        uint256 at = st.length - PqzCt.PK * (1 + (f ? 1 : 0) + (s ? 1 : 0)) - PqzCt.V
            * (3 + (f ? 1 : 0) + (a_ ? (f ? 3 : 2) : 0));
        assertEq(_slice(got, at, st.length - at), _slice(st, at, st.length - at), "the ciphertexts");
        assertEq(_wordOf(got, 0), _wordOf(st, 0), "the op tag");
        assertEq(_wordOf(got, 1), _wordOf(st, 1), "the tax id");
        assertEq(_wordOf(st, 6), 0);
        assertEq(_wordOf(st, 9), 0);
        assertEq(_wordOf(st, 10), 0);
        assertEq(uint256(_wordOf(st, 14)), a_ ? 1 : 0, "auditorOn");
        assertEq(_wordOf(st, 22) != 0, f, "word 22 the fee payee");
        vm.revertToState(snap);
    }

    // ------------------------------------------------------------------ the typed structs (PTX-0030, PTX-0032)

    string internal constant BLOCK =
        "bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 envHash";

    string internal constant NAMED = ",bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck";

    /// `PqzTaxAuth` is `PqzAuth`'s fields from `op` to `memoHash` letter for letter, then the block words with the types of the
    /// call's own parameters, `taxClass`, `bodyHash`, `proofHash`, and as in `PqzAuth` the named auditor last (ABS-0010).
    function test_PqzTaxAuthTypehashIsPinned() public view {
        string memory head =
            "uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash";
        assertEq(
            PqzCore.AUTH_TYPEHASH,
            keccak256(bytes(string.concat("PqzAuth(", head, ",bytes32 bodyHash,bytes32 proofHash", NAMED, ")"))),
            "PqzAuth's own part"
        );
        assertEq(
            PqzTaxLib.TAX_AUTH_TYPEHASH,
            keccak256(
                bytes(
                    string.concat(
                        "PqzTaxAuth(",
                        head,
                        ",",
                        BLOCK,
                        ",uint8 taxClass,bytes32 bodyHash,bytes32 proofHash",
                        NAMED,
                        ")"
                    )
                )
            )
        );
        assertEq(PqzTaxLib.TAX_AUTH_TYPEHASH, 0x9f10be21d01606aea342a2980812596bdc608471da442c10fe8293b594686a75);
        assertEq(
            VM.parseJsonBytes32(vm.readFile(TYPED_OPS), ".ops.UAPqzPayWithTax.typehash"),
            0x0fd8c4d657ff0dbfb55c40f310f458fc47439b1ec48bda35765e95e293a7934d,
            "UAPqzPayWithTax"
        );
        assertEq(PqzTaxLib.PURPOSE_PQZ_TAX_AUTH, TAX_PURPOSE);
        assertEq(PqzTaxLib.PURPOSE_PQZ_TAX_AUTH, 0xed1a6b04677b238a03aaea014ee81c566b426b13e88e7e08285818b1d4359a40);
    }

    /// The envelope signer's digest over `UAPqzPayWithTax` as a wallet computes it from the JSON.
    function _outer(MetaTxLib.UAEnvelope memory u, IPqzTaxedPayment.PqzPayWithTaxArgs memory t)
        internal
        view
        returns (bytes32)
    {
        return typedDigest(
            address(tok),
            "UAPqzPayWithTax",
            _argFields(true, "PqzPayWithTaxArgs", T_NAMED),
            string.concat(",", T_ARGS),
            _msgOf(u, _argMsg(payJson(t), PqzNamed.json(PqzNamed.aud(address(tok), t)), PROOF, ""))
        );
    }

    function _signed(
        MetaTxLib.UAEnvelope memory u,
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t,
        IUARegistry.UASig memory sig
    ) internal {
        IPqzToken.PqzSignedVerdict memory v = _verdictOf(t, _uaBindingOf(tok, u));
        _signedAs(u, t, PqzNamed.aud(address(tok), t), sig, v);
    }

    function _signedAs(
        MetaTxLib.UAEnvelope memory u,
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t,
        bytes32 a,
        IUARegistry.UASig memory sig,
        IPqzToken.PqzSignedVerdict memory v
    ) private {
        IPayWithTaxSigned x = IPayWithTaxSigned(address(tok));
        x.mtxConfidentialPayWithTax(u, t, a, 0, 0, PROOF, _pqAuth(), "", sig, v);
    }

    /// PTX-0030 (`test_direct_and_relayed_sameCalldata`, `test_relayed_feeZero`): the enveloped form at an outer fee of 0 lands
    /// over the statement of its envelope's binding; the same call's data is an inner call of `mtxExecute`.
    function test_enveloped_feeZero_lands() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        _class2(t);
        MetaTxLib.UAEnvelope memory u = _envOf(false);
        bytes32 word = keccak256(abi.encode(_uaBindingOf(tok, u), uint8(1)));
        bytes memory st = _stmtRef(t, 0, word);
        assertEq(_tax().taxStatement(t, _uaBindingOf(tok, u)), st);
        _only(st, 2);
        _signed(u, t, _sig(_outer(u, t), false));
        assertEq(tok.pqzAccount(alice, 0).sendCounter, 1);

        vm.clearMockedCalls();
        _mockOp(16, 1);
        (bytes memory valid,) = _mockMlDsa();
        valid;
        t = _pay(false, true, true, 2);
        MetaTxLib.UAMetaTransaction memory m;
        (m.from, m.batch, m.nonce, m.validUntil) = (u.from, u.batch, 1, u.validUntil);
        m.data = abi.encodeCall(
            IPqzTaxedPayment.mtxConfidentialPayWithTax,
            (t, PqzNamed.aud(address(tok), t), 0, 0, PROOF, _pqAuth(), "", noVerdict())
        );
        tok.mtxExecute(m, _uaSig(ecdsa(PK, tok.mtxDigest(m))));
        assertEq(tok.pqzAccount(alice, 0).sendCounter, 2, "the direct calldata, relayed");
        MetaTxLib.UAMetaTransaction[] memory ms = new MetaTxLib.UAMetaTransaction[](1);
        IUARegistry.UASig[] memory sigs = new IUARegistry.UASig[](1);
        m.nonce = 2;
        (ms[0], sigs[0]) = (m, _uaSig(ecdsa(PK, tok.mtxDigest(m))));
        vm.expectRevert(
            abi.encodeWithSelector(
                IMetaTx.MtxNotBatchable.selector, IPqzTaxedPayment.mtxConfidentialPayWithTax.selector
            )
        );
        tok.mtxBatch(ms, sigs);
        m.data = abi.encodeCall(
            IPayWithTaxSigned.mtxConfidentialPayWithTax,
            (u, t, PqzNamed.aud(address(tok), t), 0, 0, PROOF, _pqAuth(), "", _pqAuth(), noVerdict())
        );
        (ms[0], sigs[0]) = (m, _uaSig(ecdsa(PK, tok.mtxDigest(m))));
        vm.expectRevert(
            abi.encodeWithSelector(
                IMetaTx.MtxNotBatchable.selector, IPayWithTaxSigned.mtxConfidentialPayWithTax.selector
            )
        );
        tok.mtxBatch(ms, sigs);
    }

    /// PTX-0030, the other signer kind: a registered (derived) UA signs the envelope. The registry is asked for `from`, the
    /// metatx purpose and the digest of the named struct, and for nothing else: another digest is `UAUnauthorized(from)` with
    /// the nonce unused. The direct calldata relayed by the same UA lands too (`_uaAllowed`).
    function test_derivedEnvelopeSigner() public {
        bytes32 did = _mldsaUA(98);
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        MetaTxLib.UAEnvelope memory u = _envOf(false);
        u.from = did;
        bytes4 sel = IUARegistry.requireAuthorized.selector;
        bytes memory err = abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, did);
        vm.mockCallRevert(address(reg), abi.encodeWithSelector(sel, did), err);
        vm.mockCall(address(reg), abi.encodeWithSelector(sel, did, UAKinds.PURPOSE_METATX, _outer(u, t)), "");
        t.taxClass = 2;
        vm.expectRevert(err);
        this.signed_(u, t, _pqAuth());
        assertEq(tok.mtxNonce(did, u.batch), 0, "the nonce is unused");
        t.taxClass = 1;
        this.signed_(u, t, _pqAuth());
        assertEq(tok.mtxNonce(did, u.batch), 1);
        assertEq(tok.pqzAccount(alice, 0).sendCounter, 1);

        t = _pay(false, true, true, 2);
        MetaTxLib.UAMetaTransaction memory m;
        (m.from, m.batch, m.nonce, m.validUntil) = (did, u.batch, 1, u.validUntil);
        m.data = abi.encodeCall(
            IPqzTaxedPayment.mtxConfidentialPayWithTax,
            (t, PqzNamed.aud(address(tok), t), 0, 0, PROOF, _pqAuth(), "", noVerdict())
        );
        vm.mockCall(address(reg), abi.encodeWithSelector(sel, did, UAKinds.PURPOSE_METATX, tok.mtxDigest(m)), "");
        tok.mtxExecute(m, _pqAuth());
        assertEq(tok.pqzAccount(alice, 0).sendCounter, 2, "the direct calldata, relayed");
    }

    /// PTX-0030 (`test_outerStruct_bound`): one field of the outer struct changed after signing is refused at the envelope
    /// signer's own check, before anything of the payment; the unchanged call lands.
    function test_outerStruct_bound() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        MetaTxLib.UAEnvelope memory u = _envOf(false);
        IUARegistry.UASig memory sig = _sig(_outer(u, t), false);
        bytes32 before = _state();
        bytes memory err = abi.encodeWithSelector(IMetaTx.MetaTxBadSignature.selector);
        t.taxClass = 2;
        vm.expectRevert(err);
        this.signed_(u, t, sig);
        t.taxClass = 1;
        t.payId = bytes32(uint256(1));
        vm.expectRevert(err);
        this.signed_(u, t, sig);
        t.payId = PAY_ID;
        t.vFeeAuditor[5] ^= 0x01;
        vm.expectRevert(err);
        this.signed_(u, t, sig);
        t.vFeeAuditor[5] ^= 0x01;
        // ABS-0010: the auditor, its key version, the flag
        vm.expectRevert(err);
        this.named_(u, t, aud ^ bytes32(uint256(1)), 0, 0, sig);
        vm.expectRevert(err);
        this.named_(u, t, aud, 1, 0, sig);
        vm.expectRevert(err);
        this.named_(u, t, aud, 0, 1, sig);
        u.fee = 1;
        vm.expectRevert();
        this.signed_(u, t, sig);
        u.fee = 0;
        assertEq(_state(), before, "nothing moved");
        // the unbound relayer and fee recipient are zeroed in the digest: the signature still counts
        (u.relayer, u.feeRecipient) = (address(0xBAD), address(0xBAD2));
        this.signed_(u, t, sig);
        assertEq(tok.pqzAccount(alice, 0).sendCounter, 1);
    }

    function signed_(
        MetaTxLib.UAEnvelope memory u,
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t,
        IUARegistry.UASig memory sig
    ) external {
        named_(u, t, PqzNamed.aud(address(tok), t), 0, 0, sig);
    }

    function named_(
        MetaTxLib.UAEnvelope memory u,
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t,
        bytes32 auditorUA,
        uint64 version,
        uint8 check,
        IUARegistry.UASig memory sig
    ) public {
        IPayWithTaxSigned(address(tok))
            .mtxConfidentialPayWithTax(u, t, auditorUA, version, check, PROOF, _pqAuth(), "", sig, noVerdict());
    }

    /// The allowlist has the direct form; the enveloped one is no inner call and in no batch.
    function test_selectors() public view {
        (bytes4[] memory s,,) = tok.mtxSelectors();
        bool found;
        for (uint256 i; i < s.length; ++i) {
            assertTrue(s[i] != IPayWithTaxSigned.mtxConfidentialPayWithTax.selector);
            if (s[i] == IPqzTaxedPayment.mtxConfidentialPayWithTax.selector) found = true;
        }
        assertTrue(found);
        assertEq(
            bytes32(IPayWithTaxSigned.mtxConfidentialPayWithTax.selector), bytes32(bytes4(0x21aed76e)), "the layer's"
        );
    }

    /// PTX-0032 (`test_auth_eachBlockWordBound`, `test_auth_wrongPurpose`): the call's words all equal the token's state; the
    /// buyer's signature over the digest with one of the 32 words, the class or a hash changed, or under `PqzAuth`'s purpose,
    /// is `AuthRejected`.
    function test_auth_eachWordBound() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        bytes memory st = _stmtRef(t, 0, _directWord());
        bytes memory err = abi.encodeWithSelector(IPqzToken.AuthRejected.selector);
        for (uint256 i; i < 33; ++i) {
            bytes memory x = _slice(st, 0, st.length);
            x[i == 32 ? 1_024 : 32 * i + 31] ^= 0x01; // the last: the body
            _authOnly(TAX_PURPOSE, _authRef(x, 1));
            _refused(t, err);
        }
        _authOnly(TAX_PURPOSE, _authRef(st, 2));
        _refused(t, err);
        _authOnly(keccak256("scaas.ua.purpose.zether-auth.v1"), _authRef(st, 1));
        _refused(t, err);
        assertEq(UAKinds.PURPOSE_ZETHER_AUTH, keccak256("scaas.ua.purpose.zether-auth.v1"));
        _authOnly(TAX_PURPOSE, _authRef(st, 1));
        IPqzTaxedPayment x_ = _tax(); // ABS-0010: another flag than the signed 0, which the state would pass
        vm.expectRevert(err);
        x_.mtxConfidentialPayWithTax(t, aud, 0, 1, PROOF, _pqAuth(), "", noVerdict());
        _land(t); // control
    }

    /// ABS-0010: the signed key version and flag, neither of them 0, each in its own word of the digest.
    function test_auth_namedVersionAndFlag() public {
        reg.setPqzKey(aud, 1, _pk(92), keccak256(hex"ab"), _pqAuth());
        reg.storePqzPop(aud, 1, hex"ab");
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        bytes memory st = _tax().taxStatement(t, aud, 1, 2, 0);
        IPqzTaxedPayment x = _tax();
        uint8[2][3] memory other = [[uint8(0), 2], [uint8(1), 0], [uint8(2), 1]];
        for (uint256 i; i < 3; ++i) {
            _authOnly(TAX_PURPOSE, _authRef(st, 1, other[i][0], other[i][1]));
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.AuthRejected.selector));
            x.mtxConfidentialPayWithTax(t, aud, 1, 2, PROOF, _pqAuth(), "", noVerdict());
        }
        _authOnly(TAX_PURPOSE, _authRef(st, 1, 1, 2));
        x.mtxConfidentialPayWithTax(t, aud, 1, 2, PROOF, _pqAuth(), "", noVerdict());
    }

    // ------------------------------------------------------------------ the verdict (PTX-0021) and the proof

    function test_proofRejected() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, false, false, 1);
        _mockOp(16, 0);
        _refused(t, abi.encodeWithSelector(IPqzToken.ProofRejected.selector));
        _mockOp(16, 1);
        _land(t);
    }

    /// The verdict carries the tax id of the token's opening flag; the token's own id and the other tax id are
    /// refused.
    function test_verdict_taxId() public {
        for (uint256 k; k < 2; ++k) {
            _useOffchain(k == 1, bytes32(k + 1));
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(k == 1, false, true, 1);
            bytes memory st = _tax().taxStatement(t, 0);
            bytes32[2] memory no = [tok.proofSystemId(), k == 1 ? PqzSet.PQZL_TAX_ID : PqzSet.PQZL_TAX_SPLIT_ID];
            for (uint256 i; i < 2; ++i) {
                IPqzToken.PqzSignedVerdict memory bad = _signTax(st, no[i]);
                vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(2)));
                IPqzTaxedPayment(address(tok)).mtxConfidentialPayWithTax(t, PROOF, _pqAuth(), "", bad);
            }
            _land(t);
        }
    }

    // ------------------------------------------------------------------ the checks in order (PTX-0033), step 1

    /// PTX-0014: feature 23 off refuses the payment before anything else, and leaves what landed readable.
    function test_feature23_off_entryRefused() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, false, true, 1);
        bytes32 ref = _land(t);
        bytes32 c = _uid();
        vm.prank(ownerA);
        tok.disableFeature(GovernanceBits.TAX, c);
        t = _pay(false, false, true, 2);
        (t.taxClass, t.validUntilBlock) = (9, 0);
        _refused(t, abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, GovernanceBits.TAX));
        (, IPqzTaxedPayment.TaxedBlobView memory v,) = _tax().taxedEntry(ref);
        assertEq(v.part, 1);
    }

    /// `ConfTaxNotConfigured` without a live class (none, or every one retired); `ConfTaxClassUnknown`, `ConfTaxClassRetired`
    /// while another is live.
    function test_noClass_paymentRefused() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, false, true, 1);
        t.taxClass = 3;
        _refused(t, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, uint8(3)));
        t.taxClass = 17;
        _refused(t, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, uint8(17)));
        t.taxClass = 1;
        _retire(1);
        _refused(t, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassRetired.selector, uint8(1)));
        _retire(2);
        _refused(t, _err(IConfidentialTax.ConfTaxNotConfigured.selector));
    }

    function test_expired_refused() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, false, true, 1);
        t.validUntilBlock = block.number - 1;
        _refused(t, abi.encodeWithSelector(IPqzToken.Expired.selector, block.number - 1));
        t.validUntilBlock = block.number;
        _land(t);
    }

    /// The hooks of a confidential transfer: the sender frozen or on the list, the pause, the beneficiary's seat, the
    /// `shieldIn` payer.
    function test_regulatedHooks() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, false, true, 1);
        uint256 snap = vm.snapshotState();
        _freeze(alice);
        _refused(t, _err(IRegulatedToken.Frozen.selector, alice));
        vm.revertToState(snap);
        if (_lists()) {
            // the token's own list checks the sender; the registry is not asked about it, as on every built debit
            _attestDenied(alice);
            _refused(t, _deniedErr(alice));
            vm.revertToState(snap);
        }
        uint64 until = _pause();
        _refused(t, abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        vm.revertToState(snap);
        t.beneficiaryUA = more[6];
        _freeze(more[6]);
        _refused(t, _err(IRegulatedToken.FeeRecipientFrozen.selector, more[6]));
        vm.revertToState(snap);
        (t.beneficiaryUA, t.shieldIn) = (0, 1);
        _pub(address(this), SCALE);
        _freeze(nid(address(this)));
        _refused(t, _err(IRegulatedToken.Frozen.selector, nid(address(this))));
        vm.revertToState(snap);
        _land(_pay(false, false, true, 1));
    }

    /// PTX-0033 step 1: the tax account and the fee payee take the fee-leg seat; the payee is not read (CTR-GOV-0017).
    function test_creditSeats() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        bytes32[2] memory seats = [carol, feeUA];
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 2; ++i) {
            _freeze(seats[i]);
            _refused(t, _err(IRegulatedToken.FeeRecipientFrozen.selector, seats[i]));
            vm.revertToState(snap);
            _attestDenied(seats[i]);
            _refused(t, _deniedErr(seats[i]));
            vm.revertToState(snap);
        }
        _freeze(bob);
        _attestDenied(bob);
        _land(t);
    }

    /// PTX-0033 step 1, CTR-AS-0025: the verifier paid by the public fee takes the fee-leg seat; at a fee of 0 it is not read.
    function test_verifierSeat() public {
        for (uint256 i; i < 2; ++i) {
            (vFee, vFeeMax) = (i == 0 ? 2 : 0, 10);
            _useOffchain(false, bytes32(i + 40));
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, false, true, 1);
            uint256 snap = vm.snapshotState();
            _freeze(vA);
            if (i == 0) {
                _refused(t, _err(IRegulatedToken.FeeRecipientFrozen.selector, vA));
                vm.revertToState(snap);
            }
            _land(t);
        }
    }

    // ------------------------------------------------------------------ step 2, the terms in force (PTX-0009)

    /// One rule word of the call off by one, each by its name; the unchanged call lands.
    function test_terms_eachWord() public {
        bytes memory e = _err(IConfidentialTax.TaxTermsMismatch.selector);
        for (uint256 i; i < 7; ++i) {
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
            if (i == 0) t.taxRateLo += 1;
            else if (i == 1) t.taxFloor += 1;
            else if (i == 2) t.taxRateHi -= 1;
            else if (i == 3) t.taxCap += 1;
            else if (i == 4) t.minAmt -= 1;
            else if (i == 5) t.feeRateLo -= 1;
            else t.feeFloor += 1;
            _refused(t, i < 5 ? e : _err(IConfidentialTax.FeeFloorMismatch.selector));
        }
        IPqzTaxedPayment.PqzPayWithTaxArgs memory x = _pay(false, true, true, 1);
        x.taxAccount = more[2];
        _refused(x, abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, carol, more[2]));
        x.taxAccount = 0;
        _refused(x, abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, carol, bytes32(0)));
        x = _pay(false, true, true, 1);
        x.taxClass = 2; // the words of class 1 under class 2's name
        _refused(x, e);
        IPqzTaxedPayment p = _tax();
        vm.expectRevert(e);
        p.taxStatement(x, 0); // the view compares the terms too
        _class2(x);
        bytes32 ref = _land(x);
        (, IPqzTaxedPayment.TaxedBlobView memory v,) = _tax().taxedEntry(ref);
        assertEq(v.taxClass, 2, "the class its buyer named");
    }

    /// A change of the mapping, of a class or of `minAmt` refuses the payment signed before it, whatever the direction; a value
    /// put back lands it again; a pending one counts from its `eta`; the fee floors only with a fee leg.
    function test_termsChanged_refused() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, false, true, 1);
        bytes32 c = _uid();
        bytes memory e = _err(IConfidentialTax.TaxTermsMismatch.selector);
        vm.prank(minter34);
        _t().setTaxAccountOf(bob, more[2], c);
        _refused(t, abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, more[2], carol));
        vm.prank(minter34);
        _t().setTaxAccountOf(bob, 0, c);
        vm.startPrank(issuer);
        _t().setConfMinAmt(9, c);
        vm.stopPrank();
        _refused(t, e);
        vm.prank(issuer);
        _t().setConfMinAmt(10, c);
        vm.mockCall(address(factory), abi.encodeCall(IOpenFactory.noticePeriod, ()), abi.encode(uint64(3 days)));
        vm.prank(issuer);
        _t().setConfTaxClass(1, 1, 90_000, 0, false, 0, c);
        vm.prank(minter34);
        _t().setConfFeeFloors(20_000, 0, c);
        uint256 snap = vm.snapshotState();
        _land(t);
        vm.revertToState(snap);
        vm.warp(block.timestamp + 3 days);
        _refused(t, e);
        (t.taxRateLo, t.taxRateHi) = (90_000, 90_000);
        _land(t); // no fee leg: the floors are not read
        t = _pay(false, true, true, 2);
        (t.taxRateLo, t.taxRateHi) = (90_000, 90_000);
        _refused(t, _err(IConfidentialTax.FeeFloorMismatch.selector));
        t.feeRateLo = 20_000;
        _land(t);
    }

    // ------------------------------------------------------------------ step 3, the parties and their keys

    function test_equalParties_refused() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        bytes4 self = IPqzToken.SelfTransfer.selector;
        t.payee = alice;
        _refused(t, _err(self));
        t.payee = carol;
        _refused(t, _err(IRegulatedToken.TaxRecipientIsPayee.selector));
        (t.payee, t.feePayee) = (bob, alice);
        _refused(t, _err(self));
        bytes32[2] memory dup = [bob, carol];
        for (uint256 i; i < 2; ++i) {
            t.feePayee = dup[i];
            _refused(t, _err(IPqzToken.DuplicateRecipient.selector, dup[i]));
        }
        bytes4 party = IPqzToken.AuditorAsParty.selector;
        t.feePayee = aud;
        _refused(t, _err(party, aud));
        (t.payee, t.feePayee) = (aud, feeUA);
        _refused(t, _err(party, aud));
        t.payee = bob;
        _shieldTo(aud, 5);
        (t.fromUA, t.p) = (aud, 1);
        _refused(t, _err(party, aud));
        (t.fromUA, t.p) = (alice, tok.pqzAccount(alice, 0).pendingCount);
        t.payee = POOL_SINK;
        _refused(t, _err(IPqzPool.PoolSinkReserved.selector));
        t.payee = bob;
        _land(t);
    }

    /// PTX-0008, PTX-0033 step 3: a tax account named auditor after it was set is `AuditorAsParty` with the auditor on. With it
    /// off (an `OPTIONAL` token) no copy exists and the payment lands; its record's epoch and auditor are 0.
    function test_taxAccount_laterAuditor() public {
        IFactoryToken.TokenConfig memory c = _taxCfg();
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        delete pend[alice];
        _use(factory.createToken(_kind(), 1, abi.encode(c), "later"));
        bytes32 uid = _uid();
        vm.prank(ownerA);
        tok.grantRole(GovernanceBits.AUDITOR, nid(address(0xA0D)), uid);
        vm.prank(address(0xA0D));
        tok.setAuditorUA(carol, 1, _pqAuth(), uid);
        _refused(_pay(false, true, true, 1), _err(IPqzToken.AuditorAsParty.selector, carol));
        bytes32 ref = _land(_pay(false, true, false, 1));
        (, IPqzTaxedPayment.TaxedBlobView memory v,) = _tax().taxedEntry(ref);
        assertEq(abi.encode(v.auditorOn, v.auditorEpoch, v.auditorUA), abi.encode(false, 0, bytes32(0)));
    }

    /// A zero or keyless party is `AccountNotRegistered`; a zero tax account in state is refused by the same check.
    function test_partyWithoutKey_refused() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        bytes4 e = IPqzToken.AccountNotRegistered.selector;
        bytes32 noKey = _mldsaUA(99);
        t.payee = 0;
        _refused(t, _err(e, bytes32(0)));
        t.payee = noKey;
        _refused(t, _err(e, noKey));
        (t.payee, t.feePayee) = (bob, noKey);
        _refused(t, _err(e, noKey));
        (t.feePayee, t.taxAccount) = (feeUA, 0);
        vm.record();
        assertEq(_t().confTaxAccount(), carol);
        (bytes32[] memory r,) = vm.accesses(address(tok));
        for (uint256 i; i < r.length; ++i) {
            if (vm.load(address(tok), r[i]) == carol) vm.store(address(tok), r[i], 0);
        }
        assertEq(_t().confTaxAccount(), 0, "the slot zeroed by the test alone");
        _refused(t, _err(e, bytes32(0)));
    }

    /// An unproven current key of any party, or the auditor's, on a `PRECOMPILE` token.
    function test_unprovenKey_precompileToken_refused() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        bytes32[4] memory who = [bob, carol, feeUA, aud];
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 4; ++i) {
            (uint64 v, address ptr, bytes32 h,) = reg.pqzKeyOf(who[i]);
            vm.mockCall(address(reg), abi.encodeCall(IUARegistry.pqzKeyOf, (who[i])), abi.encode(v, ptr, h, false));
            _refused(t, _err(IPqzToken.AccountNotRegistered.selector, who[i]));
            vm.mockCall(address(reg), abi.encodeCall(IUARegistry.pqzKeyOf, (who[i])), abi.encode(v, ptr, h, true));
        }
        _land(t);
        vm.revertToState(snap);
    }

    /// KV-8: the buyer's key rotated after it signed: the old version pays nobody.
    function test_staleSenderVersion_refused() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, false, true, 1);
        uint256 snap = vm.snapshotState();
        reg.setPqzKey(alice, 1, _pk(91), keccak256(hex"aa"), _pqAuth());
        reg.storePqzPop(alice, 1, hex"aa");
        (uint64 cur,,,) = reg.pqzKeyOf(alice);
        assertEq(cur, 1);
        _refused(t, abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, alice, uint64(0), uint64(1)));
        vm.revertToState(snap);
        _land(t);
    }

    function test_auditorMode() public {
        aMode = 1; // FULL
        _fresh("full");
        _refused(_pay(false, false, false, 1), _err(IPqzToken.AuditorRequired.selector));
        _land(_pay(false, false, true, 1));
        aMode = 0; // NONE
        _fresh("none");
        _refused(_pay(false, false, true, 1), _err(IPqzToken.AuditorForbidden.selector));
        _land(_pay(false, false, false, 1));
    }

    /// Two of the five keys equal by their bytes under distinct UAs (possible on an `OFFCHAIN` token): `KeyReused` names the UA
    /// of the later key, for every pair, on both forms of the token.
    function test_keyReused_eachPair() public {
        for (uint256 s; s < 2; ++s) {
            _useOffchain(s == 1, bytes32(s + 7));
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(s == 1, true, true, 1);
            bytes32[5] memory who = [alice, bob, carol, feeUA, aud];
            for (uint256 i; i < 5; ++i) {
                for (uint256 j = i + 1; j < 5; ++j) {
                    bytes memory q = abi.encodeCall(IUARegistry.pqzScopedKeyOf, (who[j], address(tok)));
                    (, bytes memory own) = address(reg).staticcall(q);
                    (uint64 v, address p, bytes32 h, bool pr) = reg.pqzScopedKeyOf(who[i], address(tok));
                    vm.mockCall(address(reg), q, abi.encode(v, p, h, pr));
                    _refused(t, _err(IPqzToken.KeyReused.selector, who[j]));
                    vm.mockCall(address(reg), q, own);
                }
            }
            _land(t);
        }
    }

    // ------------------------------------------------------------------ steps 4 and 5, the shapes and the fee word

    /// Every `bytes` field of the form one byte short is `BadPayload` (its length), and one of another form present is too.
    function test_shapes() public {
        for (uint256 i; i < 11; ++i) {
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
            uint256 n = i < 2 ? PqzCt.PK - 1 : PqzCt.V - 1;
            bytes memory x = _blob(5, n);
            if (i == 0) t.uPay = x;
            else if (i == 1) t.uFee = x;
            else if (i == 2) t.vNet = x;
            else if (i == 3) t.vTax = x;
            else if (i == 4) t.vFrom = x;
            else if (i == 5) t.vTaxAuditor = x;
            else if (i == 6) t.vFee = x;
            else if (i == 7) t.vFeeAuditor = x;
            else if (i == 8) (t.vNetAuditor, n) = ("", PqzCt.V); // `vNetAuditor` empty: the auditor off, `vTaxAuditor` is not
            else if (i == 9) (t.uFrom, n) = (x, PqzCt.V - 1); // an opening token's field
            else (t.sealedMemo, n) = (new bytes(122), 122); // a commit-reveal token's
            _refused(t, _bad(n));
        }
        dMode = 1;
        _fresh("memo");
        IPqzTaxedPayment.PqzPayWithTaxArgs memory c = _pay(false, true, true, 1);
        c.sealedMemo = _slice(c.sealedMemo, 0, 82); // two legs' memo on a payment of three
        _refused(c, _bad(82));
        _land(_pay(false, true, true, 1));
    }

    /// A field its form does not use (PTX-0031): the fee group and its words without a fee payee, the openings and the
    /// reference on a token without the opening, a KEM version without its envelope.
    function test_unusedField_refused() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t;
        for (uint256 i; i < 10; ++i) {
            t = _pay(false, false, true, 1);
            uint256 n;
            if (i == 0) (t.uFee, n) = (_blob(5, PqzCt.PK), PqzCt.PK);
            else if (i == 1) (t.vFee, n) = (_blob(5, PqzCt.V), PqzCt.V);
            else if (i == 2) (t.vFeeAuditor, n) = (_blob(5, PqzCt.V), PqzCt.V);
            else if (i == 3) (t.feeRateLo, n) = (10_000, 10_000);
            else if (i == 4) (t.feeFloor, n) = (3, 3);
            else if (i == 5) (t.openingPayee, n) = (_opening(5), 1_568);
            else if (i == 6) (t.openingFeeAuditor, n) = (_opening(5), 1_568);
            else if (i == 7) (t.sealedRef, n) = (new bytes(80), 80);
            else if (i == 8) (t.kemVersionPayee, n) = (3, 3);
            else (t.kemVersionTax, n) = (4, 4);
            _refused(t, _bad(n));
        }
        _useOffchain(true, "unused");
        for (uint256 i; i < 6; ++i) {
            t = _pay(true, false, false, 1);
            uint256 n = 1_568;
            if (i == 0) (t.envelopePayee, t.kemVersionPayee, n) = (_blob(1, 1_680), 3, 1_680);
            else if (i == 1) (t.envelopeTax, t.kemVersionTax, n) = (_blob(1, 1_680), 3, 1_680);
            else if (i == 2) t.openingAuditor = _opening(5);
            else if (i == 3) t.openingFeePayee = _opening(5);
            else if (i == 4) t.openingFeeAuditor = _opening(5);
            else (t.uFrom, n) = ("", 0);
            _refused(t, _bad(n));
        }
        t = _pay(true, false, false, 1);
        delete t.openingTax;
        _refused(t, _bad(0));
        _land(_pay(true, false, false, 1));
    }

    function test_canonicalAndZeroU() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t;
        for (uint256 i; i < 9; ++i) {
            t = _pay(false, true, true, 1);
            bytes[9] memory part =
                [t.uPay, t.uFee, t.vNet, t.vTax, t.vFrom, t.vFee, t.vNetAuditor, t.vTaxAuditor, t.vFeeAuditor];
            part[i][0] = 0xff; // by reference: the field of `t`
            _refused(t, _err(IPqzToken.NonCanonical.selector));
        }
        for (uint256 i; i < 2; ++i) {
            t = _pay(false, true, true, 1);
            if (i == 0) t.uPay = new bytes(PqzCt.PK);
            else t.uFee = new bytes(PqzCt.PK);
            _refused(t, _err(IPqzToken.ZeroU.selector));
        }
        _useOffchain(true, "zero");
        t = _pay(true, false, false, 1);
        t.uFrom = new bytes(PqzCt.PK);
        _refused(t, _err(IPqzToken.ZeroU.selector));
        t.uFrom = _blob(5, PqzCt.PK);
        t.uFrom[0] = 0xff;
        _refused(t, _err(IPqzToken.NonCanonical.selector));
    }

    /// PTX-0011: an envelope is empty or 1,680 B, needs a `payId` and a KEM version the registry holds.
    function test_envelopes_refused() public {
        for (uint256 i; i < 2; ++i) {
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, false, true, 1);
            _envelopes(t, i == 0, i == 1);
            bytes32 who = i == 0 ? bob : carol;
            t.payId = 0;
            _refused(t, _err(IPqzTaxedPayment.PayEnvelopeWithoutPayId.selector));
            t.payId = PAY_ID;
            _kem(who, i == 0 ? 3 : 4, 0); // no such version
            _refused(
                t,
                abi.encodeWithSelector(IPqzTaxedPayment.PayEnvelopeNoKey.selector, who, i == 0 ? uint64(3) : uint64(4))
            );
            _envelopes(t, i == 0, i == 1);
            if (i == 0) t.envelopePayee = _blob(1, 1_679);
            else t.envelopeTax = _blob(1, 1_681);
            _refused(
                t,
                abi.encodeWithSelector(
                    IPqzTaxedPayment.PayEnvelopeLength.selector, uint8(i), i == 0 ? uint256(1_679) : uint256(1_681)
                )
            );
            vm.clearMockedCalls();
            _mockMlDsa();
            if (i == 0) (t.envelopePayee, t.kemVersionPayee) = (_blob(1, 1_680), 7);
            else (t.envelopeTax, t.kemVersionTax) = (_blob(1, 1_680), 7);
            _refused(t, abi.encodeWithSelector(IPqzTaxedPayment.PayEnvelopeNoKey.selector, who, uint64(7))); // the real registry
            _mockOp(16, 1);
        }
    }

    /// PTX-0016: `sealedRef` is empty or 80 B and needs a `payId`; stripped or changed it is another statement.
    function test_sealedRef_refused() public {
        _useOffchain(true, "ref");
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(true, false, true, 1);
        t.sealedRef = _blob(3, 79);
        _refused(t, abi.encodeWithSelector(IPqzTaxedPayment.PayEnvelopeLength.selector, uint8(2), uint256(79)));
        t.sealedRef = _blob(3, 80);
        t.payId = 0;
        _refused(t, _err(IPqzTaxedPayment.PayEnvelopeWithoutPayId.selector));
        t.payId = PAY_ID;
        bytes memory st = _tax().taxStatement(t, 0);
        t.sealedRef = "";
        IPqzToken.PqzSignedVerdict memory v = _signTax(st, PqzSet.PQZL_TAX_SPLIT_ID);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(3)));
        IPqzTaxedPayment(address(tok)).mtxConfidentialPayWithTax(t, PROOF, _pqAuth(), "", v);
        t.sealedRef = _blob(3, 80);
        _land(t);
    }

    /// The sender's checks of a debit are the built ones.
    function test_debitChecks() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, false, true, 1);
        t.p = 2;
        _refused(t, abi.encodeWithSelector(IPqzToken.PendingRange.selector, uint64(2), uint64(0), uint64(1)));
        t = _pay(false, false, true, 1);
        t.beneficiaryUA = keccak256("nobody");
        _refused(t, _err(IPqzToken.AccountNotRegistered.selector, t.beneficiaryUA));
        t.beneficiaryUA = 0;
        t.shieldIn = uint256(1) << 40;
        _refused(t, abi.encodeWithSelector(IPqzToken.AmountOutOfRange.selector, t.shieldIn, (uint256(1) << 40) - FUND));
    }

    // ------------------------------------------------------------------ the effects (PTX-0034), the events (PTX-0035)

    /// `shieldIn` from the caller's public balance, the public fee to the beneficiary and the verifier; `totalShielded` moves by
    /// `shieldIn − fee`; `Debited`, one `Credited` per leg and `ConfidentialPaymentTaxed`, no amount in any but the public fee.
    function test_supply_fee_events() public {
        (vFee, vFeeMax) = (2, 10);
        _useOffchain(false, "events");
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        (t.shieldIn, t.beneficiaryUA) = (7, more[6]);
        _pub(address(this), 7 * SCALE);
        IPqzToken.PqzSignedVerdict memory v = _verdictOf(t, 0);
        assertEq(_tax().taxStatement(t, 0), _stmtRef(t, 5, _directWord()), "word 8: txFee and the verifier fee");
        (uint256 total, uint256 supply) = (tok.totalShielded(), tok.totalSupply());
        vm.recordLogs();
        bytes32 ref = _tax().mtxConfidentialPayWithTax(t, PROOF, _pqAuth(), "", v);
        Vm.Log[] memory l = vm.getRecordedLogs();
        assertEq(tok.totalShielded(), total + 7 - 5);
        assertEq(tok.totalSupply(), supply, "nothing minted or burnt");
        assertEq(tok.balanceOf(MetaTxLib.SHIELD_POOL), tok.totalShielded() * SCALE);
        assertEq(tok.balanceOfUA(more[6]), 3 * SCALE, "txFee");
        assertEq(tok.balanceOf(vm.addr(VKEY)), 2 * SCALE, "the verifier fee");
        (address main, IPqzTaxedPayment.TaxedBlobView memory b,) = _tax().taxedEntry(ref);
        uint256 k;
        uint256 credits;
        for (uint256 i; i < l.length; ++i) {
            if (l[i].topics[0] == IPqzToken.Credited.selector) ++credits;
            if (l[i].topics[0] != IPqzTaxedPayment.ConfidentialPaymentTaxed.selector) continue;
            ++k;
            assertEq(l[i].topics[1], ref);
            assertEq(l[i].topics[2], alice);
            assertEq(l[i].topics[3], bob);
            assertEq(
                l[i].data,
                abi.encode(carol, feeUA, more[6], uint256(5), uint64(0), PAY_ID, uint8(1), main, b.other),
                "the event's fields"
            );
        }
        assertEq(k, 1);
        assertEq(credits, 3);
    }

    /// The fee payee may be the beneficiary: the public fee to its public balance, the hidden one a credit.
    function test_feePayee_isBeneficiary_lands() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        t.beneficiaryUA = feeUA;
        _land(t);
        assertEq(tok.balanceOfUA(feeUA), 3 * SCALE);
        assertEq(tok.pqzAccount(feeUA, 0).pendingCount, 1);
    }

    /// PFS-0015: `taxedEntry` gives the statement's fee word and the verifier fee in it, before and after a fee change, direct and
    /// relayed, with a beneficiary and without one, on a `PRECOMPILE` token and on an `OFFCHAIN` one of either `proofStore`; read
    /// after two more changes.
    function test_feeOfLanding_fromState() public {
        (vFee, vFeeMax) = (0, 0);
        _feesOfLandings(false);
        (vFee, vFeeMax) = (2, 10);
        for (uint8 m; m < 2; ++m) {
            pStore = m;
            _useOffchain(false, bytes32(uint256(m) + 20));
            _feesOfLandings(true);
        }
    }

    function _feesOfLandings(bool off) private {
        bytes32[8] memory ref;
        uint256[8] memory word;
        for (uint256 i; i < 8; ++i) {
            if (off && i == 4) _verifierFee(7);
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, i + 1);
            if (i & 1 != 0) t.beneficiaryUA = more[6];
            if (i & 2 == 0) {
                word[i] = uint256(_wordOf(_tax().taxStatement(t, 0), 8));
                ref[i] = _land(t);
            } else {
                MetaTxLib.UAEnvelope memory u = _envOf(false);
                u.nonce = tok.mtxNonce(u.from, u.batch);
                word[i] = uint256(_wordOf(_tax().taxStatement(t, _uaBindingOf(tok, u)), 8));
                vm.recordLogs();
                _signed(u, t, _sig(_outer(u, t), false));
                ref[i] = _refOf(vm.getRecordedLogs());
            }
        }
        if (off) {
            _verifierFee(1);
            _verifierFee(0);
        }
        for (uint256 i; i < 8; ++i) {
            (,, IPqzTaxedPayment.TaxedLanding memory l) = _tax().taxedEntry(ref[i]);
            uint256 v = !off ? 0 : i < 4 ? 2 : 7;
            assertEq(l.verifierFee, v, "the verifier fee of the landing");
            assertEq(l.fee, word[i], "the statement's fee word");
            assertEq(word[i], v + (i & 1 != 0 ? 3 : 0), "control: the word");
        }
    }

    function _verifierFee(uint64 fee) private {
        bytes32 c = _uid();
        vm.prank(ownerA);
        tok.setVerifierFee(fee, c);
    }

    function _refOf(Vm.Log[] memory l) private pure returns (bytes32) {
        for (uint256 i; i < l.length; ++i) {
            if (l[i].topics[0] == IPqzTaxedPayment.ConfidentialPaymentTaxed.selector) return l[i].topics[1];
        }
        revert("no payment");
    }

    /// R28: under `LOG` the logged header is the statement's first 1,024 B, an op 1 debit's 640 B; none under `NONE`.
    function test_proofLog_header() public {
        for (uint8 m; m < 2; ++m) {
            pStore = m;
            _useOffchain(false, bytes32(uint256(m) + 20));
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
            bytes memory st = _tax().taxStatement(t, 0);
            IPqzToken.PqzSignedVerdict memory v = _verdictOf(t, 0);
            vm.recordLogs();
            _tax().mtxConfidentialPayWithTax(t, PROOF, _pqAuth(), "", v);
            assertEq(_header(), m == 1 ? _slice(st, 0, 1_024) : bytes(""), "the logged header");
        }
        _fresh("log1");
        (IPqzToken.PqzTransferArgs memory o, bytes memory so) = _op1Of(tok, alice, bob, 3, false);
        IPqzToken.PqzSignedVerdict memory vo = _sv(tok, so);
        vm.recordLogs();
        bytes32 r1 = tok.mtxConfidentialTransferSingle(o, PROOF, _pqAuth(), "", vo);
        assertEq(_header(), _slice(so, 0, 640), "control: op 1");
        (address blob, IPqzTaxedPayment.TaxedBlobView memory none, IPqzTaxedPayment.TaxedLanding memory l) =
            _tax().taxedEntry(r1);
        assertEq(abi.encode(l), new bytes(160), "no number, no fee");
        assertEq(blob, address(0), "an op 1 entry is not taxed");
        assertEq(none.part, 0);
    }

    function _header() internal returns (bytes memory h) {
        Vm.Log[] memory l = vm.getRecordedLogs();
        for (uint256 i; i < l.length; ++i) {
            if (l[i].topics[0] == IPqzToken.PqzDebitProof.selector) (h,) = abi.decode(l[i].data, (bytes, bytes));
        }
    }

    // ------------------------------------------------------------------ the readers

    /// Each leg of a taxed entry by its record: `u`, `v`, the owner's key and the auditor copy's window 0, 1, 0, on entries
    /// whose `R` differ in length; an absent leg and an absent copy are refused.
    function test_disclosure_eachLeg() public {
        for (uint256 e; e < 2; ++e) {
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, e + 1);
            _envelopes(t, e == 1, false);
            bytes32 ref = _land(t);
            bytes[3] memory v = [t.vNet, t.vTax, t.vFee];
            bytes[3] memory va = [t.vNetAuditor, t.vTaxAuditor, t.vFeeAuditor];
            bytes32[3] memory who = [bob, carol, feeUA];
            for (uint256 j; j < 3; ++j) {
                bytes memory u = j == 2 ? t.uFee : t.uPay;
                _disc(ref, j, 1, 1, bytes.concat(_keyOf(who[j]), u, v[j]));
                _disc(ref, j, 2, 2 + 256 * (j == 1 ? 1 : 0), bytes.concat(_keyOf(aud), u, va[j]));
            }
            vm.expectRevert(_bad(3));
            tok.disclosureStatement(ref, 3, 5, 1, 0);
        }
        bytes32 r = _land(_pay(false, false, false, 9));
        vm.expectRevert(_bad(2));
        tok.disclosureStatement(r, 2, 5, 1, 0);
        vm.expectRevert(_bad(0));
        tok.disclosureStatement(r, 0, 5, 2, 0);
    }

    /// CTR-PQZ-0043: after two replacements each payment's record, on both blobs, still names the auditor of its landing.
    function test_taxedBlob_auditorOfLanding() public {
        IFactoryToken.TokenConfig memory c = _taxCfg();
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        delete pend[alice];
        _use(factory.createToken(_kind(), 1, abi.encode(c), "aud"));
        bytes32 uid = _uid();
        vm.prank(ownerA);
        tok.grantRole(GovernanceBits.AUDITOR, nid(address(0xA0D)), uid);
        bytes32[3] memory who = [aud, _pqzUA(_pk(41), 41), _pqzUA(_pk(42), 42)];
        bytes32[3] memory refs;
        for (uint32 i; i < 3; ++i) {
            if (i != 0) {
                vm.prank(address(0xA0D));
                tok.setAuditorUA(who[i], i, _pqAuth(), uid);
            }
            assertEq(tok.auditorUA(), who[i]);
            refs[i] = _land(_pay(false, true, true, i + 1));
        }
        for (uint32 i; i < 3; ++i) {
            (, IPqzTaxedPayment.TaxedBlobView memory v,) = _tax().taxedEntry(refs[i]);
            assertEq(v.auditorUA, who[i]);
            assertEq(v.auditorEpoch, i);
            assertEq(tok.auditorUAOf(refs[i]), who[i]);
            assertEq(_tax().taxedBlob(v.other).auditorUA, who[i], "the fee blob");
            _disc(
                refs[i],
                2,
                2,
                2,
                bytes.concat(
                    _keyOf(who[i]), _pay(false, true, true, i + 1).uFee, _pay(false, true, true, i + 1).vFeeAuditor
                )
            );
        }
    }

    /// The largest blobs of the build's set, under an SSTORE2 blob's 64 KiB line (its one-byte prefix) and the pending slot's
    /// 16-bit offsets: the main blob with both envelopes, or on an opening token with the reference and three openings.
    function test_blobSize_underCeiling() public pure {
        uint256 two = 145 + 41 + PqzCt.PKP + 5 * PqzCt.VP + 24 + 2 * 1_688;
        uint256 open = 145 + 41 + PqzCt.PKP + 5 * PqzCt.VP + 24 + 80 + PqzCt.PKP + 3 * OPEN;
        uint256 fee = 33 + 41 + PqzCt.PKP + 2 * PqzCt.VP + 16 + 2 * OPEN;
        assertLe(two + 1, 65_536);
        assertLe(open + 1, 65_536);
        assertLe(fee + 1, 65_536);
        assertGt(open, two);
    }

    // ------------------------------------------------------------------ the shared rows (`typed_ops.json`)

    /// The `PqzTaxAuth` row: its own domain and signature, and its struct hash from the 32 statement words, the class, the
    /// two hashes and the named auditor's three words, each by its name.
    function test_typedOpsVectors_PqzTaxAuth() public view {
        string memory j = vm.readFile(TYPED_OPS);
        checkRow(j, "PqzTaxAuth", "pqz");
        assertEq(PqzTaxLib.TAX_AUTH_TYPEHASH, VM.parseJsonBytes32(j, ".ops.PqzTaxAuth.typehash"));
        string[] memory f = vm.split(
            string.concat(
                "op,opTag,psid,chainId,token,registry,from,to,beneficiary,fee,amount,recipient,",
                "sendCounter,p,validUntilBlock,auditorOn,shieldIn,chainUid,binding,salt,memoHash,payee,taxAccount,feePayee,",
                "taxRateLo,taxFloor,taxRateHi,taxCap,minAmt,feeRateLo,feeFloor,payId,envHash,taxClass,bodyHash,proofHash,",
                "auditorUA,auditorKeyVersion,auditorCheck"
            ),
            ","
        );
        assertEq(f.length, 39);
        bytes memory words = abi.encode(PqzTaxLib.TAX_AUTH_TYPEHASH);
        for (uint256 i; i < 39; ++i) {
            words = bytes.concat(words, _rowWord(j, msgField("PqzTaxAuth", f[i]), i));
        }
        assertEq(keccak256(words), VM.parseJsonBytes32(j, ".ops.PqzTaxAuth.structHash"));
    }

    function _rowWord(string memory j, string memory q, uint256 i) internal pure returns (bytes32) {
        if (i == 4 || i == 5) return bytes32(uint256(uint160(VM.parseJsonAddress(j, q))));
        if (i == 15) return bytes32(uint256(VM.parseJsonBool(j, q) ? 1 : 0));
        if (
            i == 0 || i == 3 || i == 9 || i == 10 || (i > 11 && i < 15) || i == 16 || i == 19 || (i > 23 && i < 31)
                || i == 33 || i > 36
        ) return bytes32(VM.parseJsonUint(j, q));
        return VM.parseJsonBytes32(j, q);
    }

    /// The `UAPqzPayWithTax` row: its calldata runs verbatim but the signature, made over the row's struct hash under the
    /// token's own domain: the entry hashes every field it decodes, so it passes the signature and stops at the op's own check
    /// (the row's tax account is not the token's). Control: one byte of the signature off.
    function test_typedOpsVectors_UAPqzPayWithTax() public {
        string memory j = vm.readFile(TYPED_OPS);
        string memory op = "UAPqzPayWithTax";
        checkRow(j, op, "pqz");
        bytes memory cd = VM.parseJsonBytes(j, domainField(op, "pqz", "calldata"));
        assertEq(bytes4(cd), IPayWithTaxSigned.mtxConfidentialPayWithTax.selector);
        uint256 at = _find(cd, VM.parseJsonBytes(j, domainField(op, "pqz", "signature")));
        bytes memory own = onChain(j, op, address(tok));
        for (uint256 k; k < 65; ++k) {
            cd[at + k] = own[k];
        }
        (bool ok, bytes memory ret) = address(tok).call(cd);
        assertFalse(ok);
        bytes32 account = VM.parseJsonBytes32(j, msgField(op, "args.taxAccount"));
        assertEq(ret, abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, carol, account), "past it");
        cd[at + 7] ^= 0x01;
        (ok, ret) = address(tok).call(cd);
        assertFalse(ok);
        assertTrue(
            bytes4(ret) != IConfidentialTax.TaxAccountMismatch.selector, "control: the signature is checked first"
        );
    }

    /// The one place of `x` in `b`, from the end.
    function _find(bytes memory b, bytes memory x) internal pure returns (uint256 at) {
        for (at = b.length - x.length;; --at) {
            if (b[at] == x[0] && b[at + 1] == x[1] && keccak256(_slice(b, at, x.length)) == keccak256(x)) return at;
        }
    }
}

/// Kind 12, with the token's own deny list (bit 9).
contract PqzTax12Test is PqzTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _lists() internal pure override returns (bool) {
        return true;
    }
}

/// Kind 13, with the registry's deny mask (bit 28 `KYC`).
contract PqzTax13Test is PqzTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }
}
