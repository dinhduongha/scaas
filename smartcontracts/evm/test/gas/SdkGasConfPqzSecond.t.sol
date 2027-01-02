// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SdkGasConfPqzBase} from "./SdkGasConfPqz.t.sol";
import {PqzFixture} from "../pqz/helpers/PqzFixture.sol";
import {schedulePrice} from "../pqz/helpers/PqzPrices.sol";
import {IPqzSecondAuditorSigned, PqzSecondAuditorKit} from "../pqz/helpers/PqzSecondAuditorKit.sol";
import {GasBurner, RowBurner} from "../pqz/PqzStateGas.t.sol";
import {noVerdict} from "../pqz/helpers/PqzVerdicts.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {secondDigest} from "../helpers/SecondDigest.sol";
import {nid} from "../helpers/Ids.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzSecondAuditorLib} from "../../src/pqz/PqzSecondAuditorLib.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";

/// The transfer with a second auditor C (`mtxConfidentialTransferSecondAuditor`, SAU-0022, SAU-0070), one row a form: the payees (1, 2
/// and 4 with the token's auditor too, a release's cap; 1, 2, 4 and 8 with C alone), the token's auditor's copies or none, and the
/// record: `inline` (`recordMode` 1, every ciphertext in state) or `commit` (0, on a token whose every transfer is compact the only
/// one). The relayed entry, signed by the reference signer, on the kind's four tokens, as `SdkGasConfPqzBase`'s debits: `alice` never
/// debited with one shield pending, every payee holding nothing, C's first entry.
///
/// Stand-ins: the `PQZ` precompile a `RowBurner` at op 18's row of the tree's own schedule (`pqz-core/nethermind/chain/engine-pqz.json`)
/// for the form's statement and the input charge, the holder's ML-DSA-65 a `GasBurner` at 151,718, the proof a filler of op 18's greatest
/// measured length for the form (the calibration of 2026-12-31). No form at the committed set keeps its record in two blobs (SAU-0078:
/// the largest is 55,718 bytes of 65,534), so no row stands for one.
///
/// From two payees on a fee may be paid to every leg, which grows with the legs: the form is measured without one and with one, and its
/// row has the line between the two (`paid_legs`, as the twins' second count).
abstract contract SdkGasConfPqzSecondBase is SdkGasConfPqzBase, PqzSecondAuditorKit {
    string internal constant SECOND = "mtxConfidentialTransferSecondAuditor";

    /// The form of the next call.
    uint256 internal cM;
    bool internal cBoth;
    uint8 internal cMode;
    /// The version of C's key.
    uint64 internal cKv;

    function setUp() public virtual override {
        super.setUp();
        _kit();
    }

    function _fixtureSka() internal view virtual override(PqzFixture, SdkGasConfPqzBase) returns (address) {
        return super._fixtureSka();
    }

    function _pKeys(address t) internal virtual override {
        super._pKeys(t);
        if (vMode == 0) return;
        _scoped(cAud, t, _spk(++keySeed), vOpening);
        for (uint256 j = 1; j < 8; ++j) {
            _scoped(payee[j], t, _spk(++keySeed), vOpening);
        }
    }

    /// Op 18's greatest measured proof of the form.
    function _cProofLen() internal view returns (uint256) {
        if (vOpening) return cBoth ? 61_639 : 61_248;
        uint256[4] memory alone = [uint256(46_688), 47_534, 63_929, 80_350];
        uint256[4] memory both = [uint256(47_035), 48_197, 65_337, 96_101];
        uint256 i = cM == 1 ? 0 : cM == 2 ? 1 : cM == 4 ? 2 : 3;
        return cBoth ? both[i] : alone[i];
    }

    /// `"C"`: op 18 at the form in force.
    function _pStandIns(string memory op) internal virtual override {
        if (keccak256(bytes(op)) != keccak256("C")) return super._pStandIns(op);
        pProof = new bytes(_cProofLen());
        vm.clearMockedCalls();
        Pay memory k = _cPay(address(tok));
        uint256 len = _second(address(tok)).transferSecondAuditorStatement(k.t, k.a, "", 0).length;
        if (vMode == 0) vm.etch(PQZ, address(new RowBurner(schedulePrice(18, PqzSet.PQZL_AUD2_ID, len))).code);
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
    }

    function _cName() internal view returns (string memory) {
        return string.concat(
            SECOND,
            "_legs",
            vm.toString(cM),
            cBoth ? "_audited" : "_nocopy",
            cMode == HASH ? "_commit" : "_inline",
            pTag
        );
    }

    function _cPay(address t) internal view returns (Pay memory k) {
        k = _payC(t, alice, cM, cBoth, cMode, 88);
        (k.t.p, k.t.keyVersion) = (_pEnd(), pKv);
        if (_sgN(0) != 0) k.t.decoyFee = 1;
        if (cBoth) (k.a.auditorUA, k.a.auditorCheck) = (_pNamed(k.a.auditorUA), pCheck);
        k.a.secondAuditorKeyVersion = cKv;
    }

    /// The form's enveloped call.
    function _cCall(address t, uint256 nonce) internal view returns (bytes memory) {
        MetaTxLib.UAEnvelope memory u = _sgE(nonce);
        Pay memory k = _cPay(t);
        IPqzToken.PqzSignedVerdict memory v = vMode == 0 ? noVerdict() : _cV(t, k, _uaBindingOf(tok, u));
        IUARegistry.UASig memory none;
        bytes32 d = secondDigest(
            address(PqzSecondAuditorLib),
            PqzSecondAuditorLib.uaTransferCall.selector,
            abi.encode(u, k.t, k.a, pProof, _pqAuth(), bytes(""), none, v),
            u,
            t
        );
        return abi.encodeCall(
            IPqzSecondAuditorSigned.mtxConfidentialTransferSecondAuditor,
            (u, k.t, k.a, pProof, _pqAuth(), "", _sgUaSig(d), v)
        );
    }

    /// The verdict over the form's own id.
    function _cV(address t, Pay memory k, bytes32 binding) internal view returns (IPqzToken.PqzSignedVerdict memory) {
        bytes memory st = _second(t).transferSecondAuditorStatement(k.t, k.a, "", binding);
        IPqzToken.PqzVerdict memory v =
            _verdict(tok, st, pProof.length == 0 ? bytes("the proof the verifier had") : pProof);
        v.proofSystemId = _second(t).secondAuditorPsid();
        return _sign(tok, VKEY, v);
    }

    /// Every form of the record `mode` with the token's auditor or without.
    function _cRows(uint8 mode, bool both, bool reg, bool wrapped) internal {
        if (reg) {
            _pAttest();
            _sgAttest(cAud);
            for (uint256 j = 1; j < 8; ++j) {
                _sgAttest(payee[j]);
            }
        }
        (address t, string memory v) = _pToken(wrapped, reg);
        (cMode, cBoth) = (mode, both);
        // a derived payer's units are in the ledger's pool already: the pool's credit is no new slot on its lane, and the line is a slot
        // above it
        sgLineLoose = true;
        uint256 top = vOpening ? 1 : both ? 4 : 8;
        for (cM = 1; cM <= top; cM *= 2) {
            _pStandIns("C");
            string memory name = _cName();
            if (cM == 1) {
                _both("pqz", name, v, t, _sgFrom(), _cCall); // one payee is paid no leg's fee (SAU-0003)
                continue;
            }
            uint256[] memory counts = new uint256[](2);
            counts[1] = cM + 1;
            _bothN("pqz", name, v, t, _sgFrom(), _cCall, counts);
        }
    }

    // ------------------------------------------------------------------ each state of the account and of the token

    function _cForm(uint256 m, bool both, uint8 mode) internal {
        (cM, cBoth, cMode) = (m, both, mode);
    }

    function _cState(string memory state) internal {
        _pStandIns("C");
        _measure(string.concat("pqz_", _cName(), "_state_", state), address(tok), _cCall(address(tok), 0));
    }
}

/// The rows on a `PRECOMPILE` token.
contract SdkGasConfPqzSecondTest is SdkGasConfPqzSecondBase {
    function setUp() public override {
        if (!_sgPinned()) vm.skip(true, "no measured proof length of op 18 at this set");
        super.setUp();
    }

    function test_sdkGas_pqzSecondBoth() public {
        _cRows(FULL, true, false, false);
    }

    function test_sdkGas_pqzSecondBothWrapped() public {
        _cRows(FULL, true, false, true);
    }

    function test_sdkGas_pqzSecondBothRegulated() public {
        _cRows(FULL, true, true, false);
    }

    function test_sdkGas_pqzSecondBothRegulatedWrapped() public {
        _cRows(FULL, true, true, true);
    }

    function test_sdkGas_pqzSecondAlone() public {
        _cRows(FULL, false, false, false);
    }

    function test_sdkGas_pqzSecondAloneWrapped() public {
        _cRows(FULL, false, false, true);
    }

    function test_sdkGas_pqzSecondAloneRegulated() public {
        _cRows(FULL, false, true, false);
    }

    function test_sdkGas_pqzSecondAloneRegulatedWrapped() public {
        _cRows(FULL, false, true, true);
    }

    function test_sdkGas_pqzSecondCommitBoth() public {
        _cRows(HASH, true, false, false);
    }

    function test_sdkGas_pqzSecondCommitBothWrapped() public {
        _cRows(HASH, true, false, true);
    }

    function test_sdkGas_pqzSecondCommitBothRegulated() public {
        _cRows(HASH, true, true, false);
    }

    function test_sdkGas_pqzSecondCommitBothRegulatedWrapped() public {
        _cRows(HASH, true, true, true);
    }

    function test_sdkGas_pqzSecondCommitAlone() public {
        _cRows(HASH, false, false, false);
    }

    function test_sdkGas_pqzSecondCommitAloneWrapped() public {
        _cRows(HASH, false, false, true);
    }

    function test_sdkGas_pqzSecondCommitAloneRegulated() public {
        _cRows(HASH, false, true, false);
    }

    function test_sdkGas_pqzSecondCommitAloneRegulatedWrapped() public {
        _cRows(HASH, false, true, true);
    }

    // What the SDK adds to a form's row, each state measured whole (`SdkGasConfPqzBase._pStates`), on the two largest forms of an
    // `inline` record and the largest `commit` one.

    function _states(uint256 m, bool both, uint8 mode) internal {
        _pToken(false, false);
        _cForm(m, both, mode);
        _pStates(_cName(), "C", _cCall);
    }

    function test_sdkGas_pqzSecondStatesBoth() public {
        _states(4, true, FULL);
    }

    function test_sdkGas_pqzSecondStatesAlone() public {
        _states(8, false, FULL);
    }

    function test_sdkGas_pqzSecondStatesCommit() public {
        _states(4, true, HASH);
    }

    /// `proofStore` 1.
    function test_sdkGas_pqzSecondStatesLog() public {
        pStore = 1;
        _pToken(false, false);
        uint256 s = vm.snapshotState();
        _cForm(4, true, FULL);
        _cState("log");
        vm.revertToState(s);
        _cForm(8, false, FULL);
        _cState("log");
    }

    /// The holder's first debit at key version 1, and C and the payer both at version 1.
    function test_sdkGas_pqzSecondStatesVersion() public {
        _pToken(false, false);
        bytes memory pop = hex"aa";
        bytes32[2] memory us = [alice, cAud];
        for (uint8 i; i < 2; ++i) {
            reg.setPqzKey(us[i], 1, _pk(120 + i), keccak256(pop), _pqAuth());
            reg.storePqzPop(us[i], 1, pop);
        }
        _pPub(address(tok), false, address(this), SCALE);
        tok.mtxShield(alice, 1);
        vm.roll(block.number + 1);
        (pKv, cKv) = (1, 1);
        uint256 s = vm.snapshotState();
        _cForm(4, true, FULL);
        _cState("version");
        vm.revertToState(s);
        _cForm(8, false, FULL);
        _cState("version");
    }

    /// A token with an auditor list: the shared auditor, and a listed one under the recipients' check.
    function test_sdkGas_pqzSecondStatesListed() public {
        pList = true;
        _pToken(false, false);
        bytes32 u = EnvKit.codeUidOf(address(tok));
        IGovernance(address(tok)).grantRole(GovernanceBits.AUDITOR, nid(address(this)), u);
        bytes32 named = _pqzUA(_pk(121), 121);
        tok.enrolAuditorUA(named, _pqAuth(), u);
        tok.setGroupAuditor(7, named, u);
        for (uint256 j; j < 4; ++j) {
            tok.setUaAuditorGroup(payee[j], 7, u);
        }
        _cForm(4, true, FULL);
        uint256 s = vm.snapshotState();
        _cState("shared");
        vm.revertToState(s);
        (pListed, pCheck) = (named, 2);
        _cState("listed");
    }
}
